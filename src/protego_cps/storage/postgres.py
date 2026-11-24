"""
PostgreSQL storage for the cps_data schema, defined by the SQL files in migrations/.
"""

import json
import logging
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from importlib import resources
from typing import Any

import pandas as pd
import psycopg2
from psycopg2 import pool, sql
from psycopg2.extras import execute_values

from protego_cps import incidents
from protego_cps.findings import StoredFinding, is_service_event
from protego_cps.layers import DEFAULT_SOURCE_ID, FIELDS, SCHEMA, TABLES, check_layer
from protego_cps.storage import KAFKA_COLUMNS, LeaseLost, MergeFunction

logger = logging.getLogger(__name__)

# Errors after which a connection is discarded and the operation retried once
# on a fresh connection (for example after a database restart).
_RETRYABLE = (psycopg2.OperationalError, psycopg2.InterfaceError)

# Arbitrary constant identifying this application's migration lock, so that
# concurrently starting services apply migrations one at a time.
MIGRATION_LOCK_ID = 7_210_431_901
_MIGRATION_FILE = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
# First line of a migration that must run outside a transaction, statement by
# statement: CREATE INDEX CONCURRENTLY cannot run inside one. Such a migration
# must be safe to run again after failing part way.
NO_TRANSACTION = "-- protego: no-transaction"
# Seconds between attempts to take the migration lock while another process holds it.
MIGRATION_LOCK_POLL_SECONDS = 0.5
# Records of one shard's sources; matches the shard indexes of migration 0008.
_SHARD_CONDITION = sql.SQL("cps_data.source_shard({}) = %s").format(sql.Identifier("source_id"))


def migration_files() -> list[tuple[int, str, str]]:
    """Return [(version, name, sql)] for the packaged migrations, in order."""
    found = []
    for entry in resources.files("protego_cps.storage").joinpath("migrations").iterdir():
        match = _MIGRATION_FILE.match(entry.name)
        if match:
            found.append((int(match.group(1)), entry.name, entry.read_text(encoding="utf-8")))
    return sorted(found)


class _MigrationLockBusy(Exception):
    """Another process holds the migration lock; try again shortly."""


def sql_statements(text: str) -> list[str]:
    """
    Split a migration into its statements, at semicolons outside quotes,
    dollar-quoted bodies and comments. Parts holding only comments are left out.
    """
    statements, current = [], []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if text.startswith("--", i):
            end = text.find("\n", i)
            end = n if end == -1 else end
            current.append(text[i:end])
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            current.append(text[i:end])
            i = end
            continue
        if char == "'":
            end = i + 1
            while end < n:
                if text[end] == "'" and text.startswith("''", end):
                    end += 2
                    continue
                if text[end] == "'":
                    break
                end += 1
            current.append(text[i : end + 1])
            i = end + 1
            continue
        tag = re.match(r"\$[A-Za-z_]*\$", text[i:])
        if tag:
            close = text.find(tag.group(0), i + len(tag.group(0)))
            end = n if close == -1 else close + len(tag.group(0))
            current.append(text[i:end])
            i = end
            continue
        if char == ";":
            statements.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    statements.append("".join(current))

    def code(statement):
        return re.sub(r"--[^\n]*|/\*.*?\*/", "", statement, flags=re.S).strip()

    return [s.strip() for s in statements if code(s)]


class PostgresStorage:
    def __init__(self, database, max_connections=8, connect_timeout=10, fields=None):
        """
        :param database: Database settings dict (host, port, user, password, db_name).
        :param max_connections: Connections opened at most. Each thread using the
            storage at once holds one, and the pool refuses more rather than
            waiting: the detection service uses up to one per layer consumer,
            one for detection, one for its lease heartbeat and one per alert
            exporter.
        :param fields: Mapping of layer to its measurement field names (defaults to
            the built-in fields). Records store them in the measurements column.
        """
        self.fields = {layer: tuple(names) for layer, names in (fields or FIELDS).items()}
        self._pool = pool.ThreadedConnectionPool(
            1,
            max_connections,
            host=database["host"],
            port=database["port"],
            user=database["user"],
            password=database["password"],
            dbname=database["db_name"],
            connect_timeout=connect_timeout,
            application_name="protego-cps",
        )

    def _run(self, operation):
        """Run operation(cursor) in a transaction, retrying once on a broken connection."""
        for attempt in (1, 2):
            conn = self._pool.getconn()
            broken = False
            try:
                with conn, conn.cursor() as cur:
                    return operation(cur)
            except _RETRYABLE:
                broken = True
                if attempt == 2:
                    raise
                logger.warning("Database connection failed; retrying on a new connection")
            finally:
                self._pool.putconn(conn, close=broken)

    def insert_records(self, layer: str, records: Iterable[Mapping[str, Any]]) -> int:
        """
        Insert validated records for a layer.

        Records carrying Kafka coordinates (kafka_topic, kafka_partition,
        kafka_offset, kafka_timestamp) that are already stored are skipped, so
        a redelivered batch adds nothing.
        :return: Number of records inserted.
        """
        check_layer(layer)
        records = list(records)
        if not records:
            return 0
        fields = self.fields[layer]
        columns = ["timestamp", "source_id", "measurements", *KAFKA_COLUMNS]
        query = sql.SQL(
            "INSERT INTO {}.{} ({}) VALUES %s ON CONFLICT DO NOTHING RETURNING {}"
        ).format(
            sql.Identifier(SCHEMA),
            sql.Identifier(TABLES[layer]),
            sql.SQL(", ").join(map(sql.Identifier, columns)),
            sql.Identifier("id"),
        )
        rows = [
            (
                r.get("timestamp"),
                r.get("source_id") or DEFAULT_SOURCE_ID,
                json.dumps({name: float(r[name]) for name in fields if name in r}),
                *(r.get(name) for name in KAFKA_COLUMNS),
            )
            for r in records
        ]
        # An explicit NULL would bypass the column default, so fill in the time here.
        template = "(COALESCE(%s, (now() AT TIME ZONE 'UTC')), %s, %s::jsonb, %s, %s, %s, %s)"

        def operation(cur):
            inserted = execute_values(
                cur, query.as_string(cur), rows, template=template, page_size=1000, fetch=True
            )
            return len(inserted)

        return self._run(operation)

    def fetch_records(
        self,
        layer: str,
        since: datetime | None = None,
        until: datetime | None = None,
        after_id: int | None = None,
        limit: int | None = None,
        max_id: int | None = None,
        shard: int | None = None,
    ) -> pd.DataFrame:
        """
        Return a layer's records ordered by id, filtered by time window and/or id.
        :param after_id: Include records with id > after_id.
        :param max_id: Include records with id <= max_id.
        :param shard: Only records of sources in this shard (see
            protego_cps.detection.shards).
        """
        check_layer(layer)
        fields = self.fields[layer]
        columns = ["id", "timestamp", "source_id", *fields]
        # Missing or non-numeric values read as NULL, which becomes NaN.
        selected = [sql.Identifier(name) for name in ("id", "timestamp", "source_id")] + [
            sql.SQL(
                "CASE WHEN jsonb_typeof({m} -> {key}) = 'number' "
                "THEN ({m} ->> {key})::double precision END AS {alias}"
            ).format(
                m=sql.Identifier("measurements"), key=sql.Literal(name), alias=sql.Identifier(name)
            )
            for name in fields
        ]
        conditions = []
        params: list[Any] = []
        if since is not None:
            conditions.append(sql.SQL("{} >= %s").format(sql.Identifier("timestamp")))
            params.append(since)
        if until is not None:
            conditions.append(sql.SQL("{} < %s").format(sql.Identifier("timestamp")))
            params.append(until)
        if after_id is not None:
            conditions.append(sql.SQL("{} > %s").format(sql.Identifier("id")))
            params.append(int(after_id))
        if max_id is not None:
            conditions.append(sql.SQL("{} <= %s").format(sql.Identifier("id")))
            params.append(int(max_id))
        if shard is not None:
            conditions.append(_SHARD_CONDITION)
            params.append(int(shard))
        where = (
            sql.SQL(" WHERE ") + sql.SQL(" AND ").join(conditions) if conditions else sql.SQL("")
        )
        query = sql.SQL("SELECT {} FROM {}.{}{} ORDER BY {}").format(
            sql.SQL(", ").join(selected),
            sql.Identifier(SCHEMA),
            sql.Identifier(TABLES[layer]),
            where,
            sql.Identifier("id"),
        )
        if limit is not None:
            query = query + sql.SQL(" LIMIT %s")
            params.append(int(limit))

        def operation(cur):
            cur.execute(query, params)
            return cur.fetchall()

        frame = pd.DataFrame(self._run(operation), columns=columns)
        return frame.astype({name: float for name in fields})

    def fetch_latest_per_source(
        self,
        layer: str,
        depth: int,
        after_id: int,
        max_id: int,
        before: datetime | None = None,
        max_sources: int | None = None,
        shard: int | None = None,
    ) -> pd.DataFrame:
        """
        The latest `depth` records of each source, by timestamp and then id.

        Only records with after_id < id <= max_id and, if given, timestamp <
        before are considered. With max_sources, only the sources with the most
        recent such records are returned. Distinct sources are walked through the
        (source_id, timestamp) index rather than by scanning the table. With
        shard, only the sources in that shard.
        :return: DataFrame with the same columns as fetch_records, ordered by
            source, timestamp and id.
        """
        check_layer(layer)
        fields = self.fields[layer]
        columns = ["id", "timestamp", "source_id", *fields]
        table = sql.SQL("{}.{}").format(sql.Identifier(SCHEMA), sql.Identifier(TABLES[layer]))
        selected = [
            sql.SQL("r.{}").format(sql.Identifier(c)) for c in ("id", "timestamp", "source_id")
        ] + [
            sql.SQL(
                "CASE WHEN jsonb_typeof(r.measurements -> {key}) = 'number' "
                "THEN (r.measurements ->> {key})::double precision END AS {alias}"
            ).format(key=sql.Literal(name), alias=sql.Identifier(name))
            for name in fields
        ]
        condition = sql.SQL(
            "id > %(after)s AND id <= %(max_id)s"
            + (" AND timestamp < %(before)s" if before is not None else "")
        )
        query = sql.SQL(
            "WITH RECURSIVE sources AS ("
            " (SELECT source_id FROM {table} ORDER BY source_id LIMIT 1)"
            " UNION ALL"
            " SELECT (SELECT t.source_id FROM {table} t WHERE t.source_id > s.source_id"
            "         ORDER BY t.source_id LIMIT 1)"
            " FROM sources s WHERE s.source_id IS NOT NULL"
            "), latest AS ("
            " SELECT s.source_id, l.timestamp FROM sources s CROSS JOIN LATERAL ("
            "  SELECT timestamp FROM {table} WHERE source_id = s.source_id AND {condition}"
            "  ORDER BY timestamp DESC, id DESC LIMIT 1) l"
            " WHERE s.source_id IS NOT NULL"
            " AND (%(shard)s::integer IS NULL OR cps_data.source_shard(s.source_id) = %(shard)s)"
            " ORDER BY l.timestamp DESC, s.source_id LIMIT %(sources)s"
            ")"
            " SELECT {selected} FROM latest CROSS JOIN LATERAL ("
            "  SELECT * FROM {table} WHERE source_id = latest.source_id AND {condition}"
            "  ORDER BY timestamp DESC, id DESC LIMIT %(depth)s) r"
            " ORDER BY r.source_id, r.timestamp, r.id"
        ).format(table=table, condition=condition, selected=sql.SQL(", ").join(selected))
        params = {
            "after": int(after_id),
            "max_id": int(max_id),
            "before": before,
            "sources": max_sources,
            "depth": int(depth),
            "shard": None if shard is None else int(shard),
        }

        def operation(cur):
            cur.execute(query, params)
            return cur.fetchall()

        frame = pd.DataFrame(self._run(operation), columns=columns)
        return frame.astype({name: float for name in fields})

    def _insert_anomalies(self, cur, anomalies):
        rows = [(a["layer"], json.dumps(a["details"])) for a in anomalies]
        if not rows:
            return
        query = sql.SQL("INSERT INTO {}.{} ({}, {}) VALUES %s").format(
            sql.Identifier(SCHEMA),
            sql.Identifier("anomalies"),
            sql.Identifier("anomaly_layer"),
            sql.Identifier("anomaly_details"),
        )
        execute_values(cur, query.as_string(cur), rows, template="(%s, %s::jsonb)")

    def insert_anomalies(self, anomalies: Iterable[Mapping[str, Any]]) -> None:
        """Store detection results in cps_data.anomalies."""
        anomalies = list(anomalies)
        if not anomalies:
            return
        self._run(lambda cur: self._insert_anomalies(cur, anomalies))

    def save_cycle(
        self,
        anomalies: Iterable[Mapping[str, Any]],
        checkpoint: Mapping[str, Any],
        scope: str = "default",
        merge: MergeFunction | None = None,
        incident_gap_seconds: float | None = None,
        fence: tuple[int, int | None] | None = None,
    ) -> list[StoredFinding]:
        """
        Store a detection cycle's findings and the detection checkpoint in one transaction.

        A finding whose finding_id is already stored is merged into the stored
        row with `merge` (see protego_cps.findings), which returns the merged
        finding or None when nothing changed. Findings without a finding_id are
        inserted as they are.
        :param checkpoint: {"watermarks": {layer: id}, "horizon": ISO string or None,
            "state": JSON-serializable dict}.
        :param incident_gap_seconds: Group findings into incidents with this gap
            (see protego_cps.incidents); None alerts on every finding.
        :param fence: (shard, fencing value) of the lease the caller detects the
            shard under (see protego_cps.detection.leases). Nothing is stored
            unless the lease still carries that value; its row stays locked
            until the transaction ends, so the shard cannot be claimed meanwhile.
        :return: What happened to each finding, in order.
        :raises LeaseLost: The shard was claimed by another instance.
        """
        anomalies = list(anomalies)
        watermarks = json.dumps(checkpoint["watermarks"])
        state = json.dumps(checkpoint.get("state") or {})
        gap = (
            pd.Timedelta(seconds=incident_gap_seconds) if incident_gap_seconds is not None else None
        )
        table = sql.Identifier("anomalies")
        schema = sql.Identifier(SCHEMA)
        upsert_checkpoint = sql.SQL(
            "INSERT INTO {schema}.{table} (scope, watermarks, horizon, state, updated_at) "
            "VALUES (%s, %s::jsonb, %s, %s::jsonb, (now() AT TIME ZONE 'UTC')) "
            "ON CONFLICT (scope) DO UPDATE SET watermarks = EXCLUDED.watermarks, "
            "horizon = EXCLUDED.horizon, state = EXCLUDED.state, "
            "updated_at = EXCLUDED.updated_at"
        ).format(schema=schema, table=sql.Identifier("detection_checkpoint"))
        insert = sql.SQL(
            "INSERT INTO {}.{} (anomaly_layer, anomaly_details, finding_id, revision, "
            "alert_revision, alert_at, incident_id) VALUES (%s, %s::jsonb, %s, %s, %s, "
            "CASE WHEN %s IS NULL THEN NULL ELSE (now() AT TIME ZONE 'UTC') END, %s) "
            "ON CONFLICT (finding_id) DO NOTHING RETURNING id"
        ).format(schema, table)
        lock = sql.SQL(
            "SELECT id, anomaly_details FROM {}.{} WHERE finding_id = %s FOR UPDATE"
        ).format(schema, table)
        update = sql.SQL(
            "UPDATE {}.{} SET anomaly_layer = %(layers)s, anomaly_details = %(details)s::jsonb, "
            "revision = %(revision)s, revised_at = (now() AT TIME ZONE 'UTC'), "
            "alert_at = CASE WHEN alert_revision IS DISTINCT FROM %(alert_revision)s "
            "THEN (now() AT TIME ZONE 'UTC') ELSE alert_at END, "
            "alert_revision = %(alert_revision)s WHERE id = %(id)s"
        ).format(schema, table)

        def store_new(cur, anomaly, details):
            """:return: The outcome, or None when another writer stored the finding first."""
            grouping = None
            # Feed events and source floods are alerted on each, outside incidents
            # (see protego_cps.findings).
            if gap is not None and not is_service_event(details):
                candidate = self._reached_incident(cur, details, gap)
                grouping = incidents.group_new(details, candidate)
                incidents.label(details, grouping, None)
            revision = int(details.get("revision", 1))
            alert_revision = details.get("alert_revision", revision)
            cur.execute(
                insert,
                [
                    anomaly["layer"],
                    json.dumps(details),
                    details["finding_id"],
                    revision,
                    alert_revision,
                    alert_revision,
                    grouping.incident["incident_id"] if grouping else None,
                ],
            )
            if cur.fetchone() is None:
                return None
            if grouping is None:
                return StoredFinding("new", details)
            self._save_incident(cur, grouping)
            return StoredFinding("new", details, incident="opened" if grouping.opened else "joined")

        def store_revision(cur, row_id, stored, merged):
            incident = None
            if gap is not None and stored.get("incident_id"):
                incident = self._locked_incident(cur, stored["incident_id"])
            if incident is not None:
                grouping = incidents.group_revision(merged, incident)
                incidents.label(merged, grouping, stored)
                self._save_incident(cur, grouping)
            cur.execute(
                update,
                {
                    "layers": ",".join(merged["layers"]),
                    "details": json.dumps(merged),
                    "revision": merged["revision"],
                    "alert_revision": merged.get("alert_revision", merged["revision"]),
                    "id": row_id,
                },
            )
            return StoredFinding("revised", merged, previous=stored)

        def operation(cur):
            if fence is not None:
                self._check_fence(cur, *fence)
            outcomes = []
            plain = [a for a in anomalies if not a["details"].get("finding_id")]
            self._insert_anomalies(cur, plain)
            for anomaly in anomalies:
                details = anomaly["details"]
                identity = details.get("finding_id")
                if not identity:
                    outcomes.append(StoredFinding("new", details))
                    continue
                cur.execute(lock, [identity])
                row = cur.fetchone()
                if row is None:
                    outcome = store_new(cur, anomaly, dict(details))
                    if outcome is not None:
                        outcomes.append(outcome)
                        continue
                    cur.execute(lock, [identity])
                    row = cur.fetchone()
                row_id, stored = row
                merged = merge(stored, details) if merge is not None else None
                if merged is None:
                    outcomes.append(StoredFinding("unchanged", stored))
                    continue
                outcomes.append(store_revision(cur, row_id, stored, merged))
            cur.execute(upsert_checkpoint, [scope, watermarks, checkpoint.get("horizon"), state])
            return outcomes

        return self._run(operation)

    # Incidents (see migration 0007 and protego_cps.incidents)

    _INCIDENT_COLUMNS = (
        "incident_id",
        "source_id",
        "first_window_start",
        "last_window_end",
        "severity",
        "correlated",
        "findings",
        "opened_by",
    )

    def _incident_rows(self, cur):
        names = self._INCIDENT_COLUMNS
        return [
            {
                name: (value.isoformat() if isinstance(value, datetime) else value)
                for name, value in zip(names, row, strict=True)
            }
            for row in cur.fetchall()
        ]

    def _reached_incident(self, cur, finding, gap):
        """The earliest stored incident of the finding's source that it reaches, locked."""
        query = sql.SQL(
            "SELECT {columns} FROM {schema}.incidents WHERE source_id = %(source)s "
            "AND first_window_start <= %(end)s AND last_window_end >= %(start)s "
            "ORDER BY first_window_start, incident_id FOR UPDATE"
        ).format(
            columns=sql.SQL(", ").join(map(sql.Identifier, self._INCIDENT_COLUMNS)),
            schema=sql.Identifier(SCHEMA),
        )
        start = pd.Timestamp(finding["window_start"])
        end = pd.Timestamp(finding["window_end"])
        cur.execute(
            query,
            {
                "source": incidents.source_of(finding),
                "end": (end + gap).to_pydatetime(),
                "start": (start - gap).to_pydatetime(),
            },
        )
        return incidents.choose(self._incident_rows(cur), finding, gap)

    def _locked_incident(self, cur, incident_id):
        query = sql.SQL(
            "SELECT {columns} FROM {schema}.incidents WHERE incident_id = %s FOR UPDATE"
        ).format(
            columns=sql.SQL(", ").join(map(sql.Identifier, self._INCIDENT_COLUMNS)),
            schema=sql.Identifier(SCHEMA),
        )
        cur.execute(query, [incident_id])
        rows = self._incident_rows(cur)
        return rows[0] if rows else None

    def _save_incident(self, cur, grouping):
        incident = grouping.incident
        query = sql.SQL(
            "INSERT INTO {schema}.incidents ({columns}) VALUES ({values}) "
            "ON CONFLICT (incident_id) DO UPDATE SET "
            "first_window_start = EXCLUDED.first_window_start, "
            "last_window_end = EXCLUDED.last_window_end, severity = EXCLUDED.severity, "
            "correlated = EXCLUDED.correlated, findings = EXCLUDED.findings, "
            "updated_at = (now() AT TIME ZONE 'UTC')"
        ).format(
            schema=sql.Identifier(SCHEMA),
            columns=sql.SQL(", ").join(map(sql.Identifier, self._INCIDENT_COLUMNS)),
            values=sql.SQL(", ").join(sql.Placeholder() * len(self._INCIDENT_COLUMNS)),
        )
        cur.execute(query, [incident[name] for name in self._INCIDENT_COLUMNS])

    def list_incidents(self, source_id: str | None = None) -> list[dict[str, Any]]:
        """Stored incidents, optionally of one source, by first window."""
        query = sql.SQL("SELECT {columns} FROM {schema}.incidents{where} ORDER BY {order}").format(
            columns=sql.SQL(", ").join(map(sql.Identifier, self._INCIDENT_COLUMNS)),
            schema=sql.Identifier(SCHEMA),
            where=sql.SQL(" WHERE source_id = %s") if source_id is not None else sql.SQL(""),
            order=sql.SQL("first_window_start, incident_id"),
        )

        def operation(cur):
            cur.execute(query, [source_id] if source_id is not None else [])
            return self._incident_rows(cur)

        return self._run(operation)

    def recent_findings(
        self,
        limit: int,
        since: datetime | None = None,
        severities: Sequence[str] | None = None,
        source_id: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        The latest stored findings, newest first, in a read-only transaction
        (`protego-cps findings`; protego_view may run it).
        :param since: Only findings whose window ends at or after this (naive UTC).
        :param severities: Only these severities.
        :param kind: Only this kind ("anomaly", "feed_lost", "feed_restored", "source_flood",
            "scoring_failed");
            findings stored before kinds existed are anomalies.
        :return: Each finding's stored details: the fields of the alert format.
        """
        conditions: list[sql.Composable] = []
        params: list[Any] = []
        if since is not None:
            conditions.append(sql.SQL("(anomaly_details->>'window_end')::timestamp >= %s"))
            params.append(since)
        if severities is not None:
            conditions.append(sql.SQL("anomaly_details->>'severity' = ANY(%s)"))
            params.append(list(severities))
        if source_id is not None:
            conditions.append(sql.SQL("anomaly_details->>'source_id' = %s"))
            params.append(source_id)
        if kind is not None:
            conditions.append(sql.SQL("coalesce(anomaly_details->>'kind', 'anomaly') = %s"))
            params.append(kind)
        query = sql.SQL(
            "SELECT anomaly_details FROM {schema}.anomalies{where} ORDER BY id DESC LIMIT %s"
        ).format(schema=sql.Identifier(SCHEMA), where=self._where(conditions))

        def operation(cur):
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(query, [*params, int(limit)])
            return [dict(row[0]) for row in cur.fetchall() if isinstance(row[0], dict)]

        return self._run(operation)

    def recent_incidents(
        self,
        limit: int,
        since: datetime | None = None,
        severities: Sequence[str] | None = None,
        source_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        The latest incidents, by the end of their last window, newest first,
        in a read-only transaction (`protego-cps incidents`).
        :param since: Only incidents whose last window ends at or after this.
        """
        conditions: list[sql.Composable] = []
        params: list[Any] = []
        if since is not None:
            conditions.append(sql.SQL("last_window_end >= %s"))
            params.append(since)
        if severities is not None:
            conditions.append(sql.SQL("severity = ANY(%s)"))
            params.append(list(severities))
        if source_id is not None:
            conditions.append(sql.SQL("source_id = %s"))
            params.append(source_id)
        query = sql.SQL(
            "SELECT {columns} FROM {schema}.incidents{where} "
            "ORDER BY last_window_end DESC, incident_id LIMIT %s"
        ).format(
            columns=sql.SQL(", ").join(map(sql.Identifier, self._INCIDENT_COLUMNS)),
            schema=sql.Identifier(SCHEMA),
            where=self._where(conditions),
        )

        def operation(cur):
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(query, [*params, int(limit)])
            return self._incident_rows(cur)

        return self._run(operation)

    @staticmethod
    def _where(conditions):
        if not conditions:
            return sql.SQL("")
        return sql.SQL(" WHERE ") + sql.SQL(" AND ").join(conditions)

    def incident_alerts(self, incident_id: str) -> list[dict[str, Any]]:
        """An incident's alertable findings (those that opened or escalated it), in alert order."""
        query = sql.SQL(
            "SELECT anomaly_details FROM {}.anomalies WHERE incident_id = %s "
            "AND alert_revision IS NOT NULL ORDER BY alert_at, id"
        ).format(sql.Identifier(SCHEMA))

        def operation(cur):
            cur.execute(query, [incident_id])
            return [row[0] for row in cur.fetchall()]

        return self._run(operation)

    # Alert outbox (see migration 0006)

    _PENDING = (
        "FROM {schema}.anomalies a LEFT JOIN {schema}.alert_deliveries d "
        "ON d.finding_id = a.finding_id AND d.exporter = %(exporter)s "
        "WHERE a.finding_id IS NOT NULL AND a.alert_revision IS NOT NULL "
        "AND (a.anomaly_details ->> 'severity' = ANY(%(severities)s) "
        "OR a.anomaly_details ->> 'kind' IN ('feed_lost', 'feed_restored')) "
        "AND (d.revision IS NULL OR d.revision < a.alert_revision)"
    )

    def _pending(self, template):
        return sql.SQL(template.replace("{pending}", self._PENDING)).format(
            schema=sql.Identifier(SCHEMA)
        )

    def pending_alerts(
        self, exporter: str, severities: Iterable[str], limit: int = 100
    ) -> list[dict[str, Any]]:
        """
        Findings the exporter has not delivered at their alertable revision, oldest first.
        :param severities: Severities the exporter delivers.
        :return: The findings as stored (their current revision).
        """
        query = self._pending(
            "SELECT a.anomaly_details {pending} ORDER BY a.alert_at, a.id LIMIT %(limit)s"
        )
        params = {"exporter": exporter, "severities": list(severities), "limit": int(limit)}

        def operation(cur):
            cur.execute(query, params)
            return [row[0] for row in cur.fetchall()]

        return self._run(operation)

    def mark_alert_delivered(
        self, exporter: str, finding_id: str, revision: int, status: str = "published"
    ) -> None:
        """Record that an exporter delivered (or gave up on) a finding at a revision."""
        query = sql.SQL(
            "INSERT INTO {}.alert_deliveries (finding_id, exporter, revision, status) "
            "VALUES (%s, %s, %s, %s) ON CONFLICT (finding_id, exporter) DO UPDATE SET "
            "revision = GREATEST(alert_deliveries.revision, EXCLUDED.revision), "
            "status = EXCLUDED.status, delivered_at = (now() AT TIME ZONE 'UTC')"
        ).format(sql.Identifier(SCHEMA))
        self._run(lambda cur: cur.execute(query, [finding_id, exporter, int(revision), status]))

    def expire_alerts(self, exporter: str, severities: Iterable[str], before: datetime) -> int:
        """
        Give up on pending alerts whose alertable revision was stored before `before`.
        :return: Number of alerts expired.
        """
        query = self._pending(
            "INSERT INTO {schema}.alert_deliveries (finding_id, exporter, revision, status) "
            "SELECT a.finding_id, %(exporter)s, a.alert_revision, 'expired' {pending} "
            "AND a.alert_at < %(before)s "
            "ON CONFLICT (finding_id, exporter) DO UPDATE SET revision = EXCLUDED.revision, "
            "status = 'expired', delivered_at = (now() AT TIME ZONE 'UTC')"
        )
        params = {"exporter": exporter, "severities": list(severities), "before": before}

        def operation(cur):
            cur.execute(query, params)
            return cur.rowcount

        return self._run(operation)

    def alert_backlog(
        self, exporter: str, severities: Iterable[str]
    ) -> tuple[int, datetime | None]:
        """:return: (number of pending alerts, when the oldest was stored)."""
        query = self._pending("SELECT count(*), min(a.alert_at) {pending}")
        params = {"exporter": exporter, "severities": list(severities)}

        def operation(cur):
            cur.execute(query, params)
            return cur.fetchone()

        count, oldest = self._run(operation)
        return int(count), oldest

    def detection_progress(self) -> dict[str, Any]:
        """
        What a detection service without a checkpoint has evidently done already.
        :return: {"latest_window_start": ISO string of the latest stored finding's
            window, or None; "max_ids": {layer: highest stored record id}}
        """
        latest = sql.SQL(
            "SELECT max(({details} ->> 'window_start')::timestamp) FROM {schema}.{table}"
        ).format(
            details=sql.Identifier("anomaly_details"),
            schema=sql.Identifier(SCHEMA),
            table=sql.Identifier("anomalies"),
        )
        max_ids = {
            layer: sql.SQL("SELECT coalesce(max({}), 0) FROM {}.{}").format(
                sql.Identifier("id"), sql.Identifier(SCHEMA), sql.Identifier(TABLES[layer])
            )
            for layer in TABLES
        }

        def operation(cur):
            cur.execute(latest)
            window = cur.fetchone()[0]
            ids = {}
            for layer, query in max_ids.items():
                cur.execute(query)
                ids[layer] = int(cur.fetchone()[0])
            return window, ids

        window, ids = self._run(operation)
        return {
            "latest_window_start": window.isoformat() if window is not None else None,
            "max_ids": ids,
        }

    def max_record_ids(self) -> dict[str, int]:
        """:return: {layer: highest stored record id, 0 if none}."""
        queries = {
            layer: sql.SQL("SELECT coalesce(max({}), 0) FROM {}.{}").format(
                sql.Identifier("id"), sql.Identifier(SCHEMA), sql.Identifier(TABLES[layer])
            )
            for layer in TABLES
        }

        def operation(cur):
            ids = {}
            for layer, query in queries.items():
                cur.execute(query)
                ids[layer] = int(cur.fetchone()[0])
            return ids

        return self._run(operation)

    def active_buckets(
        self, layer: str, after: datetime, until: datetime, hop_seconds: float
    ) -> set[datetime]:
        """
        Which buckets of hop_seconds, starting after `after` up to `until`
        (bucket starts), hold any record of the layer. One index probe per
        bucket, whatever the number of records.
        """
        check_layer(layer)
        query = sql.SQL(
            "SELECT b FROM generate_series(%(first)s::timestamp, %(last)s::timestamp, "
            "make_interval(secs => %(hop)s)) AS b WHERE EXISTS (SELECT 1 FROM {}.{} "
            "WHERE timestamp >= b AND timestamp < b + make_interval(secs => %(hop)s))"
        ).format(sql.Identifier(SCHEMA), sql.Identifier(TABLES[layer]))
        hop = float(hop_seconds)
        first = pd.Timestamp(after) + pd.Timedelta(seconds=hop)
        last = pd.Timestamp(until)
        if first > last:
            return set()
        params = {"first": first.to_pydatetime(), "last": last.to_pydatetime(), "hop": hop}

        def operation(cur):
            cur.execute(query, params)
            return {row[0] for row in cur.fetchall()}

        return self._run(operation)

    # Leases of sharded detection (migration 0008, protego_cps.detection.leases).
    # Lease times come from the database clock, so instances on hosts whose
    # clocks differ still agree on them.

    def _check_fence(self, cur, shard, fencing):
        cur.execute(
            "SELECT fencing FROM cps_data.detection_leases WHERE shard = %s FOR SHARE", [shard]
        )
        row = cur.fetchone()
        if row is None or fencing is None or int(row[0]) != int(fencing):
            raise LeaseLost(f"shard {shard} is detected by another instance now")

    def join_detection(self, owner: str, lease_seconds: float) -> int:
        """
        Record that this detection instance is running, until one lease period from now.
        :return: The number of instances running (including this one).
        """

        def operation(cur):
            cur.execute(
                "INSERT INTO cps_data.detection_instances (owner, expires_at) VALUES "
                "(%s, (now() AT TIME ZONE 'UTC') + make_interval(secs => %s)) "
                "ON CONFLICT (owner) DO UPDATE SET expires_at = EXCLUDED.expires_at",
                [owner, float(lease_seconds)],
            )
            # Instances that stopped without leaving, long ago.
            cur.execute(
                "DELETE FROM cps_data.detection_instances "
                "WHERE expires_at < (now() AT TIME ZONE 'UTC') - interval '1 day'"
            )
            cur.execute(
                "SELECT count(*) FROM cps_data.detection_instances "
                "WHERE expires_at > (now() AT TIME ZONE 'UTC')"
            )
            return int(cur.fetchone()[0])

        return self._run(operation)

    def renew_leases(self, owner: str, held: Mapping[int, int], lease_seconds: float) -> set[int]:
        """
        Extend the leases this instance holds with the given fencing values.
        :return: The shards still held; any other was claimed by another instance.
        """
        if not held:
            return set()
        shards = [int(s) for s in held]
        values = [int(held[s]) for s in held]

        def operation(cur):
            cur.execute(
                "UPDATE cps_data.detection_leases l "
                "SET expires_at = (now() AT TIME ZONE 'UTC') + make_interval(secs => %s) "
                "FROM unnest(%s::integer[], %s::bigint[]) AS h(shard, fencing) "
                "WHERE l.shard = h.shard AND l.fencing = h.fencing AND l.owner = %s "
                "RETURNING l.shard",
                [float(lease_seconds), shards, values, owner],
            )
            return {int(row[0]) for row in cur.fetchall()}

        return self._run(operation)

    def claim_leases(self, owner: str, count: int, lease_seconds: float) -> dict[int, int]:
        """
        Claim up to `count` shards whose leases have expired or were released.
        Each claim raises the shard's fencing value.
        :return: {shard: fencing value} of the shards claimed.
        """
        if count <= 0:
            return {}

        def operation(cur):
            cur.execute(
                "UPDATE cps_data.detection_leases l SET owner = %s, "
                "expires_at = (now() AT TIME ZONE 'UTC') + make_interval(secs => %s), "
                "fencing = l.fencing + 1 "
                "WHERE l.shard IN (SELECT shard FROM cps_data.detection_leases "
                "WHERE expires_at <= (now() AT TIME ZONE 'UTC') ORDER BY shard LIMIT %s "
                "FOR UPDATE SKIP LOCKED) RETURNING l.shard, l.fencing",
                [owner, float(lease_seconds), int(count)],
            )
            return {int(shard): int(fencing) for shard, fencing in cur.fetchall()}

        return self._run(operation)

    def release_leases(self, owner: str, held: Mapping[int, int]) -> None:
        """Give up leases at once, so that another instance can claim them."""
        if not held:
            return
        shards = [int(s) for s in held]
        values = [int(held[s]) for s in held]

        def operation(cur):
            cur.execute(
                "UPDATE cps_data.detection_leases l SET owner = NULL, "
                "expires_at = (now() AT TIME ZONE 'UTC') "
                "FROM unnest(%s::integer[], %s::bigint[]) AS h(shard, fencing) "
                "WHERE l.shard = h.shard AND l.fencing = h.fencing AND l.owner = %s",
                [shards, values, owner],
            )

        self._run(operation)

    def leave_detection(self, owner: str) -> None:
        """Record that this instance stopped, so the others take over its share at once."""

        def operation(cur):
            cur.execute("DELETE FROM cps_data.detection_instances WHERE owner = %s", [owner])

        self._run(operation)

    def unowned_shards(self, longer_than_seconds: float) -> int:
        """:return: How many shards no instance has held for longer than the given time."""

        def operation(cur):
            cur.execute(
                "SELECT count(*) FROM cps_data.detection_leases WHERE expires_at < "
                "(now() AT TIME ZONE 'UTC') - make_interval(secs => %s)",
                [float(longer_than_seconds)],
            )
            return int(cur.fetchone()[0])

        return self._run(operation)

    def checkpoint_times(self) -> dict[str, datetime]:
        """:return: {scope: when its detection checkpoint was last saved (naive UTC)}."""

        def operation(cur):
            cur.execute("SELECT scope, updated_at FROM cps_data.detection_checkpoint")
            return dict(cur.fetchall())

        return self._run(operation)

    def load_checkpoint(self, scope: str = "default") -> dict[str, Any] | None:
        """:return: The saved checkpoint for a scope, or None if there is none."""
        query = sql.SQL("SELECT watermarks, horizon, state FROM {}.{} WHERE scope = %s").format(
            sql.Identifier(SCHEMA), sql.Identifier("detection_checkpoint")
        )

        def operation(cur):
            cur.execute(query, [scope])
            return cur.fetchone()

        row = self._run(operation)
        if row is None:
            return None
        watermarks, horizon, state = row
        return {
            "watermarks": watermarks,
            "horizon": horizon.isoformat() if horizon is not None else None,
            "state": state or {},
        }

    def delete_before(self, cutoff: datetime) -> int:
        """
        Delete records and anomalies older than cutoff (naive UTC), and
        incidents left without findings.
        :return: Number of records and anomalies deleted.
        """
        tables = [*TABLES.values(), "anomalies"]

        def operation(cur):
            deleted = 0
            for table in tables:
                cur.execute(
                    sql.SQL("DELETE FROM {}.{} WHERE {} < %s").format(
                        sql.Identifier(SCHEMA), sql.Identifier(table), sql.Identifier("timestamp")
                    ),
                    [cutoff],
                )
                deleted += cur.rowcount
            # Incidents go with the last of their findings.
            cur.execute(
                sql.SQL(
                    "DELETE FROM {schema}.incidents i WHERE NOT EXISTS "
                    "(SELECT 1 FROM {schema}.anomalies a WHERE a.incident_id = i.incident_id)"
                ).format(schema=sql.Identifier(SCHEMA))
            )
            return deleted

        return self._run(operation)

    def migrate(self) -> list[str]:
        """
        Apply packaged migrations that have not been applied yet.

        One process at a time applies them, holding a session advisory lock
        for the whole run; the others poll for it (a process blocked waiting
        in a transaction would hold up a concurrent index build). Each
        migration runs in its own transaction, or with NO_TRANSACTION as its
        first line statement by statement outside one, and is recorded in
        cps_data.schema_migrations, so each is applied exactly once.
        :return: Names of the migrations applied by this call.
        """
        conn = self._pool.getconn()
        broken = False
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                self._take_migration_lock(cur)
                try:
                    return self._apply_migrations(conn)
                finally:
                    conn.rollback()
                    conn.autocommit = True
                    cur.execute("SELECT pg_advisory_unlock(%s)", [MIGRATION_LOCK_ID])
        except _RETRYABLE:
            broken = True
            raise
        finally:
            if not broken:
                conn.autocommit = False
            self._pool.putconn(conn, close=broken)

    @staticmethod
    def _take_migration_lock(cur):
        waiting = False
        while True:
            cur.execute("SELECT pg_try_advisory_lock(%s)", [MIGRATION_LOCK_ID])
            if cur.fetchone()[0]:
                return
            if not waiting:
                logger.info("Waiting for another process to finish applying migrations")
                waiting = True
            time.sleep(MIGRATION_LOCK_POLL_SECONDS)

    def _apply_migrations(self, conn) -> list[str]:
        with conn.cursor() as cur:
            cur.execute("CREATE SCHEMA IF NOT EXISTS cps_data")
            cur.execute(
                "CREATE TABLE IF NOT EXISTS cps_data.schema_migrations ("
                "version INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                "applied_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'))"
            )
        applied = []
        for version, name, text in migration_files():
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM cps_data.schema_migrations WHERE version = %s", [version]
                )
                if cur.fetchone():
                    continue
            del conn.notices[:]
            if text.lstrip().startswith(NO_TRANSACTION):
                with conn.cursor() as cur:
                    for statement in sql_statements(text):
                        cur.execute(statement)
                    self._record_migration(cur, version, name)
            else:
                conn.autocommit = False
                with conn, conn.cursor() as cur:
                    cur.execute(text)
                    self._record_migration(cur, version, name)
                conn.autocommit = True
            for notice in conn.notices:
                logger.info("%s: %s", name, notice.strip().removeprefix("NOTICE:  "))
            logger.info("Applied database migration %s", name)
            applied.append(name)
        return applied

    @staticmethod
    def _record_migration(cur, version, name):
        cur.execute(
            "INSERT INTO cps_data.schema_migrations (version, name) VALUES (%s, %s)",
            [version, name],
        )

    def apply_roles(self, logins: Iterable[Any] = ()) -> None:
        """
        Apply roles.sql and create or update service login roles, in one
        transaction under the migration lock (see protego_cps.storage.roles).

        Each login gets its password (hashed with SCRAM-SHA-256 on the client),
        loses any elevated attribute, and ends up a member of its one group role
        only: other memberships, including earlier grants by hand, are revoked,
        and so are privileges on cps_data granted to the login itself.
        A migrate login acts as protego_migrate (SET role).
        Needs a superuser, or a CREATEROLE role that owns the cps_data objects.
        :param logins: protego_cps.storage.roles.Login items.
        :raises ValueError: If a login is the role this connection uses.
        """
        from psycopg2.extensions import encrypt_password

        from protego_cps.storage.roles import roles_sql

        statements = roles_sql()
        logins = list(logins)

        def operation(cur):
            # Polled, not waited for in this transaction: a waiting transaction
            # would hold up a migration building an index concurrently.
            cur.execute("SELECT pg_try_advisory_xact_lock(%s)", [MIGRATION_LOCK_ID])
            if not cur.fetchone()[0]:
                raise _MigrationLockBusy
            cur.execute(statements)
            cur.execute("SELECT current_user")
            current = cur.fetchone()[0]
            for login in logins:
                if login.name == current:
                    raise ValueError(f"{login.name} is the role applying the roles")
                name = sql.Identifier(login.name)
                hashed = encrypt_password(
                    login.password, login.name, cur.connection, "scram-sha-256"
                )
                cur.execute(
                    "SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication "
                    "OR rolbypassrls FROM pg_roles WHERE rolname = %s",
                    [login.name],
                )
                row = cur.fetchone()
                if row is None:
                    cur.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD %s").format(name), [hashed])
                else:
                    cur.execute(
                        sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD %s").format(name), [hashed]
                    )
                    if row[0]:
                        cur.execute(
                            sql.SQL(
                                "ALTER ROLE {} NOSUPERUSER NOCREATEDB NOCREATEROLE "
                                "NOREPLICATION NOBYPASSRLS"
                            ).format(name)
                        )
                cur.execute(
                    "SELECT g.rolname FROM pg_auth_members m "
                    "JOIN pg_roles g ON g.oid = m.roleid "
                    "JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = %s",
                    [login.name],
                )
                for (group,) in cur.fetchall():
                    if group != login.group:
                        cur.execute(
                            sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(group), name)
                        )
                cur.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(login.group), name))
                # Privileges come from the group only: drop any granted to the
                # login directly.
                for objects in ("ALL TABLES IN SCHEMA", "ALL SEQUENCES IN SCHEMA", "SCHEMA"):
                    cur.execute(
                        sql.SQL("REVOKE ALL ON {} {} FROM {}").format(
                            sql.SQL(objects), sql.Identifier(SCHEMA), name
                        )
                    )
                # A migrator acts as protego_migrate, so tables added by later
                # migrations are owned by the group role, not the login.
                if login.group == "protego_migrate":
                    cur.execute(sql.SQL("ALTER ROLE {} SET role = 'protego_migrate'").format(name))
                else:
                    cur.execute(sql.SQL("ALTER ROLE {} RESET role").format(name))

        while True:
            try:
                self._run(operation)
                return
            except _MigrationLockBusy:
                time.sleep(MIGRATION_LOCK_POLL_SECONDS)

    def count(self, layer: str) -> int:
        check_layer(layer)
        query = sql.SQL("SELECT count(*) FROM {}.{}").format(
            sql.Identifier(SCHEMA), sql.Identifier(TABLES[layer])
        )

        def operation(cur):
            cur.execute(query)
            return cur.fetchone()[0]

        return self._run(operation)

    def close(self) -> None:
        self._pool.closeall()
