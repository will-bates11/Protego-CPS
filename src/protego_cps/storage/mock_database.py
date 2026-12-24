"""
In-memory storage for development and tests (DB_MOCK=true).

Data lives only in the current process and is lost on exit. Each layer
keeps at most MOCK_MAX_ROWS records; the oldest are dropped first so a
long-running process cannot grow without bound.
"""

import itertools
import json
import threading
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd

from protego_cps import incidents
from protego_cps.detection.shards import SHARDS, shard_of
from protego_cps.findings import StoredFinding, is_feed_event, is_service_event
from protego_cps.layers import DEFAULT_SOURCE_ID, FIELDS, check_layer
from protego_cps.storage import KAFKA_COLUMNS, LeaseLost, MergeFunction


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


class MockStorage:
    def __init__(self, max_rows=100_000, fields=None):
        """
        :param fields: Mapping of layer to its measurement field names (defaults to
            the built-in fields).
        """
        self.max_rows = max_rows
        self.fields = {layer: tuple(names) for layer, names in (fields or FIELDS).items()}
        self._lock = threading.Lock()
        self._ids = {layer: itertools.count(1) for layer in FIELDS}
        self._rows: dict[str, deque[dict[str, Any]]] = {
            layer: deque(maxlen=max_rows) for layer in FIELDS
        }
        self._anomaly_ids = itertools.count(1)
        self.anomalies: deque[dict[str, Any]] = deque(maxlen=max_rows)
        self.checkpoints: dict[str, dict[str, Any]] = {}
        # scope -> when its checkpoint was last saved.
        self.checkpoint_saved: dict[str, datetime] = {}
        # finding_id -> stored anomaly entry.
        self._findings: dict[str, dict[str, Any]] = {}
        # incident_id -> incident (see protego_cps.incidents).
        self.incidents: dict[str, dict[str, Any]] = {}
        # (finding_id, exporter) -> {"revision", "status"}
        self.deliveries: dict[tuple[str, str], dict[str, Any]] = {}
        # Kafka coordinates of the stored records, per layer.
        self._kafka_positions: dict[str, set[tuple[Any, ...]]] = {layer: set() for layer in FIELDS}
        # Leases of sharded detection, timed by lease_clock (the database's
        # clock in PostgreSQL): shard -> {"owner", "expires_at", "fencing"}.
        self.lease_clock = _utcnow
        self.leases: dict[int, dict[str, Any]] = {
            shard: {"owner": None, "expires_at": datetime.min, "fencing": 0}
            for shard in range(SHARDS)
        }
        # Running detection instances: owner -> until when.
        self.instances: dict[str, datetime] = {}

    def insert_records(self, layer: str, records: Iterable[Mapping[str, Any]]) -> int:
        """
        Store validated records for a layer.
        :param records: Dicts with the layer's fields and optional naive UTC
            "timestamp", "source_id" and Kafka coordinates (KAFKA_COLUMNS). A record
            whose Kafka coordinates are already stored is skipped.
        :return: Number of records stored.
        """
        check_layer(layer)
        inserted = 0
        with self._lock:
            rows = self._rows[layer]
            positions = self._kafka_positions[layer]
            for record in records:
                position = tuple(record.get(name) for name in KAFKA_COLUMNS)
                tracked = all(value is not None for value in position)
                if tracked and position in positions:
                    continue
                row = {
                    "id": next(self._ids[layer]),
                    "timestamp": record.get("timestamp") or _utcnow(),
                    "source_id": record.get("source_id") or DEFAULT_SOURCE_ID,
                    "position": position if tracked else None,
                }
                row["measurements"] = {
                    name: float(record[name]) for name in self.fields[layer] if name in record
                }
                if len(rows) == rows.maxlen and rows[0]["position"] is not None:
                    positions.discard(rows[0]["position"])
                rows.append(row)
                if tracked:
                    positions.add(position)
                inserted += 1
        return inserted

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
        Return a layer's records ordered by id.
        :param since: Include records with timestamp >= since.
        :param until: Include records with timestamp < until.
        :param after_id: Include records with id > after_id.
        :param max_id: Include records with id <= max_id.
        :param limit: Maximum number of rows.
        :param shard: Only records of sources in this shard.
        """
        check_layer(layer)
        with self._lock:
            stored: Iterable[dict[str, Any]] = self._rows[layer]
            if after_id is not None:
                # Ids grow with each row: only the rows after after_id, from the end.
                newer = itertools.takewhile(
                    lambda r: r["id"] > after_id, reversed(self._rows[layer])
                )
                stored = list(newer)[::-1]
            rows = [
                r
                for r in stored
                if (since is None or r["timestamp"] >= since)
                and (until is None or r["timestamp"] < until)
                and (after_id is None or r["id"] > after_id)
                and (max_id is None or r["id"] <= max_id)
                and (shard is None or shard_of(r["source_id"]) == shard)
            ]
        if limit is not None:
            rows = rows[:limit]
        fields = self.fields[layer]
        return pd.DataFrame(
            [
                (
                    r["id"],
                    r["timestamp"],
                    r["source_id"],
                    *(r["measurements"].get(name, float("nan")) for name in fields),
                )
                for r in rows
            ],
            columns=["id", "timestamp", "source_id", *fields],
        ).astype({name: float for name in fields})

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
        """See PostgresStorage.fetch_latest_per_source."""
        check_layer(layer)
        with self._lock:
            rows = [
                r
                for r in self._rows[layer]
                if after_id < r["id"] <= max_id
                and (before is None or r["timestamp"] < before)
                and (shard is None or shard_of(r["source_id"]) == shard)
            ]
        latest: dict[str, list[dict[str, Any]]] = {}
        for row in sorted(rows, key=lambda r: (r["timestamp"], r["id"])):
            latest.setdefault(row["source_id"], []).append(row)
        sources = sorted(
            latest, key=lambda s: (latest[s][-1]["timestamp"], latest[s][-1]["id"]), reverse=True
        )
        if max_sources is not None:
            sources = sources[:max_sources]
        fields = self.fields[layer]
        return pd.DataFrame(
            [
                (
                    r["id"],
                    r["timestamp"],
                    r["source_id"],
                    *(r["measurements"].get(name, float("nan")) for name in fields),
                )
                for source in sorted(sources)
                for r in latest[source][-depth:]
            ],
            columns=["id", "timestamp", "source_id", *fields],
        ).astype({name: float for name in fields})

    def insert_anomalies(self, anomalies: Iterable[Mapping[str, Any]]) -> None:
        """
        Store detection results.
        :param anomalies: Dicts with "layer" and "details" (JSON-serializable).
        """
        with self._lock:
            self._append_anomalies(anomalies)

    def _append_anomalies(self, anomalies):
        for anomaly in anomalies:
            self._append_anomaly(anomaly["layer"], anomaly["details"])

    def _append_anomaly(self, layer, details):
        if len(self.anomalies) == self.anomalies.maxlen:
            evicted = self.anomalies[0]["anomaly_details"].get("finding_id")
            self._findings.pop(evicted, None)
            self.deliveries = {k: v for k, v in self.deliveries.items() if k[0] != evicted}
            self.anomalies.popleft()
            self._drop_orphan_incidents()
        now = _utcnow()
        entry = {
            "id": next(self._anomaly_ids),
            "timestamp": now,
            "anomaly_layer": layer,
            "anomaly_details": details,
            "alert_revision": (
                details.get("alert_revision", details.get("revision", 1))
                if details.get("finding_id")
                else None
            ),
            "alert_at": now,
            "incident_id": details.get("incident_id"),
        }
        self.anomalies.append(entry)
        if details.get("finding_id"):
            self._findings[details["finding_id"]] = entry

    def save_cycle(
        self,
        anomalies: Iterable[Mapping[str, Any]],
        checkpoint: Mapping[str, Any],
        scope: str = "default",
        merge: MergeFunction | None = None,
        incident_gap_seconds: float | None = None,
        fence: tuple[int, int | None] | None = None,
    ) -> list[StoredFinding]:
        """Store findings and the detection checkpoint together (see PostgresStorage)."""
        # Round-trip through JSON, as the database does, so callers cannot keep
        # references into stored state and non-serializable values fail here too.
        saved = json.loads(json.dumps(dict(checkpoint)))
        items = [(a["layer"], json.loads(json.dumps(a["details"]))) for a in anomalies]
        gap = (
            pd.Timedelta(seconds=incident_gap_seconds) if incident_gap_seconds is not None else None
        )
        outcomes = []
        with self._lock:
            if fence is not None:
                shard, fencing = fence
                if fencing is None or self.leases[shard]["fencing"] != fencing:
                    raise LeaseLost(f"shard {shard} is detected by another instance now")
            # The incidents of each source, looked up once for the whole cycle:
            # a pass over every incident per finding is quadratic in a flood.
            by_source: dict[str, dict[str, dict[str, Any]]] = {}
            for incident in self.incidents.values():
                by_source.setdefault(incident["source_id"], {})[incident["incident_id"]] = incident
            for layer, details in items:
                outcomes.append(self._store_finding(layer, details, merge, gap, by_source))
            self.checkpoints[scope] = saved
            self.checkpoint_saved[scope] = _utcnow()
        return outcomes

    def _store_finding(self, layer, details, merge, gap, by_source):
        entry = self._findings.get(details.get("finding_id") or "")
        if entry is None:
            if gap is None or not details.get("finding_id") or is_service_event(details):
                self._append_anomaly(layer, details)
                return StoredFinding("new", details)
            source = by_source.setdefault(incidents.source_of(details), {})
            grouping = incidents.group_new(
                details, incidents.choose(list(source.values()), details, gap)
            )
            incidents.label(details, grouping, None)
            self._append_anomaly(layer, details)
            self.incidents[grouping.incident["incident_id"]] = grouping.incident
            source[grouping.incident["incident_id"]] = grouping.incident
            return StoredFinding("new", details, incident="opened" if grouping.opened else "joined")
        stored = entry["anomaly_details"]
        merged = merge(stored, details) if merge is not None else None
        if merged is None:
            return StoredFinding("unchanged", stored)
        incident = self.incidents.get(stored.get("incident_id") or "") if gap is not None else None
        if incident is not None:
            grouping = incidents.group_revision(merged, incident)
            incidents.label(merged, grouping, stored)
            self.incidents[incident["incident_id"]] = grouping.incident
            by_source.setdefault(grouping.incident["source_id"], {})[incident["incident_id"]] = (
                grouping.incident
            )
        entry["anomaly_layer"] = ",".join(merged["layers"])
        entry["anomaly_details"] = merged
        alert_revision = merged.get("alert_revision", merged["revision"])
        if alert_revision != entry["alert_revision"]:
            entry["alert_at"] = _utcnow()
        entry["alert_revision"] = alert_revision
        return StoredFinding("revised", merged, previous=stored)

    def _drop_orphan_incidents(self):
        """Incidents go with the last of their findings."""
        referenced = {a.get("incident_id") for a in self.anomalies}
        self.incidents = {k: v for k, v in self.incidents.items() if k in referenced}

    def list_incidents(self, source_id: str | None = None) -> list[dict[str, Any]]:
        """Stored incidents, optionally of one source, by first window."""
        with self._lock:
            chosen = [
                dict(i)
                for i in self.incidents.values()
                if source_id is None or i["source_id"] == source_id
            ]
        return sorted(
            chosen, key=lambda i: (pd.Timestamp(i["first_window_start"]), i["incident_id"])
        )

    def recent_findings(
        self,
        limit: int,
        since: datetime | None = None,
        severities: Sequence[str] | None = None,
        source_id: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        """See PostgresStorage.recent_findings."""

        def wanted(details):
            if since is not None:
                end = details.get("window_end")
                if end is None or pd.Timestamp(end) < pd.Timestamp(since):
                    return False
            if severities is not None and details.get("severity") not in severities:
                return False
            if source_id is not None and details.get("source_id") != source_id:
                return False
            return kind is None or (details.get("kind") or "anomaly") == kind

        with self._lock:
            chosen = [
                json.loads(json.dumps(entry["anomaly_details"]))
                for entry in sorted(self.anomalies, key=lambda e: e["id"], reverse=True)
                if isinstance(entry["anomaly_details"], dict) and wanted(entry["anomaly_details"])
            ]
        return chosen[: int(limit)]

    def recent_incidents(
        self,
        limit: int,
        since: datetime | None = None,
        severities: Sequence[str] | None = None,
        source_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """See PostgresStorage.recent_incidents."""
        with self._lock:
            chosen = [
                dict(i)
                for i in self.incidents.values()
                if (since is None or pd.Timestamp(i["last_window_end"]) >= pd.Timestamp(since))
                and (severities is None or i["severity"] in severities)
                and (source_id is None or i["source_id"] == source_id)
            ]
        # Newest last window first, then by id, as PostgreSQL orders them.
        chosen.sort(key=lambda i: i["incident_id"])
        chosen.sort(key=lambda i: pd.Timestamp(i["last_window_end"]), reverse=True)
        return chosen[: int(limit)]

    def incident_alerts(self, incident_id: str) -> list[dict[str, Any]]:
        """See PostgresStorage.incident_alerts."""
        with self._lock:
            entries = [
                e
                for e in self.anomalies
                if e["alert_revision"] is not None
                and e["anomaly_details"].get("incident_id") == incident_id
            ]
            entries.sort(key=lambda e: (e["alert_at"], e["id"]))
            return [json.loads(json.dumps(e["anomaly_details"])) for e in entries]

    # Alert outbox (see PostgresStorage)

    def _pending_entries(self, exporter, severities):
        allowed = set(severities)
        pending = []
        for entry in self.anomalies:
            details = entry["anomaly_details"]
            identity = details.get("finding_id")
            if not identity or entry["alert_revision"] is None:
                continue
            if details.get("severity") not in allowed and not is_feed_event(details):
                continue
            delivered = self.deliveries.get((identity, exporter))
            if delivered is None or delivered["revision"] < entry["alert_revision"]:
                pending.append(entry)
        return sorted(pending, key=lambda e: (e["alert_at"], e["id"]))

    def pending_alerts(
        self, exporter: str, severities: Iterable[str], limit: int = 100
    ) -> list[dict[str, Any]]:
        with self._lock:
            entries = self._pending_entries(exporter, severities)[:limit]
            return [json.loads(json.dumps(e["anomaly_details"])) for e in entries]

    def mark_alert_delivered(
        self, exporter: str, finding_id: str, revision: int, status: str = "published"
    ) -> None:
        with self._lock:
            if finding_id not in self._findings:
                # Like the foreign key in PostgreSQL: the finding must exist.
                raise KeyError(f"No stored finding {finding_id}")
            previous = self.deliveries.get((finding_id, exporter))
            best = max(int(revision), previous["revision"] if previous else 0)
            self.deliveries[(finding_id, exporter)] = {"revision": best, "status": status}

    def expire_alerts(self, exporter: str, severities: Iterable[str], before: datetime) -> int:
        with self._lock:
            expired = [
                e for e in self._pending_entries(exporter, severities) if e["alert_at"] < before
            ]
            for entry in expired:
                self.deliveries[(entry["anomaly_details"]["finding_id"], exporter)] = {
                    "revision": entry["alert_revision"],
                    "status": "expired",
                }
            return len(expired)

    def alert_backlog(
        self, exporter: str, severities: Iterable[str]
    ) -> tuple[int, datetime | None]:
        with self._lock:
            pending = self._pending_entries(exporter, severities)
            return len(pending), (pending[0]["alert_at"] if pending else None)

    def detection_progress(self) -> dict[str, Any]:
        """See PostgresStorage.detection_progress."""
        with self._lock:
            starts = [
                datetime.fromisoformat(a["anomaly_details"]["window_start"])
                for a in self.anomalies
                if isinstance(a["anomaly_details"], dict)
                and a["anomaly_details"].get("window_start")
            ]
            return {
                "latest_window_start": max(starts).isoformat() if starts else None,
                "max_ids": {
                    layer: max((r["id"] for r in rows), default=0)
                    for layer, rows in self._rows.items()
                },
            }

    def max_record_ids(self) -> dict[str, int]:
        """See PostgresStorage.max_record_ids."""
        with self._lock:
            return {
                layer: max((r["id"] for r in rows), default=0) for layer, rows in self._rows.items()
            }

    def active_buckets(
        self, layer: str, after: datetime, until: datetime, hop_seconds: float
    ) -> set[datetime]:
        """See PostgresStorage.active_buckets."""
        check_layer(layer)
        hop = pd.Timedelta(seconds=hop_seconds).value
        with self._lock:
            stamps = np.array([r["timestamp"] for r in self._rows[layer]], dtype="datetime64[ns]")
        buckets = np.unique(stamps.astype(np.int64) // hop * hop)
        low, high = pd.Timestamp(after).value, pd.Timestamp(until).value
        chosen = buckets[(buckets > low) & (buckets <= high)]
        return {pd.Timestamp(int(b)).to_pydatetime() for b in chosen}

    # Leases, as in PostgresStorage, on lease_clock.

    def join_detection(self, owner: str, lease_seconds: float) -> int:
        now = self.lease_clock()
        with self._lock:
            self.instances[owner] = now + timedelta(seconds=lease_seconds)
            return sum(1 for until in self.instances.values() if until > now)

    def renew_leases(self, owner: str, held: Mapping[int, int], lease_seconds: float) -> set[int]:
        now = self.lease_clock()
        kept = set()
        with self._lock:
            for shard, fencing in held.items():
                lease = self.leases[shard]
                if lease["owner"] == owner and lease["fencing"] == fencing:
                    lease["expires_at"] = now + timedelta(seconds=lease_seconds)
                    kept.add(shard)
        return kept

    def claim_leases(self, owner: str, count: int, lease_seconds: float) -> dict[int, int]:
        now = self.lease_clock()
        claimed: dict[int, int] = {}
        with self._lock:
            for shard in sorted(self.leases):
                if len(claimed) >= count:
                    break
                lease = self.leases[shard]
                if lease["expires_at"] <= now:
                    lease.update(
                        owner=owner,
                        expires_at=now + timedelta(seconds=lease_seconds),
                        fencing=lease["fencing"] + 1,
                    )
                    claimed[shard] = lease["fencing"]
        return claimed

    def release_leases(self, owner: str, held: Mapping[int, int]) -> None:
        now = self.lease_clock()
        with self._lock:
            for shard, fencing in held.items():
                lease = self.leases[shard]
                if lease["owner"] == owner and lease["fencing"] == fencing:
                    lease.update(owner=None, expires_at=now)

    def leave_detection(self, owner: str) -> None:
        with self._lock:
            self.instances.pop(owner, None)

    def unowned_shards(self, longer_than_seconds: float) -> int:
        cutoff = self.lease_clock() - timedelta(seconds=longer_than_seconds)
        with self._lock:
            return sum(1 for lease in self.leases.values() if lease["expires_at"] < cutoff)

    def checkpoint_times(self) -> dict[str, datetime]:
        """See PostgresStorage.checkpoint_times."""
        with self._lock:
            return dict(self.checkpoint_saved)

    def load_checkpoint(self, scope: str = "default") -> dict[str, Any] | None:
        with self._lock:
            saved = self.checkpoints.get(scope)
            return None if saved is None else json.loads(json.dumps(saved))

    def delete_before(self, cutoff: datetime) -> int:
        """
        Delete records and anomalies older than cutoff (naive UTC).
        :return: Number of rows deleted.
        """
        deleted = 0
        with self._lock:
            for layer, rows in self._rows.items():
                kept = [r for r in rows if r["timestamp"] >= cutoff]
                deleted += len(rows) - len(kept)
                self._rows[layer] = deque(kept, maxlen=self.max_rows)
                self._kafka_positions[layer] = {
                    r["position"] for r in kept if r["position"] is not None
                }
            kept_anomalies = [a for a in self.anomalies if a["timestamp"] >= cutoff]
            deleted += len(self.anomalies) - len(kept_anomalies)
            self.anomalies = deque(kept_anomalies, maxlen=self.max_rows)
            self._findings = {
                a["anomaly_details"]["finding_id"]: a
                for a in kept_anomalies
                if a["anomaly_details"].get("finding_id")
            }
            # Deliveries of deleted findings go with them (ON DELETE CASCADE).
            self.deliveries = {k: v for k, v in self.deliveries.items() if k[0] in self._findings}
            self._drop_orphan_incidents()
        return deleted

    def migrate(self) -> list[str]:
        """Nothing to migrate in memory. :return: Empty list of applied migrations."""
        return []

    def count(self, layer: str) -> int:
        check_layer(layer)
        with self._lock:
            return len(self._rows[layer])

    def clear(self) -> None:
        with self._lock:
            for rows in self._rows.values():
                rows.clear()
            self.anomalies.clear()
            self.incidents.clear()

    def close(self) -> None:
        pass
