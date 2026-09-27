"""
PostgreSQL storage for the cps_data schema (sql/database_setup.sql).
"""

import json
import logging

import pandas as pd
import psycopg2
from psycopg2 import pool, sql
from psycopg2.extras import execute_values

from protego_cps.layers import FIELDS, SCHEMA, TABLES, check_layer

logger = logging.getLogger(__name__)

# Errors after which a connection is discarded and the operation retried once
# on a fresh connection (for example after a database restart).
_RETRYABLE = (psycopg2.OperationalError, psycopg2.InterfaceError)


class PostgresStorage:
    def __init__(self, database, max_connections=4, connect_timeout=10):
        """
        :param database: Database settings dict (host, port, user, password, db_name).
        """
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

    def insert_records(self, layer, records):
        """Insert validated records for a layer in one statement."""
        check_layer(layer)
        if not records:
            return
        columns = ["timestamp", *FIELDS[layer]]
        query = sql.SQL("INSERT INTO {}.{} ({}) VALUES %s").format(
            sql.Identifier(SCHEMA),
            sql.Identifier(TABLES[layer]),
            sql.SQL(", ").join(map(sql.Identifier, columns)),
        )
        rows = [(r.get("timestamp"), *(float(r[name]) for name in FIELDS[layer])) for r in records]
        # An explicit NULL would bypass the column default, so fill in the time here.
        template = (
            "(COALESCE(%s, (now() AT TIME ZONE 'UTC')), "
            + ", ".join(["%s"] * len(FIELDS[layer]))
            + ")"
        )

        def operation(cur):
            execute_values(cur, query.as_string(cur), rows, template=template, page_size=1000)

        self._run(operation)

    def fetch_records(self, layer, since=None, until=None, after_id=None, limit=None):
        """Return a layer's records ordered by id, filtered by time window and/or id."""
        check_layer(layer)
        columns = ["id", "timestamp", *FIELDS[layer]]
        conditions = []
        params = []
        if since is not None:
            conditions.append(sql.SQL("{} >= %s").format(sql.Identifier("timestamp")))
            params.append(since)
        if until is not None:
            conditions.append(sql.SQL("{} < %s").format(sql.Identifier("timestamp")))
            params.append(until)
        if after_id is not None:
            conditions.append(sql.SQL("{} > %s").format(sql.Identifier("id")))
            params.append(int(after_id))
        where = (
            sql.SQL(" WHERE ") + sql.SQL(" AND ").join(conditions) if conditions else sql.SQL("")
        )
        query = sql.SQL("SELECT {} FROM {}.{}{} ORDER BY {}").format(
            sql.SQL(", ").join(map(sql.Identifier, columns)),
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

        return pd.DataFrame(self._run(operation), columns=columns)

    def insert_anomalies(self, anomalies):
        """Store detection results in cps_data.anomalies."""
        if not anomalies:
            return
        query = sql.SQL("INSERT INTO {}.{} ({}, {}) VALUES %s").format(
            sql.Identifier(SCHEMA),
            sql.Identifier("anomalies"),
            sql.Identifier("anomaly_layer"),
            sql.Identifier("anomaly_details"),
        )
        rows = [(a["layer"], json.dumps(a["details"])) for a in anomalies]

        def operation(cur):
            execute_values(cur, query.as_string(cur), rows, template="(%s, %s::jsonb)")

        self._run(operation)

    def count(self, layer):
        check_layer(layer)
        query = sql.SQL("SELECT count(*) FROM {}.{}").format(
            sql.Identifier(SCHEMA), sql.Identifier(TABLES[layer])
        )

        def operation(cur):
            cur.execute(query)
            return cur.fetchone()[0]

        return self._run(operation)

    def close(self):
        self._pool.closeall()
