"""
PostgresStorage tests.

The integration tests need a PostgreSQL server and run only when TEST_DB_HOST
is set; `make test` (and `make integration`) start a throwaway server and set
the variables.
They drop and recreate the cps_data schema, so never point them at a
database holding real data.
"""

import json
import os
import threading
from datetime import UTC, datetime, timedelta

import pandas as pd
import psycopg2
import pytest

from protego_cps.detection.silence import SilenceTracker
from protego_cps.storage.postgres import (
    NO_TRANSACTION,
    PostgresStorage,
    migration_files,
    sql_statements,
)

T0 = datetime(2026, 1, 1, 12, 0, 0)


# Retry behaviour (no server needed)


class FakeCursor:
    def __init__(self, error):
        self.error = error

    def __enter__(self):
        if self.error:
            raise self.error
        return self

    def __exit__(self, *exc):
        return False


class FakeConnection:
    def __init__(self, error=None):
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def cursor(self):
        return FakeCursor(self.error)


class FakePool:
    def __init__(self, connections):
        self.connections = list(connections)
        self.returned = []

    def getconn(self):
        return self.connections.pop(0)

    def putconn(self, conn, close=False):
        self.returned.append((conn, close))


def _storage_with_pool(fake_pool):
    storage = PostgresStorage.__new__(PostgresStorage)
    storage._pool = fake_pool
    return storage


def test_retries_once_on_broken_connection():
    broken = FakeConnection(psycopg2.OperationalError("server closed the connection"))
    healthy = FakeConnection()
    fake_pool = FakePool([broken, healthy])
    storage = _storage_with_pool(fake_pool)

    assert storage._run(lambda cur: "ok") == "ok"
    # The broken connection is discarded, the healthy one returned to the pool.
    assert fake_pool.returned == [(broken, True), (healthy, False)]


def test_gives_up_after_second_failure():
    error = psycopg2.OperationalError("down")
    fake_pool = FakePool([FakeConnection(error), FakeConnection(error)])
    with pytest.raises(psycopg2.OperationalError):
        _storage_with_pool(fake_pool)._run(lambda cur: None)
    assert [close for _, close in fake_pool.returned] == [True, True]


def test_other_errors_are_not_retried():
    fake_pool = FakePool([FakeConnection(), FakeConnection()])

    def fail(cur):
        raise psycopg2.errors.UndefinedTable("missing")

    with pytest.raises(psycopg2.errors.UndefinedTable):
        _storage_with_pool(fake_pool)._run(fail)
    assert len(fake_pool.returned) == 1
    assert fake_pool.returned[0][1] is False


# Integration


def _database():
    return {
        "host": os.environ["TEST_DB_HOST"],
        "port": int(os.environ.get("TEST_DB_PORT", "5432")),
        "user": os.environ.get("TEST_DB_USER", "cps_user"),
        "password": os.environ["TEST_DB_PASSWORD"],
        "db_name": os.environ.get("TEST_DB_NAME", "cps_data"),
        "mock": False,
    }


def _connect(database):
    return psycopg2.connect(
        host=database["host"],
        port=database["port"],
        user=database["user"],
        password=database["password"],
        dbname=database["db_name"],
    )


def _reset_schema(database):
    conn = _connect(database)
    with conn, conn.cursor() as cur:
        cur.execute("DROP SCHEMA IF EXISTS cps_data CASCADE")
    conn.close()


@pytest.fixture(scope="module")
def pg_storage():
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    database = _database()
    _reset_schema(database)
    store = PostgresStorage(database)
    store.migrate()
    yield store
    store.close()


@pytest.fixture
def pg(pg_storage):
    def truncate(cur):
        cur.execute(
            "TRUNCATE cps_data.sensor_data, cps_data.network_data, "
            "cps_data.application_data, cps_data.anomalies, cps_data.alert_deliveries, "
            "cps_data.incidents, cps_data.detection_checkpoint RESTART IDENTITY"
        )

    pg_storage._run(truncate)
    return pg_storage


def _applied(store):
    def read(cur):
        cur.execute("SELECT version, name FROM cps_data.schema_migrations ORDER BY version")
        return cur.fetchall()

    return store._run(read)


def test_migration_files_are_packaged_in_order():
    files = migration_files()
    assert [v for v, _, _ in files] == list(range(1, len(files) + 1))
    assert files[0][1] == "0001_baseline.sql"


def test_migration_statements_are_split_outside_quotes_and_bodies():
    text = """-- protego: no-transaction
-- a comment; with a semicolon
CREATE TABLE t (x text DEFAULT 'a;b');
/* block; comment */
CREATE FUNCTION f() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;
DO $body$ BEGIN PERFORM 'it''s; fine'; END $body$;
-- only a comment at the end
"""
    statements = sql_statements(text)
    assert len(statements) == 3
    assert statements[0].endswith("CREATE TABLE t (x text DEFAULT 'a;b')")
    assert statements[1].endswith("AS $$ SELECT 1; $$")
    assert statements[2] == "DO $body$ BEGIN PERFORM 'it''s; fine'; END $body$"
    assert sql_statements("-- nothing\n;\n  ;") == []


def test_only_index_building_migrations_run_outside_a_transaction():
    outside = [name for _, name, text in migration_files() if text.startswith(NO_TRANSACTION)]
    assert outside == ["0008_detection_shards.sql"]
    # Every statement of such a migration can run again after a partial failure.
    text = dict((name, text) for _, name, text in migration_files())[outside[0]]
    for statement in sql_statements(text):
        code = " ".join(line for line in statement.splitlines() if not line.startswith("--"))
        assert any(
            marker in code for marker in ("IF NOT EXISTS", "OR REPLACE", "ON CONFLICT", "DO $$")
        ), code


def _shard_indexes(store):
    def read(cur):
        cur.execute(
            "SELECT c.relname, i.indisvalid FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indexrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'cps_data' AND c.relname LIKE '%%shard_id' ORDER BY 1"
        )
        return cur.fetchall()

    return store._run(read)


def _forget_migration_8(store, drop_indexes=True):
    def forget(cur):
        cur.execute("DELETE FROM cps_data.schema_migrations WHERE version = 8")
        if drop_indexes:
            for name in ("idx_sensor_shard_id", "idx_network_shard_id", "idx_application_shard_id"):
                cur.execute(f"DROP INDEX IF EXISTS cps_data.{name}")

    store._run(forget)


@pytest.mark.integration
def test_shard_indexes_are_built_without_blocking_inserts(pg):
    """Issue #110: storing records goes on while migration 0008 builds its indexes."""
    database = _database()
    _forget_migration_8(pg)
    # A transaction that has inserted a record and stays open: an index build
    # waits for it before finishing, which is how long a blocking build would
    # keep every insert waiting too.
    holder = _connect(database)
    with holder.cursor() as cur:
        cur.execute(
            "INSERT INTO cps_data.sensor_data (source_id, measurements) VALUES ('held', '{}')"
        )
    migrator = PostgresStorage(database)
    done = []
    thread = threading.Thread(target=lambda: done.append(migrator.migrate()))
    thread.start()
    try:
        # Wait until the build is waiting on the open transaction.
        waiting = False
        for _ in range(100):
            rows = pg._run(
                lambda cur: (
                    cur.execute(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE query LIKE '%%CREATE INDEX CONCURRENTLY%%' "
                        "AND wait_event IS NOT NULL AND pid <> pg_backend_pid()"
                    ),
                    cur.fetchone()[0],
                )[1]
            )
            if rows:
                waiting = True
                break
            threading.Event().wait(0.1)
        assert waiting, "the index build did not start"
        # Meanwhile, another insert completes at once.
        other = _connect(database)
        try:
            with other, other.cursor() as cur:
                cur.execute("SET LOCAL statement_timeout = '5s'")
                cur.execute(
                    "INSERT INTO cps_data.sensor_data (source_id, measurements) "
                    "VALUES ('meanwhile', '{}')"
                )
        finally:
            other.close()
    finally:
        holder.commit()
        holder.close()
        thread.join(timeout=60)
        migrator.close()
    assert done == [["0008_detection_shards.sql"]]
    assert _shard_indexes(pg) == [
        ("idx_application_shard_id", True),
        ("idx_network_shard_id", True),
        ("idx_sensor_shard_id", True),
    ]


@pytest.mark.integration
def test_an_invalid_shard_index_is_built_again(pg):
    pg.migrate()
    # As a concurrent build that failed part way leaves it.
    _forget_migration_8(pg, drop_indexes=False)
    pg._run(
        lambda cur: cur.execute(
            "UPDATE pg_index SET indisvalid = false "
            "WHERE indexrelid = 'cps_data.idx_network_shard_id'::regclass"
        )
    )
    assert ("idx_network_shard_id", False) in _shard_indexes(pg)
    assert pg.migrate() == ["0008_detection_shards.sql"]
    assert all(valid for _, valid in _shard_indexes(pg))
    assert pg.migrate() == []


@pytest.mark.integration
def test_migrations_are_recorded_and_idempotent(pg):
    assert [name for _, name in _applied(pg)] == [name for _, name, _ in migration_files()]
    assert pg.migrate() == []


@pytest.mark.integration
def test_adopts_database_created_by_the_old_setup_script(pg_storage):
    database = _database()
    _reset_schema(database)
    # Databases created before migrations existed ran only the baseline script.
    conn = _connect(database)
    with conn, conn.cursor() as cur:
        cur.execute(migration_files()[0][2])
        cur.execute(
            "INSERT INTO cps_data.sensor_data (sensor_1, sensor_2, sensor_3) VALUES (1, 2, 3)"
        )
    conn.close()
    store = PostgresStorage(database)
    try:
        assert store.migrate() == [name for _, name, _ in migration_files()]
        df = store.fetch_records("sensor")
        assert df["source_id"].tolist() == ["unknown"]
        # Existing measurements are copied into the measurements column.
        assert df[["sensor_1", "sensor_2", "sensor_3"]].values.tolist() == [[1.0, 2.0, 3.0]]
    finally:
        store.close()


@pytest.mark.integration
def test_concurrent_migrations_apply_once(pg_storage):
    database = _database()
    _reset_schema(database)
    stores = [PostgresStorage(database) for _ in range(4)]
    results, errors = [], []

    def run(store):
        try:
            results.append(store.migrate())
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=run, args=(store,)) for store in stores]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for store in stores:
        store.close()
    assert errors == []
    applied = sorted(name for names in results for name in names)
    assert applied == sorted(name for _, name, _ in migration_files())
    assert len(_applied(pg_storage)) == len(migration_files())


@pytest.mark.integration
def test_source_id_round_trip(pg):
    pg.insert_records(
        "network",
        [
            {"traffic_1": 1, "traffic_2": 2, "traffic_3": 3, "source_id": "fw-01"},
            {"traffic_1": 1, "traffic_2": 2, "traffic_3": 3},
        ],
    )
    assert pg.fetch_records("network")["source_id"].tolist() == ["fw-01", "unknown"]


@pytest.mark.integration
def test_delete_before(pg):
    pg.insert_records(
        "sensor",
        [
            {"timestamp": T0 + timedelta(days=d), "sensor_1": d, "sensor_2": 0, "sensor_3": 0}
            for d in range(4)
        ],
    )
    assert pg.delete_before(T0 + timedelta(days=2)) == 2
    assert pg.fetch_records("sensor")["sensor_1"].tolist() == [2.0, 3.0]


@pytest.mark.integration
def test_insert_and_fetch_round_trip(pg):
    pg.insert_records(
        "sensor",
        [
            {"timestamp": T0, "sensor_1": 1, "sensor_2": 2.5, "sensor_3": -3},
            {"timestamp": T0 + timedelta(seconds=1), "sensor_1": 4, "sensor_2": 5, "sensor_3": 6},
        ],
    )
    df = pg.fetch_records("sensor")
    assert list(df.columns) == ["id", "timestamp", "source_id", "sensor_1", "sensor_2", "sensor_3"]
    assert df["id"].tolist() == [1, 2]
    assert df["timestamp"].tolist() == [T0, T0 + timedelta(seconds=1)]
    assert df["sensor_2"].tolist() == [2.5, 5.0]
    assert pg.count("sensor") == 2


@pytest.mark.integration
def test_missing_timestamp_uses_current_utc_time(pg):
    now = datetime.now(UTC).replace(tzinfo=None)
    pg.insert_records("application", [{"log_1": 1, "log_2": 2}])
    stamp = pg.fetch_records("application")["timestamp"][0]
    assert abs(stamp - now) < timedelta(seconds=30)


@pytest.mark.integration
def test_fetch_filters(pg):
    pg.insert_records(
        "network",
        [
            {"timestamp": T0 + timedelta(minutes=m), "traffic_1": m, "traffic_2": 0, "traffic_3": 0}
            for m in range(5)
        ],
    )
    since, until = T0 + timedelta(minutes=1), T0 + timedelta(minutes=3)
    assert pg.fetch_records("network", since=since, until=until)["traffic_1"].tolist() == [1, 2]
    assert pg.fetch_records("network", after_id=3)["id"].tolist() == [4, 5]
    assert pg.fetch_records("network", limit=2)["id"].tolist() == [1, 2]
    assert pg.fetch_records("network", after_id=1, limit=1)["id"].tolist() == [2]


@pytest.mark.integration
def test_empty_insert_is_a_no_op(pg):
    pg.insert_records("sensor", [])
    assert pg.count("sensor") == 0


@pytest.mark.integration
def test_large_batch(pg):
    records = [{"sensor_1": i, "sensor_2": i, "sensor_3": i} for i in range(2500)]
    pg.insert_records("sensor", records)
    assert pg.count("sensor") == 2500


@pytest.mark.integration
def test_insert_anomalies(pg):
    pg.insert_anomalies(
        [{"layer": "sensor", "details": {"score": -0.25, "record_ids": [1, 2], "note": "x'); --"}}]
    )

    def read(cur):
        cur.execute("SELECT anomaly_layer, anomaly_details FROM cps_data.anomalies")
        return cur.fetchall()

    assert pg._run(read) == [("sensor", {"score": -0.25, "record_ids": [1, 2], "note": "x'); --"})]


@pytest.mark.integration
def test_reconnects_after_server_side_disconnect(pg):
    pg.insert_records("sensor", [{"sensor_1": 1, "sensor_2": 1, "sensor_3": 1}])
    admin = _connect(_database())
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE application_name = 'protego-cps' AND pid <> pg_backend_pid()"
        )
    admin.close()
    # The pooled connection is now dead; the operation retries on a new one.
    assert pg.count("sensor") == 1


@pytest.mark.integration
def test_configured_fields_round_trip(pg):
    custom = PostgresStorage(_database(), fields={**pg.fields, "sensor": ("temp", "flow")})
    try:
        custom.insert_records(
            "sensor",
            [
                {"temp": 71.5, "flow": 3.0, "timestamp": T0, "source_id": "pump-1"},
                # Stored before a field was added to the definition.
                {"temp": 70.0, "timestamp": T0},
            ],
        )
        df = custom.fetch_records("sensor")
        assert list(df.columns) == ["id", "timestamp", "source_id", "temp", "flow"]
        assert df["temp"].tolist() == [71.5, 70.0]
        assert df["flow"].iloc[0] == 3.0 and df["flow"].isna().iloc[1]

        def stored(cur):
            cur.execute("SELECT measurements, sensor_1 FROM cps_data.sensor_data ORDER BY id")
            return cur.fetchall()

        assert custom._run(stored)[0] == ({"temp": 71.5, "flow": 3.0}, None)

        # A non-numeric value written by other means reads as missing.
        def tamper(cur):
            cur.execute(
                "UPDATE cps_data.sensor_data SET measurements = "
                """'{"temp": "hot", "flow": 1}'::jsonb WHERE id = 1"""
            )

        custom._run(tamper)
        df = custom.fetch_records("sensor")
        assert df["temp"].isna().iloc[0] and df["flow"].iloc[0] == 1.0
    finally:
        custom.close()


def _anomaly_count(store):
    def read(cur):
        cur.execute("SELECT count(*) FROM cps_data.anomalies")
        return cur.fetchone()[0]

    return store._run(read)


@pytest.mark.integration
def test_fetch_max_id(pg):
    pg.insert_records("sensor", [{"sensor_1": i, "sensor_2": i, "sensor_3": i} for i in range(5)])
    assert pg.fetch_records("sensor", after_id=1, max_id=3)["id"].tolist() == [2, 3]


@pytest.mark.integration
def test_checkpoint_round_trip_and_upsert(pg):
    assert pg.load_checkpoint() is None
    first = {
        "watermarks": {"sensor": 5, "network": 0, "application": 2},
        "horizon": "2026-01-01T12:00:00",
        "state": {"chains": {"plc-7": [{"window_start": "2026-01-01T12:00:15"}]}},
    }
    pg.save_cycle([{"layer": "sensor", "details": {"severity": "low"}}], first)
    assert pg.load_checkpoint() == first
    second = {**first, "watermarks": {"sensor": 9}, "horizon": None, "state": {}}
    pg.save_cycle([], second)
    assert pg.load_checkpoint() == second
    assert pg.load_checkpoint("shard-1") is None
    assert _anomaly_count(pg) == 1


@pytest.mark.integration
def test_detection_progress(pg):
    assert pg.detection_progress() == {
        "latest_window_start": None,
        "max_ids": {"sensor": 0, "network": 0, "application": 0},
    }
    pg.insert_records("sensor", [{"sensor_1": 1, "sensor_2": 2, "sensor_3": 3}] * 3)
    pg.insert_anomalies(
        [
            {"layer": "sensor", "details": {"window_start": "2026-01-01T12:01:00"}},
            {"layer": "sensor", "details": {"window_start": "2026-01-01T12:00:00"}},
        ]
    )
    progress = pg.detection_progress()
    assert progress["latest_window_start"] == "2026-01-01T12:01:00"
    assert progress["max_ids"]["sensor"] == 3


@pytest.mark.integration
def test_checkpoint_keeps_silence_tracking(pg):
    # Times are integer nanoseconds, beyond 32 and 53 bits (#86).
    tracker = SilenceTracker(60, 2, 2)
    b0 = pd.Timestamp("2026-01-01 12:00:00")
    present = {
        "sensor": {
            b0 + pd.Timedelta(minutes=m): {"b", *(["a"] if m < 12 else [])} for m in range(15)
        }
    }
    tracker.update(present)
    assert tracker.silent("sensor") == 1
    checkpoint = {"watermarks": {}, "horizon": None, "state": {"silence": tracker.state()}}
    pg.save_cycle([], checkpoint)
    restored = SilenceTracker(60, 2, 2)
    assert restored.restore(pg.load_checkpoint()["state"]["silence"])
    assert restored.state() == tracker.state()
    assert restored.silent("sensor") == 1


def test_checkpoint_and_findings_commit_together(pg):
    before = {"watermarks": {"sensor": 1}, "horizon": None, "state": {}}
    pg.save_cycle([], before)
    after = {"watermarks": {"sensor": 2}, "horizon": None, "state": {}}
    # anomaly_layer is NOT NULL, so the findings insert fails.
    with pytest.raises(psycopg2.IntegrityError):
        pg.save_cycle([{"layer": None, "details": {}}], after)
    assert pg.load_checkpoint() == before
    assert _anomaly_count(pg) == 0


def _finding(layers, p=0.01, ids=(1,), window="2026-01-01T12:00:00", source="plc-7"):
    from protego_cps.findings import finding_id, severity

    end = (datetime.fromisoformat(window) + timedelta(minutes=1)).isoformat()
    return {
        "finding_id": finding_id(source, window, end, "tumbling"),
        "source_id": source,
        "window_start": window,
        "window_end": end,
        "layers": list(layers),
        "layer_count": len(layers),
        "correlated": len(layers) >= 2,
        "severity": severity(len(layers)),
        "per_layer": {
            layer: {
                "count": 1,
                "records": 5,
                "p_value": p,
                "strong": False,
                "record_ids": list(ids),
            }
            for layer in layers
        },
        "revision": 1,
    }


@pytest.mark.integration
def test_save_cycle_merges_findings_by_id(pg):
    from protego_cps.findings import merge_findings

    def merge(stored, new):
        return merge_findings(stored, new, 2, "2026-01-01T12:05:00")

    checkpoint = {"watermarks": {}, "horizon": None, "state": {}}
    first = _finding(["sensor"])
    assert [
        o.status
        for o in pg.save_cycle([{"layer": "sensor", "details": first}], checkpoint, merge=merge)
    ] == ["new"]
    assert [
        o.status
        for o in pg.save_cycle([{"layer": "sensor", "details": first}], checkpoint, merge=merge)
    ] == ["unchanged"]
    late = _finding(["network"], ids=(9,))
    [outcome] = pg.save_cycle([{"layer": "network", "details": late}], checkpoint, merge=merge)
    assert outcome.status == "revised" and outcome.finding["layers"] == ["sensor", "network"]

    def rows(cur):
        cur.execute(
            "SELECT anomaly_layer, finding_id, revision, revised_at IS NOT NULL, "
            "anomaly_details->>'severity' FROM cps_data.anomalies"
        )
        return cur.fetchall()

    assert pg._run(rows) == [("sensor,network", first["finding_id"], 2, True, "medium")]


@pytest.mark.integration
def test_redelivered_records_are_stored_once(pg):
    def record(offset, timestamp):
        return {
            "sensor_1": 1.0,
            "sensor_2": 2.0,
            "sensor_3": 3.0,
            "kafka_topic": "sensor_data",
            "kafka_partition": 0,
            "kafka_offset": offset,
            "kafka_timestamp": timestamp,
        }

    assert pg.insert_records("sensor", [record(0, 1000), record(1, 1001)]) == 2
    # Redelivery of the same batch, plus one new message.
    assert pg.insert_records("sensor", [record(0, 1000), record(1, 1001), record(2, 1002)]) == 1
    # The topic was recreated: offset 0 again, with a new timestamp.
    assert pg.insert_records("sensor", [record(0, 9000)]) == 1
    # Records without coordinates are always stored.
    plain = {"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0}
    assert pg.insert_records("sensor", [plain, plain]) == 2
    assert pg.count("sensor") == 6


@pytest.mark.integration
def test_finding_identity_migration_assigns_ids_and_merges_duplicates(pg_storage):
    from protego_cps.findings import finding_id

    database = _database()
    _reset_schema(database)
    store = PostgresStorage(database)
    try:
        store.migrate()

        # Return to the state before migration 0005, with findings stored by
        # earlier versions: one stored twice (a restart) and one late record
        # stored separately for the same window.
        def downgrade(cur):
            # Later migrations depend on 0005, so they go too.
            cur.execute("DROP TABLE cps_data.alert_deliveries")
            cur.execute("DROP INDEX cps_data.idx_anomalies_finding_id")
            cur.execute(
                "UPDATE cps_data.anomalies SET finding_id = NULL, alert_revision = NULL, "
                "alert_at = NULL"
            )
            cur.execute("DELETE FROM cps_data.schema_migrations WHERE version >= 5")
            once = _finding(["sensor", "network"], window="2026-01-01T12:10:00")
            twice = _finding(["application"], window="2026-01-01T12:00:00", p=0.02, ids=(3,))
            late = _finding(["sensor"], window="2026-01-01T12:00:00", p=0.001, ids=(4,))
            stronger = _finding(["application"], window="2026-01-01T12:00:00", p=0.001, ids=(5,))
            for details in (twice, once, twice, late, stronger):
                details = {k: v for k, v in details.items() if k not in ("finding_id", "revision")}
                cur.execute(
                    "INSERT INTO cps_data.anomalies (anomaly_layer, anomaly_details) "
                    "VALUES (%s, %s::jsonb)",
                    [",".join(details["layers"]), json.dumps(details)],
                )

        store._run(downgrade)
        assert store.migrate() == [name for v, name, _ in migration_files() if v >= 5]

        def rows(cur):
            cur.execute(
                "SELECT finding_id, revision, anomaly_details FROM cps_data.anomalies ORDER BY id"
            )
            return cur.fetchall()

        stored = store._run(rows)
        assert len(stored) == 2
        (merged_id, merged_revision, merged), (single_id, single_revision, single) = stored
        # The SQL computes the same ids as the application.
        assert merged_id == finding_id(
            "plc-7", "2026-01-01T12:00:00", "2026-01-01T12:01:00", "tumbling"
        )
        assert single_id == finding_id(
            "plc-7", "2026-01-01T12:10:00", "2026-01-01T12:11:00", "tumbling"
        )
        assert single_revision == 1 and single["finding_id"] == single_id
        # Four rows with three distinct contents became one finding.
        assert merged_revision == 3 and merged["revision"] == 3
        assert merged["layers"] == ["sensor", "application"]
        assert (
            merged["layer_count"] == 2 and merged["severity"] == "medium" and merged["correlated"]
        )
        assert merged["per_layer"]["application"]["p_value"] == 0.001
        assert merged["per_layer"]["sensor"]["record_ids"] == [4]
        # The unique index is back, so another copy cannot be inserted.
        with pytest.raises(psycopg2.IntegrityError):
            store._run(
                lambda cur: cur.execute(
                    "INSERT INTO cps_data.anomalies (anomaly_layer, anomaly_details, finding_id) "
                    "VALUES ('sensor', '{}'::jsonb, %s)",
                    [single_id],
                )
            )
    finally:
        store.close()


@pytest.mark.integration
@pytest.mark.parametrize(
    ("before", "max_sources"),
    [(None, None), (T0 + timedelta(seconds=20), None), (None, 2)],
)
def test_latest_per_source_matches_mock_storage(pg, before, max_sources):
    import numpy as np

    from protego_cps import synthetic
    from protego_cps.storage.mock_database import MockStorage

    rng = np.random.default_rng(3)
    records = [
        {
            **synthetic.normal_record("sensor", rng),
            "source_id": f"s{i % 5}",
            # Out-of-order timestamps with ties, as late records produce.
            "timestamp": T0 + timedelta(seconds=(i * 7) % 30),
        }
        for i in range(80)
    ]
    mock = MockStorage()
    pg.insert_records("sensor", records)
    mock.insert_records("sensor", records)
    options = {"after_id": 4, "max_id": 70, "before": before, "max_sources": max_sources}
    expected = mock.fetch_latest_per_source("sensor", 3, **options)
    actual = pg.fetch_latest_per_source("sensor", 3, **options)
    assert len(actual) > 0
    pd.testing.assert_frame_equal(actual, expected, check_dtype=False)


@pytest.mark.integration
def test_latest_per_source_on_an_empty_table(pg):
    assert pg.fetch_latest_per_source("sensor", 3, after_id=0, max_id=10).empty


@pytest.mark.integration
def test_alert_outbox(pg):
    from protego_cps.findings import merge_findings

    def merge(stored, new):
        return merge_findings(stored, new, 2, "2026-01-01T12:05:00")

    checkpoint = {"watermarks": {}, "horizon": None, "state": {}}
    medium = _finding(["sensor", "network"], window="2026-01-01T12:00:00")
    low = _finding(["sensor"], window="2026-01-01T12:01:00")
    for finding in (medium, low):
        finding["alert_revision"] = 1
        pg.save_cycle([{"layer": "x", "details": finding}], checkpoint, merge=merge)
    severities = ["medium", "high"]
    pending = pg.pending_alerts("kafka", severities)
    assert [f["finding_id"] for f in pending] == [medium["finding_id"]]
    count, oldest = pg.alert_backlog("kafka", severities)
    assert count == 1 and oldest is not None
    pg.mark_alert_delivered("kafka", medium["finding_id"], 1)
    assert pg.pending_alerts("kafka", severities) == []
    # Marking never moves a delivery backwards.
    pg.mark_alert_delivered("kafka", medium["finding_id"], 0)
    assert pg.pending_alerts("kafka", severities) == []

    # A late layer escalates the low finding: alertable at revision 2.
    late = _finding(["application"], window="2026-01-01T12:01:00")
    late["alert_revision"] = 1
    [outcome] = pg.save_cycle([{"layer": "x", "details": late}], checkpoint, merge=merge)
    assert outcome.finding["alert_revision"] == 2
    [pending] = pg.pending_alerts("kafka", severities)
    assert pending["finding_id"] == low["finding_id"] and pending["revision"] == 2

    # Expiry gives up on it; the syslog exporter still has everything pending.
    assert pg.expire_alerts("kafka", severities, datetime.now() + timedelta(days=1)) == 1
    assert pg.pending_alerts("kafka", severities) == []
    assert len(pg.pending_alerts("syslog", severities)) == 2

    def deliveries(cur):
        cur.execute("SELECT status FROM cps_data.alert_deliveries ORDER BY status")
        return [row[0] for row in cur.fetchall()]

    assert pg._run(deliveries) == ["expired", "published"]
    # Retention deletes findings and, through the foreign key, their deliveries.
    pg.delete_before(datetime.now() + timedelta(days=1))
    assert pg._run(deliveries) == []


@pytest.mark.integration
def test_alert_outbox_migration_marks_existing_findings_delivered(pg_storage):
    database = _database()
    _reset_schema(database)
    store = PostgresStorage(database)
    try:
        store.migrate()
        checkpoint = {"watermarks": {}, "horizon": None, "state": {}}
        finding = _finding(["sensor", "network"])
        store.save_cycle([{"layer": "sensor,network", "details": finding}], checkpoint)

        # Back to before migration 0006: findings published directly when stored.
        def downgrade(cur):
            cur.execute("DROP TABLE cps_data.alert_deliveries")
            cur.execute(
                "UPDATE cps_data.anomalies SET alert_revision = NULL, alert_at = NULL, "
                "anomaly_details = anomaly_details - 'alert_revision'"
            )
            cur.execute("DELETE FROM cps_data.schema_migrations WHERE version = 6")

        store._run(downgrade)
        assert store.migrate() == ["0006_alert_outbox.sql"]
        # Not sent again after the upgrade.
        assert store.pending_alerts("kafka", ["low", "medium", "high"]) == []

        def row(cur):
            cur.execute(
                "SELECT a.alert_revision, a.alert_at IS NOT NULL, "
                "a.anomaly_details->>'alert_revision', d.exporter, d.revision, d.status "
                "FROM cps_data.anomalies a "
                "JOIN cps_data.alert_deliveries d USING (finding_id)"
            )
            return cur.fetchall()

        assert store._run(row) == [(1, True, "1", "kafka", 1, "migrated")]
    finally:
        store.close()


@pytest.mark.integration
def test_unknown_layer_never_reaches_sql(pg):
    with pytest.raises(ValueError):
        pg.fetch_records("sensor_data; DROP TABLE cps_data.anomalies")


@pytest.mark.integration
def test_readings_at_the_largest_float_are_stored_and_scored(pg):
    """#126: what ingestion stores, detection must be able to score."""
    import sys

    import numpy as np

    from protego_cps import synthetic
    from protego_cps.processing.features import fit_layer, score_records

    detection = {
        "detector": "deviation",
        "contamination": 0.001,
        "n_estimators": 20,
        "nu": 0.01,
        "random_state": 0,
        "strong_quantile": 0.0002,
    }
    now = datetime(2026, 1, 2)
    records = synthetic.normal_records("sensor", 300, np.random.default_rng(0))
    for i, record in enumerate(records):
        record.update(timestamp=now + timedelta(seconds=i), source_id="plc-1")
    extreme = {
        "sensor_1": sys.float_info.max,
        "sensor_2": -1e308,
        "sensor_3": 50.0,
        "timestamp": now + timedelta(seconds=400),
        "source_id": "plc-x",
    }
    pg.insert_records("sensor", [*records, extreme])
    stored = pg.fetch_records("sensor")
    assert stored["sensor_1"].iloc[-1] == sys.float_info.max
    pipeline, _ = fit_layer("sensor", detection, stored.iloc[:-1])
    scored = score_records(pipeline, stored.tail(5))
    assert np.isfinite(scored["score"]).all()
    assert scored["is_anomaly"].tolist() == [False, False, False, False, True]
