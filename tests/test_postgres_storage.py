"""
PostgresStorage tests.

The integration tests need a PostgreSQL server and run only when TEST_DB_HOST
is set; `make integration` starts a throwaway server and sets the variables.
They drop and recreate the cps_data schema, so never point them at a
database holding real data.
"""

import os
import threading
from datetime import UTC, datetime, timedelta

import psycopg2
import pytest

from protego_cps.storage.postgres import PostgresStorage, migration_files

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
        pytest.skip("TEST_DB_HOST not set; run `make integration`")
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
            "cps_data.application_data, cps_data.anomalies, "
            "cps_data.detection_checkpoint RESTART IDENTITY"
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
def test_checkpoint_and_findings_commit_together(pg):
    before = {"watermarks": {"sensor": 1}, "horizon": None, "state": {}}
    pg.save_cycle([], before)
    after = {"watermarks": {"sensor": 2}, "horizon": None, "state": {}}
    # anomaly_layer is NOT NULL, so the findings insert fails.
    with pytest.raises(psycopg2.IntegrityError):
        pg.save_cycle([{"layer": None, "details": {}}], after)
    assert pg.load_checkpoint() == before
    assert _anomaly_count(pg) == 0


@pytest.mark.integration
def test_unknown_layer_never_reaches_sql(pg):
    with pytest.raises(ValueError):
        pg.fetch_records("sensor_data; DROP TABLE cps_data.anomalies")
