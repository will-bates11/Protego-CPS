"""
Least-privilege database roles from roles.sql (issue #39), with service logins
created by `protego-cps roles` (issue #51).

Needs a PostgreSQL server where TEST_DB_USER may create roles; run with
`make test`.
"""

import os
import secrets
from datetime import datetime, timedelta

import psycopg2
import pytest
from psycopg2 import errors, sql

from protego_cps.findings import merge_findings
from protego_cps.storage.postgres import PostgresStorage
from protego_cps.storage.roles import GROUPS, Login

pytestmark = pytest.mark.integration

SERVICES = ("migrate", "ingest", "detect", "train", "prune", "view")
CHECKPOINT = {"watermarks": {"sensor": 1}, "horizon": None, "state": {}}


def _admin():
    return {
        "host": os.environ["TEST_DB_HOST"],
        "port": int(os.environ.get("TEST_DB_PORT", "5432")),
        "user": os.environ.get("TEST_DB_USER", "cps_user"),
        "password": os.environ["TEST_DB_PASSWORD"],
        "db_name": os.environ.get("TEST_DB_NAME", "cps_data"),
        "mock": False,
    }


def _execute(database, statement, params=None):
    conn = psycopg2.connect(
        host=database["host"],
        port=database["port"],
        user=database["user"],
        password=database["password"],
        dbname=database["db_name"],
    )
    try:
        with conn, conn.cursor() as cur:
            cur.execute(statement, params)
            return cur.fetchall() if cur.description else None
    finally:
        conn.close()


def _drop_test_roles(admin):
    for service in SERVICES:
        _execute(admin, sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(_login(service))))
    _execute(admin, "DROP SCHEMA IF EXISTS cps_data CASCADE")
    database = sql.Identifier(admin["db_name"])
    for service in SERVICES:
        group = f"protego_{service}"
        if _execute(admin, "SELECT 1 FROM pg_roles WHERE rolname = %s", [group]):
            role = sql.Identifier(group)
            _execute(admin, sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(database, role))
            _execute(admin, sql.SQL("DROP ROLE {}").format(role))


def _login(service):
    return f"protego_test_{service}"


@pytest.fixture(scope="module")
def stores():
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    admin = _admin()
    _drop_test_roles(admin)
    owner = PostgresStorage(admin)
    owner.migrate()
    owner.close()
    passwords = {service: secrets.token_hex(16) for service in SERVICES}
    logins = [Login(_login(s), GROUPS[s], passwords[s]) for s in SERVICES]
    owner = PostgresStorage(admin)
    # Applying twice shows it is idempotent.
    owner.apply_roles(logins)
    owner.apply_roles(logins)
    owner.close()
    stores = {
        s: PostgresStorage(admin | {"user": _login(s), "password": passwords[s]}) for s in SERVICES
    }
    yield stores
    for store in stores.values():
        store.close()
    _drop_test_roles(admin)


def _record(i=0):
    return {
        "sensor_1": 1.0,
        "sensor_2": 2.0,
        "sensor_3": 3.0,
        "source_id": "plc-1",
        "timestamp": datetime(2026, 1, 1) + timedelta(seconds=i),
        "kafka_topic": "sensor_data",
        "kafka_partition": 0,
        "kafka_offset": i,
        "kafka_timestamp": 1_000 + i,
    }


def _finding(identity, layers=("sensor", "network")):
    return {
        "finding_id": identity,
        "source_id": "plc-1",
        "window_start": "2026-01-01T00:00:00",
        "window_end": "2026-01-01T00:01:00",
        "layers": list(layers),
        "layer_count": len(layers),
        "correlated": True,
        "severity": "medium" if len(layers) == 2 else "high",
        "per_layer": {
            layer: {"count": 1, "records": 5, "p_value": 0.01, "strong": False, "record_ids": [1]}
            for layer in layers
        },
        "revision": 1,
        "alert_revision": 1,
    }


def _save(store, identity, layers=("sensor", "network")):
    return store.save_cycle(
        [{"layer": ",".join(layers), "details": _finding(identity, layers)}],
        CHECKPOINT,
        merge=lambda stored, new: merge_findings(stored, new, 2, "2026-01-01T00:05:00"),
        incident_gap_seconds=60,
    )


def _denied(operation):
    with pytest.raises(errors.InsufficientPrivilege):
        operation()


def test_ingest_adds_records_and_nothing_else(stores):
    ingest = stores["ingest"]
    assert ingest.insert_records("sensor", [_record(0), _record(1)]) == 2
    # A redelivered batch is skipped, not an error.
    assert ingest.insert_records("sensor", [_record(0)]) == 0
    _denied(lambda: ingest.fetch_records("sensor"))
    _denied(lambda: _save(ingest, "ingest-finding"))
    _denied(lambda: ingest.load_checkpoint())
    _denied(lambda: ingest.delete_before(datetime(2100, 1, 1)))


def test_detect_reads_records_and_writes_findings_only(stores):
    stores["ingest"].insert_records("sensor", [_record(10)])
    detect = stores["detect"]
    assert not detect.fetch_records("sensor").empty
    assert detect.fetch_latest_per_source("sensor", 2, after_id=0, max_id=10**9).shape[0] >= 1
    [outcome] = _save(detect, "detect-finding")
    assert outcome.status == "new" and outcome.incident == "opened"
    assert detect.list_incidents()[0]["opened_by"] == "detect-finding"
    assert _save(detect, "detect-finding")[0].status == "unchanged"
    assert _save(detect, "detect-finding", ("application",))[0].status == "revised"
    assert detect.load_checkpoint()["watermarks"] == {"sensor": 1}
    assert detect.detection_progress()["max_ids"]["sensor"] >= 1
    [pending] = detect.pending_alerts("kafka", ["medium", "high"])
    detect.mark_alert_delivered("kafka", "detect-finding", pending["alert_revision"])
    assert detect.alert_backlog("kafka", ["medium", "high"])[0] == 0
    _denied(lambda: detect.insert_records("sensor", [_record(11)]))
    _denied(lambda: detect.delete_before(datetime(2100, 1, 1)))


def test_detect_holds_leases_and_reads_its_shard(stores):
    # Sharded detection (issue #41) with the detection login's privileges only.
    from protego_cps.detection.shards import SHARDS, shard_of

    stores["ingest"].insert_records("sensor", [_record(20)])
    detect = stores["detect"]
    assert detect.join_detection("roles-check", 30) >= 1
    held = detect.claim_leases("roles-check", 1, 30)
    assert len(held) == 1
    assert detect.renew_leases("roles-check", held, 30) == set(held)
    [(shard, fencing)] = held.items()
    checkpoint = {"watermarks": {"sensor": 2}, "horizon": None, "state": {}}
    detect.save_cycle([], checkpoint, f"shard-{shard}", fence=(shard, fencing))
    mine = detect.fetch_records("sensor", shard=shard_of("plc-1"))
    assert not mine.empty and set(mine["source_id"]) == {"plc-1"}
    assert detect.fetch_records("sensor", shard=(shard_of("plc-1") + 1) % SHARDS).empty
    assert detect.max_record_ids()["sensor"] >= 1
    detect.release_leases("roles-check", held)
    detect.leave_detection("roles-check")
    assert detect.unowned_shards(3600) >= 0
    # Leases are only taken and given back; the shards cannot be changed.
    _denied(
        lambda: detect._run(
            lambda cur: cur.execute("INSERT INTO cps_data.detection_leases (shard) VALUES (15)")
        )
    )
    _denied(lambda: detect._run(lambda cur: cur.execute("DELETE FROM cps_data.detection_leases")))


def test_train_reads_records_only(stores):
    stores["ingest"].insert_records("sensor", [_record(20)])
    train = stores["train"]
    assert not train.fetch_records("sensor").empty
    _denied(lambda: _save(train, "train-finding"))
    _denied(lambda: train.insert_records("sensor", [_record(21)]))
    _denied(lambda: train.load_checkpoint())


def test_prune_deletes_old_records_findings_and_their_deliveries(stores):
    stores["ingest"].insert_records("sensor", [_record(30)])
    _save(stores["detect"], "prune-finding")
    stores["detect"].mark_alert_delivered("kafka", "prune-finding", 1)
    prune = stores["prune"]
    assert prune.delete_before(datetime(2100, 1, 1)) >= 2
    assert stores["detect"].fetch_records("sensor").empty
    assert stores["detect"].pending_alerts("kafka", ["medium", "high", "low"]) == []
    assert stores["detect"].list_incidents() == []
    _denied(lambda: prune.insert_records("sensor", [_record(31)]))
    _denied(lambda: _save(prune, "prune-new"))


def test_view_reads_findings_and_incidents_only(stores):
    stores["ingest"].insert_records("sensor", [_record(40)])
    _save(stores["detect"], "view-finding")
    view = stores["view"]
    assert [f["finding_id"] for f in view.recent_findings(5)][:1] == ["view-finding"]
    assert view.recent_incidents(5, source_id="plc-1")
    _denied(lambda: view.fetch_records("sensor"))
    _denied(lambda: view.load_checkpoint())
    _denied(lambda: view.pending_alerts("kafka", ["medium"]))
    _denied(lambda: _save(view, "view-new"))
    _denied(lambda: view.delete_before(datetime(2100, 1, 1)))


def test_migrator_owns_new_objects(stores):
    migrate = stores["migrate"]
    assert migrate.migrate() == []

    def create(cur):
        cur.execute("CREATE TABLE cps_data.roles_probe (x int)")
        cur.execute(
            "SELECT tableowner FROM pg_tables WHERE schemaname = 'cps_data' "
            "AND tablename IN ('roles_probe', 'anomalies') ORDER BY tablename"
        )
        owners = [row[0] for row in cur.fetchall()]
        cur.execute("DROP TABLE cps_data.roles_probe")
        return owners

    assert migrate._run(create) == ["protego_migrate", "protego_migrate"]
    # The other roles cannot change the schema.
    _denied(
        lambda: stores["detect"]._run(lambda cur: cur.execute("CREATE TABLE cps_data.t (x int)"))
    )


RECORDS = ("sensor_data", "network_data", "application_data")
OUTPUTS = ("anomalies", "detection_checkpoint", "alert_deliveries", "incidents")
PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
EXPECTED = {
    "protego_ingest": {**{t: {"INSERT"} for t in RECORDS}},
    "protego_detect": {
        **{t: {"SELECT"} for t in RECORDS},
        **{t: {"SELECT", "INSERT", "UPDATE"} for t in OUTPUTS},
        "detection_leases": {"SELECT", "UPDATE"},
        "detection_instances": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    },
    "protego_train": {t: {"SELECT"} for t in RECORDS},
    "protego_prune": {t: {"SELECT", "DELETE"} for t in (*RECORDS, "anomalies", "incidents")},
    "protego_view": {t: {"SELECT"} for t in ("anomalies", "incidents")},
}


def test_exact_table_privileges(stores):
    tables = [*RECORDS, *OUTPUTS, "detection_leases", "detection_instances", "schema_migrations"]
    for role, expected in EXPECTED.items():
        for table in tables:
            granted = {
                privilege
                for privilege in PRIVILEGES
                if _execute(
                    _admin(),
                    "SELECT has_table_privilege(%s, %s, %s)",
                    [role, f"cps_data.{table}", privilege],
                )[0][0]
            }
            assert granted == expected.get(table, set()), (role, table)
    # Ingestion reads back only the ids it inserted.
    for table in RECORDS:
        [[can_read_id, can_read_data]] = _execute(
            _admin(),
            "SELECT has_column_privilege(%s, %s, 'id', 'SELECT'), "
            "has_column_privilege(%s, %s, 'measurements', 'SELECT')",
            ["protego_ingest", f"cps_data.{table}"] * 2,
        )
        assert can_read_id and not can_read_data
