"""`protego-cps findings` and `protego-cps incidents`: read-only views (issue #101)."""

import copy
import json
import os
from datetime import UTC, datetime, timedelta, timezone

import psycopg2
import pytest

from protego_cps.cli import main, view
from protego_cps.cli.arguments import parse_main
from protego_cps.detection.alerts import ALERT_SCHEMA
from protego_cps.findings import finding_id, merge_findings, severity
from protego_cps.storage import set_storage
from protego_cps.storage.mock_database import MockStorage
from protego_cps.storage.postgres import PostgresStorage

T0 = datetime(2026, 1, 1, 12, 0, 0)
CHECKPOINT = {"watermarks": {}, "horizon": None, "state": {}}


def _finding(minute, layers=("sensor",), source="plc-1", kind=None):
    start = T0 + timedelta(minutes=minute)
    start_text, end_text = start.isoformat(), (start + timedelta(seconds=60)).isoformat()
    finding = {
        "finding_id": finding_id(source, start_text, end_text, "tumbling"),
        "source_id": source,
        "window_start": start_text,
        "window_end": end_text,
        "layers": list(layers),
        "layer_count": len(layers),
        "correlated": len(layers) >= 2,
        "severity": severity(len(layers)),
        "per_layer": {
            layer: {"count": 1, "records": 5, "p_value": 0.01, "strong": False, "record_ids": [1]}
            for layer in layers
        },
        "revision": 1,
        "alert_revision": 1,
    }
    if kind:
        finding["kind"] = kind
    return finding


def _store(store, *findings, gap=60):
    store.save_cycle(
        [{"layer": ",".join(f["layers"]), "details": f} for f in findings],
        CHECKPOINT,
        merge=lambda stored, new: merge_findings(stored, new, 2, "2026-01-01T13:00:00"),
        incident_gap_seconds=gap,
    )


def _sample(store):
    """Three sources: a low finding of plc-1, a high one of plc-2 later, a medium one of plc-3."""
    _store(
        store,
        _finding(0, ("sensor",), "plc-1"),
        _finding(5, ("sensor", "network", "application"), "plc-2"),
        _finding(10, ("sensor", "network"), "plc-3"),
    )


# Both backends


def _database():
    return {
        "host": os.environ["TEST_DB_HOST"],
        "port": int(os.environ.get("TEST_DB_PORT", "5432")),
        "user": os.environ.get("TEST_DB_USER", "cps_user"),
        "password": os.environ["TEST_DB_PASSWORD"],
        "db_name": os.environ.get("TEST_DB_NAME", "cps_data"),
        "mock": False,
    }


@pytest.fixture(scope="module")
def postgres():
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    database = _database()
    conn = psycopg2.connect(
        host=database["host"],
        port=database["port"],
        user=database["user"],
        password=database["password"],
        dbname=database["db_name"],
    )
    with conn, conn.cursor() as cur:
        cur.execute("DROP SCHEMA IF EXISTS cps_data CASCADE")
    conn.close()
    store = PostgresStorage(database)
    store.migrate()
    yield store
    store.close()


@pytest.fixture(params=["mock", pytest.param("postgres", marks=pytest.mark.integration)])
def store(request):
    if request.param == "mock":
        return MockStorage(max_rows=10_000)
    pg = request.getfixturevalue("postgres")
    pg._run(
        lambda cur: cur.execute(
            "TRUNCATE cps_data.anomalies, cps_data.alert_deliveries, cps_data.incidents "
            "RESTART IDENTITY"
        )
    )
    return pg


def test_empty_stores_give_empty_lists(store):
    assert store.recent_findings(20) == []
    assert store.recent_incidents(20) == []


def test_findings_newest_first_with_every_filter(store):
    _sample(store)
    _store(store, _finding(20, ("sensor",), "plc-1", kind="feed_lost"))
    newest = [f["source_id"] for f in store.recent_findings(20)]
    assert newest == ["plc-1", "plc-3", "plc-2", "plc-1"]
    assert [f["source_id"] for f in store.recent_findings(2)] == ["plc-1", "plc-3"]
    medium = store.recent_findings(20, severities=["medium", "high"])
    assert [f["severity"] for f in medium] == ["medium", "high"]
    assert [f["window_start"][11:16] for f in store.recent_findings(20, source_id="plc-1")] == [
        "12:20",
        "12:00",
    ]
    # Findings stored without a kind are anomalies.
    assert len(store.recent_findings(20, kind="anomaly")) == 3
    assert [f["kind"] for f in store.recent_findings(20, kind="feed_lost")] == ["feed_lost"]
    since = store.recent_findings(20, since=T0 + timedelta(minutes=6))
    assert [f["window_start"][11:16] for f in since] == ["12:20", "12:10", "12:05"]
    assert store.recent_findings(20, source_id="plc-9") == []
    # Everything at once.
    both = store.recent_findings(
        20, since=T0, severities=["high"], source_id="plc-2", kind="anomaly"
    )
    assert [f["source_id"] for f in both] == ["plc-2"]


def test_incidents_newest_first_with_every_filter(store):
    _sample(store)
    incidents = store.recent_incidents(20)
    assert [i["source_id"] for i in incidents] == ["plc-3", "plc-2", "plc-1"]
    assert {i["findings"] for i in incidents} == {1}
    assert [i["source_id"] for i in store.recent_incidents(1)] == ["plc-3"]
    assert [i["severity"] for i in store.recent_incidents(20, severities=["high"])] == ["high"]
    assert [i["source_id"] for i in store.recent_incidents(20, source_id="plc-1")] == ["plc-1"]
    late = store.recent_incidents(20, since=T0 + timedelta(minutes=6))
    assert [i["source_id"] for i in late] == ["plc-3", "plc-2"]


def test_postgres_views_run_read_only(postgres):
    """The queries run in read-only transactions, whatever the role may do."""
    seen = []

    class Watching(PostgresStorage):
        def _run(self, operation):
            def watched(cur):
                result = operation(cur)
                cur.execute("SHOW transaction_read_only")
                seen.append(cur.fetchone()[0])
                return result

            return super()._run(watched)

    watching = Watching(_database())
    try:
        watching.recent_findings(5)
        watching.recent_incidents(5)
    finally:
        watching.close()
    assert seen == ["on", "on"]


def test_mock_views_change_nothing():
    store = MockStorage(max_rows=10_000)
    _sample(store)
    before = (copy.deepcopy(list(store.anomalies)), copy.deepcopy(store.incidents))
    found = store.recent_findings(20)
    found[0]["severity"] = "changed"
    store.recent_incidents(20)[0]["severity"] = "changed"
    assert (list(store.anomalies), store.incidents) == before


# Arguments


def test_since_takes_ages_and_times():
    assert view.parse_since("30m") == timedelta(minutes=30)
    assert view.parse_since("24h") == timedelta(hours=24)
    assert view.parse_since("7d") == timedelta(days=7)
    assert view.parse_since("2026-01-01T12:00:00") == T0
    # An offset is converted to UTC.
    assert view.parse_since("2026-01-01T13:00:00+01:00") == T0
    now = datetime(2026, 1, 2)
    assert view.since_time(timedelta(hours=1), now) == datetime(2026, 1, 1, 23)
    assert view.since_time(T0, now) == T0
    assert view.since_time(None, now) is None


@pytest.mark.parametrize("text", ["0h", "-1h", "1w", "h", "1.5h", "yesterday", "", "9999999d"])
def test_malformed_since_is_refused(text):
    with pytest.raises(ValueError, match="age such as 30m"):
        view.parse_since(text)


@pytest.mark.parametrize(
    "argv, message",
    [
        (["findings", "--limit", "0"], "must be 1 to 1000"),
        (["findings", "--limit", "1001"], "must be 1 to 1000"),
        (["incidents", "--limit", "many"], "invalid _limit value"),
        (["findings", "--since", "soon"], "age such as 30m"),
        (["findings", "--min-severity", "critical"], "invalid choice"),
        (["findings", "--source", ""], "1 to 255 characters"),
        (["findings", "--source", "x" * 256], "1 to 255 characters"),
        (["findings", "--kind", "silence"], "invalid choice"),
        (["incidents", "--kind", "anomaly"], "unrecognized arguments"),
    ],
)
def test_malformed_arguments_are_refused(argv, message, capsys):
    with pytest.raises(SystemExit) as exit_info:
        parse_main(argv)
    assert exit_info.value.code == 2
    assert message in capsys.readouterr().err


def test_severities_at_or_above():
    assert view.severities_from(None) is None
    assert view.severities_from("low") == ["low", "medium", "high"]
    assert view.severities_from("medium") == ["medium", "high"]
    assert view.severities_from("high") == ["high"]


# The commands


@pytest.fixture
def shared():
    store = MockStorage(max_rows=10_000)
    set_storage(store)
    yield store
    set_storage(None)


def test_findings_command_prints_a_table_or_alert_lines(shared, capsys):
    assert main.main(["findings"]) == 0
    assert capsys.readouterr().out == "No findings match.\n"
    assert main.main(["findings", "--json"]) == 0
    assert capsys.readouterr().out == ""

    _sample(shared)
    assert main.main(["findings", "--min-severity", "medium"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == [
        "WINDOW",
        "START",
        "SOURCE",
        "KIND",
        "SEVERITY",
        "CORRELATED",
        "LAYERS",
        "REV",
        "INCIDENT",
    ]
    assert [line.split()[1] for line in lines[1:]] == ["plc-3", "plc-2"]
    assert "sensor,network,application" in lines[2] and " yes " in lines[2]

    assert main.main(["findings", "--json", "--source", "plc-2"]) == 0
    (line,) = capsys.readouterr().out.splitlines()
    alert = json.loads(line)
    assert alert["schema"] == ALERT_SCHEMA and alert["kind"] == "anomaly"
    assert alert["source_id"] == "plc-2" and alert["severity"] == "high"
    # Only the alert format's fields, not the storage's own (alert_revision).
    assert "alert_revision" not in alert and "layer_count" not in alert


def test_incidents_command_prints_a_table_or_lines(shared, capsys):
    assert main.main(["incidents"]) == 0
    assert capsys.readouterr().out == "No incidents match.\n"
    _sample(shared)
    assert main.main(["incidents", "--limit", "2"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("INCIDENT")
    assert [line.split()[1] for line in lines[1:]] == ["plc-3", "plc-2"]
    assert main.main(["incidents", "--json", "--min-severity", "high"]) == 0
    (line,) = capsys.readouterr().out.splitlines()
    incident = json.loads(line)
    assert set(incident) == set(view.INCIDENT_FIELDS)
    assert incident["source_id"] == "plc-2" and incident["findings"] == 1


def test_since_ages_are_counted_back_from_now(shared, capsys, monkeypatch):
    _sample(shared)
    monkeypatch.setattr(main, "_utcnow", lambda: T0 + timedelta(minutes=12))
    assert main.main(["findings", "--since", "8m", "--json"]) == 0
    # Windows ending at or after 12:04: those starting at 12:05 and 12:10.
    sources = [json.loads(line)["source_id"] for line in capsys.readouterr().out.splitlines()]
    assert sources == ["plc-3", "plc-2"]


def test_tables_show_control_characters_as_question_marks(shared, capsys):
    _store(shared, _finding(0, ("sensor",), "plc\x1b[31m-1\x07"))
    assert main.main(["findings"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "plc?[31m-1?" in out
    assert main.main(["findings", "--json"]) == 0
    # JSON escapes them instead, and keeps the value exact.
    assert json.loads(capsys.readouterr().out)["source_id"] == "plc\x1b[31m-1\x07"


def test_a_source_flood_shows_as_flood_and_can_be_chosen_by_kind(shared, capsys):
    flood = _finding(0, ("sensor", "network"), "x", kind="source_flood")
    flood["source_id"] = None
    flood["flood"] = {"records": 7, "sources": 3}
    shared.save_cycle([{"layer": "sensor", "details": flood}], CHECKPOINT, merge=lambda s, n: n)
    assert main.main(["findings", "--kind", "source_flood"]) == 0
    row = capsys.readouterr().out.splitlines()[1]
    assert "(flood)" in row and "source_flood" in row
    assert main.main(["findings", "--kind", "source_flood", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["flood"] == {"records": 7, "sources": 3}


def test_feed_events_show_as_feed_in_tables(shared, capsys):
    feed = _finding(0, ("sensor",), "x", kind="feed_lost")
    feed["source_id"] = None
    shared.save_cycle([{"layer": "sensor", "details": feed}], CHECKPOINT, merge=lambda s, n: n)
    assert main.main(["findings"]) == 0
    row = capsys.readouterr().out.splitlines()[1]
    assert "(feed)" in row and "feed_lost" in row


def test_offset_times_compare_in_utc():
    store = MockStorage(max_rows=10_000)
    _sample(store)
    since = view.parse_since(
        (T0 + timedelta(minutes=6))
        .replace(tzinfo=UTC)
        .astimezone(timezone(timedelta(hours=-5)))
        .isoformat()
    )
    assert len(store.recent_findings(20, since=since)) == 2
