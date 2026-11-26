"""Incidents: one alert per episode instead of one per window finding (issue #56)."""

import asyncio
import os
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import psycopg2
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import incidents, metrics, synthetic
from protego_cps.detection.alerts import AlertPublisher
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.service import DetectionService
from protego_cps.evaluation.dataset_evaluation import episodes
from protego_cps.findings import finding_id, merge_findings, severity
from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS
from protego_cps.storage.mock_database import MockStorage
from protego_cps.storage.postgres import PostgresStorage

T0 = datetime(2026, 1, 1, 12, 0, 0)
WINDOW = 60
CHECKPOINT = {"watermarks": {}, "horizon": None, "state": {}}
ALL = ["low", "medium", "high"]


def _finding(minute, layers=("sensor",), source="plc-1", p=0.01):
    start = T0 + timedelta(minutes=minute)
    start_text = start.isoformat()
    end_text = (start + timedelta(seconds=WINDOW)).isoformat()
    return {
        "finding_id": finding_id(source, start_text, end_text, "tumbling"),
        "source_id": source,
        "window_start": start_text,
        "window_end": end_text,
        "layers": list(layers),
        "layer_count": len(layers),
        "correlated": len(layers) >= 2,
        "severity": severity(len(layers)),
        "per_layer": {
            layer: {"count": 1, "records": 5, "p_value": p, "strong": False, "record_ids": [1]}
            for layer in layers
        },
        "revision": 1,
        "alert_revision": 1,
    }


def _merge(stored, new):
    return merge_findings(stored, new, 2, "2026-01-01T13:00:00")


def _store(store, *findings, gap=WINDOW):
    return store.save_cycle(
        [{"layer": ",".join(f["layers"]), "details": f} for f in findings],
        CHECKPOINT,
        merge=_merge,
        incident_gap_seconds=gap,
    )


def _pending(store, severities=ALL):
    return [
        (f["window_start"][11:16], f["alert_revision"], f.get("alert_reason"))
        for f in store.pending_alerts("kafka", severities)
    ]


def _spans(store):
    return [
        (i["first_window_start"][11:16], i["last_window_end"][11:16], i["findings"], i["severity"])
        for i in store.list_incidents()
    ]


# Both storage backends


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


class Backend:
    """A storage backend, and how to reconnect to the same data (a restart)."""

    def __init__(self, kind, postgres=None):
        self.kind = kind
        if kind == "mock":
            self.store = MockStorage(max_rows=10_000)
        else:
            self.store = postgres
            postgres._run(
                lambda cur: cur.execute(
                    "TRUNCATE cps_data.sensor_data, cps_data.network_data, "
                    "cps_data.application_data, cps_data.anomalies, cps_data.alert_deliveries, "
                    "cps_data.incidents, cps_data.detection_checkpoint RESTART IDENTITY"
                )
            )
        self._opened = []

    def reopen(self):
        if self.kind == "mock":
            # In memory, the store itself is the database.
            return self.store
        reopened = PostgresStorage(_database())
        self._opened.append(reopened)
        return reopened

    def close(self):
        for store in self._opened:
            store.close()


@pytest.fixture(params=["mock", pytest.param("postgres", marks=pytest.mark.integration)])
def backend(request):
    pg = request.getfixturevalue("postgres") if request.param == "postgres" else None
    result = Backend(request.param, pg)
    yield result
    result.close()


def test_findings_in_consecutive_windows_alert_once(backend):
    store = backend.store
    outcomes = _store(store, _finding(0), _finding(1), _finding(3))
    assert [o.incident for o in outcomes] == ["opened", "joined", "joined"]
    assert [o.alerted for o in outcomes] == [True, False, False]
    # One quiet window (12:02) between findings keeps them in one incident.
    assert _pending(store) == [("12:00", 1, "opened")]
    assert _spans(store) == [("12:00", "12:04", 3, "low")]
    ids = {o.finding["incident_id"] for o in outcomes}
    assert ids == {incidents.incident_id(outcomes[0].finding["finding_id"])}


def test_a_longer_gap_opens_a_new_incident(backend):
    store = backend.store
    _store(store, _finding(0), _finding(3))
    assert _pending(store) == [("12:00", 1, "opened"), ("12:03", 1, "opened")]
    assert len(store.list_incidents()) == 2


def test_gap_is_configurable(backend):
    store = backend.store
    _store(store, _finding(0), _finding(1), _finding(3), gap=0)
    # Adjacent windows still join; one quiet window separates.
    assert _spans(store) == [("12:00", "12:02", 2, "low"), ("12:03", "12:04", 1, "low")]
    _store(store, _finding(10), _finding(14), gap=3 * WINDOW)
    assert _spans(store)[-1] == ("12:10", "12:15", 2, "low")


def test_findings_that_escalate_the_incident_alert_again(backend):
    store = backend.store
    outcomes = _store(
        store,
        _finding(0),
        _finding(1, ("sensor", "network")),
        _finding(2, ("sensor", "network")),
        _finding(3, LAYERS),
    )
    assert [o.alerted for o in outcomes] == [True, True, False, True]
    assert _pending(store) == [
        ("12:00", 1, "opened"),
        ("12:01", 1, "escalated"),
        ("12:03", 1, "escalated"),
    ]
    assert _spans(store) == [("12:00", "12:04", 4, "high")]
    # An exporter of medium and above meets the incident at its first escalation.
    assert _pending(store, ["medium", "high"])[0] == ("12:01", 1, "escalated")


def test_a_revision_that_escalates_the_incident_alerts(backend):
    store = backend.store
    _store(store, _finding(0), _finding(1))
    assert _pending(store) == [("12:00", 1, "opened")]
    # Late network evidence for 12:01 makes that finding, and the incident, correlated.
    [outcome] = _store(store, _finding(1, ("network",)))
    assert outcome.status == "revised" and outcome.alerted
    assert outcome.finding["alert_reason"] == "escalated"
    assert _pending(store) == [("12:00", 1, "opened"), ("12:01", 2, "escalated")]
    # The same evidence for 12:00 no longer raises the incident: stored, not alerted.
    [outcome] = _store(store, _finding(0, ("network",)))
    assert outcome.status == "revised" and not outcome.alerted
    assert outcome.finding["alert_revision"] == 1
    assert _pending(store) == [("12:00", 1, "opened"), ("12:01", 2, "escalated")]
    assert _spans(store) == [("12:00", "12:02", 2, "medium")]


def test_storing_the_same_findings_again_changes_nothing(backend):
    store = backend.store
    findings = [_finding(m) for m in (0, 1, 2)]
    _store(store, *[dict(f) for f in findings])
    outcomes = _store(store, *[dict(f) for f in findings])
    assert [o.status for o in outcomes] == ["unchanged"] * 3
    assert not any(o.alerted for o in outcomes)
    assert _spans(store) == [("12:00", "12:03", 3, "low")]
    assert _pending(store) == [("12:00", 1, "opened")]


def test_a_restart_mid_incident_neither_repeats_nor_loses_it(backend):
    _store(backend.store, _finding(0), _finding(1))
    store = backend.reopen()
    [outcome] = _store(store, _finding(2))
    assert outcome.incident == "joined" and not outcome.alerted
    assert _pending(store) == [("12:00", 1, "opened")]
    assert _spans(store) == [("12:00", "12:03", 3, "low")]


def test_late_findings_join_the_earliest_incident_they_reach(backend):
    store = backend.store
    _store(store, _finding(0), _finding(4))
    assert len(store.list_incidents()) == 2
    # 12:02 reaches both incidents: it joins the first, and they stay separate,
    # since both were already alerted on.
    [late] = _store(store, _finding(2))
    assert late.incident == "joined" and not late.alerted
    # Just before the first incident: it starts earlier.
    [early] = _store(store, _finding(-2))
    assert early.incident == "joined"
    assert _spans(store) == [("11:58", "12:03", 3, "low"), ("12:04", "12:05", 1, "low")]
    assert len(_pending(store)) == 2


def test_findings_without_a_source_share_the_default_source(backend):
    store = backend.store
    first, second = _finding(0), _finding(1)
    first["source_id"] = second["source_id"] = None
    outcomes = _store(store, first, second)
    assert [o.incident for o in outcomes] == ["opened", "joined"]
    assert [i["source_id"] for i in store.list_incidents()] == [DEFAULT_SOURCE_ID]


def test_sources_have_separate_incidents(backend):
    store = backend.store
    _store(store, _finding(0), _finding(0, source="plc-2"), _finding(1, source="plc-2"))
    assert [i["source_id"] for i in store.list_incidents()] == ["plc-1", "plc-2"]
    assert len(store.list_incidents("plc-2")) == 1
    assert len(_pending(store)) == 2


def test_feed_events_stay_out_of_incidents_and_reach_every_exporter(backend):
    from protego_cps.detection.feed import FeedWatch

    store = backend.store
    watch = FeedWatch(180)
    watch.update(["sensor"], pd.Timestamp(T0))
    events = watch.update([], pd.Timestamp(T0 + timedelta(minutes=5)))
    events += watch.update(["sensor"], pd.Timestamp(T0 + timedelta(minutes=9)))
    for event in events:
        event.update(revision=1, alert_revision=1, detected_at=event["window_end"])
    outcomes = _store(store, _finding(4), *events)
    # The anomaly opens an incident; the feed events, in the same windows, do not join it.
    assert [o.incident for o in outcomes] == ["opened", None, None]
    assert all(o.finding.get("incident_id") is None for o in outcomes[1:])
    assert len(store.list_incidents()) == 1
    # An exporter of high findings only still gets the low recovery after its loss.
    kinds = [f.get("kind") for f in store.pending_alerts("kafka", ["high"])]
    assert kinds == ["feed_lost", "feed_restored"]
    assert [f.get("kind") for f in store.pending_alerts("kafka", ALL)][0] is None


def test_a_source_flood_stays_out_of_incidents_and_is_revised_in_place(backend):
    from protego_cps.detection.new_sources import NewSourceGate, merge_flood

    store = backend.store
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", pd.Series(["a", "b", "c"]), pd.Timestamp(T0))
    (flood,) = gate.events()
    flood.update(revision=1, alert_revision=1, detected_at=flood["window_end"], incident_id=None)
    outcomes = _store(store, _finding(0), flood)
    assert [o.incident for o in outcomes] == ["opened", None]
    assert outcomes[1].status == "new" and outcomes[1].alerted
    assert len(store.list_incidents()) == 1
    pending = store.pending_alerts("kafka", ["high"])
    assert [f.get("kind") for f in pending] == ["source_flood"]
    store.mark_alert_delivered("kafka", flood["finding_id"], 1)

    def merge(stored, new):
        return merge_flood(stored, new, "2026-01-01T13:00:00")

    gate.admit("network", pd.Series(["d", "e"]), pd.Timestamp(T0 + timedelta(seconds=20)))
    (later,) = gate.events()
    later.update(revision=1, alert_revision=1, detected_at=later["window_end"], incident_id=None)
    for expected in ("revised", "unchanged"):
        [outcome] = store.save_cycle(
            [{"layer": ",".join(later["layers"]), "details": dict(later)}],
            CHECKPOINT,
            merge=merge,
            incident_gap_seconds=WINDOW,
        )
        assert outcome.status == expected and not outcome.alerted
    [stored] = store.recent_findings(10, kind="source_flood")
    assert stored["revision"] == 2 and stored["alert_revision"] == 1
    assert stored["layers"] == ["sensor", "network"] and stored["flood"]["records"] == 4
    assert stored["incident_id"] is None and len(store.list_incidents()) == 1
    # The counts changed; the alert was sent once.
    assert store.pending_alerts("kafka", ALL)[0].get("kind") is None
    assert len(store.pending_alerts("kafka", ALL)) == 1


def test_without_incidents_every_finding_alerts(backend):
    store = backend.store
    outcomes = _store(store, _finding(0), _finding(1), gap=None)
    assert all(o.alerted and o.incident is None for o in outcomes)
    assert all("incident_id" not in o.finding for o in outcomes)
    assert _pending(store) == [("12:00", 1, None), ("12:01", 1, None)]
    assert store.list_incidents() == []
    # Findings stored without an incident keep alerting per finding afterwards.
    [revised] = _store(store, _finding(1, ("network",)))
    assert revised.alerted and "incident_id" not in revised.finding


def test_turning_incidents_off_keeps_unalerted_findings_unalerted(backend):
    store = backend.store
    _store(store, _finding(0), _finding(1))
    # A revision that does not escalate, once grouping is off.
    [outcome] = _store(store, _finding(1, p=0.001), gap=None)
    assert outcome.status == "revised" and not outcome.alerted
    assert outcome.finding["alert_revision"] is None
    assert _pending(store) == [("12:00", 1, "opened")]


def test_retention_removes_incidents_with_their_findings(backend):
    store = backend.store
    _store(store, _finding(0), _finding(1))
    assert store.delete_before(datetime(2000, 1, 1)) == 0
    assert len(store.list_incidents()) == 1
    store.delete_before(datetime.now() + timedelta(days=1))
    assert store.list_incidents() == []


def test_alerts_carry_the_incident(backend):
    store = backend.store
    _store(store, _finding(0, ("sensor", "network")), _finding(1, ("sensor", "network")))
    sent = []

    class Producer:
        async def start(self):
            pass

        async def stop(self):
            pass

        async def send_and_wait(self, topic, value, key=None, headers=None):
            sent.append(value)

    publisher = AlertPublisher("cps_alerts", "medium", producer_factory=Producer)
    assert asyncio.run(publisher.deliver(store)) == 1
    [alert] = sent
    assert alert["alert_reason"] == "opened"
    assert alert["incident_id"] == store.list_incidents()[0]["incident_id"]
    assert asyncio.run(publisher.deliver(store)) == 0


# The grouping rule


def test_incident_ids_are_derived_from_the_opening_finding():
    assert incidents.incident_id("a") == incidents.incident_id("a")
    assert incidents.incident_id("a") != incidents.incident_id("b")
    assert len(incidents.incident_id("a")) == 64


def test_offline_grouping_matches_storage(storage):
    """Evaluation episodes and stored incidents follow the same rule."""
    rng = np.random.default_rng(3)
    findings = [
        _finding(int(minute), source=f"plc-{int(source)}")
        for minute, source in zip(
            rng.choice(240, size=80, replace=False), rng.integers(1, 4, size=80), strict=True
        )
    ]
    findings.sort(key=lambda f: f["window_start"])
    _store(storage, *[dict(f) for f in findings])
    stored = sorted(
        (i["source_id"], pd.Timestamp(i["first_window_start"]), pd.Timestamp(i["last_window_end"]))
        for i in storage.list_incidents()
    )
    assert sorted(episodes(findings, WINDOW)) == stored
    assert sum(i["findings"] for i in storage.list_incidents()) == 80
    # Out of order, offline grouping still sorts by window first.
    assert sorted(episodes(findings[::-1], WINDOW)) == stored


def test_offline_grouping_tolerates_findings_without_ids_or_sources():
    result = incidents.group(
        [{"window_start": "2026-01-01T00:00:00", "window_end": "2026-01-01T00:01:00"}], 60
    )
    assert result[0]["source_id"] == DEFAULT_SOURCE_ID and result[0]["severity"] == "low"


# The detection service

DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
CORRELATION = {"window_seconds": WINDOW, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture(scope="module")
def trained_dir(tmp_path_factory):
    directory = tmp_path_factory.mktemp("models")
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = T0 - timedelta(hours=1)
        train_layer(
            layer, records, DETECTION, model_path=model_path(str(directory), layer), signer=SIGNER
        )
    return directory


def _attack(store, minute):
    rng = np.random.default_rng(minute)
    for layer in LAYERS:
        record = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
        record["timestamp"] = T0 + timedelta(minutes=minute, seconds=5)
        store.insert_records(layer, [record])


def _service(store, directory, clock, **options):
    return DetectionService(store, str(directory), TRUSTED, CORRELATION, clock=clock, **options)


def test_service_alerts_once_per_incident_across_a_restart(backend, trained_dir):
    storage = backend.store
    for minute in (10, 11, 12):
        _attack(storage, minute)
    clock = Clock(T0 + timedelta(minutes=20))
    stored = _service(storage, trained_dir, clock).run_until_caught_up()
    assert [f["window_start"][11:16] for f in stored] == ["12:10", "12:11", "12:12"]
    assert _pending(storage) == [("12:10", 1, "opened")]
    assert metrics.INCIDENTS.value(event="opened") == 1
    assert metrics.INCIDENTS.value(event="joined") == 2
    # The attack continues across a restart: still one incident, one alert.
    storage = backend.reopen()
    restarted = _service(storage, trained_dir, clock)
    _attack(storage, 14)
    clock.now = T0 + timedelta(minutes=30)
    assert len(restarted.run_until_caught_up()) == 1
    assert _pending(storage) == [("12:10", 1, "opened")]
    assert _spans(storage) == [("12:10", "12:15", 4, "high")]
    # A later attack is a new incident.
    _attack(storage, 40)
    clock.now = T0 + timedelta(minutes=50)
    restarted.run_until_caught_up()
    assert _pending(storage)[-1] == ("12:40", 1, "opened")


def test_service_can_alert_on_every_finding(storage, trained_dir):
    for minute in (10, 11):
        _attack(storage, minute)
    clock = Clock(T0 + timedelta(minutes=20))
    _service(storage, trained_dir, clock, incident_gap_windows=None).run_until_caught_up()
    assert _pending(storage) == [("12:10", 1, None), ("12:11", 1, None)]
