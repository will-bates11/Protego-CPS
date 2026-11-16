"""The loss of a whole layer's feed, and its recovery (#98)."""

import json
from datetime import timedelta
from pathlib import Path

import jsonschema
import pandas as pd
import pytest
from signing_helpers import TRUSTED
from stix2validator import ValidationOptions, validate_string
from test_service import CORRELATION, T0, Clock, seed_and_train

from protego_cps import metrics, synthetic
from protego_cps.detection.alerts import ALERT_SCHEMA, alert_key, build_alert, should_alert
from protego_cps.detection.feed import FEED_LOST, FEED_RESTORED, FeedWatch
from protego_cps.detection.service import DetectionService
from protego_cps.detection.stix_export import (
    FEED_EXTENSION_DEFINITION,
    FEED_EXTENSION_ID,
    bundle,
    instance_identity,
)
from protego_cps.detection.syslog_export import cef
from protego_cps.findings import FEED_KINDS
from protego_cps.layers import LAYERS
from protego_cps.status_server import ServiceStatus
from protego_cps.storage.mock_database import MockStorage

FEED_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "docs/stix/feed-extension-v1.json").read_text()
)
NOW = pd.Timestamp("2026-01-01T14:00:00")
THREE_WINDOWS = 180


def at(seconds):
    return NOW + pd.Timedelta(seconds=seconds)


# The watch


def test_a_layer_is_lost_after_the_threshold_without_records():
    watch = FeedWatch(THREE_WINDOWS)
    assert watch.update(LAYERS, at(0)) == []
    # Records keep coming in two layers; none in the third.
    assert watch.update(["sensor", "network"], at(170)) == []
    lost = watch.update(["sensor", "network"], at(180))
    assert [(e["kind"], e["layers"]) for e in lost] == [(FEED_LOST, ["application"])]
    event = lost[0]
    assert event["severity"] == "high" and event["source_id"] is None
    assert (event["window_start"], event["window_end"]) == (at(0).isoformat(), at(180).isoformat())
    assert event["feed_id"] == event["finding_id"] and event["alert_reason"] == FEED_LOST
    assert watch.lost_layers() == ["application"]


def test_a_loss_is_reported_once_and_its_recovery_once():
    watch = FeedWatch(THREE_WINDOWS)
    watch.update(["sensor"], at(0))
    (lost,) = watch.update([], at(200))
    assert watch.update([], at(400)) == [] and watch.update([], at(10_000)) == []
    (restored,) = watch.update(["sensor"], at(10_030))
    assert restored["kind"] == FEED_RESTORED and restored["severity"] == "low"
    assert restored["feed_id"] == lost["finding_id"] != restored["finding_id"]
    assert restored["window_start"] == lost["window_start"]
    assert restored["window_end"] == at(10_030).isoformat()
    assert restored["lost_detected_at"] == at(200).isoformat()
    assert watch.update(["sensor"], at(10_060)) == [] and watch.lost_layers() == []
    # A later loss is a new event with its own id.
    (again,) = watch.update([], at(10_300))
    assert again["finding_id"] not in (lost["finding_id"], restored["finding_id"])


def test_a_layer_that_never_had_records_is_never_reported():
    watch = FeedWatch(THREE_WINDOWS)
    for t in range(0, 100_000, 600):
        assert watch.update([], at(t)) == []
    watch.update(["network"], at(100_000))
    lost = watch.update([], at(100_180))
    assert [e["layers"] for e in lost] == [["network"]]


def test_the_state_survives_a_restart():
    watch = FeedWatch(THREE_WINDOWS)
    watch.update(LAYERS, at(0))
    (lost,) = watch.update(["sensor", "network"], at(200))
    restored_watch = FeedWatch(THREE_WINDOWS)
    assert restored_watch.restore(json.loads(json.dumps(watch.state())))
    # The ongoing loss is not reported again; its recovery refers to it.
    assert restored_watch.update(["sensor", "network"], at(400)) == []
    (restored,) = restored_watch.update(LAYERS, at(500))
    assert restored["feed_id"] == lost["finding_id"]


@pytest.mark.parametrize(
    "state",
    [None, [], {"version": 2, "last": {}, "lost": {}}, {"version": 1}, {"version": 1, "last": 3}],
)
def test_a_malformed_state_is_ignored(state):
    watch = FeedWatch(THREE_WINDOWS)
    watch.update(["sensor"], at(0))
    assert not watch.restore(state)
    assert watch.update([], at(200))  # the earlier state is kept


# The detection service


def insert(storage, layer, rows=5, start=T0):
    records = synthetic.normal_records(layer, rows, __import__("numpy").random.default_rng(1))
    for i, record in enumerate(records):
        record["timestamp"] = start + timedelta(seconds=i)
    storage.insert_records(layer, records)


def make_service(storage, model_dir, clock, windows=3):
    return DetectionService(
        storage, str(model_dir), TRUSTED, CORRELATION, clock=clock, feed_loss_windows=windows
    )


def feed_events(storage):
    return [
        a["anomaly_details"]
        for a in storage.anomalies
        if a["anomaly_details"].get("kind") in FEED_KINDS
    ]


@pytest.fixture
def trained(storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    # Records after the training ones: the service follows what arrives after training.
    for layer in LAYERS:
        insert(storage, layer, start=T0 + timedelta(minutes=30))
    return tmp_path


def test_the_service_reports_a_lost_feed_and_its_recovery(storage, trained):
    clock = Clock(T0 + timedelta(hours=2))
    service = make_service(storage, trained, clock)
    assert service.run_cycle()[0] == []  # sees the stored records
    clock.now += timedelta(seconds=179)
    assert service.run_cycle()[0] == []
    clock.now += timedelta(seconds=1)
    reported, _ = service.run_cycle()
    assert sorted(e["layers"][0] for e in reported) == sorted(LAYERS)
    assert {e["kind"] for e in reported} == {FEED_LOST}
    assert all(metrics.FEED_LOST.value(layer=layer) == 1 for layer in LAYERS)
    assert metrics.FEED_LOSSES.value(layer="sensor") == 1
    # Stored once, outside incidents, and due for every exporter, a high minimum included.
    stored = feed_events(storage)
    assert len(stored) == 3 and all(e["incident_id"] is None for e in stored)
    assert storage.list_incidents() == []
    assert len(storage.pending_alerts("syslog", ["high"])) == 3
    clock.now += timedelta(hours=1)
    assert service.run_cycle()[0] == []
    insert(storage, "sensor", start=T0 + timedelta(hours=3))
    reported, _ = service.run_cycle()
    feed = [e for e in reported if e.get("kind") in FEED_KINDS]
    assert [(e["kind"], e["layers"]) for e in feed] == [(FEED_RESTORED, ["sensor"])]
    assert metrics.FEED_LOST.value(layer="sensor") == 0
    assert metrics.FEED_LOST.value(layer="network") == 1
    # The recovery is low, yet delivered to an exporter that only takes high findings.
    pending = storage.pending_alerts("syslog", ["high"])
    assert [p["kind"] for p in pending].count(FEED_RESTORED) == 1


def test_a_restart_during_a_loss_neither_forgets_nor_repeats_it(storage, trained):
    clock = Clock(T0 + timedelta(hours=2))
    service = make_service(storage, trained, clock)
    service.run_cycle()
    clock.now += timedelta(seconds=200)
    assert len(service.run_cycle()[0]) == 3
    restarted = make_service(storage, trained, clock)
    clock.now += timedelta(seconds=600)
    assert restarted.run_cycle()[0] == []
    insert(storage, "network", start=T0 + timedelta(hours=3))
    reported, _ = restarted.run_cycle()
    feed = [e for e in reported if e.get("kind") in FEED_KINDS]
    assert [(e["kind"], e["layers"]) for e in feed] == [(FEED_RESTORED, ["network"])]
    assert len(feed_events(storage)) == 4


def test_a_loss_that_began_while_the_service_was_down_is_found(storage, trained):
    clock = Clock(T0 + timedelta(hours=2))
    make_service(storage, trained, clock).run_cycle()
    clock.now += timedelta(hours=5)
    reported, _ = make_service(storage, trained, clock).run_cycle()
    assert len(reported) == 3
    assert reported[0]["window_start"] == (T0 + timedelta(hours=2)).isoformat()


def test_a_fresh_install_reports_nothing(storage, trained):
    # The models exist, but this store has never had a record.
    empty = MockStorage()
    clock = Clock(T0 + timedelta(hours=2))
    service = make_service(empty, trained, clock)
    for _ in range(5):
        clock.now += timedelta(hours=1)
        assert service.run_cycle()[0] == []
    assert empty.anomalies == type(empty.anomalies)(maxlen=empty.anomalies.maxlen)


def test_feed_loss_windows_zero_turns_it_off(storage, trained):
    clock = Clock(T0 + timedelta(hours=2))
    service = make_service(storage, trained, clock, windows=0)
    service.run_cycle()
    clock.now += timedelta(days=1)
    assert service.run_cycle()[0] == [] and feed_events(storage) == []


# Alerts and exporters


def lost_event(**extra):
    watch = FeedWatch(THREE_WINDOWS)
    watch.update(["sensor"], at(0))
    (event,) = watch.update([], at(200))
    event.update(detected_at=at(200).isoformat(), revision=1, incident_id=None, **extra)
    return event


def restored_event():
    watch = FeedWatch(THREE_WINDOWS)
    watch.update(["sensor"], at(0))
    watch.update([], at(200))
    (event,) = watch.update(["sensor"], at(500))
    event.update(detected_at=at(500).isoformat(), revision=1, incident_id=None)
    return event


def test_alerts_carry_the_kind_and_feed_id():
    alert = build_alert(lost_event())
    assert alert["schema"] == ALERT_SCHEMA and alert["kind"] == FEED_LOST
    assert alert["feed_id"] == alert["finding_id"] and alert["source_id"] is None
    assert alert_key(alert) == "feed:sensor"
    # Anomalies, including those stored before kinds existed, are "anomaly".
    old = build_alert({"source_id": "plc-1", "severity": "high", "finding_id": "f"})
    assert old["kind"] == "anomaly" and old["feed_id"] is None and alert_key(old) == "plc-1"
    assert should_alert(restored_event(), "high")


def test_cef_names_feed_events():
    lost = cef(lost_event(), "protego-cps")
    assert lost.startswith("CEF:0|Protego|Protego CPS|")
    assert "|protego-cps:feed_lost|CPS data feed lost (sensor)|9|" in lost
    assert " cat=feed " in lost and " cs6=feed_lost " in lost
    restored = cef(restored_event(), "protego-cps")
    assert "|protego-cps:feed_restored|CPS data feed restored (sensor)|3|" in restored
    assert "records arrive again" in restored


def validate(content):
    options = ValidationOptions(version="2.1", strict=True, disabled="103")
    result = validate_string(json.dumps(content), options)
    assert result.is_valid, [str(e) for e in result.errors]
    assert not result.warnings, [str(w) for w in result.warnings]


def test_a_lost_feed_is_a_stix_incident_versioned_when_restored():
    identity = instance_identity("Protego CPS on test")
    first = bundle([lost_event()], identity)
    validate(first)
    assert first["objects"][1] == FEED_EXTENSION_DEFINITION
    incident = first["objects"][-1]
    extension = incident["extensions"][FEED_EXTENSION_ID]
    jsonschema.validate(extension, FEED_SCHEMA)
    assert extension["state"] == "lost" and "restored_at" not in extension
    assert incident["name"] == "CPS data feed lost (sensor)"
    # The recovery alone, or with the loss in the same batch, gives the later version.
    for events in ([restored_event()], [lost_event(), restored_event()]):
        later = bundle(events, identity)
        validate(later)
        version = later["objects"][-1]
        assert version["id"] == incident["id"] and version["created"] == incident["created"]
        assert version["modified"] > incident["modified"]
        extension = version["extensions"][FEED_EXTENSION_ID]
        jsonschema.validate(extension, FEED_SCHEMA)
        assert extension["state"] == "restored" and extension["restored_at"]
    assert FEED_EXTENSION_ID in FEED_SCHEMA["description"]
    assert FEED_EXTENSION_DEFINITION["schema"] == FEED_SCHEMA["$id"]


def test_the_outbox_filter_names_every_feed_kind():
    # The PostgreSQL query lists the kinds literally; keep them in step.
    source = (Path(__file__).parents[1] / "src/protego_cps/storage/postgres.py").read_text()
    assert all(f"'{kind}'" in source for kind in FEED_KINDS)


# Readiness


def test_readiness_is_degraded_while_a_feed_is_lost():
    status = ServiceStatus(10, ingest=False, clock=lambda: 1000.0)
    metrics.LAST_CYCLE.set(1000.0)
    for layer in LAYERS:
        metrics.MODEL_LOADED.set(1, layer=layer, key_id="k1")
    assert status.ready() and status.feed_lost() == []
    metrics.FEED_LOST.set(1, layer="network")
    assert status.ready() and status.feed_lost() == ["network"]
