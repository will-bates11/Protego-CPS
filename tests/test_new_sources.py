"""A limit on source ids never seen before, and the flood finding beyond it (#127)."""

import json
from datetime import timedelta
from pathlib import Path

import jsonschema
import numpy as np
import pandas as pd
import pytest
from signing_helpers import TRUSTED
from stix2validator import ValidationOptions, validate_string
from test_service import CORRELATION, T0, Clock, seed_and_train

from protego_cps import metrics, synthetic
from protego_cps.detection.alerts import alert_key, build_alert, should_alert
from protego_cps.detection.correlation import hop_seconds
from protego_cps.detection.leases import ShardedDetection
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.new_sources import (
    MAX_COUNTED_SOURCES,
    SAMPLE_SOURCES,
    NewSourceGate,
    merge_flood,
)
from protego_cps.detection.service import DetectionService
from protego_cps.detection.shards import SHARDS, shard_of, split_checkpoint
from protego_cps.detection.stix_export import (
    FLOOD_EXTENSION_DEFINITION,
    FLOOD_EXTENSION_ID,
    bundle,
    instance_identity,
)
from protego_cps.detection.syslog_export import cef
from protego_cps.findings import SOURCE_FLOOD, is_service_event
from protego_cps.layers import LAYERS

FLOOD_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "docs/stix/source-flood-extension-v1.json").read_text()
)
NOW = pd.Timestamp("2026-01-01T14:00:00")


def at(seconds):
    return NOW + pd.Timedelta(seconds=seconds)


def ids(prefix, count):
    return pd.Series([f"{prefix}-{i}" for i in range(count)])


# The gate


def test_new_sources_beyond_the_limit_are_refused_and_reported_once():
    gate = NewSourceGate(3, 60)
    sources = pd.Series(["a", "b", "a", "c", "d", "e", "d", "a"])
    keep = gate.admit("sensor", sources, at(0))
    assert keep.tolist() == [True, True, True, True, False, False, False, True]
    assert gate.flooded and gate.started == 1
    (event,) = gate.events()
    assert event["kind"] == SOURCE_FLOOD and event["severity"] == "high"
    assert event["source_id"] is None and event["layers"] == ["sensor"]
    assert event["alert_reason"] == SOURCE_FLOOD and is_service_event(event)
    assert event["flood"] == {
        "records": 3,
        "records_by_layer": {"sensor": 3},
        "sources": 2,
        "sources_exact": True,
        "sample_sources": ["d", "e"],
        "max_new_sources": 3,
    }
    # Nothing new to store until more is refused.
    assert gate.events() == []
    gate.admit("network", pd.Series(["a", "d", "f"]), at(10))
    (later,) = gate.events()
    assert later["finding_id"] == event["finding_id"]
    assert later["window_start"] == at(0).isoformat()
    assert later["window_end"] == at(10).isoformat()
    assert later["layers"] == ["sensor", "network"]
    assert later["flood"]["records"] == 5 and later["flood"]["sources"] == 3
    assert later["flood"]["records_by_layer"] == {"sensor": 3, "network": 2}
    assert gate.started == 1


def test_a_source_is_judged_in_every_layer_or_in_none():
    gate = NewSourceGate(2, 60)
    assert gate.admit("sensor", ids("s", 3), at(0)).tolist() == [True, True, False]
    # The admitted ones are known in the other layers; the allowance is one for all.
    assert gate.admit("network", ids("s", 3), at(1)).tolist() == [True, True, False]
    assert not gate.admit("application", ids("x", 1), at(2)).any()
    # The next window has its own allowance, and known sources never use it.
    assert gate.admit("sensor", ids("s", 3), at(60)).all()
    assert gate.admit("network", ids("x", 2), at(61)).tolist() == [True, False]


def test_a_growing_fleet_is_admitted_over_the_following_windows():
    gate = NewSourceGate(100, 60)
    fleet = ids("plc", 350)
    judged = [int(gate.admit("sensor", fleet, at(60 * w)).sum()) for w in range(4)]
    assert judged == [100, 200, 300, 350]
    # Over once a whole window has passed without a refusal.
    assert gate.flooded
    assert gate.admit("sensor", fleet, at(240)).all()
    assert not gate.flooded


def test_a_flood_ends_after_a_window_without_refusals_and_a_later_one_is_new():
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 3), at(5))
    (first,) = gate.events()
    # The next window has no refusal; the flood ends when the one after begins.
    gate.admit("sensor", pd.Series(["a-0"]), at(70))
    assert gate.flooded and gate.events() == []
    gate.admit("sensor", pd.Series(["a-0"]), at(125))
    assert not gate.flooded
    gate.admit("sensor", ids("b", 3), at(130))
    (second,) = gate.events()
    assert second["finding_id"] != first["finding_id"]
    assert second["flood"]["records"] == 2
    assert gate.started == 2


def test_a_flood_ends_when_whole_windows_were_skipped():
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 3), at(5))
    gate.admit("sensor", pd.Series(["a-0"]), at(1000))
    assert not gate.flooded


def test_a_flood_ends_by_the_clock_when_nothing_arrives():
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 3), at(5))
    gate.tick(at(59))
    gate.tick(at(65))
    assert gate.flooded
    gate.tick(at(120))
    assert not gate.flooded
    # An idle gate's state stays as it is, whatever the time.
    state = gate.state()
    gate.tick(at(100_000))
    assert gate.state() == state


def test_the_least_recently_seen_known_source_is_dropped_and_returns_as_new():
    gate = NewSourceGate(10, 60, max_known=3)
    gate.admit("sensor", pd.Series(["a", "b", "c"]), at(0))
    gate.admit("sensor", pd.Series(["a"]), at(1))
    gate.admit("sensor", pd.Series(["d"]), at(2))
    assert len(gate) == 3
    assert gate.knows(["a", "b", "c", "d"]).tolist() == [True, False, True, True]
    # A dropped source counts against the allowance again.
    exhausted = NewSourceGate(1, 60, max_known=1)
    exhausted.admit("sensor", pd.Series(["a"]), at(0))
    assert not exhausted.admit("sensor", pd.Series(["b"]), at(1)).any()
    assert exhausted.admit("sensor", pd.Series(["b"]), at(60)).all()
    assert not exhausted.admit("sensor", pd.Series(["a"]), at(61)).any()


def test_a_flood_keeps_bounded_state():
    gate = NewSourceGate(5, 60, max_known=50)
    for cycle in range(30):
        gate.admit("sensor", ids(f"flood-{cycle}", 2000), at(cycle))
    assert len(gate) <= 50
    (event,) = gate.events()
    assert event["flood"]["records"] == 30 * 2000 - 5
    assert len(event["flood"]["sample_sources"]) == SAMPLE_SOURCES
    assert len(json.dumps(gate.state())) < 5000


def test_long_source_ids_cost_no_more_to_remember():
    gate = NewSourceGate(100, 60)
    gate.admit("sensor", pd.Series(["x" * 128 + str(i) for i in range(100)]), at(0))
    assert len(gate) == 100 and len(json.dumps(gate.state())) < 100 * 24
    assert gate.knows(["x" * 128 + "7", "x" * 128]).tolist() == [True, False]
    # Ids that are not valid text are remembered too.
    assert gate.admit("sensor", pd.Series(["\ud800"]), at(60)).all()
    assert gate.knows(["\ud800"]).all()


def test_distinct_sources_are_a_lower_bound_beyond_what_is_remembered(monkeypatch):
    monkeypatch.setattr("protego_cps.detection.new_sources.MAX_COUNTED_SOURCES", 4)
    assert MAX_COUNTED_SOURCES > 4
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 4), at(0))
    assert gate.events()[0]["flood"]["sources_exact"]
    gate.admit("sensor", ids("b", 4), at(1))
    flood = gate.events()[0]["flood"]
    assert flood["sources"] == 7 and not flood["sources_exact"]


def test_seeded_sources_are_known_without_using_the_allowance():
    gate = NewSourceGate(1, 60)
    gate.seed(["a", "b", "c"])
    assert gate.admit("sensor", pd.Series(["a", "b", "c", "d"]), at(0)).all()
    assert not gate.flooded


def test_the_state_survives_a_restart():
    gate = NewSourceGate(2, 60)
    gate.admit("sensor", ids("a", 5), at(0))
    (event,) = gate.events()
    restored = NewSourceGate(2, 60)
    assert restored.restore(json.loads(json.dumps(gate.state())))
    assert restored.knows(["a-0", "a-1", "a-2"]).tolist() == [True, True, False]
    # The flood is neither forgotten nor stored again; the allowance stays used.
    assert restored.flooded and restored.events() == []
    assert not restored.admit("network", pd.Series(["z"]), at(30)).any()
    (later,) = restored.events()
    assert later["finding_id"] == event["finding_id"]
    assert later["flood"]["records"] == 4 and not later["flood"]["sources_exact"]
    assert later["layers"] == ["sensor", "network"]
    # A state without a flood restores too.
    quiet = NewSourceGate(2, 60)
    quiet.admit("sensor", ids("q", 1), at(0))
    assert NewSourceGate(2, 60).restore(json.loads(json.dumps(quiet.state())))


@pytest.mark.parametrize(
    "state",
    [
        None,
        [],
        {"version": 2, "known": [], "admitted": 0, "flood": None},
        {"version": 1},
        {"version": 1, "known": 3, "admitted": 0, "flood": None},
        {"version": 1, "known": [], "admitted": "x", "flood": None},
        {"version": 1, "known": [], "admitted": 0, "flood": {"since": "x"}},
        {"version": 1, "known": [], "admitted": 0, "flood": []},
    ],
)
def test_a_malformed_state_is_ignored(state):
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", pd.Series(["a"]), at(0))
    assert not gate.restore(state)
    assert gate.knows(["a"]).all()


@pytest.mark.parametrize("value", ["NaT", None])
@pytest.mark.parametrize("key", ["since", "last"])
def test_a_flood_without_a_time_is_ignored(key, value):
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 2), at(0))
    state = json.loads(json.dumps(gate.state()))
    state["flood"][key] = value
    assert not NewSourceGate(1, 60).restore(state)


def test_a_window_that_is_not_a_time_is_ignored():
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 1), at(0))
    state = json.loads(json.dumps(gate.state()))
    state["window"] = "NaT"
    assert not NewSourceGate(1, 60).restore(state)


def test_the_limit_must_be_positive():
    with pytest.raises(ValueError):
        NewSourceGate(0, 60)


def test_merging_revises_the_counts_without_alerting_again():
    gate = NewSourceGate(1, 60)
    gate.admit("sensor", ids("a", 3), at(0))
    stored = {**gate.events()[0], "revision": 1, "alert_revision": 1, "detected_at": "t0"}
    assert merge_flood(stored, dict(stored), "t1") is None
    gate.admit("network", ids("b", 3), at(5))
    merged = merge_flood(stored, gate.events()[0], "t1")
    assert merged["revision"] == 2 and merged["alert_revision"] == 1
    assert merged["revised_at"] == "t1" and merged["detected_at"] == "t0"
    assert merged["flood"]["records"] == 5 and merged["window_end"] == at(5).isoformat()
    assert merged["layers"] == ["sensor", "network"]


# The detection service


def insert(storage, layer, sources, when, anomalous=False):
    rng = np.random.default_rng(1)
    records = []
    for source in sources:
        if anomalous:
            record = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
        else:
            record = synthetic.normal_record(layer, rng)
        record.update(timestamp=when, source_id=source)
        records.append(record)
    storage.insert_records(layer, records)


def make_service(storage, model_dir, clock, limit=5, **options):
    return DetectionService(
        storage,
        str(model_dir),
        TRUSTED,
        CORRELATION,
        clock=clock,
        max_new_sources=limit,
        **options,
    )


def floods(storage):
    return [
        a["anomaly_details"]
        for a in storage.anomalies
        if a["anomaly_details"].get("kind") == SOURCE_FLOOD
    ]


@pytest.fixture
def trained(storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    return tmp_path


def test_the_service_judges_the_admitted_sources_and_reports_the_flood(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    when = T0 + timedelta(minutes=10, seconds=5)
    service = make_service(storage, trained, clock)
    names = [f"new-{i:03d}" for i in range(40)]
    for layer in LAYERS:
        insert(storage, layer, names, when, anomalous=True)
    (reported,), _ = service.run_cycle()
    assert reported["kind"] == SOURCE_FLOOD and reported["layers"] == list(LAYERS)
    flood = reported["flood"]
    assert flood["records"] == 105 and flood["sources"] == 35 and flood["max_new_sources"] == 5
    assert flood["records_by_layer"] == {layer: 35 for layer in LAYERS}
    assert flood["sample_sources"] == names[5:15]
    assert metrics.SOURCE_FLOOD.value() == 1 and metrics.SOURCE_FLOODS.value() == 1
    assert all(metrics.SOURCE_FLOOD_RECORDS.value(layer=layer) == 35 for layer in LAYERS)
    assert all(metrics.RECORDS_SCORED.value(layer=layer) == 5 for layer in LAYERS)
    # Stored outside incidents, and due for an exporter that only takes high findings.
    (stored,) = floods(storage)
    assert stored["incident_id"] is None and stored["device_class"] is None
    assert stored["revision"] == 1 and stored["alert_revision"] == 1
    assert [a["finding_id"] for a in storage.pending_alerts("syslog", ["high"])] == [
        stored["finding_id"]
    ]
    # Only the admitted sources have findings once the window closes, in every layer.
    clock.now = T0 + timedelta(minutes=13)
    reported, _ = service.run_cycle()
    assert sorted(f["source_id"] for f in reported) == names[:5]
    assert all(f["layers"] == list(LAYERS) for f in reported)
    assert storage.list_incidents() and len(floods(storage)) == 1
    assert metrics.SOURCE_FLOOD.value() == 0


def test_a_continuing_flood_revises_its_finding_and_alerts_once(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    service = make_service(storage, trained, clock)
    insert(storage, "sensor", [f"a-{i}" for i in range(20)], clock.now)
    (first,) = service.run_cycle()[0]
    for exporter in ("kafka", "syslog"):
        storage.mark_alert_delivered(exporter, first["finding_id"], 1)
    clock.now += timedelta(seconds=10)
    insert(storage, "sensor", [f"b-{i}" for i in range(20)], clock.now)
    assert service.run_cycle()[0] == []
    (stored,) = floods(storage)
    assert stored["finding_id"] == first["finding_id"] and stored["revision"] == 2
    assert stored["flood"]["records"] == 35 and stored["flood"]["sources"] == 35
    assert stored["window_end"] == clock.now.isoformat()
    assert stored["alert_revision"] == 1
    assert storage.pending_alerts("syslog", ["low", "medium", "high"]) == []
    assert metrics.FINDING_REVISIONS.value(escalated="false") == 0
    assert metrics.SOURCE_FLOODS.value() == 1


def test_sources_of_stored_records_are_known_on_a_first_start(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    # Trained on one source; a fleet of others was scored by a service without the limit.
    fleet = [f"plc-{i}" for i in range(30)]
    insert(storage, "sensor", fleet, T0 + timedelta(minutes=5))
    make_service(storage, trained, clock, limit=0).run_cycle()
    assert "new_sources" not in storage.load_checkpoint("default")["state"]
    insert(storage, "sensor", fleet, T0 + timedelta(minutes=10))
    service = make_service(storage, trained, clock)
    assert service.run_cycle()[0] == [] and floods(storage) == []
    assert metrics.SOURCE_FLOOD_RECORDS.value(layer="sensor") == 0
    assert len(storage.load_checkpoint("default")["state"]["new_sources"]["known"]) == 31


def test_a_restart_during_a_flood_neither_forgets_nor_repeats_it(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    when = T0 + timedelta(minutes=10, seconds=5)
    names = [f"new-{i:03d}" for i in range(12)]
    for layer in LAYERS:
        insert(storage, layer, names, when, anomalous=True)
    assert len(make_service(storage, trained, clock).run_cycle()[0]) == 1
    restarted = make_service(storage, trained, clock)
    clock.now += timedelta(seconds=5)
    assert restarted.run_cycle()[0] == []
    assert len(floods(storage)) == 1 and metrics.SOURCE_FLOOD.value() == 1
    # Records refused before the restart are not judged after it either.
    clock.now = T0 + timedelta(minutes=13)
    reported, _ = restarted.run_cycle()
    assert sorted(f["source_id"] for f in reported) == names[:5]


def test_refused_records_do_not_hold_the_watermark_or_the_backlog(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    service = make_service(storage, trained, clock, limit=1, max_records=50)
    insert(storage, "sensor", [f"x-{i}" for i in range(120)], clock.now)
    service.run_until_caught_up()
    assert service.watermarks["sensor"] == 300 + 120
    assert metrics.SOURCE_FLOOD_RECORDS.value(layer="sensor") == 119
    assert len(floods(storage)) == 1


def test_zero_turns_the_limit_off(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    service = make_service(storage, trained, clock, limit=0)
    insert(storage, "sensor", [f"x-{i}" for i in range(50)], clock.now)
    assert service.run_cycle()[0] == [] and floods(storage) == []
    assert metrics.RECORDS_SCORED.value(layer="sensor") == 50


def test_each_shard_has_its_own_allowance_and_flood(storage, trained):
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))

    def make(models, shard, fencing, activity):
        return make_service(
            storage, trained, clock, models=models, shard=shard, fencing=fencing, activity=activity
        )

    detection = ShardedDetection(
        storage, make, ModelSet(str(trained), TRUSTED), hop_seconds=hop_seconds(CORRELATION)
    )
    detection.renew()
    detection.run_cycle()
    names = [f"new-{i:04d}" for i in range(400)]
    insert(storage, "sensor", names, clock.now)
    detection.run_cycle()
    stored = floods(storage)
    by_shard = {shard: sum(shard_of(n) == shard for n in names) for shard in range(SHARDS)}
    flooded = [shard for shard, count in by_shard.items() if count > 5]
    assert len(stored) == len(flooded) > 1
    assert len({f["finding_id"] for f in stored}) == len(stored)
    assert sum(f["flood"]["records"] for f in stored) == sum(by_shard[s] - 5 for s in flooded)
    # The instance reports one gauge over its shards.
    assert metrics.SOURCE_FLOOD.value() == 1
    assert metrics.SOURCE_FLOODS.value() == len(flooded)


def test_a_shard_starts_with_the_sources_of_its_own_records():
    saved = {
        "watermarks": {layer: 5 for layer in LAYERS},
        "horizon": None,
        "state": {"new_sources": NewSourceGate(1, 60).state(), "chains": {}},
    }
    assert "new_sources" not in split_checkpoint(saved, 0)["state"]


# Alerts and exporters


def flood_event():
    gate = NewSourceGate(1000, 60)
    gate.admit("sensor", ids("fake", 1500), at(0))
    (event,) = gate.events()
    event.update(detected_at=at(0).isoformat(), revision=1, incident_id=None, device_class=None)
    return event


def test_alerts_carry_the_flood():
    alert = build_alert(flood_event())
    assert alert["kind"] == SOURCE_FLOOD and alert["source_id"] is None
    assert alert["flood"]["records"] == 500 and alert["feed_id"] is None
    assert alert_key(alert) == "flood"
    assert should_alert(flood_event(), "high")
    plain = build_alert({"source_id": "plc-1", "severity": "high", "finding_id": "f"})
    assert plain["flood"] is None and alert_key(plain) == "plc-1"


def test_cef_names_a_source_flood():
    event = cef(flood_event(), "protego-cps")
    assert "|protego-cps:source_flood|CPS source flood (sensor)|9|" in event
    assert " cat=flood " in event and " cs6=source_flood " in event
    assert "500 sensor records of 500 further sources not judged" in event


def test_a_source_flood_is_a_stix_incident():
    identity = instance_identity("Protego CPS on test")
    content = bundle([flood_event()], identity)
    options = ValidationOptions(version="2.1", strict=True, disabled="103")
    result = validate_string(json.dumps(content), options)
    assert result.is_valid, [str(e) for e in result.errors]
    assert not result.warnings, [str(w) for w in result.warnings]
    assert content["objects"][1] == FLOOD_EXTENSION_DEFINITION
    incident = content["objects"][-1]
    extension = incident["extensions"][FLOOD_EXTENSION_ID]
    jsonschema.validate(extension, FLOOD_SCHEMA)
    assert extension["records"] == 500 and extension["max_new_sources"] == 1000
    assert extension["layers"] == ["sensor"]
    assert incident["name"] == "CPS source flood (sensor)"
    assert FLOOD_EXTENSION_ID in FLOOD_SCHEMA["description"]
    assert FLOOD_EXTENSION_DEFINITION["schema"] == FLOOD_SCHEMA["$id"]
