"""A stored record that makes scoring raise is skipped and reported (issue #137)."""

import json
import logging
from datetime import timedelta
from pathlib import Path

import jsonschema
import pytest
from signing_helpers import TRUSTED
from stix2validator import ValidationOptions, validate_string
from test_incidents import backend, postgres  # noqa: F401 (fixtures)
from test_service import CORRELATION, T0, Clock, insert, seed_and_train

from protego_cps import metrics
from protego_cps.detection import service as service_module
from protego_cps.detection.alerts import alert_key, build_alert, should_alert
from protego_cps.detection.service import DetectionService
from protego_cps.detection.stix_export import (
    SCORING_EXTENSION_DEFINITION,
    SCORING_EXTENSION_ID,
    bundle,
    instance_identity,
)
from protego_cps.detection.syslog_export import cef
from protego_cps.findings import SCORING_FAILED, is_service_event
from protego_cps.layers import LAYERS

SCORING_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "docs/stix/scoring-failure-extension-v1.json").read_text()
)
WHEN = T0 + timedelta(minutes=10, seconds=5)
BAD = "plc-x"
SECRET = "reading 123456.789 of the record"


def _raise_for(monkeypatch, bad=(BAD,), calls=None):
    """Make scoring raise whenever a batch holds a record of one of the `bad` sources."""
    real = service_module.score_records

    def score(pipeline, records):
        if calls is not None:
            calls.append(len(records))
        if bad is None or ("source_id" in records and records["source_id"].isin(bad).any()):
            raise ValueError(SECRET)
        return real(pipeline, records)

    monkeypatch.setattr(service_module, "score_records", score)


def _service(storage, directory, clock=None):
    clock = clock or Clock(T0 + timedelta(minutes=30))
    return DetectionService(storage, str(directory), TRUSTED, CORRELATION, clock=clock)


def _plant(storage, sources=("plc-a", "plc-b", "plc-c"), attacked=("plc-a",)):
    for n, source in enumerate(sources):
        for layer in LAYERS:
            insert(storage, layer, WHEN, anomalous=source in attacked, seed=n, source_id=source)


def _kinds(findings):
    return sorted(f["kind"] for f in findings)


def test_the_other_sources_are_scored_and_the_failing_one_is_reported(
    backend,  # noqa: F811
    tmp_path,
    monkeypatch,
    caplog,
):
    storage = backend.store
    seed_and_train(storage, str(tmp_path))
    _plant(storage)
    insert(storage, "sensor", WHEN, seed=9, source_id=BAD)
    bad_id = int(storage.fetch_records("sensor")["id"].max())
    _raise_for(monkeypatch)
    service = _service(storage, tmp_path)
    with caplog.at_level(logging.ERROR):
        findings, more = service.run_cycle()
    assert not more
    assert _kinds(findings) == ["anomaly", SCORING_FAILED]
    attack = next(f for f in findings if f["kind"] == "anomaly")
    assert attack["source_id"] == "plc-a" and attack["correlated"]
    failure = next(f for f in findings if f["kind"] == SCORING_FAILED)
    assert is_service_event(failure)
    assert failure["source_id"] is None and failure["incident_id"] is None
    assert failure["layers"] == ["sensor"] and failure["severity"] == "high"
    assert failure["alert_reason"] == SCORING_FAILED
    assert failure["unscored"] == {
        "records": 1,
        "sources": 1,
        "sample_sources": [BAD],
        "record_ids": [bad_id],
        "errors": ["ValueError"],
    }
    assert metrics.RECORDS_SCORING_FAILED.value(layer="sensor") == 1
    assert metrics.RECORDS_SCORED.value(layer="sensor") == 3
    errors = [r.getMessage() for r in caplog.records if "Could not score" in r.getMessage()]
    assert len(errors) == 1
    assert "1 sensor record(s) of 1 source(s): ValueError" in errors[0]
    assert BAD in errors[0] and str(bad_id) in errors[0]
    # The error's text may quote readings: it is neither logged nor stored.
    assert SECRET not in caplog.text and SECRET not in str(findings)

    # The record is passed: the next cycle, and a restart, do not meet it again.
    assert service.run_cycle() == ([], False)
    assert _service(backend.reopen(), tmp_path).run_cycle() == ([], False)
    assert metrics.RECORDS_SCORING_FAILED.value(layer="sensor") == 1
    stored = storage.recent_findings(20)
    assert _kinds(stored) == ["anomaly", SCORING_FAILED]


def test_the_findings_of_the_other_sources_are_what_they_would_be_without_it(
    tmp_path, monkeypatch, storage
):
    from protego_cps.storage.mock_database import MockStorage

    seed_and_train(storage, str(tmp_path))
    clean = MockStorage()
    for layer in LAYERS:
        clean.insert_records(layer, storage.fetch_records(layer).to_dict("records"))
    sources = [f"plc-{i}" for i in range(12)]
    for store in (storage, clean):
        _plant(store, sources, attacked=("plc-3", "plc-8"))
    for layer in LAYERS:
        insert(storage, layer, WHEN, seed=9, source_id=BAD)
    expected, _ = _service(clean, tmp_path).run_cycle()
    _raise_for(monkeypatch)
    found, _ = _service(storage, tmp_path).run_cycle()
    anomalies = [f for f in found if f["kind"] == "anomaly"]
    assert [(f["finding_id"], f["severity"], f["layers"]) for f in anomalies] == [
        (f["finding_id"], f["severity"], f["layers"]) for f in expected
    ]
    # Both attacks are among them: the comparison above is not of two empty lists.
    assert {f["source_id"] for f in expected if f["severity"] == "high"} == {"plc-3", "plc-8"}
    assert sorted(f["layers"][0] for f in found if f["kind"] == SCORING_FAILED) == sorted(LAYERS)


def test_a_batch_that_fails_throughout_is_given_up_after_a_bounded_number_of_attempts(
    storage, tmp_path, monkeypatch, caplog
):
    seed_and_train(storage, str(tmp_path))
    sources = [f"plc-{i}" for i in range(300)]
    for n, source in enumerate(sources):
        insert(storage, "sensor", WHEN, seed=n, source_id=source)
    calls = []
    _raise_for(monkeypatch, bad=None, calls=calls)
    service = _service(storage, tmp_path)
    with caplog.at_level(logging.ERROR):
        findings, more = service.run_cycle()
    assert not more and _kinds(findings) == [SCORING_FAILED]
    unscored = findings[0]["unscored"]
    assert unscored["records"] == 300 and unscored["sources"] == 300
    assert len(unscored["sample_sources"]) == 10 and len(unscored["record_ids"]) == 10
    assert metrics.RECORDS_SCORING_FAILED.value(layer="sensor") == 300
    assert len(calls) <= 2 * service_module.SCORING_ATTEMPTS + 1
    # Reported once for the cycle, and not again.
    assert service.run_cycle() == ([], False)
    assert len(storage.recent_findings(20)) == 1


def test_a_failure_after_the_replay_memory_was_updated_skips_the_batch_whole(
    storage, tmp_path, monkeypatch
):
    seed_and_train(storage, str(tmp_path))
    _plant(storage)
    service = _service(storage, tmp_path)

    def broken(layer, scored, records, bundle):
        if layer == "network":
            raise KeyError("x")
        scored["repeated"] = False

    monkeypatch.setattr(service, "_mark_repeated", broken)
    findings, _ = service.run_cycle()
    failures = [f for f in findings if f["kind"] == SCORING_FAILED]
    assert [f["layers"] for f in failures] == [["network"]]
    assert failures[0]["unscored"]["records"] == 3
    assert failures[0]["unscored"]["errors"] == ["KeyError"]
    # The other layers were scored.
    assert metrics.RECORDS_SCORED.value(layer="sensor") == 3
    assert metrics.RECORDS_SCORED.value(layer="network") == 0


def test_history_is_not_entered_twice_when_a_batch_is_tried_again(storage, tmp_path, monkeypatch):
    seed_and_train(storage, str(tmp_path))
    _plant(storage)
    insert(storage, "sensor", WHEN, seed=9, source_id=BAD)
    service = _service(storage, tmp_path)
    kept = []
    real = service._with_history

    def with_history(layer, records, group=None):
        kept.append((layer, len(records)))
        return real(layer, records, group)

    monkeypatch.setattr(service, "_with_history", with_history)
    _raise_for(monkeypatch)
    service.run_cycle()
    # Whatever was tried, each tail holds a source's records at most once.
    for tail in service._tails.values():
        if tail is not None and "id" in tail:
            assert tail["id"].is_unique


@pytest.mark.parametrize("bad", [(BAD,), ("plc-a", BAD)])
def test_failures_of_several_sources_are_one_finding_per_layer(storage, tmp_path, monkeypatch, bad):
    seed_and_train(storage, str(tmp_path))
    _plant(storage, attacked=())
    insert(storage, "sensor", WHEN, seed=9, source_id=BAD)
    _raise_for(monkeypatch, bad=bad)
    findings, _ = _service(storage, tmp_path).run_cycle()
    failures = [f for f in findings if f["kind"] == SCORING_FAILED]
    by_layer = {f["layers"][0]: f["unscored"] for f in failures}
    assert by_layer["sensor"]["sources"] == len(bad)
    assert sorted(by_layer["sensor"]["sample_sources"]) == sorted(bad)
    assert len({f["finding_id"] for f in failures}) == len(failures)


# Alerts and exporters


def _failure():
    return {
        "kind": SCORING_FAILED,
        "source_id": None,
        "window_start": WHEN.isoformat(),
        "window_end": (WHEN + timedelta(seconds=20)).isoformat(),
        "layers": ["sensor"],
        "layer_count": 0,
        "correlated": False,
        "severity": "high",
        "per_layer": {},
        "finding_id": "f" * 64,
        "alert_reason": SCORING_FAILED,
        "unscored": {
            "records": 4,
            "sources": 2,
            "sample_sources": ["plc-x", "plc-y"],
            "record_ids": [11, 12, 13, 14],
            "errors": ["ValueError"],
        },
        "detected_at": (WHEN + timedelta(minutes=2)).isoformat(),
        "revision": 1,
        "incident_id": None,
        "device_class": None,
    }


def test_alerts_carry_the_records_not_scored():
    alert = build_alert(_failure())
    assert alert["kind"] == SCORING_FAILED and alert["source_id"] is None
    assert alert["unscored"]["records"] == 4 and alert["flood"] is None
    assert alert_key(alert) == "scoring:sensor"
    assert should_alert(_failure(), "high")
    plain = build_alert({"source_id": "plc-1", "severity": "high", "finding_id": "f"})
    assert plain["unscored"] is None


def test_cef_names_records_not_scored():
    event = cef(_failure(), "protego-cps")
    assert "|protego-cps:scoring_failed|CPS records not scored (sensor)|9|" in event
    assert " cat=scoring " in event and " cs6=scoring_failed " in event
    assert "4 sensor records of 2 sources could not be scored (ValueError)" in event


def test_records_not_scored_are_a_stix_incident():
    identity = instance_identity("Protego CPS on test")
    content = bundle([_failure()], identity)
    options = ValidationOptions(version="2.1", strict=True, disabled="103")
    result = validate_string(json.dumps(content), options)
    assert result.is_valid, [str(e) for e in result.errors]
    assert not result.warnings, [str(w) for w in result.warnings]
    assert content["objects"][1] == SCORING_EXTENSION_DEFINITION
    incident = content["objects"][-1]
    extension = incident["extensions"][SCORING_EXTENSION_ID]
    jsonschema.validate(extension, SCORING_SCHEMA)
    assert extension["records"] == 4 and extension["record_ids"] == [11, 12, 13, 14]
    assert incident["name"] == "CPS records not scored (sensor)"
    assert SCORING_EXTENSION_ID in SCORING_SCHEMA["description"]
    assert SCORING_EXTENSION_DEFINITION["schema"] == SCORING_SCHEMA["$id"]


def test_the_viewer_lists_records_not_scored(storage):
    from protego_cps.cli import view

    assert SCORING_FAILED in view.FINDING_KINDS
    assert view._NO_SOURCE[SCORING_FAILED] == "(scoring)"


def test_a_scoring_failure_is_stored_once_outside_incidents(backend):  # noqa: F811
    store = backend.store
    failure = {**_failure(), "alert_revision": 1}
    row = [{"layer": "sensor", "details": failure}]
    checkpoint = {"watermarks": {}, "horizon": None, "state": {}}

    def save(target):
        return target.save_cycle(
            row, checkpoint, merge=lambda stored, new: None, incident_gap_seconds=60
        )

    [first] = save(store)
    assert first.status == "new" and first.alerted and first.incident is None
    [again] = save(backend.reopen())
    assert again.status == "unchanged" and not again.alerted
    [stored] = backend.reopen().recent_findings(10, kind=SCORING_FAILED)
    assert stored["incident_id"] is None and stored["unscored"]["records"] == 4
    assert store.list_incidents() == []
    pending = store.pending_alerts("kafka", ["high"])
    assert [f.get("kind") for f in pending] == [SCORING_FAILED]
