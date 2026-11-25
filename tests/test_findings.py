import hashlib
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import synthetic
from protego_cps.detection.alerts import build_alert
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.service import DetectionService
from protego_cps.findings import (
    MAX_RECORD_IDS,
    escalated,
    finding_id,
    finding_severity,
    merge_findings,
    severity,
)
from protego_cps.layers import LAYERS

NOW = "2026-01-01T12:05:00"


def _stats(count=1, p=0.01, strong=False, ids=(1,)):
    return {
        "count": count,
        "records": 5,
        "min_score": -0.1,
        "p_value": p,
        "strong": strong,
        "record_ids": list(ids),
    }


def _finding(per_layer, correlated=None, revision=1, versions=None):
    layers = [layer for layer in LAYERS if layer in per_layer]
    return {
        "finding_id": "x",
        "source_id": "plc-7",
        "window_start": "2026-01-01T12:00:00",
        "window_end": "2026-01-01T12:01:00",
        "layers": layers,
        "layer_count": len(layers),
        "correlated": len(layers) >= 2 if correlated is None else correlated,
        "severity": severity(len(layers)),
        "per_layer": per_layer,
        "model_versions": versions or {},
        "revision": revision,
    }


# identity


def test_finding_id_is_sha256_of_the_documented_fields():
    expected = hashlib.sha256(
        b"protego-cps.finding.v1|plc-7|2026-01-01T12:00:00|2026-01-01T12:01:00|tumbling"
    ).hexdigest()
    assert finding_id("plc-7", "2026-01-01T12:00:00", "2026-01-01T12:01:00", "tumbling") == expected
    assert finding_id(None, "a", "b", "tumbling") == finding_id("unknown", "a", "b", "tumbling")
    assert finding_id("plc-7", "a", "b", "sliding") != finding_id("plc-7", "a", "b", "tumbling")


# merging


def test_identical_evidence_changes_nothing():
    stored = _finding({"sensor": _stats()})
    assert merge_findings(stored, _finding({"sensor": _stats()}), 2, NOW) is None


def test_new_layer_is_added_and_severity_recomputed():
    stored = _finding({"sensor": _stats(ids=(1,))}, versions={"sensor": "t1"})
    new = _finding({"network": _stats(ids=(7,))}, versions={"network": "t2", "sensor": "t9"})
    merged = merge_findings(stored, new, 2, NOW)
    assert merged["layers"] == ["sensor", "network"]
    assert merged["layer_count"] == 2 and merged["severity"] == "medium" and merged["correlated"]
    assert merged["revision"] == 2 and merged["revised_at"] == NOW
    # The stored finding's model versions win; new layers add theirs.
    assert merged["model_versions"] == {"sensor": "t1", "network": "t2"}
    assert "model_runs" not in merged


def test_a_reading_beyond_a_limit_makes_a_finding_at_least_medium():
    def finding(layers, beyond):
        per_layer = {layer: {**_stats(), "beyond_limits": beyond} for layer in layers}
        return {"layers": list(layers), "per_layer": per_layer}

    assert finding_severity(finding(["sensor"], 0)) == "low"
    assert finding_severity(finding(["sensor"], 2)) == "medium"
    # It is a floor: the layers involved still decide above it.
    assert finding_severity(finding(["sensor", "network"], 2)) == "medium"
    assert finding_severity(finding(LAYERS, 2)) == "high"
    assert finding_severity({"layers": [], "silent_layers": ["sensor"]}) == "low"
    # A later revision that adds the limit violation raises the finding.
    stored = _finding({"sensor": {**_stats(), "beyond_limits": 0}})
    new = _finding({"sensor": {**_stats(count=2, p=0.001, ids=(1, 2)), "beyond_limits": 1}})
    merged = merge_findings(stored, new, 2, NOW)
    assert merged["severity"] == "medium" and escalated(stored, merged)
    # And stronger evidence of another kind does not drop it again.
    stronger = _finding({"sensor": {**_stats(count=5, p=1e-9, strong=True), "beyond_limits": 0}})
    again = merge_findings(merged, stronger, 2, NOW)
    assert again["per_layer"]["sensor"]["beyond_limits"] == 1 and again["severity"] == "medium"


def test_model_runs_merge_like_model_versions():
    stored = {**_finding({"sensor": _stats(ids=(1,))}), "model_runs": {"sensor": "r1"}}
    new = {
        **_finding({"network": _stats(ids=(7,))}),
        "model_runs": {"network": "r2", "sensor": "r9"},
    }
    merged = merge_findings(stored, new, 2, NOW)
    assert merged["model_runs"] == {"sensor": "r1", "network": "r2"}
    assert escalated(stored, merged)
    # The stored finding is not modified.
    assert stored["layers"] == ["sensor"]


def test_correlated_follows_min_layers():
    stored = _finding({"sensor": _stats()}, correlated=False)
    merged = merge_findings(stored, _finding({"network": _stats()}, correlated=False), 3, NOW)
    assert merged["severity"] == "medium" and not merged["correlated"]
    assert escalated(stored, merged)  # severity rose


def test_strongest_evidence_is_kept_and_record_ids_merged():
    stored = _finding({"sensor": _stats(count=1, p=0.02, ids=(1,))})
    stronger = _finding({"sensor": _stats(count=3, p=0.001, ids=(2, 3, 1))})
    merged = merge_findings(stored, stronger, 2, NOW)
    assert merged["per_layer"]["sensor"]["p_value"] == 0.001
    assert merged["per_layer"]["sensor"]["count"] == 3
    assert merged["per_layer"]["sensor"]["record_ids"] == [2, 3, 1]
    assert not escalated(stored, merged)

    strong = _finding({"sensor": _stats(p=0.5, strong=True, ids=(9,))})
    merged = merge_findings(merged, strong, 2, NOW)
    assert merged["per_layer"]["sensor"]["strong"]
    assert merged["per_layer"]["sensor"]["record_ids"] == [9, 2, 3, 1]
    assert merged["revision"] == 3

    # Weaker evidence with no new records changes nothing.
    weaker = _finding({"sensor": _stats(p=0.9, ids=(2,))})
    assert merge_findings(merged, weaker, 2, NOW) is None


def test_merged_record_ids_are_capped():
    stored = _finding({"sensor": _stats(ids=range(MAX_RECORD_IDS))})
    new = _finding({"sensor": _stats(p=0.001, ids=range(1000, 1010))})
    merged = merge_findings(stored, new, 2, NOW)
    ids = merged["per_layer"]["sensor"]["record_ids"]
    assert len(ids) == MAX_RECORD_IDS and ids[:10] == list(range(1000, 1010))


# storage (in memory; PostgreSQL in test_postgres_storage)


CHECKPOINT = {"watermarks": {}, "horizon": None, "state": {}}


def test_save_cycle_stores_merges_and_ignores(storage):
    def merge(stored, new):
        return merge_findings(stored, new, 2, NOW)

    first = _finding({"sensor": _stats()})
    [outcome] = storage.save_cycle([{"layer": "sensor", "details": first}], CHECKPOINT, merge=merge)
    assert outcome.status == "new"
    [outcome] = storage.save_cycle([{"layer": "sensor", "details": first}], CHECKPOINT, merge=merge)
    assert outcome.status == "unchanged"
    late = _finding({"network": _stats(ids=(5,))})
    [outcome] = storage.save_cycle([{"layer": "network", "details": late}], CHECKPOINT, merge=merge)
    assert outcome.status == "revised" and outcome.previous["layers"] == ["sensor"]
    assert len(storage.anomalies) == 1
    assert storage.anomalies[0]["anomaly_layer"] == "sensor,network"
    # Without a finding_id a finding is simply stored.
    plain = {k: v for k, v in first.items() if k != "finding_id"}
    storage.save_cycle([{"layer": "sensor", "details": plain}], CHECKPOINT, merge=merge)
    assert len(storage.anomalies) == 2


def test_pruned_findings_can_be_stored_again(storage):
    storage.save_cycle([{"layer": "sensor", "details": _finding({"sensor": _stats()})}], CHECKPOINT)
    storage.delete_before(datetime.now() + timedelta(days=1))
    [outcome] = storage.save_cycle(
        [{"layer": "sensor", "details": _finding({"sensor": _stats()})}], CHECKPOINT
    )
    assert outcome.status == "new"


# service


DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
T0 = datetime(2026, 1, 1, 12, 0, 0)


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


@pytest.mark.parametrize("mode", ["tumbling", "sliding"])
def test_replaying_the_same_records_reports_nothing_new(storage, trained_dir, mode, monkeypatch):
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": mode}
    rng = np.random.default_rng(1)
    for layer in LAYERS:
        record = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
        record["timestamp"] = T0 + timedelta(minutes=10, seconds=5)
        record["source_id"] = "plc-7"
        storage.insert_records(layer, [record])
    clock = lambda: T0 + timedelta(minutes=20)  # noqa: E731
    [finding] = DetectionService(
        storage, str(trained_dir), TRUSTED, correlation, clock=clock
    ).run_until_caught_up()
    assert finding["finding_id"] == finding_id(
        "plc-7", finding["window_start"], finding["window_end"], mode
    )
    assert finding["revision"] == 1
    assert finding["correlation_mode"] == mode and finding["min_layers"] == 2
    # The checkpoint is lost: the service resumes after the stored finding.
    storage.checkpoints.clear()
    resumed = DetectionService(storage, str(trained_dir), TRUSTED, correlation, clock=clock)
    assert resumed.run_until_caught_up() == []
    # A full replay: every record evaluated again from scratch. The finding id
    # alone keeps it from being stored or reported twice.
    storage.checkpoints.clear()
    monkeypatch.setattr(
        storage,
        "detection_progress",
        lambda: {"latest_window_start": None, "max_ids": {}},
    )
    replay = DetectionService(storage, str(trained_dir), TRUSTED, correlation, clock=clock)
    assert replay.run_until_caught_up() == []
    assert len(storage.anomalies) == 1


# alerts


def test_alerts_carry_finding_id_and_revision():
    finding = {**_finding({"sensor": _stats(), "network": _stats()}), "finding_id": "abc"}
    finding["revision"] = 2
    alert = build_alert(finding)
    assert alert["finding_id"] == "abc" and alert["revision"] == 2
