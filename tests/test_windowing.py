from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest

from protego_cps import synthetic
from protego_cps.cli import main
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.correlation import (
    FindingMerger,
    correlate,
    hop_seconds,
    window_findings,
    window_totals,
)
from protego_cps.detection.evaluation import evaluate_windowing
from protego_cps.detection.service import DetectionService
from protego_cps.layers import LAYERS

KEY = b"k" * 32
DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
TUMBLING = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
SLIDING = {**TUMBLING, "mode": "sliding"}
T0 = datetime(2026, 1, 1, 12, 0, 0)


# settings and helpers


def test_correlation_mode_setting():
    assert load_settings({"DB_MOCK": "true"}).correlation["mode"] == "tumbling"
    env = {"DB_MOCK": "true", "CORRELATION_MODE": "Sliding"}
    assert load_settings(env).correlation["mode"] == "sliding"
    with pytest.raises(ConfigError, match="CORRELATION_MODE must be one of tumbling, sliding"):
        load_settings({"DB_MOCK": "true", "CORRELATION_MODE": "session"})


def test_hop_seconds():
    assert hop_seconds(TUMBLING) == 60
    assert hop_seconds(SLIDING) == 15
    assert hop_seconds({"window_seconds": 10}) == 10
    assert hop_seconds({"window_seconds": 10, "mode": "sliding"}) == 2.5


@pytest.mark.parametrize("hop", [0, -1, 7, 120])
def test_hop_must_divide_the_window(hop):
    frame = _frame([(0, True)])
    with pytest.raises(ValueError, match="hop_seconds"):
        window_findings({"sensor": frame}, 60, 1, hop_seconds=hop)


# correlation


def _frame(rows, source="unknown", start=T0):
    """rows: (seconds after start, anomalous)."""
    return pd.DataFrame(
        {
            "id": range(1, len(rows) + 1),
            "timestamp": [start + timedelta(seconds=s) for s, _ in rows],
            "source_id": source,
            "score": [-0.2 if a else 0.1 for _, a in rows],
            "is_anomaly": [a for _, a in rows],
        }
    )


def test_tumbling_splits_and_sliding_joins_a_boundary_pair():
    # Network anomaly at 12:00:55, application anomaly at 12:01:05.
    scored = {
        "network": _frame([(55, True)]),
        "application": _frame([(65, True)]),
    }
    tumbling = correlate(scored, 60, 2)
    assert [f["layers"] for f in tumbling] == [["network"], ["application"]]
    assert not any(f["correlated"] for f in tumbling)

    sliding = correlate(scored, 60, 2, hop_seconds=15)
    assert len(sliding) == 1
    finding = sliding[0]
    assert finding["correlated"] and finding["layers"] == ["network", "application"]
    # The earliest window holding both records.
    assert finding["window_start"] == (T0 + timedelta(seconds=15)).isoformat()
    assert finding["window_end"] == (T0 + timedelta(seconds=75)).isoformat()


def test_sliding_reports_an_isolated_anomaly_once():
    findings = correlate({"sensor": _frame([(30, True)])}, 60, 2, hop_seconds=15)
    assert len(findings) == 1
    assert findings[0]["layers"] == ["sensor"] and not findings[0]["correlated"]


def test_sliding_keeps_separate_incidents_a_window_apart():
    # Two coordinated incidents 70 seconds apart: overlapping windows link
    # them into one chain, but both are reported.
    scored = {
        "network": _frame([(10, True), (80, True)]),
        "application": _frame([(12, True), (82, True)]),
    }
    findings = [f for f in correlate(scored, 60, 2, hop_seconds=15) if f["correlated"]]
    assert len(findings) == 2
    ids = [f["per_layer"]["network"]["record_ids"] for f in findings]
    assert ids == [[1], [2]]


def test_sliding_prefers_windows_without_unrelated_anomalies():
    # A coordinated pair at 12:01:10 and an unrelated network anomaly at 12:00:40.
    scored = {
        "network": _frame([(40, True), (70, True)]),
        "application": _frame([(72, True)]),
    }
    correlated = [f for f in correlate(scored, 60, 2, hop_seconds=15) if f["correlated"]]
    assert len(correlated) == 1
    assert correlated[0]["per_layer"]["network"]["record_ids"] == [2]


def test_sliding_windows_sum_bucket_totals():
    # One anomaly among 8 records spread over a minute: counted against all 8.
    rows = [(i * 7, i == 3) for i in range(8)]
    frame = _frame(rows)
    totals = {"sensor": window_totals(frame, 15)}
    calibration = {"sensor": {"fp_rate": 0.5, "strong_threshold": -1.0}}
    windows = window_findings(
        {"sensor": frame},
        60,
        1,
        calibration=calibration,
        totals=totals,
        hop_seconds=15,
        alpha=1.0,
    )
    starts = {f["window_start"]: f["per_layer"]["sensor"]["records"] for f in windows}
    assert starts[T0.isoformat()] == 8


def test_include_limits_the_windows_evaluated():
    frame = _frame([(30, True)])
    everything = window_findings({"sensor": frame}, 60, 1, hop_seconds=15)
    assert len(everything) == 4
    # The record at 12:00:30 is in the windows starting 11:59:45 to 12:00:30.
    earlier = window_findings(
        {"sensor": frame}, 60, 1, hop_seconds=15, include=lambda start: start < T0
    )
    assert [f["window_start"] for f in earlier] == [(T0 - timedelta(seconds=15)).isoformat()]


def test_tumbling_findings_pass_the_merger_unchanged():
    findings = window_findings({"sensor": _frame([(10, True), (70, True), (130, True)])}, 60, 1)
    merger = FindingMerger(60)
    assert merger.add(findings) + merger.flush() == findings


def test_merger_holds_chains_until_they_cannot_grow():
    merger = FindingMerger(60, 15)
    windows = window_findings({"sensor": _frame([(30, True)])}, 60, 1, hop_seconds=15)
    assert merger.add(windows) == []
    last = pd.Timestamp(windows[-1]["window_start"])
    # A window starting 45 seconds later could still overlap.
    assert merger.flush(last + pd.Timedelta(seconds=30)) == []
    assert len(merger.flush(last + pd.Timedelta(seconds=45))) == 1
    assert merger.flush() == []


# detection service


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
        records.insert(0, "id", 0)
        records["timestamp"] = T0 - timedelta(hours=1)
        train_layer(
            layer,
            records,
            DETECTION,
            model_path=model_path(str(directory), layer),
            signing_key=KEY,
        )
    return directory


def _service(storage, directory, correlation, clock):
    return DetectionService(storage, str(directory), KEY, correlation, clock=clock)


def _insert(storage, layer, when, scenario=None, seed=1):
    rng = np.random.default_rng(seed)
    if scenario:
        record = synthetic.anomalous_record(layer, scenario, rng)
    else:
        record = synthetic.normal_record(layer, rng)
    record["timestamp"] = when
    storage.insert_records(layer, [record])


def _straddle(storage, minute):
    boundary = T0 + timedelta(minutes=minute)
    _insert(storage, "network", boundary - timedelta(seconds=5), "traffic_flood")
    _insert(storage, "application", boundary + timedelta(seconds=5), "error_burst")


@pytest.mark.parametrize(("correlation", "correlated"), [(TUMBLING, 0), (SLIDING, 1)])
def test_service_correlates_a_boundary_pair_only_when_sliding(
    storage, trained_dir, correlation, correlated
):
    _straddle(storage, 11)
    service = _service(storage, trained_dir, correlation, Clock(T0 + timedelta(minutes=20)))
    findings, _ = service.run_cycle()
    assert sum(f["correlated"] for f in findings) == correlated
    if correlated:
        assert [f for f in findings if f["correlated"]][0]["severity"] == "medium"


def test_sliding_service_reports_once_across_cycles(storage, trained_dir):
    _straddle(storage, 11)
    clock = Clock(T0 + timedelta(minutes=11, seconds=10))
    service = _service(storage, trained_dir, SLIDING, clock)
    seen = []
    # Cycles every 10 seconds while the windows around the pair close one by one.
    for _ in range(40):
        findings, _ = service.run_cycle()
        seen.extend(findings)
        clock.now += timedelta(seconds=10)
    assert sum(f["correlated"] for f in seen) == 1
    assert len(seen) == 1


def test_sliding_service_waits_for_overlapping_windows(storage, trained_dir):
    _straddle(storage, 11)
    # The pair's first window (12:10:15) is final at 12:12:15, but later
    # windows that overlap it are not, so nothing is reported yet.
    clock = Clock(T0 + timedelta(minutes=12, seconds=20))
    service = _service(storage, trained_dir, SLIDING, clock)
    assert service.run_cycle()[0] == []
    clock.now = T0 + timedelta(minutes=14)
    findings, _ = service.run_cycle()
    assert [f["correlated"] for f in findings] == [True]


def test_sliding_service_merges_late_records_into_the_finding(storage, trained_dir):
    clock = Clock(T0 + timedelta(minutes=20))
    service = _service(storage, trained_dir, SLIDING, clock)
    _insert(storage, "network", T0 + timedelta(minutes=10, seconds=30), "traffic_flood")
    [first] = service.run_cycle()[0]
    _insert(storage, "application", T0 + timedelta(minutes=10, seconds=35), "error_burst")
    [revised] = service.run_cycle()[0]
    # The late record is correlated on its own; its best window is the same
    # window, so it revises the finding instead of adding one.
    assert revised["finding_id"] == first["finding_id"]
    assert revised["layers"] == ["network", "application"] and revised["correlated"]
    assert len(storage.anomalies) == 1


def test_sliding_service_flush_emits_open_windows(storage, trained_dir):
    _straddle(storage, 11)
    service = _service(storage, trained_dir, SLIDING, Clock(T0 + timedelta(minutes=11)))
    findings = service.run_until_caught_up(flush=True)
    assert [f["correlated"] for f in findings] == [True]


def test_sliding_service_warns_about_busy_windows(storage, trained_dir, caplog):
    for i in range(130):
        _insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=i * 0.4), seed=i)
    service = _service(storage, trained_dir, SLIDING, Clock(T0 + timedelta(minutes=10)))
    with caplog.at_level("WARNING"):
        service.run_cycle()
    assert "records in one 60s correlation window" in caplog.text


# evaluation


def test_windowing_evaluation():
    report = evaluate_windowing(DETECTION, TUMBLING, seed=0, windows=200)
    tumbling, sliding = report["tumbling"], report["sliding"]
    assert sliding["straddling"]["recall"] >= 0.95
    assert tumbling["straddling"]["recall"] <= 0.3
    assert sliding["straddling"]["correlated_findings_per_detected_incident"] <= 1.1
    assert sliding["aligned"]["incidents"]["recall"] == tumbling["aligned"]["incidents"]["recall"]
    assert sliding["aligned"]["windows"]["false_positive_rate"] <= 0.02
    assert report["parameters"]["straddle_rate"] == 0.2


def test_evaluate_honours_the_correlation_mode(monkeypatch, capsys):
    import json

    from protego_cps.detection import evaluation

    report = evaluation.evaluate(DETECTION, SLIDING, seed=0, windows=100)
    assert report["correlation"]["recall"] >= 0.9
    monkeypatch.setattr(main, "MODEL_SIGNING_KEY", None)
    assert main.main(["evaluate", "--windowing", "--windows", "20"]) == 0
    assert {"tumbling", "sliding"} <= set(json.loads(capsys.readouterr().out))
    assert main.main(["evaluate", "--windowing", "--device-classes"]) == 2
