"""The deviation detector, time-contiguous calibration and false alarm episodes (issue #54)."""

import numpy as np
import pandas as pd
import pytest

from protego_cps.evaluation.dataset_evaluation import episodes, event_metrics
from protego_cps.feature_config import LayerFeatures
from protego_cps.processing.detectors import CLIP, MaxDeviation
from protego_cps.processing.features import (
    MIN_FP_RATE,
    build_pipeline,
    fit_layer,
    holdout_mask,
)

DEVIATION = {
    "detector": "deviation",
    "contamination": 0.01,
    "n_estimators": 20,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
FIELDS = LayerFeatures(fields=("level", "flow"))


def test_max_deviation_scores_the_most_deviant_feature():
    detector = MaxDeviation(quantile=0.5)
    X = np.array([[0.5, -3.0], [1.0, 0.0], [np.nan, 2.0], [np.inf, 0.0]])
    assert detector.score_samples(X).tolist() == [-3.0, -1.0, -2.0, -CLIP]
    detector.fit(X[:3])
    assert detector.n_features_in_ == 2 and detector.offset_ == -2.0
    assert detector.predict(X).tolist() == [-1, 1, 1, -1]
    assert detector.decision_function(X).tolist() == [-1.0, 1.0, 0.0, -CLIP + 2.0]
    detector.set_offset([-10.0, -20.0])
    assert detector.offset_ == -15.0


def test_holdout_is_the_last_share_of_each_source_in_time():
    times = pd.date_range("2026-01-01", periods=10, freq="min")
    records = pd.DataFrame(
        {"timestamp": list(times) * 2, "source_id": ["a"] * 10 + ["b"] * 10}
    ).sample(frac=1, random_state=1)
    held = holdout_mask(records)
    chosen = records[held]
    assert sorted(chosen["timestamp"][chosen["source_id"] == "a"]) == list(times[8:])
    assert sorted(chosen["timestamp"][chosen["source_id"] == "b"]) == list(times[8:])
    # Without timestamps or sources: the last rows.
    plain = pd.DataFrame({"x": range(10)})
    assert holdout_mask(plain).tolist() == [False] * 8 + [True] * 2


def _drifting(n=2000, seed=0):
    """Normal readings whose last fifth drifts slightly upwards, as plants do."""
    rng = np.random.default_rng(seed)
    level = rng.normal(50, 1, n)
    level[int(n * 0.8) :] += 0.8
    return pd.DataFrame(
        {
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="s"),
            "source_id": "plc-1",
            "level": level,
            "flow": rng.normal(10, 0.5, n),
        }
    )


def test_deviation_threshold_is_set_on_held_out_data():
    records = _drifting()
    pipeline, calibration = fit_layer("sensor", DEVIATION, records, FIELDS)
    held = holdout_mask(records)
    # The scaler saw only the earlier records.
    scaler = pipeline.named_steps["scale"]
    assert scaler.center_[0] == pytest.approx(np.median(records["level"][~held]))
    # The threshold flags the target share of the held-out records.
    flagged = pipeline.predict(records[held]) == -1
    assert flagged.mean() == pytest.approx(0.01, abs=0.004)
    assert calibration["holdout_records"] == int(held.sum())
    assert calibration["fp_rate"] == pytest.approx(flagged.mean())
    # A strong anomaly deviates twice as far as the most deviant held-out record.
    detector = pipeline.named_steps["detector"]
    strongest = detector.score_samples(pipeline[:-1].transform(records[held])).min()
    assert calibration["strong_threshold"] == pytest.approx(2 * strongest - detector.offset_)


def test_contiguous_calibration_sees_drift_a_random_split_hides():
    records = _drifting(seed=3)
    forest = DEVIATION | {"detector": "isolation_forest"}
    pipeline, calibration = fit_layer("sensor", forest, records, FIELDS)
    in_sample = float(np.mean(pipeline.predict(records) == -1))
    # The drifted last fifth, scored by a model fitted before it, is flagged
    # more often than the training share.
    assert calibration["fp_rate"] > in_sample
    assert calibration["holdout_records"] == 400


def test_small_training_sets_use_all_records():
    records = _drifting(n=200)
    pipeline, calibration = fit_layer("sensor", DEVIATION, records, FIELDS)
    assert calibration["holdout_records"] == 0
    assert calibration["fp_rate"] >= MIN_FP_RATE
    assert pipeline.named_steps["scale"].center_[0] == pytest.approx(np.median(records["level"]))


def test_deviation_pipeline_flags_one_deviating_tag_among_many():
    rng = np.random.default_rng(5)
    fields = tuple(f"t{i}" for i in range(40))
    frame = pd.DataFrame(rng.normal(0, 1, (3000, 40)), columns=list(fields))
    frame["timestamp"] = pd.date_range("2026-01-01", periods=3000, freq="s")
    features = LayerFeatures(fields=fields)
    detection = DEVIATION | {"contamination": 0.001}
    deviation, _ = fit_layer("sensor", detection, frame, features)
    probe = frame.iloc[:200].copy()
    probe.loc[probe.index[:100], "t7"] += 8
    flagged = deviation.predict(probe) == -1
    assert flagged[:100].mean() > 0.9 and flagged[100:].mean() < 0.05
    # The multivariate forest dilutes one tag among 40.
    forest = build_pipeline("sensor", detection | {"detector": "isolation_forest"}, features)
    forest.fit(frame)
    assert (forest.predict(probe) == -1)[:100].mean() < flagged[:100].mean()


# episodes


def _finding(minute, source="plc-1"):
    start = pd.Timestamp("2026-01-01") + pd.Timedelta(minutes=minute)
    return {
        "source_id": source,
        "window_start": start.isoformat(),
        "window_end": (start + pd.Timedelta(minutes=1)).isoformat(),
    }


def test_consecutive_findings_of_a_source_are_one_episode():
    findings = [_finding(m) for m in (0, 1, 3, 10)] + [_finding(1, "plc-2")]
    result = episodes(findings, 60)
    start = pd.Timestamp("2026-01-01")
    minute = pd.Timedelta(minutes=1)
    assert sorted(result) == [
        ("plc-1", start, start + 4 * minute),
        ("plc-1", start + 10 * minute, start + 11 * minute),
        ("plc-2", start + minute, start + 2 * minute),
    ]


def test_event_metrics_count_false_alarm_episodes():
    findings = [_finding(m) for m in (100, 101, 102, 200)]
    metrics = event_metrics(findings, [], 60, 2.0)
    assert metrics["false_alarms"] == 4
    assert metrics["false_alarm_episodes"] == 2
    assert metrics["false_alarm_episodes_per_day"] == 1.0
