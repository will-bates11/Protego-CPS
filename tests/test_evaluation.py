from datetime import datetime

import numpy as np
import pytest

from protego_cps import synthetic
from protego_cps.detection.evaluation import evaluate
from protego_cps.layers import FIELDS, LAYERS

DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 200,
    "nu": 0.01,
    "random_state": 42,
    "strong_quantile": 0.0002,
}
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto"}
START = datetime(2026, 1, 1)


# synthetic data


@pytest.mark.parametrize("layer", LAYERS)
def test_normal_records_have_layer_fields(layer):
    records = synthetic.normal_records(layer, 5, np.random.default_rng(0))
    assert all(set(r) == set(FIELDS[layer]) for r in records)
    assert all(np.isfinite(list(r.values())).all() for r in records)


@pytest.mark.parametrize(
    ("layer", "scenario"),
    [(layer, s) for layer in LAYERS for s in synthetic.SCENARIOS[layer]]
    + [(layer, synthetic.COORDINATED) for layer in LAYERS],
)
def test_every_scenario_produces_valid_records(layer, scenario):
    record = synthetic.anomalous_record(layer, scenario, np.random.default_rng(0))
    assert set(record) == set(FIELDS[layer])


def test_unknown_scenario_rejected():
    with pytest.raises(ValueError, match="Unknown scenario"):
        synthetic.anomalous_record("sensor", "traffic_flood", np.random.default_rng(0))


def test_labelled_timeline_structure():
    records, incidents = synthetic.labelled_timeline(
        windows=200,
        records_per_window=4,
        window_seconds=60,
        single_rate=0.1,
        coordinated_rate=0.1,
        rng=np.random.default_rng(3),
        start=START,
    )
    for layer in LAYERS:
        assert len(records[layer]) == 800
        assert all(
            START <= r["timestamp"] < START.replace(hour=3, minute=20) for r in records[layer]
        )
    labelled = {
        (layer, r["timestamp"].replace(second=0, microsecond=0))
        for layer in LAYERS
        for r in records[layer]
        if r["label"]
    }
    expected = {(layer, i["window_start"]) for i in incidents for layer in i["layers"]}
    assert labelled == expected
    kinds = {i["kind"] for i in incidents}
    assert synthetic.COORDINATED in kinds and len(kinds) > 2


def test_timeline_is_deterministic_for_a_seed():
    def run():
        return synthetic.labelled_timeline(20, 3, 60, 0.2, 0.2, np.random.default_rng(9), START)

    assert run() == run()


# evaluation baseline


@pytest.fixture(scope="module")
def iforest_report():
    return evaluate(DETECTION, CORRELATION, seed=0)


def test_evaluation_report_shape(iforest_report):
    assert set(iforest_report["layers"]) == set(LAYERS)
    assert iforest_report["parameters"]["seed"] == 0
    for metrics in [*iforest_report["layers"].values(), iforest_report["correlation"]]:
        assert metrics["tp"] + metrics["fn"] > 0
        assert 0.0 <= metrics["precision"] <= 1.0


@pytest.mark.parametrize("layer", LAYERS)
def test_isolation_forest_baseline_per_layer(iforest_report, layer):
    metrics = iforest_report["layers"][layer]
    assert metrics["recall"] >= 0.95
    assert metrics["false_positive_rate"] <= 0.02


def test_isolation_forest_baseline_correlation(iforest_report):
    metrics = iforest_report["correlation"]
    assert metrics["recall"] >= 0.95
    assert metrics["precision"] >= 0.6


def test_one_class_svm_baseline():
    report = evaluate(DETECTION | {"detector": "one_class_svm"}, CORRELATION, seed=0)
    for metrics in report["layers"].values():
        assert metrics["recall"] >= 0.95
        assert metrics["false_positive_rate"] <= 0.06
    assert report["correlation"]["recall"] >= 0.95


def test_correlated_false_alarms_stay_low_at_high_record_volume():
    # 60 records per layer per 60 second window, as with one reading per second.
    report = evaluate(DETECTION, CORRELATION, seed=0, windows=300, records_per_window=60)
    assert report["correlation"]["recall"] >= 0.95
    assert report["correlation"]["false_positive_rate"] <= 0.02
