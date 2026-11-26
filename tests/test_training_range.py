"""Readings outside the range a model was trained on, for every model (issue #60)."""

import json

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    model_path,
    save_model,
    train_layer,
)
from protego_cps.detection.service import DetectionService
from protego_cps.evaluation.dataset_evaluation import evaluate_dataset
from protego_cps.evaluation.datasets import Dataset
from protego_cps.feature_config import LayerFeatures
from protego_cps.layers import LAYERS
from protego_cps.processing.detectors import RelationResiduals
from protego_cps.processing.features import outside_training, training_range

DETECTION = {
    "detector": "deviation",
    "contamination": 0.001,
    "n_estimators": 20,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
FIELDS = LayerFeatures(fields=("level", "flow"))
START = pd.Timestamp("2026-01-01 12:00")


def _frame(n, seed=0, level=50.0):
    rng = np.random.default_rng(seed)
    return pd.DataFrame(
        {
            "id": np.arange(1, n + 1),
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="s"),
            "source_id": "plc-1",
            "level": rng.normal(level, 1.0, n),
            "flow": rng.normal(10.0, 0.1, n),
        }
    )


def test_the_range_is_the_relation_models_training_regime():
    train = _frame(5000)
    trained = training_range("sensor", train, FIELDS)
    assert trained["fields"] == ["level", "flow"]
    step = RelationResiduals(fields=[0, 1]).fit(train[["level", "flow"]].to_numpy())
    assert trained["low"] == pytest.approx(list(step.envelope_low_))
    assert trained["high"] == pytest.approx(list(step.envelope_high_))
    # Plain floats, so the range can be signed.
    assert all(type(x) is float for x in trained["low"] + trained["high"])


def test_missing_values_and_fields_without_a_range_are_never_outside():
    train = _frame(2000)
    train.loc[::7, "level"] = np.nan
    train["flow"] = np.nan
    trained = training_range("sensor", train, FIELDS)
    # Missing training values are ignored; a field with none has no range.
    assert trained["low"][0] is not None and trained["low"][1] is None
    probe = pd.DataFrame({"level": [50.0, 500.0, np.nan], "flow": [1e9, 1e9, 1e9]})
    assert outside_training(probe, trained).tolist() == [
        [False, False],
        [True, False],
        [False, False],
    ]
    # A field the records lack is not outside either.
    assert outside_training(probe[["level"]], trained).tolist() == [
        [False, False],
        [True, False],
        [False, False],
    ]


def test_every_model_records_its_training_range(tmp_path):
    train = _frame(3000)
    for detector in ("deviation", "isolation_forest", "one_class_svm"):
        path = str(tmp_path / f"{detector}.skops")
        bundle = train_layer(
            "sensor",
            train.iloc[:500] if detector == "one_class_svm" else train,
            {**DETECTION, "detector": detector, "contamination": 0.01},
            model_path=path,
            signer=SIGNER,
            features=FIELDS,
        )
        loaded = load_layer_model("sensor", path, trusted_keys=TRUSTED, features=FIELDS)
        assert loaded["training_range"] == bundle["training_range"], detector
        assert loaded["training_range"]["fields"] == ["level", "flow"]


@pytest.mark.parametrize(
    "trained",
    [
        "not a range",
        {"fields": ["level", "flow"], "low": [1.0, 2.0]},
        {"fields": ["flow", "level"], "low": [1.0, 2.0], "high": [3.0, 4.0]},
        {"fields": ["level", "flow"], "low": [1.0], "high": [3.0]},
        {"fields": ["level", "flow"], "low": [5.0, 2.0], "high": [3.0, 4.0]},
        {"fields": ["level", "flow"], "low": [True, 2.0], "high": [3.0, 4.0]},
        {"fields": ["level", "flow"], "low": ["1", 2.0], "high": [3.0, 4.0]},
        {"fields": ["level", "flow"], "low": [None, 2.0], "high": [3.0, 4.0]},
        {"fields": ["level", "flow"], "low": [1.0, 2.0], "high": [3.0, 4.0], "extra": 1},
    ],
)
def test_a_malformed_training_range_is_refused(tmp_path, trained):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer(
        "sensor", _frame(1000), DETECTION, model_path=path, signer=SIGNER, features=FIELDS
    )
    metadata = {**bundle_metadata(bundle), "training_range": trained}
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match="malformed training range") as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=FIELDS)
    assert info.value.reason == "metadata_mismatch"


def _service(storage, tmp_path, without_range=False):
    """A detection service with values-only models of the built-in layers."""
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = START - pd.Timedelta(hours=1)
        path = model_path(str(tmp_path), layer)
        bundle = train_layer(layer, records, DETECTION, model_path=path, signer=SIGNER)
        if without_range:
            # As saved before training ranges were recorded.
            metadata = bundle_metadata(bundle)
            del metadata["training_range"]
            save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
    service = DetectionService(
        storage, str(tmp_path), TRUSTED, correlation, clock=lambda: START.to_pydatetime()
    )
    return service, rng


def _store(storage, rng, normal, shifted, offset=0):
    records = synthetic.normal_records("sensor", normal, rng) + [
        {**r, "sensor_2": r["sensor_2"] * 10}
        for r in synthetic.normal_records("sensor", shifted, rng)
    ]
    for i, record in enumerate(records):
        record["timestamp"] = (START + pd.Timedelta(seconds=offset + i)).to_pydatetime()
    storage.insert_records("sensor", records)


def test_readings_outside_the_training_range_are_counted_and_reported_once(
    storage, tmp_path, caplog
):
    service, rng = _service(storage, tmp_path)
    _store(storage, rng, 20, 15)
    with caplog.at_level("INFO"):
        service.run_cycle()
        assert metrics.OUTSIDE_TRAINING.value(layer="sensor") == 15
        _store(storage, rng, 0, 1, offset=300)
        service.run_cycle()
    assert metrics.OUTSIDE_TRAINING.value(layer="sensor") == 16
    # Values-only models have no relation regime.
    assert metrics.RELATION_OUTSIDE.value(layer="sensor") == 0
    notes = [r for r in caplog.records if "outside the range" in r.getMessage()]
    # The first records are noted once; a short burst is no lasting move (#74).
    assert len(notes) == 1 and notes[0].levelname == "INFO"
    assert "15 of 35 sensor records" in notes[0].getMessage()
    assert metrics.SOURCES_OUTSIDE_TRAINING.value(layer="sensor") == 0
    # The flags are counted only: correlation never sees them.
    for frame in service._pending["sensor"]:
        assert "outside_training" not in frame and "outside_fields" not in frame


def test_a_retrained_model_notes_afresh(storage, tmp_path, caplog):
    service, rng = _service(storage, tmp_path)
    _store(storage, rng, 5, 5)
    with caplog.at_level("INFO"):
        service.run_cycle()
        records = pd.DataFrame(synthetic.normal_records("sensor", 2000, rng))
        records["timestamp"] = START - pd.Timedelta(minutes=30)
        train_layer(
            "sensor",
            records,
            DETECTION,
            model_path=model_path(str(tmp_path), "sensor"),
            signer=SIGNER,
        )
        _store(storage, rng, 0, 1, offset=300)
        service.run_cycle()
    warnings = [r for r in caplog.records if "outside the range" in r.getMessage()]
    assert len(warnings) == 2


def test_models_trained_before_ranges_were_recorded_report_nothing(storage, tmp_path, caplog):
    with caplog.at_level("INFO"):
        service, rng = _service(storage, tmp_path, without_range=True)
        _store(storage, rng, 20, 15)
        service.run_cycle()
    assert metrics.OUTSIDE_TRAINING.value(layer="sensor") == 0
    assert metrics.RECORDS_SCORED.value(layer="sensor") == 35
    assert any(
        "trained before training ranges were recorded" in r.getMessage() for r in caplog.records
    )
    assert not any("outside the range" in r.getMessage() for r in caplog.records)


def _dataset(test_level):
    """One stage of two tags; the test split runs at `test_level`."""

    def frame(n, seed, level):
        rng = np.random.default_rng(seed)
        return pd.DataFrame(
            {
                "timestamp": pd.date_range("2026-01-01", periods=n, freq="s"),
                "segment": "a",
                "level": 50 + 5 * np.sin(np.arange(n) / 60) + rng.normal(0, 0.2, n) + level,
                "flow": 10 + rng.normal(0, 0.05, n),
            }
        )

    test = frame(3000, 1, test_level)
    test["timestamp"] += pd.Timedelta(days=1)
    test["attack"] = False
    test.loc[1000:1100, "attack"] = True
    test.loc[1000:1100, "flow"] += 5
    return Dataset("synthetic", "1", frame(6000, 0, 0.0), test, {"p1": ["level", "flow"]}, 1.0, 60)


def test_evaluation_reports_normal_readings_outside_the_training_range():
    same = evaluate_dataset(
        _dataset(0.0), DETECTION, {"alpha": "auto"}, configurations=("per_record",)
    )
    moved = evaluate_dataset(
        _dataset(30.0), DETECTION, {"alpha": "auto"}, configurations=("per_record",)
    )
    assert same["configurations"]["per_record"]["records"]["normal_outside_training"] < 0.01
    assert moved["configurations"]["per_record"]["records"]["normal_outside_training"] > 0.99
    json.dumps(moved)


def test_evaluation_counts_the_sources_that_would_be_warned_about():
    options = {"configurations": ("per_record",), "warn_minutes": 10.0}
    same = evaluate_dataset(_dataset(0.0), DETECTION, {"alpha": "auto"}, **options)
    moved = evaluate_dataset(_dataset(30.0), DETECTION, {"alpha": "auto"}, **options)
    for report, warned in ((same, 0), (moved, 1)):
        records = report["configurations"]["per_record"]["records"]
        assert records["normal_sources"] == 1
        assert records["normal_sources_warned_outside_training"] == warned
    assert moved["parameters"]["training_range_warn_minutes"] == 10.0
