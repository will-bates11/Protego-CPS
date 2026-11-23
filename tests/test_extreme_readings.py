"""Readings near the largest float are scored, not fatal (issue #126)."""

import logging
import sys
from dataclasses import replace
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import provenance, synthetic
from protego_cps.cli import main
from protego_cps.detection.anomaly_detection import load_signed_bundle, model_path
from protego_cps.detection.service import DetectionService
from protego_cps.feature_config import DEFAULTS, LayerFeatures
from protego_cps.ingestion.consumer import parse_message
from protego_cps.layers import FIELDS, LAYERS, MAX_READING
from protego_cps.processing.features import derive_features, fit_layer, score_records

NOW = datetime(2026, 1, 2)
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}
DETECTION = {
    "detector": "deviation",
    "contamination": 0.001,
    "n_estimators": 20,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
LARGEST = sys.float_info.max
# From where a square overflows, to the largest float.
EXTREMES = (1e155, -1e155, 1e308, -1e308, LARGEST, -LARGEST)


def _records(layer, rows=600, seed=0):
    frame = pd.DataFrame(synthetic.normal_records(layer, rows, np.random.default_rng(seed)))
    frame["timestamp"] = pd.date_range("2026-01-01", periods=rows, freq="s")
    frame["source_id"] = "plc-1"
    return frame


def _definitions(layer):
    """Every kind of feature a definition can hold, over the layer's fields."""
    fields = LayerFeatures(fields=FIELDS[layer])
    return {
        "builtin": DEFAULTS[layer],
        "fields": fields,
        "history": replace(
            fields,
            history=(("delta", 1), ("lag", 2), ("rolling_mean", 5), ("rolling_std", 5)),
        ),
        "relations": replace(fields, relations="linear"),
        "dynamics": replace(fields, relations="linear", history=(("lag", 1), ("lag", 5))),
    }


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", ["builtin", "fields", "history", "relations", "dynamics"])
def test_every_pipeline_scores_extreme_readings(layer, kind):
    features = _definitions(layer)[kind]
    train = _records(layer)
    pipeline, _ = fit_layer(layer, DETECTION, train, features)
    for field in FIELDS[layer]:
        for value in EXTREMES:
            probe = _records(layer, rows=40, seed=3)
            probe.loc[20, field] = value
            scored = score_records(pipeline, probe)
            assert np.isfinite(scored["score"]).all(), (field, value)
            assert scored["is_anomaly"].iloc[20], (field, value)
            # The records before it are judged as without it.
            clean = score_records(pipeline, _records(layer, rows=40, seed=3))
            assert scored["is_anomaly"].iloc[:20].tolist() == clean["is_anomaly"].iloc[:20].tolist()


@pytest.mark.parametrize("detector", ["isolation_forest", "one_class_svm"])
def test_the_other_detectors_score_extreme_readings(detector):
    detection = {**DETECTION, "detector": detector, "contamination": 0.01}
    pipeline, _ = fit_layer("sensor", detection, _records("sensor"))

    def score(value):
        probe = _records("sensor", rows=10, seed=3)
        probe.loc[5, "sensor_2"] = value
        return score_records(pipeline, probe)["score"]

    extreme = score(LARGEST)
    assert np.isfinite(extreme).all()
    # Judged as any reading far out is (a forest may not flag one field alone).
    assert extreme.iloc[5] <= score(1e9).iloc[5]


def test_features_are_bounded_and_small_values_untouched():
    probe = _records("sensor", rows=6)
    probe.loc[2, "sensor_1"] = LARGEST
    probe.loc[3, "sensor_1"] = 5e-324
    probe.loc[4, "sensor_2"] = np.nan
    history = replace(DEFAULTS["sensor"], history=(("delta", 1), ("rolling_std", 3)))
    for features in (DEFAULTS["sensor"], history):
        derived = derive_features(probe, "sensor", features.as_dict())
        values = derived.to_numpy()
        assert np.nanmax(np.abs(values)) <= MAX_READING
        assert not np.isinf(values).any()
        assert derived.loc[2, "sensor_1"] == MAX_READING
        assert derived.loc[3, "sensor_1"] == 5e-324
        # A missing reading stays missing, for the imputer.
        assert np.isnan(derived.loc[4, "sensor_2"])
        assert derived.loc[0, "sensor_1"] == probe.loc[0, "sensor_1"]


def test_ingestion_accepts_what_detection_must_then_score():
    """The record that stopped detection is a valid message, so scoring must be total."""
    raw = b'{"sensor_1": 1e308, "sensor_2": 50, "sensor_3": 50, "source_id": "plc-x"}'
    assert parse_message("sensor", raw, 65536)["sensor_1"] == 1e308


# Training


def _history(storage, rows=200, extreme=0, seed=0):
    """rows records per layer of plc-1; the last `extreme` sensor records read 1e308."""
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = NOW - timedelta(minutes=rows - i)
            record["source_id"] = "plc-1"
            if layer == "sensor" and i >= rows - extreme:
                record["sensor_1"] = 1e308
        storage.insert_records(layer, records)


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    return tmp_path


def test_training_leaves_extreme_records_out_and_says_so(storage, model_dir, caplog):
    _history(storage, extreme=3)
    with caplog.at_level(logging.WARNING):
        main.train_models(storage, SIGNER, now=NOW)
    bundle = load_signed_bundle(model_path(str(model_dir), "sensor"), trusted_keys=TRUSTED)
    assert bundle["train_rows"] == 197 and bundle["provenance"]["data"]["used"] == 197
    assert max(bundle["training_range"]["high"]) < 1000
    assert "3 training records have a reading beyond 1e+30 in magnitude" in caplog.text
    assert "sources: plc-1" in caplog.text
    # Verifying selects the same records.
    check = provenance.check_training_data(storage, bundle, {})
    assert check.status == "unchanged" and len(check.records) == 197


# The detection service


def test_one_extreme_record_does_not_stop_detection(storage, model_dir):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    detector = DetectionService(storage, str(model_dir), TRUSTED, CORRELATION)
    assert detector.load_models()
    rng = np.random.default_rng(5)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, 6, rng)
        for i, record in enumerate(records):
            record.update(timestamp=NOW + timedelta(seconds=10 + i), source_id="plc-1")
        storage.insert_records(layer, records)
    storage.insert_records(
        "sensor",
        [
            {
                "sensor_1": 1e308,
                "sensor_2": 50.0,
                "sensor_3": 50.0,
                "timestamp": NOW + timedelta(seconds=12),
                "source_id": "plc-x",
            }
        ],
    )
    attack = [
        {
            **dict(synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)),
            "timestamp": NOW + timedelta(seconds=14),
            "source_id": "plc-2",
        }
        for layer in LAYERS
    ]
    for layer, record in zip(LAYERS, attack, strict=True):
        storage.insert_records(layer, [record])

    findings = detector.run_until_caught_up(flush=True)
    by_source = {f["source_id"]: f for f in findings}
    # The sender is reported, and the attack on another source is still found.
    assert by_source["plc-x"]["layers"] == ["sensor"]
    assert by_source["plc-x"]["per_layer"]["sensor"]["strong"]
    assert set(by_source["plc-2"]["layers"]) == set(LAYERS)
    assert "plc-1" not in by_source
    # And the service goes on.
    assert detector.run_until_caught_up(flush=True) == []
