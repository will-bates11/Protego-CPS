"""Range alerts: readings outside a field's training range, flagged where a site opts in (#121)."""

import json
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.cli import main
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    load_signed_bundle,
    model_path,
    save_model,
)
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import parse_device_class_file
from protego_cps.feature_config import DEFAULTS, layer_definition, parse_features
from protego_cps.layers import LAYERS
from protego_cps.processing.features import outside_extent, training_extent

NOW = datetime(2026, 1, 2)
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}


def _features(alert):
    return parse_features(json.dumps({"sensor": {"range_alert": alert}}))


# The definition


def test_a_range_alert_names_its_fields_and_margin_and_stays_out_of_the_pipeline_definition():
    sensor = _features({"fields": ["sensor_3", "sensor_1"], "margin": 0.25})["sensor"]
    assert sensor.range_alert == (("sensor_1", "sensor_3"), 0.25)
    # The pipeline's definition, and so every model trained without the alert, is unchanged.
    assert sensor.as_dict() == DEFAULTS["sensor"].as_dict()
    assert _features({})["sensor"].range_alert == (DEFAULTS["sensor"].fields, 0.1)
    assert _features({"except": ["sensor_2"], "margin": 0})["sensor"].range_alert == (
        ("sensor_1", "sensor_3"),
        0.0,
    )
    assert DEFAULTS["sensor"].range_alert is None
    assert parse_features("{}")["sensor"].range_alert is None


def test_a_range_alert_for_custom_fields_and_in_device_classes():
    flow = layer_definition(
        "sensor", {"fields": ["flow", "level"], "range_alert": {"fields": ["level"]}}
    )
    assert flow.range_alert == (("level",), 0.1)
    _, class_features = parse_device_class_file(
        json.dumps(
            {
                "boiler": {
                    "sources": ["boiler-*"],
                    "features": {"sensor": {"fields": ["steam"], "range_alert": {"margin": 1}}},
                }
            }
        )
    )
    assert class_features["boiler"]["sensor"].range_alert == (("steam",), 1.0)


@pytest.mark.parametrize(
    "alert, message",
    [
        ([], "must be an object"),
        (True, "must be an object"),
        ({"field": ["sensor_1"]}, "must be an object"),
        ({"fields": ["sensor_1"], "except": ["sensor_2"]}, "not both"),
        ({"fields": []}, "non-empty list"),
        ({"fields": "sensor_1"}, "non-empty list"),
        ({"fields": ["sensor_1", "sensor_1"]}, "each once"),
        ({"fields": [1]}, "non-empty list"),
        ({"fields": ["flow"]}, "'flow' is not one of the layer's fields"),
        ({"except": ["flow"]}, "'flow' is not one of the layer's fields"),
        ({"except": ["sensor_1", "sensor_2", "sensor_3"]}, "leaves no field"),
        ({"margin": -0.1}, "margin must be a number from 0 to 10"),
        ({"margin": 10.5}, "margin must be a number from 0 to 10"),
        ({"margin": "0.1"}, "margin must be a number"),
        ({"margin": True}, "margin must be a number"),
        ({"margin": None}, "margin must be a number"),
    ],
)
def test_an_invalid_range_alert_is_refused(alert, message):
    with pytest.raises(ValueError, match=message):
        _features(alert)


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_a_non_finite_margin_is_refused(literal):
    text = '{"sensor": {"range_alert": {"margin": MARGIN}}}'.replace("MARGIN", literal)
    with pytest.raises(ValueError, match="margin must be a number from 0 to 10"):
        parse_features(text)


# The range


def test_the_extent_is_the_smallest_and_largest_finite_reading_of_each_field():
    frame = pd.DataFrame(
        {
            "sensor_1": [1.0, 5.0, np.nan, 3.0],
            "sensor_2": [np.nan, np.inf, None, np.nan],
            "sensor_3": ["2", "x", "-4", "0"],
        }
    )
    assert training_extent("sensor", frame) == {
        "fields": ["sensor_1", "sensor_2", "sensor_3"],
        "low": [1.0, None, -4.0],
        "high": [5.0, None, 2.0],
    }


def test_readings_just_inside_and_just_outside_the_widened_range():
    extent = {"fields": ["a", "b", "c"], "low": [0.0, None, 5.0], "high": [10.0, None, 5.0]}
    frame = pd.DataFrame(
        {
            # Margin 0.1 widens 0 to 10 to -1 to 11; the bounds themselves are inside.
            "a": [-1.0, -1.0001, 11.0, 11.0001, np.nan, "x", 5.0],
            # No reading in training: never outside.
            "b": [1e9] * 7,
            # Constant in training: any other value is outside, whatever the margin.
            "c": [5.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0001],
        }
    )
    outside = outside_extent(frame, extent, ("a", "b", "c"), 0.1)
    assert outside[:, 0].tolist() == [False, True, False, True, False, False, False]
    assert not outside[:, 1].any()
    assert outside[:, 2].tolist() == [False] * 6 + [True]
    # Without a margin the training minimum and maximum are the bounds.
    assert outside_extent(frame.iloc[:1], extent, ("a",), 0.0).tolist() == [[True]]
    # A field the model does not know, or the records do not carry, is never outside.
    assert not outside_extent(frame, extent, ("d",), 0.1).any()
    assert not outside_extent(frame[["b"]], extent, ("a",), 0.1).any()
    assert outside_extent(frame.iloc[:0], extent, ("a", "c"), 0.1).shape == (0, 2)


# Training and detection


def _history(storage, end=NOW, rows=200, seed=0):
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
            record["source_id"] = "plc-1"
        storage.insert_records(layer, records)


@pytest.fixture
def models(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    return tmp_path


def _bundle(model_dir, layer="sensor"):
    return load_signed_bundle(model_path(str(model_dir), layer), trusted_keys=TRUSTED)


def _service(storage, model_dir, features):
    return DetectionService(storage, str(model_dir), TRUSTED, CORRELATION, features=features)


def _insert(storage, readings, source="plc-1"):
    """Normal sensor records with sensor_2 replaced by `readings`."""
    records = synthetic.normal_records("sensor", len(readings), np.random.default_rng(5))
    for i, (record, reading) in enumerate(zip(records, readings, strict=True)):
        record.update(timestamp=NOW + timedelta(seconds=10 + i), source_id=source)
        record["sensor_2"] = reading
    storage.insert_records("sensor", records)


def test_training_signs_the_extent_of_every_field(storage, models):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    bundle = _bundle(models)
    extent = bundle["training_extent"]
    records = storage.fetch_records("sensor")
    assert extent["fields"] == list(DEFAULTS["sensor"].fields)
    assert extent["low"] == [float(records[f].min()) for f in extent["fields"]]
    assert extent["high"] == [float(records[f].max()) for f in extent["fields"]]
    # A malformed extent is refused like the other fitted values.
    metadata = {**bundle_metadata(bundle), "training_extent": {**extent, "low": extent["low"][:-1]}}
    path = model_path(str(models), "sensor")
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match="malformed training extent") as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=DEFAULTS["sensor"])
    assert info.value.reason == "metadata_mismatch"


def test_a_reading_outside_the_range_of_an_alerted_field_is_a_strong_anomaly(
    storage, models, caplog
):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    extent = _bundle(models)["training_extent"]
    low, high = extent["low"][1], extent["high"][1]
    width = high - low
    # The alert is set after training: it applies to the extent the model saved.
    detector = _service(storage, models, _features({"fields": ["sensor_2"], "margin": 0.5}))
    assert detector.load_models()
    before = metrics.RECORDS_OUTSIDE_RANGE.value(layer="sensor")
    _insert(storage, [high + 0.49 * width, high + 0.51 * width, low - 0.51 * width])
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", fetched)
    assert scored["outside_range"].tolist() == [False, True, True]
    assert scored["is_anomaly"].tolist()[1:] == [True, True]
    assert scored["range_fields"].tolist() == [(), ("sensor_2",), ("sensor_2",)]

    with caplog.at_level(logging.WARNING):
        findings = detector.run_until_caught_up(flush=True)
    assert metrics.RECORDS_OUTSIDE_RANGE.value(layer="sensor") - before == 2
    assert "range alert (fields: sensor_2); sources: plc-1" in caplog.text
    (finding,) = [f for f in findings if f["source_id"] == "plc-1"]
    stats = finding["per_layer"]["sensor"]
    assert stats["outside_range"] == 2 and stats["strong"] and stats["beyond_limits"] == 0


def test_fields_without_the_alert_and_layers_without_one_are_not_flagged(storage, models):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    high = _bundle(models)["training_extent"]["high"][1]
    for features in (DEFAULTS, _features({"except": ["sensor_2"]})):
        detector = _service(storage, models, features)
        assert detector.load_models()
        _insert(storage, [high * 1.5, high * 2])
        fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
        scored = detector._score("sensor", fetched)
        assert not scored["outside_range"].any()
        assert set(scored["range_fields"]) == {()}
        empty = detector._score("sensor", fetched.iloc[:0])
        assert empty["outside_range"].empty and "range_fields" in empty


def test_a_model_trained_before_extents_were_recorded_raises_no_range_alert(
    storage, models, caplog
):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    path = model_path(str(models), "sensor")
    bundle = _bundle(models)
    high = bundle["training_extent"]["high"][1]
    metadata = bundle_metadata(bundle)
    del metadata["training_extent"]
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    detector = _service(storage, models, _features({}))
    assert detector.load_models()
    _insert(storage, [high * 3, high * 3])
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    with caplog.at_level(logging.WARNING):
        scored = detector._score("sensor", fetched)
        detector._score("sensor", fetched)
    assert not scored["outside_range"].any()
    assert caplog.text.count("retrain it for the alert to apply") == 1
