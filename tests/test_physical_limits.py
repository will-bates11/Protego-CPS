"""Physical limits per field: left out of training, flagged at detection (issue #105)."""

import json
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, provenance, synthetic
from protego_cps.cli import main
from protego_cps.detection.anomaly_detection import load_signed_bundle, model_path
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import parse_device_class_file
from protego_cps.feature_config import (
    DEFAULTS,
    beyond_limits,
    layer_definition,
    limits_as_dict,
    parse_features,
)
from protego_cps.layers import LAYERS

NOW = datetime(2026, 1, 2)
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}
SENSOR_LIMITS = {"sensor_1": {"low": 0, "high": 100}, "sensor_3": {"high": 80.5}}


def _features(limits):
    return parse_features(json.dumps({"sensor": {"limits": limits}}))


# The definition


def test_limits_are_read_in_field_order_and_kept_out_of_the_pipeline_definition():
    sensor = _features(SENSOR_LIMITS)["sensor"]
    assert sensor.fields == DEFAULTS["sensor"].fields and sensor.builtin
    assert sensor.limits == (("sensor_1", 0.0, 100.0), ("sensor_3", None, 80.5))
    assert sensor.limits_dict() == {
        "sensor_1": {"low": 0.0, "high": 100.0},
        "sensor_3": {"high": 80.5},
    }
    # The pipeline's definition, and so every model trained without limits, is unchanged.
    assert sensor.as_dict() == DEFAULTS["sensor"].as_dict()
    assert _features({})["sensor"] == DEFAULTS["sensor"]


def test_limits_for_custom_fields_and_in_device_classes():
    flow = layer_definition(
        "sensor", {"fields": ["flow", "level"], "limits": {"level": {"low": -1.5}}}
    )
    assert flow.limits == (("level", -1.5, None),)
    _, class_features = parse_device_class_file(
        json.dumps(
            {
                "boiler": {
                    "sources": ["boiler-*"],
                    "features": {
                        "sensor": {"fields": ["steam"], "limits": {"steam": {"high": 400}}}
                    },
                }
            }
        )
    )
    assert class_features["boiler"]["sensor"].limits == (("steam", None, 400.0),)


@pytest.mark.parametrize(
    "limits, message",
    [
        ([], "must be an object"),
        ({"flow": {"low": 0}}, "'flow' is not one of the layer's fields"),
        ({"sensor_1": {}}, '"low", "high" or both'),
        ({"sensor_1": {"low": 0, "mid": 1}}, '"low", "high" or both'),
        ({"sensor_1": {"low": None}}, 'needs "low", "high" or both'),
        ({"sensor_1": {"low": "0"}}, "low must be a number"),
        ({"sensor_1": {"high": True}}, "high must be a number"),
        ({"sensor_1": {"low": 5, "high": 5}}, "low must be below high"),
        ({"sensor_1": {"low": 6, "high": 5}}, "low must be below high"),
    ],
)
def test_invalid_limits_are_refused(limits, message):
    with pytest.raises(ValueError, match=message):
        _features(limits)


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_limits_are_refused(literal):
    # Python's JSON parser accepts these literals, so they must be refused explicitly.
    text = '{"sensor": {"limits": {"sensor_1": {"low": LIMIT}}}}'.replace("LIMIT", literal)
    with pytest.raises(ValueError, match="must be finite"):
        parse_features(text)


def test_readings_on_a_limit_missing_or_not_numbers_are_not_beyond_it():
    limits = (("a", 0.0, 10.0), ("b", None, 1.0))
    frame = pd.DataFrame(
        {
            "a": [0.0, 10.0, -0.001, 10.001, np.nan, 5.0],
            "b": [1.0, 2.0, 0.0, 0.0, 0.0, "x"],
        }
    )
    assert beyond_limits(frame, limits).tolist() == [
        [False, False],
        [False, True],
        [True, False],
        [True, False],
        [False, False],
        [False, False],
    ]
    # A field the records do not carry is never beyond.
    assert not beyond_limits(frame[["b"]], (("a", 0.0, 1.0),)).any()
    assert limits_as_dict(limits) == {"a": {"low": 0.0, "high": 10.0}, "b": {"high": 1.0}}


# Training


def _history(storage, end=NOW, rows=200, impossible=0, seed=0):
    """rows records per layer; the last `impossible` sensor records read sensor_1 below 0."""
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
            record["source_id"] = "plc-1"
            if layer == "sensor" and i >= rows - impossible:
                record["sensor_1"] = -5.0
        storage.insert_records(layer, records)


@pytest.fixture
def limited(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "FEATURES", _features(SENSOR_LIMITS))
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    return tmp_path


def _bundle(model_dir, layer="sensor"):
    return load_signed_bundle(model_path(str(model_dir), layer), trusted_keys=TRUSTED)


def test_training_leaves_out_records_beyond_the_limits_and_signs_them(storage, limited, caplog):
    _history(storage, impossible=7)
    with caplog.at_level(logging.WARNING):
        main.train_models(storage, SIGNER, now=NOW)
    bundle = _bundle(limited)
    data, config = bundle["provenance"]["data"], bundle["provenance"]["config"]
    assert data["beyond_limits"] == 7 and data["used"] == 193
    assert bundle["train_rows"] == 193
    assert config["limits"] == {
        "sensor_1": {"low": 0.0, "high": 100.0},
        "sensor_3": {"high": 80.5},
    }
    # The training range never holds an impossible reading.
    assert min(bundle["training_range"]["low"]) > 0
    assert "7 records have a reading beyond the configured physical limits" in caplog.text
    # Other layers have no limits and record none.
    network = _bundle(limited, "network")["provenance"]
    assert "limits" not in network["config"] and "beyond_limits" not in network["data"]


def test_records_beyond_the_limits_count_against_the_minimum(storage, limited, monkeypatch):
    monkeypatch.setitem(main.SERVICE, "train_min_records", 150)
    _history(storage, impossible=60)
    with pytest.raises(main.TrainingDataError, match="sensor has 140"):
        main.train_models(storage, SIGNER, now=NOW)


def test_verification_applies_the_limits_recorded_at_training(storage, limited, monkeypatch):
    _history(storage, impossible=7)
    main.train_models(storage, SIGNER, now=NOW)
    bundle = _bundle(limited)
    # Whatever is configured now, the check selects as training did.
    monkeypatch.setattr(main, "FEATURES", DEFAULTS)
    check = provenance.check_training_data(storage, bundle, {})
    assert check.status == "unchanged" and len(check.records) == 193
    malformed = json.loads(json.dumps(bundle["provenance"]))
    malformed["config"]["limits"] = {"sensor_1": {"low": "zero"}}
    check = provenance.check_training_data(storage, {**bundle, "provenance": malformed}, {})
    assert check.status == "unavailable" and "malformed" in check.detail


@pytest.mark.usefixtures("restore_root_logging")
def test_a_model_trained_with_limits_reproduces(storage, limited, trainer_keys, capsys):
    _history(storage, impossible=7)
    main.train_models(storage, main.trainer_signer(), now=NOW)
    path = model_path(str(limited), "sensor")
    assert main.main(["train", "--reproduce", path + ".manifest.json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "identical" and report["records"] == 193


# Detection


def _service(storage, model_dir, features):
    return DetectionService(storage, str(model_dir), TRUSTED, CORRELATION, features=features)


def test_readings_beyond_the_limits_in_force_are_strong_anomalies(storage, limited, caplog):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    # Normal sensor_2 readings are about 50: a limit at 45, set after training,
    # flags them whatever the model, trained without it, makes of them.
    features = _features({"sensor_2": {"high": 45}})
    detector = _service(storage, limited, features)
    assert detector.load_models()
    before = metrics.RECORDS_BEYOND_LIMITS.value(layer="sensor")
    rng = np.random.default_rng(5)
    records = synthetic.normal_records("sensor", 3, rng)
    for i, record in enumerate(records):
        record.update(timestamp=NOW + timedelta(seconds=10 + i), source_id="plc-1")
    storage.insert_records("sensor", records)
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", fetched)
    assert scored["beyond_limits"].all() and scored["is_anomaly"].all()
    assert scored["beyond_fields"].tolist() == [("sensor_2",)] * 3

    with caplog.at_level(logging.WARNING):
        findings = detector.run_until_caught_up(flush=True)
    assert metrics.RECORDS_BEYOND_LIMITS.value(layer="sensor") - before == 3
    assert "beyond the configured physical limits (fields: sensor_2); sources: plc-1" in (
        caplog.text
    )
    (finding,) = [f for f in findings if f["source_id"] == "plc-1"]
    stats = finding["per_layer"]["sensor"]
    assert stats["beyond_limits"] == 3 and stats["strong"]
    # One layer alone is a low finding; a reading the site declared impossible
    # makes it medium, so it is alerted on at the defaults (issue #148).
    assert finding["layers"] == ["sensor"]
    assert finding["severity"] == "medium"


def test_without_limits_nothing_is_flagged_beyond_them(storage, limited):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    detector = _service(storage, limited, DEFAULTS)
    assert detector.load_models()
    records = synthetic.normal_records("sensor", 5, np.random.default_rng(6))
    for i, record in enumerate(records):
        record.update(timestamp=NOW + timedelta(seconds=10 + i), source_id="plc-1")
    storage.insert_records("sensor", records)
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", fetched)
    assert not scored["beyond_limits"].any()
    assert detector._score("sensor", fetched.iloc[:0])["beyond_limits"].empty
