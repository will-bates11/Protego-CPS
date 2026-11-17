import json
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.cli import generate_test_data, main
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.detection import service as service_module
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    load_layer_model,
    model_path,
    train_layer,
)
from protego_cps.detection.evaluation import evaluate_history
from protego_cps.detection.service import DetectionService
from protego_cps.feature_config import (
    DEFAULTS,
    MAX_FILE_BYTES,
    LayerFeatures,
    custom_field_layers,
    load_features,
    parse_features,
)
from protego_cps.ingestion.consumer import MessageRejected, parse_message
from protego_cps.layers import FIELDS, LAYERS
from protego_cps.processing.features import add_history, build_pipeline, derive_features
from protego_cps.storage.mock_database import MockStorage

DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 50,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
T0 = datetime(2026, 1, 1, 12, 0, 0)
CUSTOM = LayerFeatures(
    fields=("temp", "flow"),
    history=(("delta", 0), ("rolling_mean", 3), ("interval", 0)),
)


# definition parsing


def test_defaults_match_the_built_in_features():
    assert DEFAULTS["sensor"].feature_names("sensor") == (
        "sensor_1",
        "sensor_2",
        "sensor_3",
        "sensor_mean",
        "sensor_std",
    )
    assert parse_features("{}") == DEFAULTS
    assert custom_field_layers(DEFAULTS) == []


def test_parse_custom_fields_and_history():
    features = parse_features(
        json.dumps(
            {
                "sensor": {
                    "fields": ["temp", "flow"],
                    "history": [
                        {"type": "delta"},
                        {"type": "rolling_mean", "records": 3},
                        {"type": "interval"},
                    ],
                },
                "network": {"history": [{"type": "rolling_std", "records": 5}]},
            }
        )
    )
    assert features["sensor"] == CUSTOM
    assert CUSTOM.feature_names("sensor") == (
        "temp",
        "flow",
        "temp_delta",
        "flow_delta",
        "temp_mean_3",
        "flow_mean_3",
        "interval_seconds",
    )
    assert CUSTOM.history_depth() == 2
    network = features["network"]
    assert network.builtin and network.fields == FIELDS["network"]
    assert network.feature_names("network")[-3:] == (
        "traffic_1_std_5",
        "traffic_2_std_5",
        "traffic_3_std_5",
    )
    assert features["application"] == DEFAULTS["application"]
    assert custom_field_layers(features) == ["sensor"]
    assert LayerFeatures.from_dict(CUSTOM.as_dict()) == CUSTOM


def test_listing_the_built_in_fields_keeps_the_built_in_features():
    features = parse_features('{"application": {"fields": ["log_1", "log_2"]}}')
    assert features["application"] == DEFAULTS["application"]


@pytest.mark.parametrize(
    ("definition", "message"),
    [
        ("[", "not valid JSON"),
        ("[]", "JSON object keyed by layer"),
        ('{"plc": {}}', "unknown layers: plc"),
        ('{"sensor": []}', "must be an object"),
        ('{"sensor": {"field": ["x"]}}', "unknown keys: field"),
        ('{"sensor": {"fields": []}}', "list of 1 to 128 names"),
        ('{"sensor": {"fields": ["Temp"]}}', "not a valid field name"),
        ('{"sensor": {"fields": ["1x"]}}', "not a valid field name"),
        ('{"sensor": {"fields": ["timestamp"]}}', "not a valid field name"),
        ('{"sensor": {"fields": ["a; drop"]}}', "not a valid field name"),
        ('{"sensor": {"fields": ["a", "a"]}}', "lists a field twice"),
        ('{"sensor": {"history": {}}}', "history must be a list"),
        ('{"sensor": {"history": [{"type": "median"}]}}', "entries need a"),
        ('{"sensor": {"history": [{"type": "rolling_mean"}]}}', "needs .records. and nothing else"),
        ('{"sensor": {"history": [{"type": "rolling_mean", "records": 1}]}}', "2 to 1000"),
        ('{"sensor": {"history": [{"type": "rolling_std", "records": true}]}}', "2 to 1000"),
        ('{"sensor": {"history": [{"type": "delta", "records": 3}]}}', "takes no other keys"),
        ('{"sensor": {"history": [{"type": "delta"}, {"type": "delta"}]}}', "lists delta twice"),
        (
            '{"sensor": {"fields": ["a", "a_delta"], "history": [{"type": "delta"}]}}',
            "clashes with a derived feature",
        ),
    ],
)
def test_parse_rejects_invalid_definitions(definition, message):
    with pytest.raises(ValueError, match=message):
        parse_features(definition)


def test_load_rejects_unreadable_and_large_files(tmp_path):
    with pytest.raises(ValueError, match="cannot be read"):
        load_features(str(tmp_path / "missing.json"))
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="larger than"):
        load_features(str(big))


def test_settings_load_features(tmp_path):
    env = {"DB_MOCK": "true"}
    assert load_settings(env).features == DEFAULTS
    path = tmp_path / "features.json"
    path.write_text('{"sensor": {"fields": ["temp"]}}')
    loaded = load_settings({**env, "FEATURES_FILE": str(path)}).features
    assert loaded["sensor"].fields == ("temp",)
    path.write_text('{"sensor": {"fields": ["Temp"]}}')
    with pytest.raises(ConfigError, match="^FEATURES_FILE is invalid: sensor.fields"):
        load_settings({**env, "FEATURES_FILE": str(path)})


# feature derivation


def _records(rows, source="s1"):
    """rows: (seconds after T0, temp, flow)."""
    return pd.DataFrame(
        {
            "id": range(1, len(rows) + 1),
            "timestamp": [T0 + timedelta(seconds=s) for s, _, _ in rows],
            "source_id": source,
            "temp": [t for _, t, _ in rows],
            "flow": [f for _, _, f in rows],
        }
    )


def test_history_is_per_source_and_in_time_order():
    a = _records([(0, 1.0, 10.0), (2, 2.0, 10.0), (5, 4.0, 10.0)], source="a")
    b = _records([(1, 100.0, 5.0), (3, 90.0, 5.0)], source="b")
    b["id"] += 10
    # Rows arrive interleaved and out of order.
    frame = pd.concat([a.iloc[[2, 0]], b, a.iloc[[1]]], ignore_index=True)
    history = add_history(frame, "sensor", CUSTOM).set_index("id")
    assert np.isnan(history.loc[1, "temp_delta"])
    assert history.loc[2, "temp_delta"] == 1.0 and history.loc[3, "temp_delta"] == 2.0
    assert history.loc[12, "temp_delta"] == -10.0
    assert np.isnan(history.loc[2, "temp_mean_3"])
    assert history.loc[3, "temp_mean_3"] == pytest.approx(7 / 3)
    assert history.loc[3, "interval_seconds"] == 3.0
    assert history.loc[12, "interval_seconds"] == 2.0
    # Input order and columns are kept.
    assert list(add_history(frame, "sensor", CUSTOM)["id"]) == list(frame["id"])


def test_rolling_std_and_missing_timestamps():
    frame = pd.DataFrame({"temp": [1.0, 1.0, 4.0], "flow": [0.0, 0.0, 0.0]})
    std = LayerFeatures(fields=("temp", "flow"), history=(("rolling_std", 3), ("interval", 0)))
    history = add_history(frame, "sensor", std)
    assert history["temp_std_3"].iloc[2] == pytest.approx(np.std([1.0, 1.0, 4.0]))
    assert history["flow_std_3"].iloc[2] == 0.0
    assert history["interval_seconds"].isna().all()


ROLLING = LayerFeatures(fields=("level",), history=(("rolling_mean", 20), ("rolling_std", 20)))


def _direct(values, size):
    """Each window's mean and population deviation, computed on its own values."""
    means = [np.nan] * (size - 1) + [
        np.mean(values[i - size + 1 : i + 1]) for i in range(size - 1, len(values))
    ]
    stds = [np.nan] * (size - 1) + [
        np.std(values[i - size + 1 : i + 1]) for i in range(size - 1, len(values))
    ]
    return np.array(means), np.array(stds)


def test_rolling_features_depend_on_their_window_only():
    """A long varying stretch must not leave rounding in later windows (#109)."""
    rng = np.random.default_rng(0)
    varying = rng.normal(250.0, 40.0, 50_000)
    constant = np.full(200, 251.3)
    values = np.concatenate([varying, constant, rng.normal(250.0, 0.001, 200)])
    frame = pd.DataFrame({"level": values, "source_id": "tank-1"})
    history = add_history(frame, "sensor", ROLLING)
    means, stds = _direct(values, 20)
    np.testing.assert_allclose(history["level_mean_20"], means, rtol=1e-9, equal_nan=True)
    np.testing.assert_allclose(history["level_std_20"], stds, rtol=1e-9, atol=1e-12, equal_nan=True)
    # The constant stretch is exactly constant: deviation 0, mean the value.
    stretch = slice(50_000 + 19, 50_000 + 200)
    assert (history["level_std_20"].to_numpy()[stretch] == 0.0).all()
    assert (history["level_mean_20"].to_numpy()[stretch] == 251.3).all()


def test_rolling_features_are_the_same_from_any_starting_point():
    """Training sees whole windows, the service short batches: same values for the same records."""
    rng = np.random.default_rng(1)
    values = np.concatenate([rng.normal(10.0, 3.0, 5_000), np.full(100, 7.25)])
    frame = pd.DataFrame({"level": values, "source_id": "tank-1"})
    whole = add_history(frame, "sensor", ROLLING)
    tail = add_history(frame.iloc[-150:], "sensor", ROLLING)
    for column in ("level_mean_20", "level_std_20"):
        np.testing.assert_array_equal(
            whole[column].to_numpy()[-131:], tail[column].to_numpy()[-131:]
        )


def test_rolling_windows_stay_within_a_source_and_skip_missing_readings():
    frame = pd.DataFrame(
        {
            "level": [1.0, 2.0, 3.0, 10.0, 20.0, np.nan, 40.0, 50.0, 60.0],
            "source_id": ["a", "a", "a", "b", "b", "b", "b", "b", "b"],
        }
    )
    three = LayerFeatures(fields=("level",), history=(("rolling_mean", 3), ("rolling_std", 3)))
    history = add_history(frame, "sensor", three)
    # a: one full window; b: windows with the missing reading are NaN.
    means = history["level_mean_3"].to_numpy()
    assert np.isnan(means[:2]).all() and means[2] == pytest.approx(2.0)
    assert np.isnan(means[3:8]).all() and means[8] == pytest.approx(50.0)
    stds = history["level_std_3"].to_numpy()
    assert stds[2] == pytest.approx(np.std([1.0, 2.0, 3.0])) and np.isnan(stds[7])
    # A source with fewer records than the window gets NaN only.
    short = add_history(frame.iloc[:2], "sensor", three)
    assert short["level_mean_3"].isna().all() and short["level_std_3"].isna().all()


def test_derive_features_uses_precomputed_history():
    frame = _records([(0, 1.0, 2.0), (1, 3.0, 2.0)])
    enriched = add_history(frame, "sensor", CUSTOM)
    enriched.loc[1, "temp_delta"] = 99.0
    derived = derive_features(enriched, "sensor", CUSTOM.as_dict())
    assert list(derived.columns) == list(CUSTOM.feature_names("sensor"))
    assert derived["temp_delta"].iloc[1] == 99.0
    assert derive_features(frame, "sensor", CUSTOM.as_dict())["temp_delta"].iloc[1] == 2.0


def test_custom_fields_have_no_built_in_features_and_must_be_present():
    frame = pd.DataFrame({"temp": [1.0], "flow": [2.0], "sensor_1": [3.0]})
    plain = LayerFeatures(fields=("temp", "flow"))
    assert list(derive_features(frame, "sensor", plain.as_dict()).columns) == ["temp", "flow"]
    with pytest.raises(ValueError, match="Missing sensor columns: flow"):
        derive_features(frame.drop(columns="flow"), "sensor", plain.as_dict())


def test_pipelines_saved_before_definitions_use_the_built_in_features():
    rng = np.random.default_rng(0)
    frame = pd.DataFrame(synthetic.normal_records("sensor", 5, rng))
    assert list(derive_features(frame, "sensor").columns) == list(
        DEFAULTS["sensor"].feature_names("sensor")
    )


def _history_training(n=400, source="s1", seed=0):
    rng = np.random.default_rng(seed)
    return pd.DataFrame(
        {
            "id": range(1, n + 1),
            "timestamp": [T0 - timedelta(seconds=n - i) for i in range(n)],
            "source_id": source,
            "temp": rng.normal(50, 1, n),
            "flow": rng.normal(5, 0.2, n),
        }
    )


def test_pipeline_trains_and_scores_with_a_custom_definition():
    pipeline = build_pipeline("sensor", DETECTION, CUSTOM).fit(_history_training())
    scores = pipeline.decision_function(_history_training(seed=1))
    assert np.isfinite(scores).all()


# models


def test_model_trained_with_another_definition_is_refused(tmp_path):
    path = model_path(str(tmp_path), "sensor")
    bundle = train_layer(
        "sensor",
        _history_training(),
        DETECTION,
        model_path=path,
        signer=SIGNER,
        features=CUSTOM,
    )
    assert bundle["features"] == CUSTOM.as_dict()
    assert load_layer_model("sensor", path, trusted_keys=TRUSTED, features=CUSTOM)
    with pytest.raises(ModelMismatchError) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED)
    message = str(info.value)
    assert "trained on features [temp, flow, temp_delta" in message
    assert "[sensor_1, sensor_2, sensor_3, sensor_mean, sensor_std]" in message
    assert "retrain with `protego-cps train`" in message


def test_train_models_uses_the_configured_definition(storage, tmp_path, monkeypatch):
    fields = {**{layer: FIELDS[layer] for layer in LAYERS}, "sensor": CUSTOM.fields}
    store = MockStorage(fields=fields)
    for layer in LAYERS:
        if layer == "sensor":
            records = _history_training(200).drop(columns="id").to_dict("records")
        else:
            rng = np.random.default_rng(0)
            records = synthetic.normal_records(layer, 200, rng)
            for i, record in enumerate(records):
                record["timestamp"] = T0 - timedelta(seconds=200 - i)
        store.insert_records(layer, records)
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    monkeypatch.setattr(main, "FEATURES", {**DEFAULTS, "sensor": CUSTOM})
    bundles = main.train_models(store, SIGNER, now=T0)
    assert bundles["sensor"]["feature_names"] == list(CUSTOM.feature_names("sensor"))
    assert bundles["network"]["features"] == DEFAULTS["network"].as_dict()


def test_training_skips_records_without_the_configured_fields(tmp_path, monkeypatch, caplog):
    fields = {**{layer: FIELDS[layer] for layer in LAYERS}, "sensor": CUSTOM.fields}
    store = MockStorage(fields=fields)
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, 100, rng)
        for i, record in enumerate(records):
            record["timestamp"] = T0 - timedelta(seconds=300 - i)
        store.insert_records(layer, records)
    # Sensor records stored before the fields changed have none of them.
    store.insert_records("sensor", _history_training(60).drop(columns="id").to_dict("records"))
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    monkeypatch.setattr(main, "FEATURES", {**DEFAULTS, "sensor": CUSTOM})
    with caplog.at_level(logging.WARNING):
        bundles = main.train_models(store, SIGNER, now=T0)
    assert bundles["sensor"]["train_rows"] == 60
    assert "sensor: 100 records lack configured fields" in caplog.text


# ingestion and storage


def test_messages_are_validated_against_the_configured_fields():
    raw = json.dumps({"temp": 1.5, "flow": 2}).encode()
    assert parse_message("sensor", raw, 1000, fields=("temp", "flow")) == {
        "temp": 1.5,
        "flow": 2.0,
        "source_id": "unknown",
    }
    with pytest.raises(MessageRejected, match="missing_field"):
        parse_message("sensor", json.dumps({"temp": 1.5}).encode(), 1000, fields=("temp", "flow"))
    with pytest.raises(MessageRejected, match="non_numeric_value"):
        parse_message(
            "sensor", json.dumps({"temp": "x", "flow": 1}).encode(), 1000, ("temp", "flow")
        )


def test_mock_storage_round_trips_configured_fields():
    store = MockStorage(fields={"sensor": ("temp", "flow"), "network": (), "application": ()})
    store.insert_records("sensor", [{"temp": 1.0, "flow": 2.0}, {"temp": 3.0, "extra": 9.0}])
    frame = store.fetch_records("sensor")
    assert list(frame.columns) == ["id", "timestamp", "source_id", "temp", "flow"]
    assert frame["temp"].tolist() == [1.0, 3.0]
    assert frame["flow"].iloc[0] == 2.0 and np.isnan(frame["flow"].iloc[1])


# detection service


def _service(storage, model_dir, features, clock_time=T0 + timedelta(hours=1)):
    return DetectionService(
        storage,
        str(model_dir),
        TRUSTED,
        CORRELATION,
        clock=lambda: clock_time,
        features=features,
    )


def test_service_continues_history_across_batches(tmp_path):
    features = {**DEFAULTS, "sensor": CUSTOM}
    store = MockStorage(fields={layer: f.fields for layer, f in features.items()})
    service = _service(store, tmp_path, features)
    first = _records([(0, 1.0, 1.0), (1, 2.0, 1.0), (2, 4.0, 1.0)])
    second = _records([(3, 8.0, 1.0)])
    second["id"] = 4
    service._with_history("sensor", first)
    enriched = service._with_history("sensor", second)
    assert list(enriched.index) == list(second.index)
    assert enriched["temp_delta"].iloc[0] == 4.0
    assert enriched["temp_mean_3"].iloc[0] == pytest.approx((2 + 4 + 8) / 3)
    assert enriched["interval_seconds"].iloc[0] == 1.0
    # Only as many records per source as the history needs are kept.
    assert len(service._tails[("sensor", None)]) == CUSTOM.history_depth()


def test_service_keeps_history_for_a_bounded_number_of_sources(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "MAX_HISTORY_SOURCES", 3)
    features = {**DEFAULTS, "sensor": CUSTOM}
    store = MockStorage(fields={layer: f.fields for layer, f in features.items()})
    service = _service(store, tmp_path, features)
    frames = [_records([(i, float(i), 1.0)], source=f"s{i}").assign(id=i + 1) for i in range(5)]
    service._with_history("sensor", pd.concat(frames, ignore_index=True))
    assert sorted(service._tails[("sensor", None)]["source_id"]) == ["s2", "s3", "s4"]


def test_service_scores_with_a_history_model_and_refuses_a_mismatch(tmp_path, caplog):
    features = {**DEFAULTS, "sensor": CUSTOM}
    store = MockStorage(fields={layer: f.fields for layer, f in features.items()})
    for layer in LAYERS:
        if layer == "sensor":
            training = _history_training()
        else:
            rng = np.random.default_rng(1)
            training = pd.DataFrame(synthetic.normal_records(layer, 300, rng))
            training.insert(0, "id", range(1, 301))
            training["timestamp"] = T0 - timedelta(minutes=10)
        # Without ids the models set no watermark, so every stored record is scored.
        train_layer(
            layer,
            training.drop(columns="id"),
            DETECTION,
            model_path=model_path(str(tmp_path), layer),
            signer=SIGNER,
            features=features[layer],
        )
    service = _service(store, tmp_path, features)
    assert service.load_models()
    store.insert_records(
        "sensor",
        [
            {"temp": 50.0 + i * 0.1, "flow": 5.0, "timestamp": T0 + timedelta(seconds=i)}
            for i in range(5)
        ],
    )
    service.run_cycle()
    assert metrics.RECORDS_SCORED.value(layer="sensor") == 5

    with caplog.at_level(logging.ERROR):
        mismatched = _service(store, tmp_path, DEFAULTS)
        assert not mismatched.load_models()
    assert "trained on features [temp, flow" in caplog.text
    assert metrics.MODEL_REJECTED.value(layer="sensor", reason="metadata_mismatch") == 1


# commands


@pytest.mark.usefixtures("restore_root_logging")
def test_generator_and_demo_refuse_custom_fields(monkeypatch, capsys):
    custom = {**DEFAULTS, "sensor": CUSTOM}
    monkeypatch.setattr(generate_test_data, "FEATURES", custom)
    assert generate_test_data.main(["--rounds", "1"]) == 2
    assert "sensor (FEATURES_FILE): flow, temp" in capsys.readouterr().err
    # Fields among the built-in ones are sent, so they do not stop the generator.
    fewer = {**DEFAULTS, "sensor": LayerFeatures(fields=("sensor_2", "sensor_1"))}
    assert generate_test_data.unsendable_fields([None, "device-1"], fewer, {}, {}) == []
    monkeypatch.setattr(main, "FEATURES", custom)
    assert main.main(["demo"]) == 2


def test_history_evaluation_detects_what_per_record_features_miss():
    report = evaluate_history(DETECTION, seed=2, records=3000)
    per_record, history = report["per_record"], report["history"]
    for scenario in ("slow_drift", "frozen_sensor"):
        assert per_record[scenario]["episodes_detected"] == 0
        assert history[scenario]["episodes_detected"] >= history[scenario]["episodes"] / 2
        assert history[scenario]["record_recall"] > per_record[scenario]["record_recall"]
    assert history["false_positive_rate"] <= 0.02


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_history_command(monkeypatch, capsys):
    assert main.main(["evaluate", "--history", "--windows", "100"]) == 0
    assert {"per_record", "history"} <= set(json.loads(capsys.readouterr().out))
    assert main.main(["evaluate", "--history", "--windowing"]) == 2
