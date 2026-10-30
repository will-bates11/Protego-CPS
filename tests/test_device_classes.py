import json
import logging
import os
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.cli import main
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.detection import alerts
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    class_model_files,
    legacy_model_files,
    load_layer_model,
    model_path,
    remove_model,
    train_layer,
)
from protego_cps.detection.correlation import correlate
from protego_cps.detection.evaluation import evaluate_device_classes
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import (
    MAX_CLASSES,
    MAX_FILE_BYTES,
    DeviceClassifier,
    load_device_classes,
    parse_device_classes,
)
from protego_cps.layers import LAYERS

DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto"}
CLASSES = {"pump": ("pump-*",), "boiler": ("boiler-*", "plc-7")}


# parsing and classification


def test_parse_keeps_file_order_and_drops_repeats():
    classes = parse_device_classes('{"b": ["x-*", "x-*", "y"], "a": ["z"]}')
    assert classes == {"b": ("x-*", "y"), "a": ("z",)}
    assert list(classes) == ["b", "a"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{", "not valid JSON"),
        ("[]", "non-empty JSON object"),
        ("{}", "non-empty JSON object"),
        ('{"Pump": ["p"]}', "lowercase"),
        ('{"../x": ["p"]}', "lowercase"),
        ('{"_x": ["p"]}', "lowercase"),
        ('{"x": "p-*"}', "non-empty list of strings"),
        ('{"x": []}', "non-empty list of strings"),
        ('{"x": [1]}', "non-empty list of strings"),
        ('{"x": ["a/b"]}', "invalid pattern"),
        ('{"x": [""]}', "invalid pattern"),
        ('{"x": ["' + "a" * 129 + '"]}', "invalid pattern"),
        ('{"x": ["plc-7"], "y": ["plc-7"]}', "listed in both 'x' and 'y'"),
    ],
)
def test_parse_rejects_invalid_definitions(text, message):
    with pytest.raises(ValueError, match=message):
        parse_device_classes(text)


def test_parse_limits_class_count():
    text = json.dumps({f"c{i}": ["x"] if i == 0 else [f"s{i}"] for i in range(MAX_CLASSES + 1)})
    with pytest.raises(ValueError, match="more than"):
        parse_device_classes(text)


def test_exact_ids_win_over_globs_and_first_glob_wins():
    classifier = DeviceClassifier(
        {"broad": ("plc-*",), "boiler": ("boiler-*", "plc-7"), "late": ("plc-?",)}
    )
    assert classifier.classify("plc-7") == "boiler"
    assert classifier.classify("plc-8") == "broad"
    assert classifier.classify("boiler-2") == "boiler"
    assert classifier.classify("Boiler-2") is None  # case-sensitive
    assert classifier.classify("pump-1") is None


def test_classify_all_keeps_the_index():
    classifier = DeviceClassifier(CLASSES)
    sources = pd.Series(["pump-1", "x", "boiler-3"], index=[10, 20, 30])
    result = classifier.classify_all(sources)
    assert list(result.index) == [10, 20, 30]
    assert list(result) == ["pump", None, "boiler"]


def test_empty_classifier_is_false():
    assert not DeviceClassifier()
    assert not DeviceClassifier({})
    assert DeviceClassifier(CLASSES)


def test_load_rejects_unreadable_large_and_non_utf8_files(tmp_path):
    with pytest.raises(ValueError, match="cannot be read"):
        load_device_classes(str(tmp_path / "missing.json"))
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="larger than"):
        load_device_classes(str(big))
    latin = tmp_path / "latin.json"
    latin.write_bytes(b'{"x": ["\xe9"]}')
    with pytest.raises(ValueError, match="not UTF-8"):
        load_device_classes(str(latin))


def test_settings_load_device_classes(tmp_path):
    env = {"DB_MOCK": "true"}
    assert load_settings(env).device_classes == {}
    path = tmp_path / "classes.json"
    path.write_text(json.dumps({"pump": ["pump-*"]}))
    assert load_settings({**env, "DEVICE_CLASSES_FILE": str(path)}).device_classes == {
        "pump": ("pump-*",)
    }
    path.write_text('{"Pump": ["x"]}')
    with pytest.raises(ConfigError, match="^DEVICE_CLASSES_FILE is invalid: class name"):
        load_settings({**env, "DEVICE_CLASSES_FILE": str(path)})


# model files


def _records(layer, n, profile="pump", source="pump-1", seed=0, start=datetime(2026, 1, 1)):
    rng = np.random.default_rng(seed)
    rows = synthetic.normal_records(layer, n, rng, profile)
    for i, row in enumerate(rows):
        row.update(id=i + 1, source_id=source, timestamp=start + timedelta(seconds=i))
    return pd.DataFrame(rows)


def test_class_model_paths_and_discovery(tmp_path):
    assert model_path("/m", "sensor", "pump") == os.path.join("/m", "sensor__pump_model.skops")
    for name in (
        "sensor__pump_model.skops",
        "network__boiler-2_model.skops",
        "sensor_model.skops",
        "sensor__Pump_model.skops",
        "other__pump_model.skops",
        "sensor__pump_model.skops.manifest.json",
    ):
        (tmp_path / name).write_text("")
    assert class_model_files(str(tmp_path)) == {
        ("sensor", "pump"): str(tmp_path / "sensor__pump_model.skops"),
        ("network", "boiler-2"): str(tmp_path / "network__boiler-2_model.skops"),
    }
    assert class_model_files(str(tmp_path / "missing")) == {}
    remove_model(str(tmp_path / "sensor__pump_model.skops"))
    assert not (tmp_path / "sensor__pump_model.skops").exists()
    assert not (tmp_path / "sensor__pump_model.skops.manifest.json").exists()
    remove_model(str(tmp_path / "sensor__pump_model.skops"))  # already gone
    # Pickle models of earlier versions are found for conversion and clean-up only.
    for name in ("sensor_model.pkl", "network__boiler-2_model.pkl", "notes.pkl", "x_model.pkl"):
        (tmp_path / name).write_text("")
    assert legacy_model_files(str(tmp_path)) == [
        str(tmp_path / "network__boiler-2_model.pkl"),
        str(tmp_path / "sensor_model.pkl"),
    ]


def test_bundle_device_class_is_checked_on_load(tmp_path):
    path = model_path(str(tmp_path), "sensor", "pump")
    bundle = train_layer(
        "sensor",
        _records("sensor", 200),
        DETECTION,
        model_path=path,
        signer=SIGNER,
        device_class="pump",
    )
    assert bundle["device_class"] == "pump"
    assert load_layer_model("sensor", path, trusted_keys=TRUSTED, device_class="pump")
    with pytest.raises(ModelMismatchError, match="device class 'pump', not None"):
        load_layer_model("sensor", path, trusted_keys=TRUSTED)
    with pytest.raises(ModelMismatchError, match="not 'boiler'"):
        load_layer_model("sensor", path, trusted_keys=TRUSTED, device_class="boiler")


# training


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    directory = tmp_path / "models"
    monkeypatch.setattr(main, "MODEL_DIR", str(directory))
    return directory


def _history(storage, end, sources, rows=200, seed=0):
    rng = np.random.default_rng(seed)
    for source, profile in sources.items():
        for layer in LAYERS:
            records = synthetic.normal_records(layer, rows, rng, profile)
            for i, record in enumerate(records):
                record.update(source_id=source, timestamp=end - timedelta(minutes=rows - i))
            storage.insert_records(layer, records)


def test_train_models_trains_shared_and_class_models(storage, model_dir, monkeypatch, caplog):
    monkeypatch.setattr(main, "DEVICE_CLASSES", CLASSES)
    now = datetime(2026, 1, 2)
    _history(storage, now, {"pump-1": "pump", "boiler-1": "boiler"})
    with caplog.at_level(logging.INFO):
        bundles = main.train_models(storage, SIGNER, now=now)
    for layer in LAYERS:
        assert bundles[layer]["train_rows"] == 400
        assert bundles[layer]["device_class"] is None
        for device_class in ("pump", "boiler"):
            bundle = load_layer_model(
                layer,
                model_path(str(model_dir), layer, device_class),
                trusted_keys=TRUSTED,
                device_class=device_class,
            )
            assert bundle["train_rows"] == 200
    assert "Trained sensor model for device class pump on 200 records" in caplog.text


def test_class_with_too_few_records_falls_back_and_loses_its_old_model(
    storage, model_dir, monkeypatch, caplog
):
    monkeypatch.setattr(main, "DEVICE_CLASSES", CLASSES)
    now = datetime(2026, 1, 2)
    _history(storage, now, {"pump-1": "pump", "boiler-1": "boiler"})
    main.train_models(storage, SIGNER, now=now)
    old_boiler = model_path(str(model_dir), "sensor", "boiler")
    assert os.path.exists(old_boiler)
    # A retired class's model is removed too.
    stale = model_path(str(model_dir), "sensor", "retired")
    with open(stale, "w") as f:
        f.write("")

    storage.clear()
    _history(storage, now, {"pump-1": "pump"})
    _history(storage, now, {"boiler-1": "boiler"}, rows=10)
    with caplog.at_level(logging.INFO):
        # The shared model's data changes a lot (almost no boiler records), which
        # raises its threshold; that is accepted here (see test_screening.py).
        main.train_models(storage, SIGNER, now=now, accept_threshold_change=True)
    assert os.path.exists(model_path(str(model_dir), "sensor", "pump"))
    assert not os.path.exists(old_boiler)
    assert not os.path.exists(stale)
    assert "device class boiler has 10 records (need 50)" in caplog.text
    assert "Removed sensor model for device class boiler" in caplog.text


def test_without_device_classes_only_shared_models_are_trained(storage, model_dir):
    now = datetime(2026, 1, 2)
    _history(storage, now, {"pump-1": "pump", "boiler-1": "boiler"})
    main.train_models(storage, SIGNER, now=now)
    assert class_model_files(str(model_dir)) == {}


# detection service

T_TRAIN = datetime(2026, 1, 2)


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


def _service(storage, model_dir, classes, clock):
    return DetectionService(
        storage, str(model_dir), TRUSTED, CORRELATION, clock=clock, device_classes=classes
    )


HISTORY = {"pump-1": "pump", "boiler-1": "boiler"}
# Enough history that a single severe record passes the strong-anomaly rule.
HISTORY_ROWS = 1000


@pytest.fixture(scope="module")
def trained_dir(tmp_path_factory):
    """Shared and class models trained once for the service tests."""
    from protego_cps.storage.mock_database import MockStorage

    directory = tmp_path_factory.mktemp("trained")
    store = MockStorage(max_rows=100_000)
    _history(store, T_TRAIN, HISTORY, rows=HISTORY_ROWS)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(main, "MODEL_DIR", str(directory))
        patch.setattr(main, "DEVICE_CLASSES", CLASSES)
        patch.setitem(main.SERVICE, "train_max_records", 10_000)
        main.train_models(store, SIGNER, now=T_TRAIN)
    return directory


def _train(storage, model_dir, trained_dir):
    """Give a test the same stored history (same record ids) and a copy of the models."""
    import shutil

    _history(storage, T_TRAIN, HISTORY, rows=HISTORY_ROWS)
    shutil.copytree(trained_dir, model_dir)


def _impersonate(storage, when, seed=5):
    """Pump records carrying values that are normal for a boiler, in every layer."""
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = []
        for i in range(5):
            record = synthetic.normal_record(layer, rng, "boiler" if i == 2 else "pump")
            record.update(source_id="pump-1", timestamp=when + timedelta(seconds=10 * i))
            records.append(record)
        storage.insert_records(layer, records)


def test_class_models_detect_what_the_shared_model_misses(storage, model_dir, trained_dir):
    _train(storage, model_dir, trained_dir)
    when = T_TRAIN + timedelta(minutes=10)
    _impersonate(storage, when)
    clock = Clock(when + timedelta(minutes=5))

    shared_only = _service(storage, model_dir, None, clock)
    shared_findings = shared_only.run_until_caught_up(flush=True)
    assert not any(f["correlated"] for f in shared_findings)

    # Compare on the same records: start the second service without the first's checkpoint.
    storage.checkpoints.clear()
    per_class = _service(storage, model_dir, CLASSES, clock)
    findings = per_class.run_until_caught_up(flush=True)
    correlated = [f for f in findings if f["correlated"]]
    assert len(correlated) == 1
    finding = correlated[0]
    assert finding["source_id"] == "pump-1"
    assert finding["device_class"] == "pump"
    assert finding["layers"] == list(LAYERS)
    pump_trained = per_class.class_bundles[("sensor", "pump")]["trained_at"]
    assert finding["model_versions"]["sensor"] == pump_trained
    assert alerts.build_alert(finding)["device_class"] == "pump"
    for layer in LAYERS:
        assert metrics.CLASS_MODEL_LOADED.matching(layer=layer, device_class="pump") == [1]


def test_unclassified_sources_use_the_shared_model(storage, model_dir, trained_dir):
    _train(storage, model_dir, trained_dir)
    service = _service(storage, model_dir, CLASSES, Clock(T_TRAIN))
    assert service.load_models()
    records = _records("sensor", 3, source="other-9")
    scored = service._score("sensor", records)
    assert scored["device_class"].isna().all()
    records.loc[1, "source_id"] = "boiler-1"
    scored = service._score("sensor", records)
    assert list(scored.index) == list(records.index)
    assert list(scored["device_class"]) == [None, "boiler", None]


def test_each_record_is_checked_against_its_own_models_training_range(
    storage, model_dir, trained_dir
):
    _train(storage, model_dir, trained_dir)
    service = _service(storage, model_dir, CLASSES, Clock(T_TRAIN))
    assert service.load_models()
    boiler = _records("sensor", 4, profile="boiler", source="boiler-1", seed=9)
    scored = service._score("sensor", boiler)
    # Normal for a boiler, and the boiler model was trained on boilers.
    assert not scored["outside_training"].any()
    # The same readings from a pump are outside the pump model's training range.
    scored = service._score("sensor", boiler.assign(source_id="pump-1"))
    assert scored["outside_training"].all()
    assert all("sensor_1" in fields for fields in scored["outside_fields"])


def test_removed_class_model_falls_back_to_shared(storage, model_dir, trained_dir, caplog):
    _train(storage, model_dir, trained_dir)
    service = _service(storage, model_dir, CLASSES, Clock(T_TRAIN))
    service.load_models()
    assert ("sensor", "boiler") in service.class_bundles
    remove_model(model_path(str(model_dir), "sensor", "boiler"))
    with caplog.at_level(logging.INFO):
        assert service.load_models()
    assert ("sensor", "boiler") not in service.class_bundles
    assert metrics.CLASS_MODEL_LOADED.matching(layer="sensor", device_class="boiler") == []
    assert "its sources use the shared model" in caplog.text


def test_rejected_class_model_is_not_used(storage, model_dir, trained_dir):
    _train(storage, model_dir, trained_dir)
    path = model_path(str(model_dir), "network", "pump")
    with open(path, "ab") as f:
        f.write(b"tampered")
    service = _service(storage, model_dir, CLASSES, Clock(T_TRAIN))
    assert service.load_models()  # the shared models are enough
    assert ("network", "pump") not in service.class_bundles
    assert ("sensor", "pump") in service.class_bundles
    assert metrics.MODEL_REJECTED.value(layer="network", reason="model_hash") == 1


def test_class_model_watermark_skips_its_training_records(storage, model_dir, trained_dir):
    _train(storage, model_dir, trained_dir)
    service = _service(storage, model_dir, CLASSES, Clock(T_TRAIN))
    service.load_models()
    for layer in LAYERS:
        last_trained = max(
            bundle["train_last_id"]
            for (bundle_layer, _), bundle in service.class_bundles.items()
            if bundle_layer == layer
        )
        assert service.watermarks[layer] >= last_trained


# correlation


def test_source_calibration_overrides_the_layer_calibration():
    start = datetime(2026, 1, 1)
    frame = pd.DataFrame(
        {
            "id": range(1, 61),
            "timestamp": [start + timedelta(seconds=i) for i in range(60)],
            "source_id": "pump-1",
            "score": [-0.01] * 3 + [0.1] * 57,
            "is_anomaly": [True] * 3 + [False] * 57,
        }
    )
    loose = {"fp_rate": 0.2, "strong_threshold": -1.0}
    tight = {"fp_rate": 0.001, "strong_threshold": -1.0}
    assert correlate({"sensor": frame}, 60, 1, calibration={"sensor": loose}) == []
    findings = correlate(
        {"sensor": frame},
        60,
        1,
        calibration={"sensor": loose},
        source_calibration={"sensor": {"pump-1": tight}},
    )
    assert [f["source_id"] for f in findings] == ["pump-1"]


# evaluation


def test_device_class_evaluation_shows_the_shared_model_failing():
    report = evaluate_device_classes(DETECTION, CORRELATION, seed=0, windows=100)
    assert report["per_class"]["correlation"]["recall"] >= 0.9
    assert report["shared"]["correlation"]["recall"] <= 0.2
    for layer in LAYERS:
        per_class, shared = report["per_class"]["layers"][layer], report["shared"]["layers"][layer]
        assert per_class["recall"] > shared["recall"]
        assert per_class["false_positive_rate"] <= 0.05


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_compares_device_classes(monkeypatch, capsys):
    assert main.main(["evaluate", "--device-classes", "--windows", "20"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert {"shared", "per_class", "parameters"} <= set(report)
