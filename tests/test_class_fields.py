"""Device classes with their own fields in a layer (#53)."""

import json
import logging
import os
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, provenance, synthetic
from protego_cps.cli import main
from protego_cps.config.settings import load_settings
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    load_layer_model,
    load_signed_bundle,
    model_path,
    remove_model,
)
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import (
    DeviceClassifier,
    parse_device_class_file,
    parse_device_classes,
)
from protego_cps.feature_config import DEFAULTS, model_features, separate_classes, stored_fields
from protego_cps.ingestion import consumer
from protego_cps.layers import LAYERS
from protego_cps.model_signing import Signer, TrustedKeys
from protego_cps.status_server import ServiceStatus
from protego_cps.storage import set_storage
from protego_cps.storage.mock_database import MockStorage

NOW = datetime(2026, 1, 2)
CLASS_FILE = {
    "boiler": {
        "sources": ["boiler-*"],
        "features": {
            "sensor": {
                "fields": ["steam", "drum"],
                "history": [{"type": "rolling_mean", "records": 5}],
            }
        },
    },
    "turbine": {
        "sources": ["turbine-*"],
        "features": {"sensor": {"fields": ["speed", "vibration", "load"]}},
    },
}
# Normal operation of each class's own sensor fields: (mean, standard deviation).
PROFILES = {
    "boiler": {"steam": (300.0, 3.0), "drum": (50.0, 1.0)},
    "turbine": {"speed": (3000.0, 10.0), "vibration": (1.0, 0.1), "load": (80.0, 2.0)},
}
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}


def parsed():
    return parse_device_class_file(json.dumps(CLASS_FILE))


@pytest.fixture
def classes(monkeypatch, tmp_path):
    """Configure CLASS_FILE, a store that keeps every class's fields, and MODEL_DIR."""
    patterns, class_features = parsed()
    monkeypatch.setattr(main, "DEVICE_CLASSES", patterns)
    monkeypatch.setattr(main, "CLASS_FEATURES", class_features)
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path / "models"))
    store = MockStorage(max_rows=100_000, fields=stored_fields(DEFAULTS, class_features))
    set_storage(store)
    yield store, patterns, class_features
    set_storage(None)


def own_records(device_class, n, rng, end=NOW, source=None, shift=0.0):
    source = source or f"{device_class}-1"
    records = []
    for i in range(n):
        record = {name: rng.normal(mean, sd) for name, (mean, sd) in PROFILES[device_class].items()}
        first = next(iter(record))
        record[first] += shift
        record.update(source_id=source, timestamp=end - timedelta(minutes=n - i))
        records.append(record)
    return records


def history(storage, sources, rows=200, end=NOW, seed=0):
    """Each source's records in every layer: its class's own sensor fields, else the layer's."""
    rng = np.random.default_rng(seed)
    for source in sources:
        device_class = source.split("-")[0]
        for layer in LAYERS:
            if layer == "sensor" and device_class in PROFILES:
                records = own_records(device_class, rows, rng, end, source)
            else:
                records = synthetic.normal_records(layer, rows, rng)
                for i, record in enumerate(records):
                    record.update(source_id=source, timestamp=end - timedelta(minutes=rows - i))
            storage.insert_records(layer, records)


# The definition


def test_a_class_can_define_its_own_fields_per_layer():
    patterns, class_features = parsed()
    assert patterns == {"boiler": ("boiler-*",), "turbine": ("turbine-*",)}
    assert set(class_features) == {"boiler", "turbine"}
    boiler = class_features["boiler"]["sensor"]
    assert boiler.fields == ("steam", "drum") and not boiler.builtin
    assert boiler.history_names() == ("steam_mean_5", "drum_mean_5")
    assert "network" not in class_features["boiler"]


def test_the_list_form_is_unchanged_and_so_is_its_digest():
    text = '{"pump": ["pump-*"], "boiler": {"sources": ["boiler-*", "plc-7"]}}'
    patterns, class_features = parse_device_class_file(text)
    assert patterns == {"pump": ("pump-*",), "boiler": ("boiler-*", "plc-7")}
    assert class_features == {}
    # Models trained with the list form keep matching (see provenance).
    listed = parse_device_classes('{"pump": ["pump-*"], "boiler": ["boiler-*", "plc-7"]}')
    assert provenance.device_classes_digest(patterns) == provenance.device_classes_digest(listed)


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"features": {}}, '"sources"'),
        ({"sources": ["b-*"], "other": 1}, '"sources"'),
        ({"sources": "b-*"}, "non-empty list of strings"),
        ({"sources": ["b-*"], "features": []}, "non-empty object keyed by layer"),
        ({"sources": ["b-*"], "features": {"plc": {"fields": ["a"]}}}, "unknown layers: plc"),
        ({"sources": ["b-*"], "features": {"sensor": {"history": []}}}, 'needs "fields"'),
        ({"sources": ["b-*"], "features": {"sensor": {"fields": ["Bad"]}}}, "valid field name"),
        ({"sources": ["b-*"], "features": {"sensor": {"fields": ["id"]}}}, "valid field name"),
        (
            {"sources": ["b-*"], "features": {"sensor": {"fields": ["a"], "history": [{}]}}},
            "class 'b' features.sensor.history",
        ),
        (
            {"sources": ["b-*"], "features": {"sensor": {"fields": ["a"], "relations": "x"}}},
            "relations must be",
        ),
    ],
)
def test_invalid_class_definitions_are_refused(entry, message):
    with pytest.raises(ValueError, match=message.replace("(", r"\(")):
        parse_device_class_file(json.dumps({"b": entry}))


def test_settings_load_class_features(tmp_path):
    path = tmp_path / "classes.json"
    path.write_text(json.dumps(CLASS_FILE))
    settings = load_settings({"DB_MOCK": "true", "DEVICE_CLASSES_FILE": str(path)})
    assert settings.device_classes == parsed()[0]
    assert settings.class_features["turbine"]["sensor"].fields == ("speed", "vibration", "load")
    assert load_settings({"DB_MOCK": "true"}).class_features == {}


def test_each_model_has_its_own_fields_and_storage_keeps_them_all():
    _, class_features = parsed()
    assert model_features(DEFAULTS, class_features, "sensor", "boiler").fields == ("steam", "drum")
    assert model_features(DEFAULTS, class_features, "network", "boiler") == DEFAULTS["network"]
    assert model_features(DEFAULTS, class_features, "sensor", None) == DEFAULTS["sensor"]
    assert model_features(DEFAULTS, class_features, "sensor", "pump") == DEFAULTS["sensor"]
    assert separate_classes(DEFAULTS, class_features, "sensor") == ("boiler", "turbine")
    assert separate_classes(DEFAULTS, class_features, "network") == ()
    fields = stored_fields(DEFAULTS, class_features)
    assert fields["sensor"] == (
        "sensor_1",
        "sensor_2",
        "sensor_3",
        "steam",
        "drum",
        "speed",
        "vibration",
        "load",
    )
    assert fields["network"] == DEFAULTS["network"].fields


def test_a_class_with_the_layers_fields_is_not_separate():
    same = {
        "pump": {
            "sources": ["p-*"],
            "features": {
                "sensor": {
                    "fields": list(DEFAULTS["sensor"].fields),
                    "history": [{"type": "delta"}],
                }
            },
        }
    }
    _, class_features = parse_device_class_file(json.dumps(same))
    assert separate_classes(DEFAULTS, class_features, "sensor") == ()
    assert model_features(DEFAULTS, class_features, "sensor", "pump").history == (("delta", 0),)


# Ingestion


@pytest.fixture
def ingest_classes(monkeypatch):
    patterns, class_features = parsed()
    monkeypatch.setattr(consumer, "CLASSIFIER", DeviceClassifier(patterns))
    monkeypatch.setattr(consumer, "CLASS_FEATURES", class_features)


def message(**values):
    return json.dumps(values).encode()


@pytest.mark.usefixtures("ingest_classes")
def test_ingestion_checks_each_source_against_its_class_fields():
    boiler = consumer.parse_message(
        "sensor", message(source_id="boiler-1", steam=301.5, drum=50), 1000
    )
    assert boiler == {"steam": 301.5, "drum": 50.0, "source_id": "boiler-1"}
    turbine = consumer.parse_message(
        "sensor", message(source_id="turbine-2", speed=3000, vibration=1, load=80), 1000
    )
    assert set(turbine) == {"speed", "vibration", "load", "source_id"}
    # A source outside the classes carries the layer's fields; other layers are unchanged.
    plain = consumer.parse_message(
        "sensor", message(source_id="plc-1", sensor_1=1, sensor_2=2, sensor_3=3), 1000
    )
    assert set(plain) == {"sensor_1", "sensor_2", "sensor_3", "source_id"}
    network = consumer.parse_message(
        "network", message(source_id="boiler-1", traffic_1=1, traffic_2=2, traffic_3=3), 1000
    )
    assert set(network) == {"traffic_1", "traffic_2", "traffic_3", "source_id"}


def test_ingestion_classifies_as_training_does(monkeypatch):
    # "plc-*" comes first, so plc-boiler is a plc source everywhere, not a boiler one.
    text = json.dumps(
        {"plc": ["plc-*"], "boiler": {**CLASS_FILE["boiler"], "sources": ["*boiler"]}}
    )
    patterns, class_features = parse_device_class_file(text)
    monkeypatch.setattr(consumer, "CLASSIFIER", DeviceClassifier(patterns))
    monkeypatch.setattr(consumer, "CLASS_FEATURES", class_features)
    assert consumer.required_fields("sensor", "plc-boiler") == DEFAULTS["sensor"].fields
    assert consumer.required_fields("sensor", "east-boiler") == ("steam", "drum")


@pytest.mark.usefixtures("ingest_classes")
@pytest.mark.parametrize(
    ("values", "reason"),
    [
        # The layer's fields do not stand in for the class's.
        ({"source_id": "boiler-1", "sensor_1": 1, "sensor_2": 2, "sensor_3": 3}, "missing_field"),
        ({"source_id": "boiler-1", "steam": 300}, "missing_field"),
        # Another class's fields neither.
        ({"source_id": "boiler-1", "speed": 1, "vibration": 1, "load": 1}, "missing_field"),
        ({"source_id": "turbine-1", "steam": 300, "drum": 50}, "missing_field"),
        ({"source_id": "plc-1", "steam": 300, "drum": 50}, "missing_field"),
        ({"source_id": "boiler-1", "steam": "hot", "drum": 50}, "non_numeric_value"),
        ({"source_id": "boiler 1", "steam": 300, "drum": 50}, "invalid_source_id"),
        ({"source_id": 7, "steam": 300, "drum": 50}, "invalid_source_id"),
    ],
)
def test_ingestion_rejects_messages_missing_their_class_fields(values, reason):
    with pytest.raises(consumer.MessageRejected, match=reason):
        consumer.parse_message("sensor", message(**values), 1000)


def test_storage_keeps_each_class_fields(classes):
    store, _, _ = classes
    store.insert_records(
        "sensor",
        [
            {"source_id": "boiler-1", "steam": 300.0, "drum": 50.0, "timestamp": NOW},
            {
                "source_id": "turbine-1",
                "speed": 3000.0,
                "vibration": 1.0,
                "load": 80.0,
                "timestamp": NOW,
            },
        ],
    )
    frame = store.fetch_records("sensor")
    assert frame.loc[0, "steam"] == 300.0 and np.isnan(frame.loc[0, "speed"])
    assert frame.loc[1, "load"] == 80.0 and np.isnan(frame.loc[1, "drum"])


# The test data generator (#95)

PUMPS = {"sources": ["device-*"], "features": {"sensor": {"fields": ["flow", "head"]}}}
# (class file, --sources, whether ingestion accepts every generated message)
GENERATOR_CASES = [
    ({"pump": PUMPS}, 2, False),
    # Only device-3 is a pump: refused once the run includes it.
    ({"pump": {**PUMPS, "sources": ["device-3"]}}, 2, True),
    ({"pump": {**PUMPS, "sources": ["device-3"]}}, 3, False),
    # A class that matches no generated source, or has no fields of its own.
    ({"pump": {**PUMPS, "sources": ["pump-*"]}}, 3, True),
    ({"pump": ["device-*"]}, 3, True),
    # Own fields the generator sends anyway.
    ({"pump": {**PUMPS, "features": {"sensor": {"fields": ["sensor_3", "sensor_1"]}}}}, 2, True),
    # Without --sources, messages have no source_id and are classified as "unknown".
    ({"pump": {**PUMPS, "sources": ["*"]}}, 0, False),
    ({"pump": PUMPS}, 0, True),
]


@pytest.mark.parametrize(("class_file", "sources", "accepted"), GENERATOR_CASES)
def test_the_generator_refuses_exactly_what_ingestion_would_reject(
    monkeypatch, class_file, sources, accepted
):
    from protego_cps.cli import generate_test_data as gen

    patterns, class_features = parse_device_class_file(json.dumps(class_file))
    missing = gen.unsendable_fields(gen.source_ids(sources), DEFAULTS, class_features, patterns)
    assert (missing == []) == accepted
    # Ingestion's own validation agrees on every message the run would send.
    monkeypatch.setattr(consumer, "CLASSIFIER", DeviceClassifier(patterns))
    monkeypatch.setattr(consumer, "CLASS_FEATURES", class_features)
    rng = np.random.default_rng(0)
    rejected = 0
    for source in gen.source_ids(sources):
        for layer, payload in gen.build_round(rng, 0.0, source).items():
            try:
                consumer.parse_message(layer, json.dumps(payload).encode(), 10_000)
            except consumer.MessageRejected as e:
                assert str(e) == "missing_field"
                rejected += 1
    assert (rejected == 0) == accepted


@pytest.mark.usefixtures("restore_root_logging")
def test_the_generator_names_the_class_and_fields_and_sends_nothing(monkeypatch, capsys):
    from protego_cps.cli import generate_test_data as gen

    patterns, class_features = parse_device_class_file(json.dumps({"pump": PUMPS}))
    monkeypatch.setattr(gen, "DEVICE_CLASSES", patterns)
    monkeypatch.setattr(gen, "CLASS_FEATURES", class_features)
    runs = []

    async def record(*args):
        runs.append(args)

    monkeypatch.setattr(gen, "send_test_data", record)
    assert gen.main(["--sources", "2", "--rounds", "1"]) == 2
    assert "sensor (device class pump): flow, head" in capsys.readouterr().err
    assert runs == []
    # Sources outside the class are fine.
    monkeypatch.setattr(gen, "DEVICE_CLASSES", {"pump": ("pump-*",)})
    assert gen.main(["--sources", "2", "--rounds", "1"]) == 0
    assert len(runs) == 1


# Training


def test_each_class_is_trained_on_its_own_fields(classes, caplog):
    store, _, _ = classes
    history(store, ["boiler-1", "turbine-1"])
    with caplog.at_level(logging.INFO):
        bundles = main.train_models(store, SIGNER, now=NOW)
    # Every sensor source has its own fields, so no shared sensor model is trained.
    assert "sensor" not in bundles and set(bundles) == {"network", "application"}
    assert "no shared model is trained; their records are not scored" in caplog.text
    assert "lack configured fields" not in caplog.text
    models = main.MODEL_DIR
    for device_class, fields in (
        ("boiler", ["steam", "drum"]),
        ("turbine", ["speed", "vibration", "load"]),
    ):
        bundle = load_signed_bundle(
            model_path(models, "sensor", device_class), trusted_keys=TRUSTED
        )
        assert bundle["features"]["fields"] == fields
        assert bundle["train_rows"] == 200
        data = bundle["provenance"]["data"]
        assert (data["fetched"], data["skipped"], data["used"]) == (400, 0, 200)
        assert "separate_classes" not in bundle["provenance"]["config"]
    boiler = load_signed_bundle(model_path(models, "sensor", "boiler"), trusted_keys=TRUSTED)
    assert "steam_mean_5" in boiler["feature_names"]
    # Layers the classes do not define keep shared models over every source.
    assert bundles["network"]["train_rows"] == 400


def test_a_class_model_with_other_fields_is_refused(classes):
    store, _, class_features = classes
    history(store, ["boiler-1", "turbine-1"])
    main.train_models(store, SIGNER, now=NOW)
    path = model_path(main.MODEL_DIR, "sensor", "boiler")
    load_layer_model(
        "sensor",
        path,
        trusted_keys=TRUSTED,
        device_class="boiler",
        features=class_features["boiler"]["sensor"],
    )
    with pytest.raises(ModelMismatchError):
        load_layer_model(
            "sensor",
            path,
            trusted_keys=TRUSTED,
            device_class="boiler",
            features=class_features["turbine"]["sensor"],
        )


def _public_pem(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _model_checks():
    checks = ServiceStatus(10, ingest=False).checks()
    return {layer: checks[f"model_{layer}"] for layer in LAYERS}


def test_a_layer_with_only_class_models_is_ready(classes, tmp_path):
    """Issue #172: detection scored the layer while /readyz said it had no model."""
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"])
    key = Ed25519PrivateKey.generate()
    main.train_models(store, Signer.from_private_key(key), now=NOW)
    assert not os.path.exists(model_path(main.MODEL_DIR, "sensor"))
    trusted_file = tmp_path / "trusted.pem"
    trusted_file.write_bytes(_public_pem(key))
    models = ModelSet(
        main.MODEL_DIR,
        TrustedKeys(str(trusted_file)),
        DeviceClassifier(patterns),
        class_features=class_features,
    )
    assert _model_checks() == dict.fromkeys(LAYERS, False)
    assert models.load()
    assert _model_checks() == dict.fromkeys(LAYERS, True)
    # One class model is enough; without any, the layer cannot be scored.
    remove_model(model_path(main.MODEL_DIR, "sensor", "boiler"))
    assert models.load() and _model_checks()["sensor"]
    # The key that signed the last one is revoked.
    trusted_file.write_bytes(_public_pem(Ed25519PrivateKey.generate()))
    os.utime(trusted_file, ns=(1, 1))
    assert not models.load()
    assert _model_checks() == dict.fromkeys(LAYERS, False)


def test_a_class_model_sharing_the_layers_fields_does_not_make_it_ready(classes, monkeypatch):
    """Issue #172: the other sources of the layer would have no model."""
    store, _, _ = classes
    history(store, ["plc-1", "plc-2"])
    patterns = {"plc": ("plc-1",)}
    monkeypatch.setattr(main, "DEVICE_CLASSES", patterns)
    monkeypatch.setattr(main, "CLASS_FEATURES", {})
    main.train_models(store, SIGNER, now=NOW)
    remove_model(model_path(main.MODEL_DIR, "sensor"))
    models = ModelSet(main.MODEL_DIR, TRUSTED, DeviceClassifier(patterns))
    assert not models.load()
    assert ("sensor", "plc") in models.class_bundles
    assert _model_checks() == {"sensor": False, "network": True, "application": True}


def test_the_shared_model_leaves_out_classes_with_their_own_fields(classes):
    store, patterns, _ = classes
    history(store, ["boiler-1", "turbine-1", "plc-1"])
    bundles = main.train_models(store, SIGNER, now=NOW)
    shared = bundles["sensor"]
    assert shared["train_rows"] == 200
    assert shared["provenance"]["config"]["separate_classes"] == ["boiler", "turbine"]
    data = shared["provenance"]["data"]
    assert (data["fetched"], data["skipped"], data["used"]) == (600, 0, 200)
    check = provenance.check_training_data(store, shared, patterns)
    assert check.status == "unchanged", check.detail
    # Its records depend on the classes, which must be as they were.
    changed = {**patterns, "boiler": ("boiler-*", "plc-*")}
    assert provenance.check_training_data(store, shared, changed).status == "unavailable"


@pytest.mark.usefixtures("restore_root_logging")
def test_class_models_verify_and_reproduce(classes, capsys):
    store, _, _ = classes
    history(store, ["boiler-1", "turbine-1", "plc-1"])
    main.train_models(store, SIGNER, now=NOW)
    keys = main.verification_keys(signer=SIGNER)
    for device_class in ("boiler", "turbine", None):
        path = model_path(main.MODEL_DIR, "sensor", device_class)
        bundle = load_signed_bundle(path, trusted_keys=keys)
        assert provenance.check_training_data(store, bundle, main.DEVICE_CLASSES).status == (
            "unchanged"
        )
        report = provenance.reproduce(store, bundle, main.DEVICE_CLASSES)
        assert report["status"] == "identical", report


def test_an_edited_class_record_is_noticed(classes):
    store, patterns, _ = classes
    history(store, ["boiler-1", "turbine-1"])
    main.train_models(store, SIGNER, now=NOW)
    bundle = load_signed_bundle(
        model_path(main.MODEL_DIR, "sensor", "boiler"), trusted_keys=TRUSTED
    )
    row = next(r for r in store._rows["sensor"] if r["source_id"] == "boiler-1")
    row["measurements"]["steam"] += 1.0
    assert provenance.check_training_data(store, bundle, patterns).status == "changed"


def test_a_model_whose_fields_are_no_longer_stored_cannot_be_checked(classes):
    store, patterns, _ = classes
    history(store, ["boiler-1", "turbine-1"])
    main.train_models(store, SIGNER, now=NOW)
    bundle = load_signed_bundle(
        model_path(main.MODEL_DIR, "sensor", "boiler"), trusted_keys=TRUSTED
    )
    plain = MockStorage(max_rows=100_000)
    plain._rows = store._rows
    check = provenance.check_training_data(plain, bundle, patterns)
    assert check.status == "unavailable" and "steam" in check.detail


def test_a_separate_class_with_too_few_records_has_no_model(classes, caplog):
    store, _, _ = classes
    history(store, ["boiler-1", "plc-1"])
    history(store, ["turbine-1"], rows=10, seed=1)
    with caplog.at_level(logging.WARNING):
        main.train_models(store, SIGNER, now=NOW)
    assert "device class turbine has 10 records (need 50); its sources carry their own" in (
        caplog.text
    )
    assert not os.path.exists(model_path(main.MODEL_DIR, "sensor", "turbine"))


def test_a_separate_class_keeps_its_model_when_records_run_short(classes, caplog):
    store, _, _ = classes
    history(store, ["boiler-1", "turbine-1"])
    main.train_models(store, SIGNER, now=NOW)
    turbine = model_path(main.MODEL_DIR, "sensor", "turbine")
    trained = load_signed_bundle(turbine, trusted_keys=TRUSTED)["trained_at"]
    store.clear()
    history(store, ["boiler-1"], end=NOW + timedelta(days=1))
    history(store, ["turbine-1"], rows=10, end=NOW + timedelta(days=1), seed=1)
    with caplog.at_level(logging.WARNING):
        main.train_models(store, SIGNER, now=NOW + timedelta(days=1))
    assert "device class turbine has 10 records (need 50); its sources carry their own " in (
        caplog.text
    )
    assert "its model in service stays" in caplog.text
    # The turbine has no fallback, so its model stays; network and application,
    # where it has the layer's fields, fall back to the shared models.
    assert load_signed_bundle(turbine, trusted_keys=TRUSTED)["trained_at"] == trained
    assert not os.path.exists(model_path(main.MODEL_DIR, "network", "turbine"))


def test_a_layer_without_any_model_is_an_error(classes):
    store, _, _ = classes
    history(store, ["boiler-1", "turbine-1"], rows=10)
    with pytest.raises(main.TrainingDataError, match="sensor has no model with enough records"):
        main.train_models(store, SIGNER, now=NOW)


def test_too_few_records_in_a_layer_without_separate_classes_is_still_an_error(classes):
    store, _, _ = classes
    history(store, ["plc-1"], rows=10)
    with pytest.raises(main.TrainingDataError, match="; network has 10; application has 10"):
        main.train_models(store, SIGNER, now=NOW)


# Detection


def service(store, class_features, patterns):
    return DetectionService(
        store,
        main.MODEL_DIR,
        TRUSTED,
        CORRELATION,
        device_classes=patterns,
        class_features=class_features,
    )


def new_records(store, device_class, n, start, shift=0.0, seed=3):
    records = own_records(
        device_class, n, np.random.default_rng(seed), start + timedelta(minutes=n), shift=shift
    )
    store.insert_records("sensor", records)
    return records


def test_each_class_is_scored_by_its_own_model(classes):
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"], rows=500)
    main.train_models(store, SIGNER, now=NOW)
    detector = service(store, class_features, patterns)
    assert detector.load_models()
    new_records(store, "boiler", 20, NOW)
    new_records(store, "turbine", 20, NOW)
    new_records(store, "boiler", 5, NOW + timedelta(minutes=30), shift=60.0, seed=4)
    records = store.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", records)
    assert len(scored) == 45
    by_source = scored.set_index(records["source_id"].to_numpy())
    assert set(by_source.loc["boiler-1", "device_class"]) == {"boiler"}
    assert set(by_source.loc["turbine-1", "device_class"]) == {"turbine"}
    # The steam readings far above normal are anomalies for the boiler's model.
    assert scored["is_anomaly"].iloc[-5:].all()
    assert scored["is_anomaly"].iloc[:40].mean() < 0.2
    # Each class keeps its own history.
    assert ("sensor", "boiler") in detector._tails
    assert ("sensor", "turbine") not in detector._tails


def test_findings_of_class_sources(classes):
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"], rows=500)
    main.train_models(store, SIGNER, now=NOW)
    detector = service(store, class_features, patterns)
    new_records(store, "boiler", 10, NOW + timedelta(minutes=5), shift=60.0)
    new_records(store, "turbine", 30, NOW)
    findings = detector.run_until_caught_up(flush=True)
    boiler = [f for f in findings if f["source_id"] == "boiler-1"]
    assert boiler and all(f["device_class"] == "boiler" for f in boiler)
    assert all(f["layers"] == ["sensor"] for f in boiler)
    turbine = [f for f in findings if f["source_id"] == "turbine-1"]
    assert all(f["device_class"] == "turbine" for f in turbine)
    assert len(turbine) < len(boiler)


def test_a_class_without_its_model_is_not_scored(classes, caplog):
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"], rows=300)
    main.train_models(store, SIGNER, now=NOW)
    remove_model(model_path(main.MODEL_DIR, "sensor", "turbine"))
    detector = service(store, class_features, patterns)
    # The boiler's model is enough for the layer to be scored.
    assert detector.load_models()
    before = metrics.RECORDS_UNSCORED.value(layer="sensor")
    new_records(store, "boiler", 10, NOW)
    new_records(store, "turbine", 7, NOW)
    records = store.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    with caplog.at_level(logging.WARNING):
        scored = detector._score("sensor", records)
        detector._score("sensor", records)
    assert set(scored["device_class"]) == {"boiler"}
    turbine = int((records["source_id"] == "turbine-1").sum())
    assert len(scored) == len(records) - turbine and turbine >= 7
    assert metrics.RECORDS_UNSCORED.value(layer="sensor") == before + 2 * turbine
    assert caplog.text.count("records of device class turbine are not scored") == 1
    assert detector._bundle_for("sensor", "turbine-1") is None


def test_unclassified_sources_without_a_shared_model_are_not_scored(classes, caplog):
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"], rows=300)
    main.train_models(store, SIGNER, now=NOW)
    detector = service(store, class_features, patterns)
    assert detector.load_models()
    rng = np.random.default_rng(0)
    plain = synthetic.normal_records("sensor", 4, rng)
    for i, record in enumerate(plain):
        record.update(source_id="plc-1", timestamp=NOW + timedelta(minutes=i))
    store.insert_records("sensor", plain)
    records = store.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    with caplog.at_level(logging.WARNING):
        scored = detector._score("sensor", records)
    assert scored.empty and "is_anomaly" in scored and "device_class" in scored
    assert "the layer has no shared model" in caplog.text


def test_a_layer_without_a_usable_model_waits(classes):
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"], rows=300)
    main.train_models(store, SIGNER, now=NOW)
    for device_class in ("boiler", "turbine"):
        remove_model(model_path(main.MODEL_DIR, "sensor", device_class))
    assert not service(store, class_features, patterns).load_models()


def test_class_history_is_restored_after_a_restart(classes):
    store, patterns, class_features = classes
    history(store, ["boiler-1", "turbine-1"], rows=300)
    main.train_models(store, SIGNER, now=NOW)
    first = service(store, class_features, patterns)
    first.clock = lambda: NOW + timedelta(minutes=10)
    new_records(store, "boiler", 8, NOW)
    first.run_cycle()
    tail = first._tails[("sensor", "boiler")]
    again = service(store, class_features, patterns)
    again.clock = first.clock
    again.load_models()
    again.watermarks = dict(first.watermarks)
    again._rebuild_history(pd.Timestamp(NOW + timedelta(minutes=9)))
    restored = again._tails[("sensor", "boiler")]
    assert list(restored["id"]) == list(tail["id"])
    assert set(restored["source_id"]) == {"boiler-1"}


# PostgreSQL


def test_class_fields_in_postgresql(classes, tmp_path):
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    from test_postgres_storage import _database, _reset_schema

    from protego_cps.storage.postgres import PostgresStorage

    _, patterns, class_features = classes
    database = _database()
    _reset_schema(database)
    store = PostgresStorage(database, fields=stored_fields(DEFAULTS, class_features))
    try:
        store.migrate()
        history(store, ["boiler-1", "turbine-1", "plc-1"])
        frame = store.fetch_records("sensor")
        boiler = frame[frame["source_id"] == "boiler-1"]
        assert boiler["steam"].notna().all() and boiler["sensor_1"].isna().all()
        models = tmp_path / "pg-models"
        bundles = main.train_models(store, SIGNER, now=NOW, model_dir=str(models))
        assert bundles["sensor"]["provenance"]["config"]["separate_classes"] == [
            "boiler",
            "turbine",
        ]
        for device_class in ("boiler", None):
            path = model_path(str(models), "sensor", device_class)
            bundle = load_signed_bundle(path, trusted_keys=TRUSTED)
            check = provenance.check_training_data(store, bundle, patterns)
            assert check.status == "unchanged", check.detail
    finally:
        store.close()
        _reset_schema(database)
