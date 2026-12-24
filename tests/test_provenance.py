"""Model and data provenance in signed training manifests (issue #40)."""

import json
import os
import tomllib
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import provenance, synthetic
from protego_cps.cli import main
from protego_cps.detection.anomaly_detection import load_signed_bundle, model_path
from protego_cps.layers import LAYERS
from protego_cps.processing import features as processing

NOW = datetime(2026, 1, 2)
CLASSES = {"pump": ("pump-*",), "boiler": ("boiler-*",)}


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    path = tmp_path / "models"
    monkeypatch.setattr(main, "MODEL_DIR", str(path))
    return path


def _history(storage, end=NOW, rows=200, seed=0, sources=("plc-1",)):
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
            record["source_id"] = sources[i % len(sources)]
        storage.insert_records(layer, records)


def _train(storage, model_dir):
    main.train_models(storage, SIGNER, now=NOW, model_dir=str(model_dir))
    return {
        layer: load_signed_bundle(model_path(str(model_dir), layer), trusted_keys=TRUSTED)
        for layer in LAYERS
    }


def _change_sensor_reading(storage, index=10):
    row = storage._rows["sensor"][index]
    row["measurements"] = {
        **row["measurements"],
        "sensor_1": row["measurements"]["sensor_1"] + 0.001,
    }


# What is recorded


def test_every_model_records_signed_provenance(storage, model_dir, monkeypatch):
    monkeypatch.setitem(main.BUILD, "commit", "0123abcd")
    _history(storage)
    bundles = _train(storage, model_dir)
    runs = {bundle["provenance"]["run"]["run_id"] for bundle in bundles.values()}
    assert len(runs) == 1 and len(next(iter(runs))) == 32
    origin = bundles["sensor"]["provenance"]
    assert origin["run"]["started_at"] == NOW.isoformat()
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    declared = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
    assert origin["code"] == {"version": declared, "commit": "0123abcd"}
    assert set(origin["environment"]) == {"python", *provenance.LIBRARIES}
    assert origin["environment"]["scikit-learn"]
    assert origin["seed"] == main.DETECTION["random_state"]
    assert origin["config"] == {"device_classes_sha256": None, "device_class": None}
    data = origin["data"]
    records = storage.fetch_records("sensor")
    assert data == {
        "layer": "sensor",
        "query": {
            "since": (NOW - timedelta(hours=main.SERVICE["train_window_hours"])).isoformat(),
            "until": NOW.isoformat(),
            "limit": main.SERVICE["train_max_records"],
            "max_id": int(records["id"].max()),
        },
        "fetched": 200,
        "skipped": 0,
        "used": 200,
        "first_id": int(records["id"].min()),
        "last_id": int(records["id"].max()),
        "sha256": provenance.data_digest(records, ["sensor_1", "sensor_2", "sensor_3"]),
    }
    assert bundles["sensor"]["train_rows"] == data["used"]


def test_records_lacking_a_field_are_counted_as_skipped(storage, model_dir):
    _history(storage)
    incomplete = synthetic.normal_records("sensor", 3, np.random.default_rng(1))
    for i, record in enumerate(incomplete):
        del record["sensor_2"]
        record["timestamp"] = NOW - timedelta(seconds=i + 1)
    storage.insert_records("sensor", incomplete)
    data = _train(storage, model_dir)["sensor"]["provenance"]["data"]
    assert (data["fetched"], data["skipped"], data["used"]) == (203, 3, 200)


def test_class_models_record_their_class_and_the_classes_in_force(storage, model_dir, monkeypatch):
    monkeypatch.setattr(main, "DEVICE_CLASSES", CLASSES)
    _history(storage, sources=("pump-1", "boiler-1"))
    main.train_models(storage, SIGNER, now=NOW, model_dir=str(model_dir))
    pump = load_signed_bundle(model_path(str(model_dir), "sensor", "pump"), trusted_keys=TRUSTED)
    origin = pump["provenance"]
    assert origin["config"] == {
        "device_classes_sha256": provenance.device_classes_digest(CLASSES),
        "device_class": "pump",
    }
    assert (origin["data"]["fetched"], origin["data"]["used"]) == (200, 100)
    shared = load_signed_bundle(model_path(str(model_dir), "sensor"), trusted_keys=TRUSTED)
    assert shared["provenance"]["run"] == origin["run"]


def test_the_data_digest_is_canonical():
    frame = pd.DataFrame(
        {
            "id": [3, 1, 2],
            "timestamp": pd.to_datetime(
                ["2026-01-01 00:00:02", "2026-01-01 00:00:00", "2026-01-01 00:00:01"]
            ),
            "source_id": ["a", None, "b"],
            "x": [0.1, np.nan, 1e-300],
        }
    )
    digest = provenance.data_digest(frame, ["x"])
    # Row order does not matter; ids do.
    assert provenance.data_digest(frame.iloc[::-1], ["x"]) == digest
    for column, value in (("x", 0.1 + 1e-17), ("source_id", "c"), ("id", 4)):
        changed = frame.copy()
        changed.loc[0, column] = value
        assert provenance.data_digest(changed, ["x"]) != digest, column
    # Floats are written exactly: 0.1 and the nearest other double differ.
    assert provenance._value(0.1) == "0.1" and provenance._value(np.nan) is None
    assert provenance._value(np.nextafter(0.1, 1)) != "0.1"


def test_device_class_digest_follows_file_order():
    reordered = {"boiler": CLASSES["boiler"], "pump": CLASSES["pump"]}
    assert provenance.device_classes_digest(CLASSES) != provenance.device_classes_digest(reordered)
    assert provenance.device_classes_digest({}) is None


# Checking the training data


def test_unchanged_training_data_verifies(storage, model_dir):
    _history(storage)
    bundle = _train(storage, model_dir)["sensor"]
    check = provenance.check_training_data(storage, bundle, {})
    assert check.status == "unchanged" and len(check.records) == 200


def test_records_stored_after_training_do_not_affect_the_check(storage, model_dir):
    _history(storage)
    bundle = _train(storage, model_dir)["sensor"]
    # A late record stamped inside the training window, stored after training.
    _history(storage, end=NOW - timedelta(minutes=30), rows=5, seed=3)
    assert provenance.check_training_data(storage, bundle, {}).status == "unchanged"


def test_a_changed_training_record_is_detected(storage, model_dir):
    _history(storage)
    bundle = _train(storage, model_dir)["sensor"]
    _change_sensor_reading(storage)
    check = provenance.check_training_data(storage, bundle, {})
    assert check.status == "changed" and "changed" in check.detail


def test_a_record_that_lost_a_field_counts_as_changed_not_pruned(storage, model_dir):
    _history(storage)
    bundle = _train(storage, model_dir)["sensor"]
    row = storage._rows["sensor"][5]
    row["measurements"] = {k: v for k, v in row["measurements"].items() if k != "sensor_3"}
    check = provenance.check_training_data(storage, bundle, {})
    assert check.status == "changed" and "199 of 200" in check.detail


def test_pruned_training_records_cannot_be_checked(storage, model_dir):
    _history(storage)
    bundle = _train(storage, model_dir)["sensor"]
    storage.delete_before(NOW - timedelta(minutes=150))
    check = provenance.check_training_data(storage, bundle, {})
    assert check.status == "unavailable" and "no longer stored" in check.detail


def test_models_without_provenance_cannot_be_checked(storage):
    check = provenance.check_training_data(storage, {"layer": "sensor"}, {})
    assert check.status == "unavailable" and "before provenance" in check.detail
    malformed = {"layer": "sensor", "provenance": {"data": {}}}
    assert provenance.check_training_data(storage, malformed, {}).status == "unavailable"


def test_class_models_need_the_same_device_classes(storage, model_dir, monkeypatch):
    monkeypatch.setattr(main, "DEVICE_CLASSES", CLASSES)
    _history(storage, sources=("pump-1", "boiler-1"))
    main.train_models(storage, SIGNER, now=NOW, model_dir=str(model_dir))
    pump = load_signed_bundle(model_path(str(model_dir), "sensor", "pump"), trusted_keys=TRUSTED)
    assert provenance.check_training_data(storage, pump, CLASSES).status == "unchanged"
    changed = {"pump": ("pump-1",), "boiler": CLASSES["boiler"]}
    check = provenance.check_training_data(storage, pump, changed)
    assert check.status == "unavailable" and "DEVICE_CLASSES_FILE" in check.detail


# verify-model


@pytest.fixture
def trained(storage, model_dir, trainer_keys):
    """Models trained by the trainer key the CLI is configured with."""
    _history(storage)
    main.train_models(storage, main.trainer_signer(), now=NOW, model_dir=str(model_dir))
    return model_dir


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_reports_unchanged_data(trained, capsys):
    path = model_path(str(trained), "sensor")
    assert main.main(["verify-model", path + ".manifest.json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "unchanged" and report["signature"] == "valid"
    assert report["model"] == path and report["layer"] == "sensor" and report["run_id"]


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_exit_codes(trained, storage, capsys):
    path = model_path(str(trained), "sensor")
    _change_sensor_reading(storage)
    assert main.main(["verify-model", path]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "changed"
    storage.delete_before(NOW - timedelta(minutes=150))
    assert main.main(["verify-model", path]) == 3
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_refuses_a_model_that_fails_verification(trained, capsys):
    path = model_path(str(trained), "sensor")
    with open(path, "ab") as f:
        f.write(b"tampered")
    assert main.main(["verify-model", path]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "invalid" and "sha-256" in report["detail"].lower()
    capsys.readouterr()
    # A path with no file is named in the report (issue #146).
    missing = str(trained / "missing_model.skops")
    assert main.main(["verify-model", missing]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "invalid" and report["detail"].startswith("not found: ")
    assert "None" not in report["detail"] and "missing_model" in report["detail"]


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_needs_keys(storage, capsys):
    assert main.main(["verify-model", "sensor_model.skops"]) == 2
    assert "MODEL_TRUSTED_KEYS_FILE" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_with_a_trusted_keys_file(storage, model_dir, key_files, capsys):
    from cryptography.hazmat.primitives import serialization

    from protego_cps.model_signing import load_signer

    _history(storage)
    signer = load_signer(str(key_files.private))
    main.train_models(storage, signer, now=NOW, model_dir=str(model_dir))
    path = model_path(str(model_dir), "network")
    assert main.main(["verify-model", path, "--trusted-keys", str(key_files.trusted)]) == 0
    capsys.readouterr()
    # Only a key the model was not signed with.
    other = model_dir / "other.pem"
    other.write_bytes(
        SIGNER.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    assert main.main(["verify-model", path, "--trusted-keys", str(other)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "invalid" and signer.key_id in report["detail"]


# train --reproduce


def test_reproduce_learns_the_repeat_check_with_the_models_resolution_rule():
    from protego_cps.detection import repeats

    rng = np.random.default_rng(3)
    values = np.round(rng.normal(50.0, 1.0, 500), 2)
    values[rng.random(500) < 0.05] = 0.0
    records = pd.DataFrame(
        {
            "timestamp": pd.date_range(NOW, periods=500, freq="s"),
            "source_id": "plc-1",
            "flow": values,
        }
    )
    # A model trained before #106 (rule 1, no "resolution") reproduces as it
    # was, and so does a current one; the rules differ on these records.
    older = repeats.learn(records, ["flow"], 50, 1, 4, rule=1)
    current = repeats.learn(records, ["flow"], 50, 1, 4)
    assert older["steps"] != current["steps"]
    assert provenance._learn_again(repeats, records, ["flow"], older) == older
    assert provenance._learn_again(repeats, records, ["flow"], current) == current


def _files(directory):
    return {p.name: p.stat().st_mtime_ns for p in directory.iterdir()}


@pytest.mark.usefixtures("restore_root_logging")
def test_reproduce_trains_the_same_model_again(
    storage, model_dir, trainer_keys, monkeypatch, capsys
):
    monkeypatch.setitem(main.DETECTION, "contamination", 0.01)
    _history(storage)
    main.train_models(storage, main.trainer_signer(), now=NOW, model_dir=str(model_dir))
    before = _files(model_dir)
    path = model_path(str(model_dir), "sensor")
    assert main.main(["train", "--reproduce", path + ".manifest.json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "identical" and report["records"] == 200
    assert report["scores_identical"] and report["max_score_difference"] == 0.0
    assert report["calibration_identical"] and report["training_range_identical"]
    assert report["environment_differences"] == {}
    # Nothing is written.
    assert _files(model_dir) == before


@pytest.mark.usefixtures("restore_root_logging")
def test_reproduce_reports_a_different_model(trained, monkeypatch, capsys):
    fit = processing.fit_layer

    def drifted(*args, **kwargs):
        pipeline, calibration = fit(*args, **kwargs)
        pipeline.named_steps["detector"].offset_ -= 1e-9
        return pipeline, calibration

    monkeypatch.setattr(processing, "fit_layer", drifted)
    monkeypatch.setattr(provenance, "environment_info", lambda: {"python": "0.0", "numpy": "0.0"})
    assert main.main(["train", "--reproduce", model_path(str(trained), "sensor")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "different" and not report["scores_identical"]
    assert 0 < report["max_score_difference"] < 1e-6
    assert report["environment_differences"]["numpy"]["now"] == "0.0"


@pytest.mark.usefixtures("restore_root_logging")
def test_reproduce_reports_a_different_training_extent(trained, monkeypatch, capsys):
    extent = processing.training_extent

    def narrower(*args, **kwargs):
        found = extent(*args, **kwargs)
        return {**found, "high": [high - 1e-9 for high in found["high"]]}

    monkeypatch.setattr(processing, "training_extent", narrower)
    assert main.main(["train", "--reproduce", model_path(str(trained), "sensor")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "different" and not report["training_range_identical"]
    assert report["scores_identical"] and report["calibration_identical"]


@pytest.mark.usefixtures("restore_root_logging")
def test_reproduce_needs_the_training_data(trained, storage, capsys):
    path = model_path(str(trained), "sensor")
    _change_sensor_reading(storage)
    assert main.main(["train", "--reproduce", path]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "changed"
    storage.delete_before(NOW - timedelta(minutes=150))
    assert main.main(["train", "--reproduce", path]) == 3
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"


# PostgreSQL


def test_verify_model_detects_a_changed_record_in_postgresql(tmp_path):
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    from test_postgres_storage import _connect, _database, _reset_schema

    from protego_cps.storage.postgres import PostgresStorage

    database = _database()
    _reset_schema(database)
    store = PostgresStorage(database, fields={layer: processing.FIELDS[layer] for layer in LAYERS})
    try:
        store.migrate()
        _history(store)
        models = tmp_path / "models"
        main.train_models(store, SIGNER, now=NOW, model_dir=str(models))
        bundle = load_signed_bundle(model_path(str(models), "sensor"), trusted_keys=TRUSTED)
        assert provenance.check_training_data(store, bundle, {}).status == "unchanged"
        conn = _connect(database)
        with conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE cps_data.sensor_data SET measurements = jsonb_set(measurements, "
                "'{sensor_1}', to_jsonb((measurements->>'sensor_1')::float8 + 0.001)) "
                "WHERE id = (SELECT min(id) + 10 FROM cps_data.sensor_data)"
            )
        conn.close()
        assert provenance.check_training_data(store, bundle, {}).status == "changed"
    finally:
        store.close()
        _reset_schema(database)
