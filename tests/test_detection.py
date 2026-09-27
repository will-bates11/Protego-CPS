import json
import os
import pickle

import numpy as np
import pandas as pd
import pytest

from protego_cps.detection import anomaly_detection
from protego_cps.detection.anomaly_detection import (
    ModelIntegrityError,
    ModelMismatchError,
    load_layer_model,
    load_model,
    manifest_path,
    model_path,
    save_model,
    train_layer,
)
from protego_cps.detection.correlation import correlate_anomalies
from protego_cps.processing.features import FEATURE_NAMES, score_records

KEY = b"k" * 32


DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 50,
    "nu": 0.01,
    "random_state": 0,
}


@pytest.fixture
def records():
    rng = np.random.default_rng(0)
    values = rng.normal(50, 2, size=(200, 3))
    return pd.DataFrame(
        {
            "id": np.arange(101, 301),
            "timestamp": pd.date_range("2026-01-01", periods=200, freq="min"),
            "sensor_1": values[:, 0],
            "sensor_2": values[:, 1],
            "sensor_3": values[:, 2],
        }
    )


def test_model_path():
    assert model_path("/m", "network") == os.path.join("/m", "network_model.pkl")


def test_train_and_load_layer_bundle(tmp_path, records):
    path = model_path(str(tmp_path / "nested"), "sensor")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signing_key=KEY)
    assert os.path.exists(path) and os.path.exists(manifest_path(path))

    loaded = load_layer_model("sensor", path, signing_key=KEY)
    assert loaded["layer"] == "sensor"
    assert loaded["feature_names"] == list(FEATURE_NAMES["sensor"])
    assert loaded["detection"] == DETECTION
    assert loaded["train_rows"] == 200
    assert (loaded["train_first_id"], loaded["train_last_id"]) == (101, 300)
    assert loaded["train_start"] == "2026-01-01T00:00:00"
    assert loaded["train_end"] == "2026-01-01T03:19:00"
    pd.testing.assert_frame_equal(
        score_records(bundle["pipeline"], records), score_records(loaded["pipeline"], records)
    )


def test_train_layer_requires_records(tmp_path, records):
    with pytest.raises(ValueError, match="No sensor records"):
        train_layer(
            "sensor",
            records.iloc[0:0],
            DETECTION,
            model_path=str(tmp_path / "m.pkl"),
            signing_key=KEY,
        )


def test_load_rejects_bundle_for_other_layer(tmp_path, records):
    path = str(tmp_path / "sensor_model.pkl")
    train_layer("sensor", records, DETECTION, model_path=path, signing_key=KEY)
    with pytest.raises(ModelMismatchError, match="holds a sensor model, not network"):
        load_layer_model("network", path, signing_key=KEY)


@pytest.mark.parametrize(
    "bundle",
    [
        "not a dict",
        {"format": 0, "layer": "sensor"},
        {"format": 1, "layer": "sensor", "feature_names": ["sensor_1"]},
    ],
)
def test_load_rejects_outdated_bundles(tmp_path, bundle):
    path = str(tmp_path / "sensor_model.pkl")
    save_model(bundle, path, signing_key=KEY)
    with pytest.raises(ModelMismatchError, match="retrain"):
        load_layer_model("sensor", path, signing_key=KEY)


def test_one_class_svm_bundle(tmp_path, records):
    path = str(tmp_path / "sensor_model.pkl")
    detection = DETECTION | {"detector": "one_class_svm"}
    bundle = train_layer("sensor", records, detection, model_path=path, signing_key=KEY)
    assert type(bundle["pipeline"][-1]).__name__ == "OneClassSVM"
    assert (
        load_layer_model("sensor", path, signing_key=KEY)["detection"]["detector"]
        == "one_class_svm"
    )


def test_load_model_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError, match="train the model first"):
        load_model(str(tmp_path / "missing.pkl"), signing_key=KEY)


# Model integrity


@pytest.fixture
def signed_model(tmp_path):
    path = tmp_path / "model.pkl"
    save_model({"weights": [1, 2, 3]}, str(path), signing_key=KEY)
    return path


class _Exploit:
    """Pickle payload that would record execution if it were ever unpickled."""

    executed = False

    def __reduce__(self):
        return (_mark_executed, ())


def _mark_executed():
    _Exploit.executed = True
    return "pwned"


def test_signed_model_round_trip(signed_model):
    assert load_model(str(signed_model), signing_key=KEY) == {"weights": [1, 2, 3]}
    manifest = json.loads(open(manifest_path(str(signed_model))).read())
    assert manifest["algorithm"] == "HMAC-SHA256"
    assert manifest["model_file"] == "model.pkl"
    assert "k" * 32 not in json.dumps(manifest)


@pytest.mark.parametrize("key", [None, b""])
def test_save_requires_key(tmp_path, key):
    with pytest.raises(ModelIntegrityError, match="MODEL_SIGNING_KEY"):
        save_model({}, str(tmp_path / "m.pkl"), signing_key=key)


@pytest.mark.parametrize("key", [None, b""])
def test_load_requires_key(signed_model, key):
    with pytest.raises(ModelIntegrityError, match="MODEL_SIGNING_KEY"):
        load_model(str(signed_model), signing_key=key)


def test_wrong_key_rejected(signed_model):
    with pytest.raises(ModelIntegrityError, match="Signature mismatch"):
        load_model(str(signed_model), signing_key=b"x" * 32)


def test_missing_manifest_rejected(signed_model):
    os.remove(manifest_path(str(signed_model)))
    with pytest.raises(ModelIntegrityError, match="No manifest"):
        load_model(str(signed_model), signing_key=KEY)


def test_replaced_model_is_never_unpickled(signed_model):
    _Exploit.executed = False
    signed_model.write_bytes(pickle.dumps(_Exploit()))
    with pytest.raises(ModelIntegrityError, match="Signature mismatch"):
        load_model(str(signed_model), signing_key=KEY)
    assert _Exploit.executed is False


def test_single_flipped_byte_rejected(signed_model):
    data = bytearray(signed_model.read_bytes())
    data[len(data) // 2] ^= 0x01
    signed_model.write_bytes(bytes(data))
    with pytest.raises(ModelIntegrityError):
        load_model(str(signed_model), signing_key=KEY)


def test_renamed_model_rejected(tmp_path):
    save_model("sensor", str(tmp_path / "sensor_model.pkl"), signing_key=KEY)
    save_model("network", str(tmp_path / "network_model.pkl"), signing_key=KEY)
    # Swap both files and manifests between layers.
    for suffix in ("", ".manifest.json"):
        a = tmp_path / f"sensor_model.pkl{suffix}"
        b = tmp_path / f"network_model.pkl{suffix}"
        a_bytes, b_bytes = a.read_bytes(), b.read_bytes()
        a.write_bytes(b_bytes)
        b.write_bytes(a_bytes)
    with pytest.raises(ModelIntegrityError):
        load_model(str(tmp_path / "sensor_model.pkl"), signing_key=KEY)


@pytest.mark.parametrize(
    "manifest",
    [
        b"not json",
        b"[]",
        b'{"version": 2, "algorithm": "HMAC-SHA256", "hmac": "00"}',
        b'{"version": 1, "algorithm": "MD5", "hmac": "00", "model_file": "model.pkl"}',
        b'{"version": 1, "algorithm": "HMAC-SHA256", "hmac": 5, "model_file": "model.pkl"}',
    ],
)
def test_malformed_manifest_rejected(signed_model, manifest):
    with open(manifest_path(str(signed_model)), "wb") as f:
        f.write(manifest)
    with pytest.raises(ModelIntegrityError):
        load_model(str(signed_model), signing_key=KEY)


def test_oversized_model_rejected(signed_model, monkeypatch):
    monkeypatch.setattr(anomaly_detection, "MAX_MODEL_BYTES", 10)
    with pytest.raises(ModelIntegrityError, match="size limit"):
        load_model(str(signed_model), signing_key=KEY)


def test_version_mismatch_warns(signed_model, caplog):
    path = manifest_path(str(signed_model))
    manifest = json.loads(open(path).read())
    manifest["sklearn_version"] = "0.0.1"
    # Edit only the unsigned metadata; the HMAC still matches the model bytes.
    with open(path, "w") as f:
        json.dump(manifest, f)
    with caplog.at_level("WARNING"):
        load_model(str(signed_model), signing_key=KEY)
    assert "trained with scikit-learn 0.0.1" in caplog.text


def test_failed_save_leaves_no_temp_files(tmp_path, monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(anomaly_detection.os, "replace", fail)
    with pytest.raises(OSError, match="disk full"):
        save_model({}, str(tmp_path / "m.pkl"), signing_key=KEY)
    assert list(tmp_path.iterdir()) == []


def test_correlation_majority_vote():
    sensor = np.array([-1, 1, -1, 1, -1])
    network = np.array([1, -1, -1, 1, -1])
    application = np.array([-1, 1, -1, 1, 1])
    result = correlate_anomalies(sensor, network, application)
    assert result.tolist() == [1, 0, 1, 0, 1]


def test_correlation_single_layer_anomaly_is_not_reported():
    result = correlate_anomalies(np.array([-1]), np.array([1]), np.array([1]))
    assert result.tolist() == [0]


def test_correlation_empty_layers():
    empty = np.array([], dtype=int)
    assert correlate_anomalies(empty, empty, empty).tolist() == []


@pytest.mark.xfail(strict=True, reason="Layers are aligned by row index, see #9")
def test_correlation_handles_unequal_layer_lengths():
    correlate_anomalies(np.array([1, -1]), np.array([1, -1, 1]), np.array([1]))
