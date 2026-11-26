import os

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    manifest_path,
    model_path,
    save_model,
    train_layer,
)
from protego_cps.processing.features import FEATURE_NAMES, score_records

DETECTION = {
    "detector": "deviation",
    "contamination": 0.01,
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
    assert model_path("/m", "network") == os.path.join("/m", "network_model.skops")


def test_train_and_load_layer_bundle(tmp_path, records):
    path = model_path(str(tmp_path / "nested"), "sensor")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    assert os.path.exists(path) and os.path.exists(manifest_path(path))

    loaded = load_layer_model("sensor", path, trusted_keys=TRUSTED)
    assert loaded["layer"] == "sensor"
    assert loaded["feature_names"] == list(FEATURE_NAMES["sensor"])
    assert loaded["detection"] == DETECTION
    assert loaded["train_rows"] == 200
    assert (loaded["train_first_id"], loaded["train_last_id"]) == (101, 300)
    assert loaded["train_start"] == "2026-01-01T00:00:00"
    assert loaded["train_end"] == "2026-01-01T03:19:00"
    calibration = loaded["calibration"]
    # 20% of 200 records is below the holdout minimum, so fitted data is used.
    assert calibration["holdout_records"] == 0
    assert 0 < calibration["fp_rate"] < 0.1
    assert calibration["strong_threshold"] < 0
    pd.testing.assert_frame_equal(
        score_records(bundle["pipeline"], records), score_records(loaded["pipeline"], records)
    )


def test_train_layer_requires_records(tmp_path, records):
    with pytest.raises(ValueError, match="No sensor records"):
        train_layer(
            "sensor",
            records.iloc[0:0],
            DETECTION,
            model_path=str(tmp_path / "m.skops"),
            signer=SIGNER,
        )


def test_load_rejects_bundle_for_other_layer(tmp_path, records):
    path = str(tmp_path / "sensor_model.skops")
    train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    with pytest.raises(ModelMismatchError, match="holds a sensor model, not network"):
        load_layer_model("network", path, trusted_keys=TRUSTED)


@pytest.mark.parametrize(
    "metadata",
    [
        {},
        {"format": 2, "layer": "sensor"},
        {"format": 2, "layer": "sensor", "feature_names": ["sensor_1"]},
    ],
)
def test_load_rejects_outdated_bundles(tmp_path, records, metadata):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match="retrain"):
        load_layer_model("sensor", path, trusted_keys=TRUSTED)


@pytest.mark.parametrize("detector", ["isolation_forest", "one_class_svm"])
def test_a_model_from_a_removed_detector_is_refused_with_a_retrain_message(
    tmp_path, records, detector
):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    metadata = bundle_metadata(bundle)
    metadata["detection"] = metadata["detection"] | {"detector": detector}
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match=f"{detector} detector, which was removed") as e:
        load_layer_model("sensor", path, trusted_keys=TRUSTED)
    assert "retrain with `protego-cps train`" in str(e.value)
    # Found in the signed metadata, before the model file is built.
    assert e.value.reason == "metadata_mismatch"


def test_malformed_detection_metadata_is_a_mismatch_not_a_crash(tmp_path, records):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    for detection in ("isolation_forest", ["isolation_forest"], {"detector": ["one_class_svm"]}):
        metadata = bundle_metadata(bundle) | {"detection": detection}
        save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
        with pytest.raises(ModelMismatchError, match="does not match its signed metadata"):
            load_layer_model("sensor", path, trusted_keys=TRUSTED)
