import numpy as np
import pandas as pd
import pytest

from protego_cps.detection.anomaly_detection import (
    detect_anomalies,
    load_model,
    train_isolation_forest,
    train_one_class_svm,
)
from protego_cps.detection.correlation import correlate_anomalies


@pytest.fixture
def features():
    rng = np.random.default_rng(0)
    normal = rng.normal(0.0, 1.0, size=(200, 3))
    outliers = np.array([[25.0, 25.0, 25.0], [-30.0, 30.0, -30.0]])
    return pd.DataFrame(np.vstack([normal, outliers]), columns=["f1", "f2", "f3"])


def test_isolation_forest_round_trip(tmp_path, features):
    model_path = tmp_path / "nested" / "model.pkl"
    model = train_isolation_forest(features, model_path=str(model_path))
    assert model_path.exists()

    loaded = load_model(str(model_path))
    np.testing.assert_array_equal(
        detect_anomalies(model, features), detect_anomalies(loaded, features)
    )


def test_isolation_forest_flags_obvious_outliers(tmp_path, features):
    model = train_isolation_forest(features, model_path=str(tmp_path / "m.pkl"))
    predictions = detect_anomalies(model, features)
    assert set(np.unique(predictions)) <= {-1, 1}
    assert (predictions[-2:] == -1).all()


def test_one_class_svm_trains_and_saves(tmp_path, features):
    model_path = tmp_path / "svm.pkl"
    model = train_one_class_svm(features, model_path=str(model_path))
    assert model_path.exists()
    assert set(np.unique(detect_anomalies(model, features))) <= {-1, 1}


def test_load_model_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError, match="train the model first"):
        load_model(str(tmp_path / "missing.pkl"))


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
