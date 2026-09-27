import numpy as np
import pandas as pd
import pytest

from protego_cps.processing import preprocessing
from protego_cps.processing.feature_extraction import extract_features

# handle_missing_values / normalize_data


def test_handle_missing_values_fills_column_mean():
    df = pd.DataFrame({"a": [1.0, np.nan, 3.0], "b": [np.nan, 4.0, 4.0]})
    out = preprocessing.handle_missing_values(df)
    assert out["a"].tolist() == [1.0, 2.0, 3.0]
    assert out["b"].tolist() == [4.0, 4.0, 4.0]


def test_normalize_data_scales_to_unit_range():
    df = pd.DataFrame({"a": [10.0, 20.0, 30.0], "b": [-1.0, 0.0, 1.0]})
    out = preprocessing.normalize_data(df)
    assert out["a"].tolist() == [0.0, 0.5, 1.0]
    assert out["b"].tolist() == [0.0, 0.5, 1.0]


@pytest.mark.xfail(strict=True, reason="Constant columns become NaN, see #10")
def test_normalize_data_constant_column_is_finite():
    out = preprocessing.normalize_data(pd.DataFrame({"a": [1.0, 1.0, 1.0]}))
    assert np.isfinite(out["a"]).all()


def test_preprocess_data_end_to_end(storage):
    storage.insert_records(
        "sensor",
        [{"sensor_1": v, "sensor_2": v * 2, "sensor_3": v * 3} for v in (1.0, 2.0, 3.0)],
    )
    df = preprocessing.preprocess_data("sensor_data")
    assert df["sensor_1"].tolist() == [0.0, 0.5, 1.0]
    assert not df[["sensor_1", "sensor_2", "sensor_3"]].isna().any().any()


# extract_features


def test_extract_features_sensor():
    df = pd.DataFrame(
        {
            "id": [1, 2],
            "timestamp": ["t1", "t2"],
            "sensor_1": [0.0, 3.0],
            "sensor_2": [3.0, 3.0],
            "sensor_3": [6.0, 3.0],
        }
    )
    X, y = extract_features(df, "sensor")
    assert y is None
    assert "id" not in X.columns and "timestamp" not in X.columns
    assert X["sensor_mean"].tolist() == [3.0, 3.0]
    assert X["sensor_std"].tolist() == [3.0, 0.0]


def test_extract_features_network():
    df = pd.DataFrame({"traffic_1": [1.0], "traffic_2": [5.0], "traffic_3": [2.0]})
    X, _ = extract_features(df, "network")
    assert X["traffic_sum"].tolist() == [8.0]
    assert X["traffic_max"].tolist() == [5.0]


def test_extract_features_application():
    df = pd.DataFrame({"timestamp": ["t"], "log_1": [2.0], "log_2": [5.0]})
    X, _ = extract_features(df, "application")
    assert X["log_diff"].tolist() == [3.0]
    assert list(X.columns) == ["log_1", "log_2", "log_diff"]


def test_extract_features_separates_label():
    df = pd.DataFrame(
        {
            "id": [1, 2],
            "sensor_1": [0.1, 0.2],
            "sensor_2": [0.1, 0.2],
            "sensor_3": [0.1, 0.2],
            "label": [0, 1],
        }
    )
    X, y = extract_features(df, "sensor")
    assert y.tolist() == [0, 1]
    assert "label" not in X.columns


def test_extract_features_does_not_modify_input():
    df = pd.DataFrame({"traffic_1": [1.0], "traffic_2": [2.0], "traffic_3": [3.0]})
    before = df.copy()
    extract_features(df, "network")
    pd.testing.assert_frame_equal(df, before)
