from unittest import mock

import numpy as np
import pandas as pd
import pytest

from protego_cps.processing import preprocessing
from protego_cps.processing.feature_extraction import extract_features
from protego_cps.storage.mock_database import mock_db


@pytest.fixture
def postgres_mode(monkeypatch):
    monkeypatch.setitem(preprocessing.DATABASE, "mock", False)


@pytest.fixture
def mock_mode(monkeypatch):
    monkeypatch.setitem(preprocessing.DATABASE, "mock", True)


# load_data


@pytest.mark.usefixtures("mock_mode")
def test_load_data_mock_returns_inserted_rows():
    mock_db.insert_sensor_data({"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0})
    mock_db.insert_network_data({"traffic_1": 4.0, "traffic_2": 5.0, "traffic_3": 6.0})
    mock_db.insert_application_data({"log_1": 7.0, "log_2": 8.0})

    sensor = preprocessing.load_data("sensor_data")
    assert list(sensor.columns) == ["timestamp", "sensor_1", "sensor_2", "sensor_3"]
    assert sensor.iloc[0]["sensor_3"] == 3.0
    assert preprocessing.load_data("network_data").iloc[0]["traffic_2"] == 5.0
    assert preprocessing.load_data("application_data").iloc[0]["log_2"] == 8.0


@pytest.mark.parametrize("fixture", ["mock_mode", "postgres_mode"])
@pytest.mark.parametrize("table", ["anomalies", "sensor_data; DROP TABLE x", "", "SENSOR_DATA"])
def test_load_data_rejects_unknown_tables(request, fixture, table):
    request.getfixturevalue(fixture)
    with mock.patch("psycopg2.connect") as connect:
        with pytest.raises(ValueError, match="Unknown table name"):
            preprocessing.load_data(table)
        connect.assert_not_called()


def _fake_connection(rows=None, error=None):
    conn = mock.MagicMock()
    cur = conn.cursor.return_value.__enter__.return_value
    if error is not None:
        cur.execute.side_effect = error
    col_a, col_b = mock.Mock(), mock.Mock()
    col_a.name, col_b.name = "id", "sensor_1"
    cur.description = [col_a, col_b]
    cur.fetchall.return_value = rows or []
    return conn, cur


@pytest.mark.usefixtures("postgres_mode")
def test_load_data_postgres_uses_identifier_composition():
    from psycopg2 import sql

    conn, cur = _fake_connection(rows=[(1, 0.5), (2, 0.7)])
    with mock.patch("psycopg2.connect", return_value=conn):
        df = preprocessing.load_data("network_data")

    query = cur.execute.call_args.args[0]
    assert query == sql.SQL("SELECT * FROM {}.{}").format(
        sql.Identifier("cps_data"), sql.Identifier("network_data")
    )
    assert list(df.columns) == ["id", "sensor_1"]
    assert df["sensor_1"].tolist() == [0.5, 0.7]
    conn.close.assert_called_once()


@pytest.mark.usefixtures("postgres_mode")
def test_load_data_postgres_closes_connection_on_error():
    conn, _ = _fake_connection(error=RuntimeError("query failed"))
    with mock.patch("psycopg2.connect", return_value=conn):
        with pytest.raises(RuntimeError, match="query failed"):
            preprocessing.load_data("sensor_data")
    conn.close.assert_called_once()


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


@pytest.mark.usefixtures("mock_mode")
def test_preprocess_data_mock_end_to_end():
    for value in (1.0, 2.0, 3.0):
        mock_db.insert_sensor_data(
            {"sensor_1": value, "sensor_2": value * 2, "sensor_3": value * 3}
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
