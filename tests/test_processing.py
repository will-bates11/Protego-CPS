import numpy as np
import pandas as pd
import pytest

from protego_cps.processing.features import (
    FEATURE_NAMES,
    build_detector,
    build_pipeline,
    derive_features,
    score_records,
)

DETECTION = {
    "detector": "deviation",
    "contamination": 0.01,
    "random_state": 0,
}


def sensor_frame(n=200, seed=0):
    rng = np.random.default_rng(seed)
    values = rng.normal(50, 2, size=(n, 3))
    return pd.DataFrame(
        {
            "id": np.arange(1, n + 1),
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="s"),
            "sensor_1": values[:, 0],
            "sensor_2": values[:, 1],
            "sensor_3": values[:, 2],
        }
    )


# derive_features


def test_sensor_features():
    df = pd.DataFrame({"sensor_1": [0.0, 3.0], "sensor_2": [3.0, 3.0], "sensor_3": [6.0, 3.0]})
    X = derive_features(df, "sensor")
    assert list(X.columns) == list(FEATURE_NAMES["sensor"])
    assert X["sensor_mean"].tolist() == [3.0, 3.0]
    assert X["sensor_std"].round(6).tolist() == [round(np.sqrt(6.0), 6), 0.0]


def test_network_features():
    df = pd.DataFrame({"traffic_1": [1.0], "traffic_2": [5.0], "traffic_3": [2.0]})
    X = derive_features(df, "network")
    assert X["traffic_sum"].tolist() == [8.0]
    assert X["traffic_max"].tolist() == [5.0]


def test_application_features():
    X = derive_features(pd.DataFrame({"log_1": [2.0], "log_2": [5.0]}), "application")
    assert list(X.columns) == ["log_1", "log_2", "log_diff"]
    assert X["log_diff"].tolist() == [3.0]


def test_columns_selected_by_name_not_position():
    df = pd.DataFrame(
        {"extra": [9.0], "sensor_3": [3.0], "id": [1], "sensor_1": [1.0], "sensor_2": [2.0]}
    )
    X = derive_features(df, "sensor")
    assert X.loc[0, ["sensor_1", "sensor_2", "sensor_3"]].tolist() == [1.0, 2.0, 3.0]
    assert "extra" not in X.columns and "id" not in X.columns


def test_missing_column_rejected():
    with pytest.raises(ValueError, match="Missing sensor columns: sensor_3"):
        derive_features(pd.DataFrame({"sensor_1": [1.0], "sensor_2": [1.0]}), "sensor")


def test_unknown_layer_rejected():
    with pytest.raises(ValueError, match="Unknown layer"):
        derive_features(pd.DataFrame({"a": [1.0]}), "physical")


def test_input_not_modified():
    df = pd.DataFrame({"traffic_1": [1.0], "traffic_2": [2.0], "traffic_3": [3.0]})
    before = df.copy()
    derive_features(df, "network")
    pd.testing.assert_frame_equal(df, before)


# pipeline


def test_pipeline_scores_obvious_outlier_as_anomalous():
    pipeline = build_pipeline("sensor", DETECTION).fit(sensor_frame())
    typical = sensor_frame(1, seed=7)
    outlier = pd.DataFrame({"sensor_1": [500.0], "sensor_2": [-300.0], "sensor_3": [90.0]})
    scored = score_records(pipeline, pd.concat([typical, outlier], ignore_index=True))
    assert scored["is_anomaly"].tolist() == [False, True]
    assert scored["score"][1] < scored["score"][0]


def test_scores_equal_the_pipelines_own():
    # score_records runs the steps before the detector once (issue #111); the
    # result must be what the pipeline's own methods give.
    pipeline = build_pipeline("sensor", DETECTION).fit(sensor_frame())
    probe = sensor_frame(50, seed=3)
    probe.loc[0, "sensor_1"] = 500.0
    probe.loc[1, "sensor_2"] = np.nan
    scored = score_records(pipeline, probe)
    assert scored["score"].tolist() == pipeline.decision_function(probe).tolist()
    assert scored["is_anomaly"].tolist() == (pipeline.predict(probe) == -1).tolist()


def test_constant_column_is_finite_and_trainable():
    train = sensor_frame()
    train["sensor_2"] = 7.0
    pipeline = build_pipeline("sensor", DETECTION).fit(train)
    assert np.isfinite(pipeline[:-1].transform(train)).all()
    assert np.isfinite(score_records(pipeline, train)["score"]).all()


def test_single_row_training():
    single = pd.DataFrame({"log_1": [1.0], "log_2": [2.0]})
    pipeline = build_pipeline("application", DETECTION).fit(single)
    probe = pd.DataFrame({"log_1": [5.0], "log_2": [0.0]})
    assert np.isfinite(pipeline[:-1].transform(probe)).all()


def test_missing_values_are_imputed():
    train = sensor_frame()
    train.loc[:10, "sensor_1"] = np.nan
    pipeline = build_pipeline("sensor", DETECTION).fit(train)
    probe = pd.DataFrame({"sensor_1": [np.nan], "sensor_2": [50.0], "sensor_3": [50.0]})
    assert np.isfinite(pipeline[:-1].transform(probe)).all()


def test_scaling_is_fixed_at_training_time():
    # A record's score must not depend on the other rows scored with it.
    pipeline = build_pipeline("sensor", DETECTION).fit(sensor_frame())
    record = pd.DataFrame({"sensor_1": [51.0], "sensor_2": [49.0], "sensor_3": [50.5]})
    outlier = pd.DataFrame({"sensor_1": [1e6], "sensor_2": [-1e6], "sensor_3": [0.0]})
    batch = pd.concat([record, outlier], ignore_index=True)
    alone = score_records(pipeline, record)["score"][0]
    in_batch = score_records(pipeline, batch)["score"][0]
    assert alone == pytest.approx(in_batch)


def test_default_threshold_targets_low_false_positive_rate():
    pipeline = build_pipeline("sensor", DETECTION).fit(sensor_frame(1000))
    share = score_records(pipeline, sensor_frame(1000, seed=1))["is_anomaly"].mean()
    assert share < 0.03


def test_fixed_contamination_is_respected():
    pipeline = build_pipeline("sensor", DETECTION | {"contamination": 0.1}).fit(sensor_frame(500))
    share = score_records(pipeline, sensor_frame(500))["is_anomaly"].mean()
    assert share == pytest.approx(0.1, abs=0.02)


def test_build_detector_rejects_unknown():
    with pytest.raises(ValueError, match="Unknown detector"):
        build_detector(DETECTION | {"detector": "kmeans"})


def test_score_records_keeps_id_and_timestamp():
    train = sensor_frame(50)
    pipeline = build_pipeline("sensor", DETECTION).fit(train)
    scored = score_records(pipeline, train)
    assert list(scored.columns) == ["id", "timestamp", "score", "is_anomaly"]
    assert scored["id"].tolist() == train["id"].tolist()


def test_score_records_empty():
    pipeline = build_pipeline("sensor", DETECTION).fit(sensor_frame(20))
    scored = score_records(pipeline, sensor_frame(0))
    assert scored.empty
    assert list(scored.columns) == ["id", "timestamp", "score", "is_anomaly"]


def test_score_records_keeps_source_id():
    train = sensor_frame(50)
    pipeline = build_pipeline("sensor", DETECTION).fit(train)
    probe = train.head(2).assign(source_id=["plc-1", "plc-2"])
    assert score_records(pipeline, probe)["source_id"].tolist() == ["plc-1", "plc-2"]
