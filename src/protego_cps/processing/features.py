"""
Per-layer feature derivation and the fitted preprocessing + detector pipeline.

Everything that turns stored records into model input lives in one
scikit-learn Pipeline that is fitted at training time and saved with the
model, so detection applies exactly the same transformation:

    derive features by name -> impute missing values -> robust scaling -> detector

RobustScaler maps a constant column to zero instead of dividing by zero, and
the imputer keeps every feature even when a column is entirely empty, so the
model never sees NaN or infinite values.
"""

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, RobustScaler
from sklearn.svm import OneClassSVM

from protego_cps.layers import FIELDS, check_layer

DERIVED = {
    "sensor": ("sensor_mean", "sensor_std"),
    "network": ("traffic_sum", "traffic_max"),
    "application": ("log_diff",),
}

FEATURE_NAMES = {layer: (*FIELDS[layer], *DERIVED[layer]) for layer in FIELDS}


def derive_features(df, layer):
    """
    Select a layer's measurement columns by name and add derived features.
    :param df: Records with at least the layer's fields; other columns are ignored.
    :param layer: "sensor", "network" or "application".
    :return: DataFrame with FEATURE_NAMES[layer] columns in that order.
    :raises ValueError: If the layer is unknown or a required column is missing.
    """
    check_layer(layer)
    missing = [name for name in FIELDS[layer] if name not in df.columns]
    if missing:
        raise ValueError(f"Missing {layer} columns: {', '.join(missing)}")
    X = df.loc[:, list(FIELDS[layer])].astype(float).copy()

    if layer == "sensor":
        readings = X[list(FIELDS["sensor"])]
        X["sensor_mean"] = readings.mean(axis=1)
        X["sensor_std"] = readings.std(axis=1, ddof=0)
    elif layer == "network":
        traffic = X[list(FIELDS["network"])]
        X["traffic_sum"] = traffic.sum(axis=1)
        X["traffic_max"] = traffic.max(axis=1)
    else:
        X["log_diff"] = X["log_2"] - X["log_1"]

    return X.loc[:, list(FEATURE_NAMES[layer])]


def build_detector(detection):
    """Create the unfitted detector described by DETECTION settings."""
    if detection["detector"] == "isolation_forest":
        return IsolationForest(
            n_estimators=detection["n_estimators"],
            contamination=detection["contamination"],
            random_state=detection["random_state"],
        )
    if detection["detector"] == "one_class_svm":
        return OneClassSVM(kernel="rbf", gamma="scale", nu=detection["nu"])
    raise ValueError(f"Unknown detector: {detection['detector']}")


def build_pipeline(layer, detection):
    """
    Build the unfitted pipeline for a layer.
    :param detection: DETECTION settings dict.
    """
    check_layer(layer)
    return Pipeline(
        [
            (
                "features",
                FunctionTransformer(derive_features, kw_args={"layer": layer}, validate=False),
            ),
            ("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("scale", RobustScaler()),
            ("detector", build_detector(detection)),
        ]
    )


def score_records(pipeline, df):
    """
    Score records with a fitted pipeline.
    :return: DataFrame with the input's id and timestamp (when present), "score"
        (lower is more anomalous; negative means anomalous) and "is_anomaly".
    """
    result = pd.DataFrame(index=df.index)
    for column in ("id", "timestamp"):
        if column in df.columns:
            result[column] = df[column]
    if df.empty:
        result["score"] = pd.Series(dtype=float)
        result["is_anomaly"] = pd.Series(dtype=bool)
        return result
    result["score"] = pipeline.decision_function(df)
    result["is_anomaly"] = pipeline.predict(df) == -1
    return result
