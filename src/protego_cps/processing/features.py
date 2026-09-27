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

from typing import Any

import numpy as np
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


def derive_features(df: pd.DataFrame, layer: str) -> pd.DataFrame:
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


def build_detector(detection: dict[str, Any]) -> Any:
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


def build_pipeline(layer: str, detection: dict[str, Any]) -> Pipeline:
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


def score_records(pipeline: Pipeline, df: pd.DataFrame) -> pd.DataFrame:
    """
    Score records with a fitted pipeline.
    :return: DataFrame with the input's id, timestamp and source_id (when present), "score"
        (lower is more anomalous; negative means anomalous) and "is_anomaly".
    """
    result = pd.DataFrame(index=df.index)
    for column in ("id", "timestamp", "source_id"):
        if column in df.columns:
            result[column] = df[column]
    if df.empty:
        result["score"] = pd.Series(dtype=float)
        result["is_anomaly"] = pd.Series(dtype=bool)
        return result
    result["score"] = pipeline.decision_function(df)
    result["is_anomaly"] = pipeline.predict(df) == -1
    return result


# Probability floor for the per-record false positive rate used by correlation,
# so a model that flagged nothing still yields a usable test.
MIN_FP_RATE = 1e-4
# Share of training records held out to measure the false positive rate.
HOLDOUT_SHARE = 0.2
# Below this many records there is too little data to hold any out.
MIN_HOLDOUT_RECORDS = 50


def calibrate(
    layer: str, detection: dict[str, Any], records: pd.DataFrame, pipeline: Pipeline
) -> dict[str, float]:
    """
    Measure a layer model for correlation.

    - fp_rate: the share of normal records the model flags, estimated on data
      it was not fitted on. A pipeline is fitted on a random 80% of the
      (assumed normal) training records and scored on the remaining 20%;
      measuring on fitted data alone would understate the rate seen in
      production. The estimate never goes below the rate on the fitted data.
      With too few records only the fitted data is used.
    - strong_threshold: the score at the DETECTOR_STRONG_QUANTILE quantile of
      the final pipeline's scores on all training records. A record scoring
      at or below it is a strong anomaly, significant on its own even in a
      busy window.
    :param pipeline: The final pipeline, already fitted on all records.
    :return: {"fp_rate", "strong_threshold", "holdout_records"}
    """
    n = len(records)
    holdout = int(n * HOLDOUT_SHARE)
    if holdout < MIN_HOLDOUT_RECORDS:
        held_scores = pipeline.decision_function(records)
        holdout = 0
    else:
        order = np.random.default_rng(detection["random_state"]).permutation(n)
        partial = build_pipeline(layer, detection).fit(records.iloc[order[holdout:]])
        held_scores = partial.decision_function(records.iloc[order[:holdout]])
    in_sample = pipeline.decision_function(records)
    # A small holdout can contain no false positives by chance; never go
    # below the rate on the fitted data, which is what the threshold targets.
    fp_rate = max(float(np.mean(held_scores < 0)), float(np.mean(in_sample < 0)), MIN_FP_RATE)
    return {
        "fp_rate": fp_rate,
        "strong_threshold": float(np.quantile(in_sample, detection["strong_quantile"])),
        "holdout_records": holdout,
    }
