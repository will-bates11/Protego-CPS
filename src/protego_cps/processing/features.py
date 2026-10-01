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

from protego_cps.feature_config import BUILTIN_DERIVED, DEFAULTS, LayerFeatures
from protego_cps.layers import FIELDS, check_layer

DERIVED = BUILTIN_DERIVED

# Feature names of the built-in definitions.
FEATURE_NAMES = {layer: DEFAULTS[layer].feature_names(layer) for layer in FIELDS}


def _definition(layer: str, spec: dict[str, Any] | LayerFeatures | None) -> LayerFeatures:
    check_layer(layer)
    if spec is None:
        return DEFAULTS[layer]
    if isinstance(spec, LayerFeatures):
        return spec
    return LayerFeatures.from_dict(spec)


def add_history(
    df: pd.DataFrame, layer: str, spec: dict[str, Any] | LayerFeatures | None = None
) -> pd.DataFrame:
    """
    Return df with the definition's history features added as columns.

    History is computed per source_id (one group when the column is absent)
    in order of timestamp and then id, from the records in df only; a source's
    first records, which lack enough earlier records, get NaN, which the
    pipeline imputes. To continue a source's history across batches, include
    its earlier records in df and drop them afterwards.
    """
    features = _definition(layer, spec)
    if not features.history:
        return df
    missing = [name for name in features.fields if name not in df.columns]
    if missing:
        raise ValueError(f"Missing {layer} columns: {', '.join(missing)}")
    order = pd.DataFrame(
        {
            "source": df["source_id"].astype(str) if "source_id" in df else "",
            "time": pd.to_datetime(df["timestamp"]) if "timestamp" in df else 0,
            "id": df["id"] if "id" in df else 0,
            "position": np.arange(len(df)),
        },
        index=df.index,
    ).sort_values(["source", "time", "id", "position"], kind="stable")
    values = df.loc[order.index, list(features.fields)].astype(float)
    groups = order["source"]
    columns: dict[str, pd.Series] = {}
    for kind, records in features.history:
        if kind == "interval":
            if "timestamp" in df:
                seconds = order["time"].groupby(groups).diff().dt.total_seconds()
            else:
                seconds = pd.Series(np.nan, index=order.index)
            columns["interval_seconds"] = seconds
            continue
        for field in features.fields:
            by_source = values[field].groupby(groups)
            if kind == "delta":
                columns[f"{field}_delta"] = by_source.diff()
            else:
                rolling = by_source.rolling(records, min_periods=records)
                result = rolling.mean() if kind == "rolling_mean" else rolling.std(ddof=0)
                suffix = "mean" if kind == "rolling_mean" else "std"
                columns[f"{field}_{suffix}_{records}"] = result.reset_index(level=0, drop=True)
    history = pd.DataFrame(columns, index=order.index).reindex(df.index)
    return pd.concat([df.drop(columns=list(history.columns), errors="ignore"), history], axis=1)


def derive_features(
    df: pd.DataFrame, layer: str, spec: dict[str, Any] | None = None
) -> pd.DataFrame:
    """
    Select a layer's measurement columns by name and add derived features.
    :param df: Records with at least the layer's fields; other columns are ignored.
        History features already present as columns (see add_history) are used
        as they are; otherwise they are computed from df.
    :param layer: "sensor", "network" or "application".
    :param spec: The layer's feature definition (LayerFeatures.as_dict()); the
        built-in definition when None, as in models saved before definitions
        were configurable.
    :return: DataFrame with the definition's feature names as columns, in order.
    :raises ValueError: If the layer is unknown or a required column is missing.
    """
    features = _definition(layer, spec)
    missing = [name for name in features.fields if name not in df.columns]
    if missing:
        raise ValueError(f"Missing {layer} columns: {', '.join(missing)}")
    history_names = list(features.history_names())
    if history_names and not all(name in df.columns for name in history_names):
        df = add_history(df, layer, features)
    X = df.loc[:, list(features.fields)].astype(float).copy()

    if features.builtin:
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
    for name in history_names:
        X[name] = df[name].astype(float)

    return X.loc[:, list(features.feature_names(layer))]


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


def build_pipeline(
    layer: str, detection: dict[str, Any], features: LayerFeatures | None = None
) -> Pipeline:
    """
    Build the unfitted pipeline for a layer.
    :param detection: DETECTION settings dict.
    :param features: The layer's feature definition; the built-in one when None.
    """
    definition = _definition(layer, features)
    return Pipeline(
        [
            (
                "features",
                FunctionTransformer(
                    derive_features,
                    kw_args={"layer": layer, "spec": definition.as_dict()},
                    validate=False,
                ),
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
    layer: str,
    detection: dict[str, Any],
    records: pd.DataFrame,
    pipeline: Pipeline,
    features: LayerFeatures | None = None,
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
    :param features: The layer's feature definition; the built-in one when None.
        History features are computed on all records before the split, so each
        record keeps the history it has in production. History columns already
        present are kept, as in derive_features, so records sampled from a longer
        series keep the history they had in it.
    :return: {"fp_rate", "strong_threshold", "holdout_records"}
    """
    definition = _definition(layer, features)
    if not all(name in records.columns for name in definition.history_names()):
        records = add_history(records, layer, definition)
    n = len(records)
    holdout = int(n * HOLDOUT_SHARE)
    if holdout < MIN_HOLDOUT_RECORDS:
        held_scores = pipeline.decision_function(records)
        holdout = 0
    else:
        order = np.random.default_rng(detection["random_state"]).permutation(n)
        partial = build_pipeline(layer, detection, features).fit(records.iloc[order[holdout:]])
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
