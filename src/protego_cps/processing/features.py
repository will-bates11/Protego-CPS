"""
Per-layer feature derivation and the fitted preprocessing + detector pipeline.

Everything that turns stored records into model input lives in one
scikit-learn Pipeline that is fitted at training time and saved with the
model, so detection applies exactly the same transformation:

    derive features by name -> impute missing values -> robust scaling -> detector

With "relations": "linear" in the layer's feature definition, the fields
are replaced by how far each is from what the others imply, before scaling
(see RelationResiduals):

    derive features -> impute -> relation errors -> robust scaling -> detector

With lag features as well, each scaled error is divided by its training
reach before the detector (see TailScaler).

RobustScaler maps a constant column to zero instead of dividing by zero, and
the imputer keeps every feature even when a column is entirely empty, so the
model never sees NaN or infinite values.
"""

import logging
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, RobustScaler
from sklearn.svm import OneClassSVM

from protego_cps.feature_config import BUILTIN_DERIVED, DEFAULTS, LayerFeatures
from protego_cps.layers import FIELDS, MAX_READING, check_layer
from protego_cps.processing.detectors import (
    CLIP,
    MaxDeviation,
    RelationResiduals,
    TailScaler,
    envelope,
    outside_envelope,
)

logger = logging.getLogger(__name__)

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


def _window_statistic(values: np.ndarray, sources: np.ndarray, size: int, kind: str) -> np.ndarray:
    """
    Mean or (population) standard deviation of each record's window: the
    record and its source's size - 1 records before it, NaN until a source
    has that many and for windows with a missing reading.

    Each window is computed on its own values only, so a value does not depend
    on what came before the window (#109). pandas' rolling functions update
    running sums record by record instead, which carries rounding from every
    earlier record: on HAI a constant stretch got a standard deviation of
    0.003 instead of 0, after a long varying stretch. A window whose readings
    are all equal gets exactly its value as mean and 0 as deviation.
    :param values: One field's readings, sorted by source and time.
    :param sources: Per record, its source's code; each source contiguous.
    """
    result = np.full(len(values), np.nan)
    if len(values) < size:
        return result
    windows = np.lib.stride_tricks.sliding_window_view(values, size)
    # Windows that start in another source than they end in do not count.
    whole = sources[size - 1 :] == sources[: len(sources) - size + 1]
    with np.errstate(invalid="ignore"):
        constant = windows.max(axis=1) == windows.min(axis=1)
        if kind == "rolling_mean":
            statistic = np.where(constant, windows[:, -1], windows.mean(axis=1))
        else:
            statistic = np.where(constant, 0.0, windows.std(axis=1))
    result[size - 1 :] = np.where(whole, statistic, np.nan)
    return result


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
    values = values.clip(-MAX_READING, MAX_READING)
    groups = order["source"]
    # Sorted by source first, so each source's records are contiguous.
    source_codes = pd.factorize(groups)[0]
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
            elif kind == "lag":
                # Before a source has that many earlier records, assume its
                # earliest known value: imputing a training median instead
                # makes every new source's first forecasts wrong.
                first = by_source.transform("first")
                columns[f"{field}_lag_{records}"] = by_source.shift(records).fillna(first)
            else:
                suffix = "mean" if kind == "rolling_mean" else "std"
                columns[f"{field}_{suffix}_{records}"] = pd.Series(
                    _window_statistic(values[field].to_numpy(), source_codes, records, kind),
                    index=order.index,
                )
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
    # Bounded, so that no derived feature overflows (see MAX_READING): a record
    # beyond it is scored as the extreme it is instead of failing the batch.
    X = df.loc[:, list(features.fields)].astype(float).clip(-MAX_READING, MAX_READING)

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
    if history_names:
        X = pd.concat([X, df[history_names].astype(float)], axis=1)

    # History of unbounded readings (a rolling deviation, a difference) can
    # itself be infinite; missing values stay missing for the imputer.
    return X.loc[:, list(features.feature_names(layer))].clip(-MAX_READING, MAX_READING)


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
    if detection["detector"] == "deviation":
        return MaxDeviation(quantile=detection["contamination"])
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
    steps: list[tuple[str, Any]] = [
        (
            "features",
            FunctionTransformer(
                derive_features,
                kw_args={"layer": layer, "spec": definition.as_dict()},
                validate=False,
            ),
        ),
        ("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
    ]
    if definition.relations == "linear":
        # Before scaling, so the errors are in each field's own units and are
        # then scaled by their own spread. Lag features are predictors only.
        names = list(definition.feature_names(layer))
        steps.append(
            (
                "relations",
                RelationResiduals(
                    fields=list(range(len(definition.fields))),
                    context=[names.index(name) for name in definition.lag_names()],
                    envelope=definition.relation_envelope,
                ),
            )
        )
    steps.append(("scale", RobustScaler()))
    if definition.relations == "linear" and definition.lag_names():
        steps.append(("equalise", TailScaler()))
    steps.append(("detector", build_detector(detection)))
    return Pipeline(steps)


def score_records(pipeline: Pipeline, df: pd.DataFrame) -> pd.DataFrame:
    """
    Score records with a fitted pipeline.
    :return: DataFrame with the input's id, timestamp and source_id (when present), "score"
        (lower is more anomalous; negative means anomalous) and "is_anomaly". Pipelines
        with relations add "rounded": whether the record's readings were reported more
        coarsely than in training, and "outside": whether any reading lay outside the
        training regime, so relations did not judge it (see RelationResiduals).
    """
    result = pd.DataFrame(index=df.index)
    for column in ("id", "timestamp", "source_id"):
        if column in df.columns:
            result[column] = df[column]
    if df.empty:
        result["score"] = pd.Series(dtype=float)
        result["is_anomaly"] = pd.Series(dtype=bool)
        return result
    # The steps before the detector run once, and their output serves the
    # score, the flag and the relation marks: for a small batch nearly all of
    # the time is these steps' fixed cost, which sharded detection pays for
    # every shard and layer in every cycle (issue #111).
    values: Any = df
    relation_inputs = None
    for name, step in pipeline.steps[:-1]:
        if name == "relations":
            relation_inputs = values
        values = step.transform(values)
    detector = pipeline.steps[-1][1]
    result["score"] = detector.decision_function(values)
    result["is_anomaly"] = detector.predict(values) == -1
    if relation_inputs is not None:
        result["rounded"] = pipeline.named_steps["relations"].rounded_records(relation_inputs)
        result["outside"] = pipeline.named_steps["relations"].outside_records(relation_inputs)
    return result


def training_range(
    layer: str, records: pd.DataFrame, features: LayerFeatures | None = None
) -> dict[str, Any]:
    """
    The range of each measurement field in a model's training records: the
    regime the model knows (see protego_cps.processing.detectors.envelope).
    :return: {"fields": names, "low": bounds, "high": bounds}, with None for a
        field that had no value in training.
    """
    definition = _definition(layer, features)
    fields = list(definition.fields)
    values = np.column_stack(
        [pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float) for f in fields]
    )
    low, high = envelope(values)

    def bounds(array):
        return [None if np.isnan(x) else float(x) for x in array]

    return {"fields": fields, "low": bounds(low), "high": bounds(high)}


def outside_training(records: pd.DataFrame, trained: dict[str, Any]) -> np.ndarray:
    """
    Per record and field of `trained` (see training_range), whether the
    record's reading lies outside the training range. A missing reading, or a
    field without a range, is never outside.
    :return: Boolean array of shape (records, fields).
    """
    columns = [
        pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
        if f in records
        else np.full(len(records), np.nan)
        for f in trained["fields"]
    ]
    values = np.column_stack(columns) if columns else np.empty((len(records), 0))

    def bounds(array):
        return np.array([np.nan if x is None else x for x in array], dtype=float)

    return outside_envelope(values, bounds(trained["low"]), bounds(trained["high"]))


def training_extent(
    layer: str, records: pd.DataFrame, features: LayerFeatures | None = None
) -> dict[str, Any]:
    """
    The smallest and largest reading of each measurement field in a model's
    training records, which a range alert compares readings with (see
    protego_cps.feature_config).
    :return: {"fields": names, "low": minima, "high": maxima}, with None for a
        field that had no finite value in training.
    """
    fields = list(_definition(layer, features).fields)
    low: list[float | None] = []
    high: list[float | None] = []
    for field in fields:
        values = pd.to_numeric(records[field], errors="coerce").to_numpy(dtype=float)
        values = values[np.isfinite(values)]
        low.append(float(values.min()) if len(values) else None)
        high.append(float(values.max()) if len(values) else None)
    return {"fields": fields, "low": low, "high": high}


def outside_extent(
    records: pd.DataFrame, extent: dict[str, Any], fields: tuple[str, ...], margin: float
) -> np.ndarray:
    """
    Per record and field of `fields`, whether the reading lies outside the
    field's training minimum and maximum (see training_extent), widened on
    each side by `margin` times their distance. A missing reading, and a
    field without readings in training or not in `extent`, is never outside.
    :return: Boolean array of shape (records, fields).
    """
    position = {field: i for i, field in enumerate(extent["fields"])}
    result = np.zeros((len(records), len(fields)), dtype=bool)
    for j, field in enumerate(fields):
        i = position.get(field)
        if i is None or field not in records:
            continue
        low, high = extent["low"][i], extent["high"][i]
        if low is None or high is None:
            continue
        pad = margin * (high - low)
        values = pd.to_numeric(records[field], errors="coerce").to_numpy(dtype=float)
        with np.errstate(invalid="ignore"):
            result[:, j] = (values < low - pad) | (values > high + pad)
    return result


# Probability floor for the per-record false positive rate used by correlation,
# so a model that flagged nothing still yields a usable test.
MIN_FP_RATE = 1e-4
# Share of training records held out to measure the false positive rate.
HOLDOUT_SHARE = 0.2
# Below this many records there is too little data to hold any out.
MIN_HOLDOUT_RECORDS = 50
# A deviation model's threshold this many times above every other field's
# largest held-out value is reported as set by one field (see threshold_field).
DOMINANT_FIELD_FACTOR = 2.0


def holdout_mask(records: pd.DataFrame, share: float = HOLDOUT_SHARE) -> np.ndarray:
    """
    The last `share` of each source's records in time (in row order without
    timestamps): the data a model is calibrated on, which it was not fitted on
    and which comes after what it was fitted on, as production data does.
    """
    sources = (
        records["source_id"].astype(str)
        if "source_id" in records
        else pd.Series("", index=records.index)
    )
    times = (
        pd.to_datetime(records["timestamp"])
        if "timestamp" in records
        else pd.Series(0, index=records.index)
    )
    order = pd.DataFrame(
        {
            "source": sources.to_numpy(),
            "time": times.to_numpy(),
            "position": np.arange(len(records)),
        }
    ).sort_values(["source", "time", "position"], kind="stable")
    rank = order.groupby("source").cumcount().to_numpy()
    size = order.groupby("source")["position"].transform("size").to_numpy()
    held = np.zeros(len(records), dtype=bool)
    held[order["position"].to_numpy()] = rank >= np.ceil(size * (1 - share))
    return held


def fit_layer(
    layer: str,
    detection: dict[str, Any],
    records: pd.DataFrame,
    features: LayerFeatures | None = None,
) -> tuple[Pipeline, dict[str, float]]:
    """
    Fit a layer's pipeline and calibrate it for correlation.

    The last HOLDOUT_SHARE of each source's training records in time is held
    out (see holdout_mask). Isolation Forest and One-Class SVM are fitted on
    all records and calibrated with a second pipeline fitted on the rest (see
    calibrate). The deviation detector is fitted on the rest only, and its
    threshold is set on the held-out records, so the share of records it
    flags is measured on data it has not seen.
    :return: (fitted pipeline, {"fp_rate", "strong_threshold", "holdout_records"})
    """
    definition = _definition(layer, features)
    if not all(name in records.columns for name in definition.history_names()):
        records = add_history(records, layer, definition)
    if detection["detector"] != "deviation":
        pipeline = build_pipeline(layer, detection, definition).fit(records)
        return pipeline, calibrate(layer, detection, records, pipeline, definition)
    held = holdout_mask(records)
    if held.sum() < MIN_HOLDOUT_RECORDS:
        held[:] = False
    reference = records[held] if held.any() else records
    pipeline = build_pipeline(layer, detection, definition).fit(records[~held])
    detector = pipeline.named_steps["detector"]
    transformed = pipeline[:-1].transform(reference)
    reference_scores = detector.score_samples(transformed)
    detector.set_offset(reference_scores)
    if never_flags(pipeline):
        logger.warning(
            "The %s model's threshold lies at the clip value (%.3g): it can never flag a "
            "record. A held-out training record scored as far out as any value can.",
            layer,
            detector.offset_,
        )
    else:
        dominant = threshold_field(pipeline, transformed, _column_names(layer, definition))
        if dominant is not None:
            logger.warning(
                "The %s model's threshold (%.3g) is set by %s alone: its held-out training "
                "records reach %.3g, those of every other field %.3g at most, so a deviation "
                "of another field must be %.1f times its largest held-out value to be flagged. "
                "The field behaved differently in the last part of the training period than "
                "before; a model without it is more sensitive to the other fields.",
                layer,
                dominant["threshold"],
                dominant["field"],
                dominant["reach"],
                dominant["others"],
                dominant["threshold"] / dominant["others"],
            )
    # A strong anomaly deviates twice as far as anything in the reference data.
    strongest = float(np.min(reference_scores))
    return pipeline, {
        "fp_rate": max(float(np.mean(reference_scores - detector.offset_ < 0)), MIN_FP_RATE),
        "strong_threshold": 2 * strongest - detector.offset_,
        "holdout_records": int(held.sum()),
    }


def _column_names(layer: str, definition: LayerFeatures) -> list[str]:
    """The names of the columns the detector sees: the fields for relation
    models, whose other features are predictors only; every feature otherwise."""
    if definition.relations == "linear":
        return list(definition.fields)
    return list(definition.feature_names(layer))


def threshold_field(
    pipeline: Pipeline, transformed: np.ndarray, names: list[str]
) -> dict[str, Any] | None:
    """
    The one field that sets a lag-relation model's threshold, when it does so
    alone: the threshold lies more than DOMINANT_FIELD_FACTOR times above the
    largest reference value of every other field. The detector compares a
    record's largest feature with one threshold, so such a field hides
    deviations of all the others (#124).

    Only for models whose fields were brought to the same reach on the fitted
    records (TailScaler): there, one field far above the rest on the held-out
    records means it behaved differently in that period. In other models a
    field with a heavier tail than the rest is ordinary.
    :param transformed: The reference records as the detector sees them.
    :return: {"field", "threshold", "reach", "others"}, or None.
    """
    detector = pipeline.named_steps.get("detector")
    if not isinstance(detector, MaxDeviation) or "equalise" not in pipeline.named_steps:
        return None
    values = np.abs(
        np.clip(
            np.nan_to_num(np.asarray(transformed, dtype=float), nan=0.0, posinf=CLIP, neginf=-CLIP),
            -CLIP,
            CLIP,
        )
    )
    if values.ndim != 2 or values.shape[1] < 2 or not len(values):
        return None
    reach = values.max(axis=0)
    top = int(np.argmax(reach))
    others = float(np.max(np.delete(reach, top)))
    threshold = float(-detector.offset_)
    if others <= 0 or threshold <= DOMINANT_FIELD_FACTOR * others:
        return None
    name = names[top] if len(names) == values.shape[1] else f"feature {top}"
    return {"field": name, "threshold": threshold, "reach": float(reach[top]), "others": others}


def never_flags(pipeline: Pipeline) -> bool:
    """
    Whether a deviation model's threshold lies at the clip value, so that no
    record can score below it: a model that looks trained but is silent
    (#116). Scores are bounded by CLIP, so a threshold within a factor of 10
    of it leaves nothing that can be flagged in practice.
    """
    detector = pipeline.named_steps.get("detector")
    return isinstance(detector, MaxDeviation) and detector.offset_ <= -CLIP / 10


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
      it was not fitted on. A pipeline is fitted on all but the last 20% of
      each source's (assumed normal) training records in time and scored on
      that last 20% (see holdout_mask); measuring on fitted data alone, or on
      a random sample of the same period, would understate the rate seen in
      production once the process drifts. The estimate never goes below the
      rate on the fitted data. With too few records only the fitted data is used.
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
    held = holdout_mask(records)
    holdout = int(held.sum())
    if holdout < MIN_HOLDOUT_RECORDS:
        held_scores = pipeline.decision_function(records)
        holdout = 0
    else:
        partial = build_pipeline(layer, detection, features).fit(records[~held])
        held_scores = partial.decision_function(records[held])
    in_sample = pipeline.decision_function(records)
    # A small holdout can contain no false positives by chance; never go
    # below the rate on the fitted data, which is what the threshold targets.
    fp_rate = max(float(np.mean(held_scores < 0)), float(np.mean(in_sample < 0)), MIN_FP_RATE)
    return {
        "fp_rate": fp_rate,
        "strong_threshold": float(np.quantile(in_sample, detection["strong_quantile"])),
        "holdout_records": holdout,
    }
