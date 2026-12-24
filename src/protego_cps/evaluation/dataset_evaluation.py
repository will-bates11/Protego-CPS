"""
Detection quality on public CPS datasets.

The datasets are replayed through the same functions the service uses: a
feature definition validated like FEATURES_FILE, the layer pipeline,
calibration, scoring and correlation. Every dataset here holds process readings
only, so everything runs on the sensor layer and correlation looks for
significant single-layer windows (min_layers 1). Cross-layer correlation, which
the synthetic benchmark measures, is not exercised; the report says so.

Eight configurations are compared:

- per_record: one model over every tag that varies in training, features of
  each reading on its own;
- history: the same, plus each tag's rolling mean and standard deviation over
  the source's last readings;
- per_stage: one model per process stage, each over that stage's tags, with
  history features, each stage a separate feature definition, as separate
  deployments would be;
- device_classes: the same within one deployment: each stage is a device
  class with its own fields and history (DEVICE_CLASSES_FILE), parsed and
  matched to its source as the service does;
- relations: one model per stage over that stage's tags, each tag replaced
  by how far it is from what the stage's other tags imply ("relations":
  "linear"), so attacks that keep values plausible but break how the tags
  relate are seen;
- dynamics: the same, with every tag's values LAGS records earlier as
  further predictors, so attacks that change how the process evolves are
  seen too. Records outside the training regime are judged by values;
- dynamics_unchecked: the same, with relations judging every record
  ("relation_envelope": false);
- plant_dynamics: dynamics with one model over every stage's tags, so each
  tag is also predicted from the other stages' tags. It is also reported
  together with each optional check (range alert, stuck values, paired
  fields, cross-check) on every tag, with the paired-field check on the pairs the dataset
  names, if it names any, and with the declared invariants when a file is
  given, as "with_checks".

Metrics are reported per reading (a reading is flagged when any model flagged
it), with the share of normal readings outside the training range of the
model that scores them (operation the models never saw) and how many sources
the detection service would warn about for running outside it on normal data
(see OutsideShare), eTaPR over the flagged readings in test order (see
protego_cps.evaluation.etapr), and per attack: the
share of attacks with a finding while they ran or within one window after,
the time from an attack's start to the end of the first such window (when the
finding can be stored), and findings outside any attack per day of test data.
"""

import json
import logging
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple

import numpy as np
import pandas as pd

from protego_cps import incidents
from protego_cps.detection.correlation import correlate
from protego_cps.detection.crosscheck import CrossCheckTracker
from protego_cps.detection.crosscheck import learn as learn_cross_check
from protego_cps.detection.outside_share import BUCKETS, OutsideShare
from protego_cps.detection.pairs import disagreeing
from protego_cps.detection.pairs import learn as learn_pairs
from protego_cps.detection.stuck import StuckTracker
from protego_cps.detection.stuck import learn as learn_stuck
from protego_cps.device_classes import DeviceClassifier, parse_device_class_file
from protego_cps.evaluation import invariants as declared
from protego_cps.evaluation.dataset_configurations import CONFIGURATIONS
from protego_cps.evaluation.datasets import Dataset
from protego_cps.evaluation.datasets.common import attack_events
from protego_cps.evaluation.etapr import THETA_P, THETA_R, etapr
from protego_cps.feature_config import DEFAULTS, LayerFeatures, model_features, parse_features
from protego_cps.processing.features import (
    MIN_FP_RATE,
    add_history,
    fit_layer,
    outside_extent,
    outside_training,
    score_records,
    training_extent,
    training_range,
)

logger = logging.getLogger(__name__)

LAYER = "sensor"
# Records back (seconds on HAI, SWaT and WADI) of the lag features in "dynamics".
LAGS = (1, 5, 30)
SINGLE_LAYER_NOTE = (
    "This dataset holds process readings only. All models run on the sensor layer and "
    "findings need one significant layer (min_layers 1); cross-layer correlation is not "
    "measured here."
)


def varying(train: pd.DataFrame, columns: list[str]) -> list[str]:
    """Columns with more than one distinct value in training; constant tags carry nothing."""
    return [c for c in columns if train[c].nunique(dropna=True) > 1]


def _spec(
    fields: list[str],
    history_records: int | None,
    relations: bool = False,
    lags: tuple[int, ...] = (),
    envelope: bool = True,
) -> dict[str, Any]:
    """A sensor-layer definition as a FEATURES_FILE would hold it."""
    spec: dict[str, Any] = {"fields": fields}
    if history_records:
        spec["history"] = [
            {"type": "rolling_mean", "records": history_records},
            {"type": "rolling_std", "records": history_records},
        ]
    if relations:
        spec["relations"] = "linear"
    if lags:
        spec["history"] = [{"type": "lag", "records": lag} for lag in lags]
    if not envelope:
        spec["relation_envelope"] = False
    return spec


def _definition(
    fields: list[str],
    history_records: int | None,
    relations: bool = False,
    lags: tuple[int, ...] = (),
    envelope: bool = True,
) -> LayerFeatures:
    """A sensor-layer feature definition, validated as a FEATURES_FILE would be."""
    return _parsed(_spec(fields, history_records, relations, lags, envelope))


def _parsed(spec: dict[str, Any]) -> LayerFeatures:
    return parse_features(json.dumps({LAYER: spec}))[LAYER]


def feature_spec(configuration: str, fields: list[str]) -> dict[str, Any]:
    """The sensor-layer definition of a configuration of one model without rolling history."""
    if configuration == "per_record":
        return _spec(fields, None)
    if configuration == "plant_dynamics":
        return _spec(fields, None, relations=True, lags=LAGS)
    raise ValueError(f"No single definition for the configuration {configuration!r}")


def class_file(dataset: Dataset, history_records: int) -> str:
    """A DEVICE_CLASSES_FILE making each stage a class with its own fields and history."""
    classes = {}
    for stage, columns in sorted(dataset.stages.items()):
        fields = varying(dataset.train, columns)
        if fields:
            spec = _spec(fields, history_records)
            classes[stage] = {"sources": [stage], "features": {LAYER: spec}}
    return json.dumps(classes)


def model_definitions(
    dataset: Dataset, configuration: str, history_records: int
) -> dict[str, LayerFeatures]:
    """:return: Source name -> feature definition of the model scoring it."""
    tags = [c for c in dataset.train.columns if c not in ("timestamp", "segment")]
    if configuration == "per_record":
        return {"plant": _parsed(feature_spec(configuration, varying(dataset.train, tags)))}
    if configuration == "history":
        return {"plant": _definition(varying(dataset.train, tags), history_records)}
    if configuration == "device_classes":
        patterns, class_features = parse_device_class_file(class_file(dataset, history_records))
        classifier = DeviceClassifier(patterns)
        return {
            stage: model_features(DEFAULTS, class_features, LAYER, classifier.classify(stage))
            for stage in patterns
        }
    if configuration == "plant_dynamics":
        staged = sorted({tag for columns in dataset.stages.values() for tag in columns})
        fields = varying(dataset.train, staged)
        return {"plant": _parsed(feature_spec(configuration, fields))}
    if configuration in ("per_stage", "relations", "dynamics", "dynamics_unchecked"):
        definitions = {}
        for stage, columns in sorted(dataset.stages.items()):
            fields = varying(dataset.train, columns)
            if fields:
                if configuration == "relations":
                    definitions[stage] = _definition(fields, None, relations=True)
                elif configuration == "dynamics":
                    definitions[stage] = _definition(fields, None, relations=True, lags=LAGS)
                elif configuration == "dynamics_unchecked":
                    definitions[stage] = _definition(
                        fields, None, relations=True, lags=LAGS, envelope=False
                    )
                else:
                    definitions[stage] = _definition(fields, history_records)
        return definitions
    raise ValueError(f"Unknown configuration {configuration!r}")


def _records(
    frame: pd.DataFrame,
    source: str,
    features: LayerFeatures,
    start: int = 0,
    stop: int | None = None,
) -> pd.DataFrame:
    """
    One source's records, with history computed within each file (segment).
    :param start: With stop, only frame's rows start to stop (by position),
        with the ids and index labels (their positions) they have in the whole
        frame; history then sees only these rows.
    """
    stop = len(frame) if stop is None else stop
    part = frame.iloc[start:stop]
    records = pd.DataFrame(
        {
            "id": np.arange(start + 1, stop + 1),
            "timestamp": part["timestamp"].to_numpy(),
            "source_id": source + "@" + part["segment"].astype(str).to_numpy(),
        },
        index=pd.RangeIndex(start, stop),
    )
    for field in features.fields:
        records[field] = part[field].to_numpy(dtype=float)
    if features.history:
        records = add_history(records, LAYER, features)
    return records


# Records whose features are built and scored at once. History features of
# every tag over a whole split (HAI's training split has 921,603 records) and
# their scoring set the evaluation's peak memory (#108); in chunks it stays
# bounded, with the same results.
CHUNK_RECORDS = 50_000


def _chunks(frame: pd.DataFrame, source: str, features: LayerFeatures, size: int | None = None):
    """
    _records(frame, source, features) in consecutive pieces of at most `size`
    records, each identical to the same rows of the whole.

    History features look back at most history_depth() records of the same
    source, so each piece is built with that many earlier records before it,
    which are then dropped. Lags fall back to a source's first known value,
    which a piece may not see when readings are missing; a frame with missing
    readings is therefore built whole. Rolling means and standard deviations
    depend on their window only (#109), so pieces give the same values.
    """
    size = size or CHUNK_RECORDS
    depth = features.history_depth() if features.history else 0
    whole = (
        len(frame) <= size
        or frame[list(features.fields)].isna().to_numpy().any()
        and bool(features.history)
    )
    if whole:
        yield _records(frame, source, features)
        return
    for start in range(0, len(frame), size):
        stop = min(start + size, len(frame))
        records = _records(frame, source, features, max(0, start - depth), stop)
        yield records.loc[start:]


def _sample_positions(length: int, limit: int) -> np.ndarray:
    """At most `limit` positions, evenly spaced, so every period of training is represented."""
    if length <= limit:
        return np.arange(length)
    return np.linspace(0, length - 1, limit).round().astype(int)


def _sampled_records(
    frame: pd.DataFrame, source: str, features: LayerFeatures, limit: int
) -> pd.DataFrame:
    """The training records of _records, sampled to at most `limit`, built in chunks."""
    positions = _sample_positions(len(frame), limit)
    kept = [part[part.index.isin(positions)] for part in _chunks(frame, source, features)]
    return pd.concat(kept) if len(kept) > 1 else kept[0]


def _overlaps(finding, start, end):
    return (
        pd.Timestamp(finding["window_start"]) <= end and pd.Timestamp(finding["window_end"]) > start
    )


def episodes(findings, window_seconds):
    """
    Group findings into episodes: a source's findings in consecutive windows,
    or with one quiet window between them, are one episode, which an operator
    handles once. This is the service's incident rule (protego_cps.incidents)
    with the default gap of one window, so an episode is one alert.
    :return: One (source_id, first window start, last window end) per episode.
    """
    return [
        (
            incident["source_id"],
            pd.Timestamp(incident["first_window_start"]),
            pd.Timestamp(incident["last_window_end"]),
        )
        for incident in incidents.group(findings, window_seconds)
    ]


def event_metrics(findings, events, window_seconds, test_days):
    """
    Attacks detected, time to detection and false alarms, from findings.

    false_alarm_episodes counts false alarms as an operator meets them:
    consecutive false findings of one source are one episode (see episodes).

    detection_rate_by_chance is what the same false alarms would detect if
    they fell at random times: with a share p of attack-free windows holding a
    false alarm, an attack whose time (plus one window of grace) touches k
    windows is hit by chance with probability 1 - (1 - p) ** k. Detection
    rates close to it mean little.
    """
    grace = pd.Timedelta(seconds=window_seconds)
    detected, delays, found = 0, [], []
    for number, (start, end) in enumerate(events, 1):
        hits = [f for f in findings if _overlaps(f, start, end + grace)]
        if hits:
            detected += 1
            found.append(number)
            first_end = min(pd.Timestamp(f["window_end"]) for f in hits)
            delays.append(max((first_end - start).total_seconds(), 0.0))
    false = [f for f in findings if not any(_overlaps(f, s, e + grace) for s, e in events)]
    false_alarms = len(false)
    false_episodes = episodes(false, window_seconds)
    window = pd.Timedelta(seconds=window_seconds)
    windows_total = test_days * 86400 / window_seconds
    attack_windows = sum(((e + grace - s) / window) + 1 for s, e in events)
    free_windows = max(windows_total - attack_windows, 1.0)
    share = min(len({f["window_start"] for f in false}) / free_windows, 1.0)
    chance = [1 - (1 - share) ** (np.ceil((e + grace - s) / window) + 1) for s, e in events]
    return {
        "attacks": len(events),
        "attacks_detected": detected,
        # Which ones, numbered from 1 in time order: lets two checks be compared.
        "attacks_found": found,
        "detection_rate": round(detected / len(events), 4) if events else 0.0,
        "median_seconds_to_detection": round(float(np.median(delays)), 1) if delays else None,
        "mean_seconds_to_detection": round(float(np.mean(delays)), 1) if delays else None,
        "detection_rate_by_chance": round(float(np.mean(chance)), 4) if chance else 0.0,
        "false_alarms": false_alarms,
        "false_alarms_per_day": round(false_alarms / test_days, 2) if test_days else None,
        "false_alarm_episodes": len(false_episodes),
        "false_alarm_episodes_per_day": (
            round(len(false_episodes) / test_days, 2) if test_days else None
        ),
    }


def record_metrics(truth, flagged):
    truth = np.asarray(truth, dtype=bool)
    flagged = np.asarray(flagged, dtype=bool)
    tp = int((truth & flagged).sum())
    fp = int((~truth & flagged).sum())
    fn = int((truth & ~flagged).sum())
    tn = int((~truth & ~flagged).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4)
        if precision + recall
        else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def _etapr_metrics(truth, flagged):
    """eTaPR of the flagged readings, in test order, as HAI's benchmark scores it."""
    result = etapr(truth, flagged, THETA_P, THETA_R)
    return {
        "precision": round(result.precision, 4),
        "recall": round(result.recall, 4),
        "f1": round(result.f1, 4),
        "attacks_detected": round(result.detected, 4),
    }


def warned_sources(records, outside, period_seconds, share):
    """
    The sources the detection service would warn about for running outside the
    training range, replaying records in time order through OutsideShare.
    :param records: Scored records with source_id and timestamp.
    :param outside: Per record, whether a reading was outside the training range.
    """
    tracker = OutsideShare(period_seconds, share)
    frame = pd.DataFrame(
        {
            "source": records["source_id"].to_numpy(),
            "timestamp": pd.to_datetime(records["timestamp"]).to_numpy(),
            "outside": np.asarray(outside, dtype=bool),
        }
    ).sort_values("timestamp", kind="stable")
    seconds = (frame["timestamp"] - pd.Timestamp(0)).dt.total_seconds()
    warned = set()
    # Chunks of one bucket, so the share is checked as the service would check it.
    for _, chunk in frame.groupby(np.floor(seconds / (period_seconds / BUCKETS)), sort=True):
        for change in tracker.add(chunk["source"], chunk["timestamp"], chunk["outside"]):
            if change.reported:
                warned.add(change.source)
    return warned


def _share(values):
    return round(float(np.mean(values)), 4) if len(values) else 0.0


def _test_days(test: pd.DataFrame, interval_seconds: float) -> float:
    spans = test.groupby("segment")["timestamp"].agg(["min", "max"])
    seconds = ((spans["max"] - spans["min"]).dt.total_seconds() + interval_seconds).sum()
    return float(seconds) / 86400


class CheckFlags(NamedTuple):
    """The test records an optional check flags, at one setting."""

    setting: float
    # The column correlation counts the check's records from.
    column: str
    flagged: np.ndarray


def evaluate_configuration(
    dataset: Dataset,
    configuration: str,
    detection: dict[str, Any],
    correlation: dict[str, Any],
    window_seconds: int,
    train_max_records: int,
    history_records: int,
    warn_minutes: float = 60.0,
    warn_share: float = 0.5,
    checks: Mapping[str, CheckFlags] | None = None,
) -> dict[str, Any]:
    """
    Train a configuration's models and judge the test split with them.
    :param checks: Optional checks over every tag to report together with the
        model, each on its own, as "with_checks" (issue #160). Only for a
        configuration of one model over every tag, since a check belongs to
        the model holding its fields.
    """
    definitions = model_definitions(dataset, configuration, history_records)
    test = dataset.test.reset_index(drop=True)
    flagged = np.zeros(len(test), dtype=bool)
    outside = np.zeros(len(test), dtype=bool)
    normal = ~test["attack"].to_numpy(dtype=bool)
    sources, warned = 0, 0
    scored_parts, calibrations = [], {}
    for source, features in definitions.items():
        logger.info(
            "%s/%s: training on %d tags (%d features)",
            configuration,
            source,
            len(features.fields),
            len(features.feature_names(LAYER)),
        )
        train = _sampled_records(dataset.train, source, features, train_max_records)
        pipeline, calibration = fit_layer(LAYER, detection, train, features)
        trained_range = training_range(LAYER, train, features)
        scored_chunks, outside_chunks = [], []
        for records in _chunks(test, source, features):
            scored_chunks.append(score_records(pipeline, records))
            outside_chunks.append(outside_training(records, trained_range).any(axis=1))
        scored = pd.concat(scored_chunks) if len(scored_chunks) > 1 else scored_chunks[0]
        flagged |= scored["is_anomaly"].to_numpy(dtype=bool)
        model_outside = np.asarray(np.concatenate(outside_chunks), dtype=bool)
        outside |= model_outside
        # Normal data only: warnings there are about operation, not attacks. A
        # deployed service sees each stage as one source over time, across the
        # dataset's files, so the replay does too.
        replay = scored[normal].assign(source_id=source)
        sources += 1
        warned += len(warned_sources(replay, model_outside[normal], warn_minutes * 60, warn_share))
        scored_parts.append(scored)
        for segment_source in scored["source_id"].unique():
            calibrations[segment_source] = calibration
    scored_all = pd.concat(scored_parts, ignore_index=True)
    scored_all["id"] = np.arange(1, len(scored_all) + 1)
    events = attack_events(test)

    def judged(records: pd.DataFrame) -> tuple[int, dict[str, Any]]:
        findings = correlate(
            {LAYER: records},
            window_seconds,
            1,
            calibration={LAYER: next(iter(calibrations.values()))},
            alpha=correlation.get("alpha", "auto"),
            source_calibration={LAYER: calibrations},
            hop_seconds=window_seconds,
        )
        days = _test_days(test, dataset.interval_seconds)
        return len(findings), event_metrics(findings, events, window_seconds, days)

    findings, alone = judged(scored_all)
    report: dict[str, Any] = {
        "models": {
            source: {
                "tags": len(features.fields),
                "features": len(features.feature_names(LAYER)),
            }
            for source, features in definitions.items()
        },
        "records": {
            **record_metrics(test["attack"], flagged),
            "normal_outside_training": _share(outside[normal]),
            "normal_sources_warned_outside_training": warned,
            "normal_sources": sources,
            "etapr": _etapr_metrics(test["attack"], flagged),
        },
        "findings": findings,
        "events": alone,
    }
    if checks:
        if len(definitions) != 1:
            raise ValueError(f"{configuration} has more than one model: no check can be added")
        report["with_checks"] = {}
        for name, check in checks.items():
            # As the service marks them: anomalous whatever the score, and strong.
            both = flagged | check.flagged
            marked = scored_all.assign(**{"is_anomaly": both, check.column: check.flagged})
            count, together = judged(marked)
            report["with_checks"][name] = {
                "setting": check.setting,
                "records": {
                    **record_metrics(test["attack"], both),
                    "etapr": _etapr_metrics(test["attack"], both),
                },
                "findings": count,
                "events": together,
            }
    return report


def _all_tags(dataset: Dataset) -> LayerFeatures:
    """One definition over every stage's tags, which the optional checks are reported on."""
    staged = sorted({tag for columns in dataset.stages.values() for tag in columns})
    return _definition(varying(dataset.train, staged), None)


# The margins a range alert is reported at (see protego_cps.feature_config).
RANGE_ALERT_MARGINS = (0.1, 0.25, 0.5)


def _range_alert_flags(dataset: Dataset, margins: tuple[float, ...]) -> dict[float, CheckFlags]:
    """Per margin, the test records with a reading outside its tag's widened training range."""
    features = _all_tags(dataset)
    extent = training_extent(LAYER, dataset.train, features)
    test = dataset.test.reset_index(drop=True)
    return {
        margin: CheckFlags(
            margin,
            "outside_range",
            np.asarray(
                outside_extent(test, extent, features.fields, margin).any(axis=1), dtype=bool
            ),
        )
        for margin in margins
    }


def evaluate_range_alert(
    dataset: Dataset, window_seconds: int, margins: tuple[float, ...] = RANGE_ALERT_MARGINS
) -> dict[str, Any]:
    """
    What a range alert on every tag would raise on its own, without a model
    (issue #121): a finding for each window with a reading outside its tag's
    training minimum and maximum, widened by the margin.
    :return: {"tags": count, "margins": {margin: event metrics, with
        "normal_outside_range", the share of normal readings outside}}.
    """
    flags = _range_alert_flags(dataset, margins)
    test = dataset.test.reset_index(drop=True)
    normal = ~test["attack"].to_numpy(dtype=bool)
    events = attack_events(test)
    days = _test_days(test, dataset.interval_seconds)
    scored = pd.DataFrame(
        {
            "id": np.arange(1, len(test) + 1),
            "timestamp": test["timestamp"].to_numpy(),
            "source_id": "plant@" + test["segment"].astype(str).to_numpy(),
            "score": 0.0,
        }
    )
    # Only the alert makes a window significant: no score is strong.
    calibration = {"fp_rate": MIN_FP_RATE, "strong_threshold": -np.inf}
    report: dict[str, Any] = {"tags": len(_all_tags(dataset).fields), "margins": {}}
    for margin in margins:
        outside = flags[margin].flagged
        scored["is_anomaly"] = outside
        scored["outside_range"] = outside
        findings = correlate(
            {LAYER: scored},
            window_seconds,
            1,
            calibration={LAYER: calibration},
            alpha=0.0,
            hop_seconds=window_seconds,
        )
        report["margins"][str(margin)] = {
            "normal_outside_range": _share(outside[normal]),
            **event_metrics(findings, events, window_seconds, days),
        }
    return report


# The factors the stuck-value check is reported at (see protego_cps.detection.stuck).
STUCK_FACTORS = (2.0, 3.0)


def _stuck_flags(dataset: Dataset, factors: tuple[float, ...]) -> dict[float, CheckFlags]:
    """Per factor, the test records with a tag held for longer than training allows."""
    features = _all_tags(dataset)
    fields = list(features.fields)
    learned = learn_stuck(_records(dataset.train, "plant", features), fields)
    # The test files are later periods of the plant, not the training files of
    # the same number: under another name they are judged by the largest
    # ceilings, as one source trained on every training file would be.
    records = _records(dataset.test.reset_index(drop=True), "plant-test", features)
    return {
        factor: CheckFlags(
            factor,
            "stuck",
            np.asarray(
                StuckTracker().check(LAYER, records, fields, learned, factor).any(axis=1),
                dtype=bool,
            ),
        )
        for factor in factors
    }


def evaluate_stuck_values(
    dataset: Dataset, window_seconds: int, factors: tuple[float, ...] = STUCK_FACTORS
) -> dict[str, Any]:
    """
    What the stuck-value check alone would raise, without a model (issue
    #122): a finding for each window in which a tag has held its value for
    longer than `factor` times its longest run in training.
    :return: {"tags": count, "factors": {factor: event metrics, with
        "normal_stuck", the share of normal readings with a stuck tag}}.
    """
    features = _all_tags(dataset)
    flags = _stuck_flags(dataset, factors)
    test = dataset.test.reset_index(drop=True)
    records = _records(test, "plant-test", features)
    normal = ~test["attack"].to_numpy(dtype=bool)
    events = attack_events(test)
    days = _test_days(test, dataset.interval_seconds)
    scored = records[["id", "timestamp", "source_id"]].assign(score=0.0)
    # Only the check makes a window significant: no score is strong.
    calibration = {"fp_rate": MIN_FP_RATE, "strong_threshold": -np.inf}
    report: dict[str, Any] = {"tags": len(features.fields), "factors": {}}
    for factor in factors:
        held = flags[factor].flagged
        scored["is_anomaly"] = held
        scored["stuck"] = held
        findings = correlate(
            {LAYER: scored},
            window_seconds,
            1,
            calibration={LAYER: calibration},
            alpha=0.0,
            hop_seconds=window_seconds,
        )
        report["factors"][str(factor)] = {
            "normal_stuck": _share(held[normal]),
            **event_metrics(findings, events, window_seconds, days),
        }
    return report


# The correlation pairs are found at and the margins the pair check is
# reported at (see protego_cps.detection.pairs).
PAIR_CORRELATION = 0.999
PAIR_MARGINS = (0.5, 1.0)


def _pair_flags(
    dataset: Dataset,
    correlation: float | None,
    margins: tuple[float, ...],
    named: Sequence[tuple[str, str]] = (),
) -> tuple[int, dict[float, CheckFlags]]:
    """The number of pairs learned, and per margin the test records in which one disagrees."""
    features = _all_tags(dataset)
    fields = list(features.fields)
    learned = learn_pairs(_records(dataset.train, "plant", features), fields, named, correlation)
    records = _records(dataset.test.reset_index(drop=True), "plant", features)
    return len(learned["pairs"]), {
        margin: CheckFlags(
            margin,
            "disagreeing",
            np.asarray(disagreeing(records, learned, margin).any(axis=1), dtype=bool),
        )
        for margin in margins
    }


def evaluate_pair_check(
    dataset: Dataset,
    window_seconds: int,
    correlation: float = PAIR_CORRELATION,
    margins: tuple[float, ...] = PAIR_MARGINS,
) -> dict[str, Any]:
    """
    What the paired-field check alone would raise, without a model (issue
    #142): pairs of tags correlating at least `correlation` in training, and
    a finding for each window in which a pair disagrees by more than its
    largest training difference widened by the margin.
    :return: {"tags": count, "correlation", "pairs": count, "margins":
        {margin: event metrics, with "normal_disagreeing", the share of
        normal readings with a disagreeing pair}}.
    """
    features = _all_tags(dataset)
    pairs, flags = _pair_flags(dataset, correlation, margins)
    test = dataset.test.reset_index(drop=True)
    records = _records(test, "plant", features)
    normal = ~test["attack"].to_numpy(dtype=bool)
    events = attack_events(test)
    days = _test_days(test, dataset.interval_seconds)
    scored = records[["id", "timestamp", "source_id"]].assign(score=0.0)
    # Only the check makes a window significant: no score is strong.
    calibration = {"fp_rate": MIN_FP_RATE, "strong_threshold": -np.inf}
    report: dict[str, Any] = {
        "tags": len(features.fields),
        "correlation": correlation,
        "pairs": pairs,
        "margins": {},
    }
    for margin in margins:
        apart = flags[margin].flagged
        scored["is_anomaly"] = apart
        scored["disagreeing"] = apart
        findings = correlate(
            {LAYER: scored},
            window_seconds,
            1,
            calibration={LAYER: calibration},
            alpha=0.0,
            hop_seconds=window_seconds,
        )
        report["margins"][str(margin)] = {
            "normal_disagreeing": _share(apart[normal]),
            **event_metrics(findings, events, window_seconds, days),
        }
    return report


# The margins the cross-check is reported at (see protego_cps.detection.crosscheck).
CROSS_MARGINS = (0.0, 0.5)


def _cross_flags(
    dataset: Dataset, margins: tuple[float, ...]
) -> tuple[bool, dict[float, CheckFlags]]:
    """Whether a check was learned, and per margin the test records with an unexplained tag."""
    features = _all_tags(dataset)
    fields = list(features.fields)
    learned = learn_cross_check(_records(dataset.train, "plant", features), fields)
    records = _records(dataset.test.reset_index(drop=True), "plant-test", features)
    return learned is not None, {
        margin: CheckFlags(
            margin,
            "unexplained",
            np.asarray(
                CrossCheckTracker().check(LAYER, records, fields, learned, margin).any(axis=1),
                dtype=bool,
            ),
        )
        for margin in margins
    }


def evaluate_cross_check(
    dataset: Dataset, window_seconds: int, margins: tuple[float, ...] = CROSS_MARGINS
) -> dict[str, Any]:
    """
    What the cross-check alone would raise, without a model: a finding for
    each window with a tag that the other tags do not explain.
    :return: {"tags": count, "learned": whether training allowed a check,
        "margins": {margin: event metrics, with "normal_unexplained", the
        share of normal readings with an unexplained tag}}.
    """
    learned, flags = _cross_flags(dataset, margins)
    test = dataset.test.reset_index(drop=True)
    features = _all_tags(dataset)
    records = _records(test, "plant", features)
    normal = ~test["attack"].to_numpy(dtype=bool)
    events = attack_events(test)
    days = _test_days(test, dataset.interval_seconds)
    scored = records[["id", "timestamp", "source_id"]].assign(score=0.0)
    # Only the check makes a window significant: no score is strong.
    calibration = {"fp_rate": MIN_FP_RATE, "strong_threshold": -np.inf}
    report: dict[str, Any] = {"tags": len(features.fields), "learned": learned, "margins": {}}
    for margin in margins:
        odd = flags[margin].flagged
        scored["is_anomaly"] = odd
        scored["unexplained"] = odd
        findings = correlate(
            {LAYER: scored},
            window_seconds,
            1,
            calibration={LAYER: calibration},
            alpha=0.0,
            hop_seconds=window_seconds,
        )
        report["margins"][str(margin)] = {
            "normal_unexplained": _share(odd[normal]),
            **event_metrics(findings, events, window_seconds, days),
        }
    return report


# The settings the whole-plant model is reported with each check at.
COMBINED_RANGE_MARGIN = 0.25
COMBINED_STUCK_FACTOR = 2.0
COMBINED_PAIR_MARGIN = 0.5
COMBINED_CROSS_MARGIN = 0.0


def optional_checks(dataset: Dataset) -> dict[str, CheckFlags]:
    """What each optional check flags in the test split, on every tag, at the settings above."""
    ranged = _range_alert_flags(dataset, (COMBINED_RANGE_MARGIN,))
    held = _stuck_flags(dataset, (COMBINED_STUCK_FACTOR,))
    _, apart = _pair_flags(dataset, PAIR_CORRELATION, (COMBINED_PAIR_MARGIN,))
    _, odd = _cross_flags(dataset, (COMBINED_CROSS_MARGIN,))
    checks = {
        "range_alert": ranged[COMBINED_RANGE_MARGIN],
        "stuck_values": held[COMBINED_STUCK_FACTOR],
        "pair_check": apart[COMBINED_PAIR_MARGIN],
        "cross_check": odd[COMBINED_CROSS_MARGIN],
    }
    if dataset.pairs:
        # The paired-field check as a site would set it up, by naming the pairs.
        _, apart = _pair_flags(dataset, None, (COMBINED_PAIR_MARGIN,), dataset.pairs)
        checks["named_pairs"] = apart[COMBINED_PAIR_MARGIN]
    return checks


def invariant_fields(dataset: Dataset) -> list[str]:
    """The names an invariant file for the dataset may use: every tag."""
    return [c for c in dataset.train.columns if c not in ("timestamp", "segment", "attack")]


def _invariant_flags(
    dataset: Dataset, invariants: Sequence[declared.Invariant]
) -> tuple[dict[str, Any], np.ndarray]:
    """What the invariants learn from the training split, and the test records breaking each."""

    def records(frame: pd.DataFrame) -> pd.DataFrame:
        frame = frame.reset_index(drop=True)
        used = sorted({f for invariant in invariants for f in invariant.fields})
        return frame[["timestamp", *used]].assign(
            id=np.arange(1, len(frame) + 1),
            source_id="plant@" + frame["segment"].astype(str).to_numpy(),
        )

    learned = declared.learn(records(dataset.train), invariants)
    return learned, declared.broken(records(dataset.test), invariants, learned)


def evaluate_invariants(dataset: Dataset, window_seconds: int, data: Any) -> dict[str, Any]:
    """
    What declared invariants alone would raise, without a model (issue #158,
    experimental): a finding for each window with a record that breaks one.
    :param data: A parsed invariant file (see protego_cps.evaluation.invariants).
    :return: {"invariants": count, "training": {name: tolerance, records the
        invariant applied to and records breaking it in training},
        "by_invariant": {name: normal and attack records breaking it and the
        attacks (numbered from 1) it is broken in}, "normal_broken": the
        share of normal records breaking one, and the event metrics}.
    :raises declared.InvariantError: If the file is not valid for the dataset's tags.
    """
    invariants = declared.parse(data, invariant_fields(dataset))
    learned, flags = _invariant_flags(dataset, invariants)
    test = dataset.test.reset_index(drop=True)
    attack = test["attack"].to_numpy(dtype=bool)
    events = attack_events(test)
    days = _test_days(test, dataset.interval_seconds)
    grace = pd.Timedelta(seconds=window_seconds)
    times = test["timestamp"]

    def attacks(flagged: np.ndarray) -> list[int]:
        at = times[flagged]
        return [
            number
            for number, (start, end) in enumerate(events, 1)
            if bool(((at >= start) & (at <= end + grace)).any())
        ]

    any_broken = np.asarray(flags.any(axis=1), dtype=bool)
    scored = pd.DataFrame(
        {
            "id": np.arange(1, len(test) + 1),
            "timestamp": times.to_numpy(),
            "source_id": "plant@" + test["segment"].astype(str).to_numpy(),
            # A record breaking an invariant is a strong anomaly, by its
            # score: correlation has no column for this check while it is
            # an experiment.
            "score": np.where(any_broken, -1.0, 0.0),
            "is_anomaly": any_broken,
        }
    )
    calibration = {"fp_rate": MIN_FP_RATE, "strong_threshold": -0.5}
    findings = correlate(
        {LAYER: scored},
        window_seconds,
        1,
        calibration={LAYER: calibration},
        alpha=0.0,
        hop_seconds=window_seconds,
    )
    return {
        "invariants": len(invariants),
        "training": learned,
        "by_invariant": {
            invariant.name: {
                "normal_broken": int((flags[:, k] & ~attack).sum()),
                "attack_broken": int((flags[:, k] & attack).sum()),
                "attacks": attacks(flags[:, k]),
            }
            for k, invariant in enumerate(invariants)
            if flags[:, k].any()
        },
        "normal_broken": _share(any_broken[~attack]),
        **event_metrics(findings, events, window_seconds, days),
    }


def evaluate_dataset(
    dataset: Dataset,
    detection: dict[str, Any],
    correlation: dict[str, Any],
    window_seconds: int | None = None,
    train_max_records: int = 200_000,
    history_records: int = 20,
    configurations: tuple[str, ...] = CONFIGURATIONS,
    warn_minutes: float = 60.0,
    warn_share: float = 0.5,
    invariants: Any = None,
) -> dict[str, Any]:
    """
    Train on the dataset's attack-free split and evaluate on its labelled split.
    :param window_seconds: Correlation window; the dataset's default when None.
    :param train_max_records: Training records per model, evenly spaced over the split.
    :param history_records: Readings in the rolling history features.
    :param invariants: A parsed invariant file; adds what its invariants would
        raise to the report, alone (see evaluate_invariants) and together with
        plant_dynamics, as "with_checks" (experimental).
    :param warn_minutes: TRAINING_RANGE_WARN_MINUTES, for the sources that would be warned about.
    :param warn_share: TRAINING_RANGE_WARN_SHARE, likewise.
    :param configurations: The configurations to run (CONFIGURATIONS); each is
        trained and evaluated on its own, so a subset reports the same numbers
        for its configurations as a full run, in less time and memory.
    """
    unknown = [name for name in configurations if name not in CONFIGURATIONS]
    if unknown:
        raise ValueError(f"Unknown configurations: {', '.join(unknown)}")
    window = window_seconds or dataset.window_seconds
    report: dict[str, Any] = {
        "dataset": {
            "name": dataset.name,
            "version": dataset.version,
            "files": dataset.files,
            "train_records": len(dataset.train),
            "test_records": len(dataset.test),
            "test_days": round(_test_days(dataset.test, dataset.interval_seconds), 2),
            "attack_records": int(dataset.test["attack"].sum()),
            "attacks": len(attack_events(dataset.test)),
            "stages": {stage: len(tags) for stage, tags in sorted(dataset.stages.items())},
        },
        "configurations": {},
        "parameters": {
            "detection": dict(detection),
            "window_seconds": window,
            "train_max_records": train_max_records,
            "history_records": history_records,
            "min_layers": 1,
            "training_range_warn_minutes": warn_minutes,
            "training_range_warn_share": warn_share,
            "etapr": {"theta_p": THETA_P, "theta_r": THETA_R, "delta": 0.0},
        },
        "notes": [SINGLE_LAYER_NOTE],
    }
    if dataset.notice:
        report["notes"].append(dataset.notice)
    checks = optional_checks(dataset) if "plant_dynamics" in configurations else {}
    if checks and invariants is not None:
        parsed = declared.parse(invariants, invariant_fields(dataset))
        # Correlation has no column for this check while it is an experiment:
        # it is counted as the paired-field check is, by its own.
        checks["invariants"] = CheckFlags(
            len(parsed),
            "disagreeing",
            np.asarray(_invariant_flags(dataset, parsed)[1].any(axis=1), dtype=bool),
        )
    for configuration in configurations:
        report["configurations"][configuration] = evaluate_configuration(
            dataset,
            configuration,
            detection,
            correlation,
            window,
            train_max_records,
            history_records,
            warn_minutes,
            warn_share,
            checks if configuration == "plant_dynamics" else None,
        )
    report["range_alert"] = evaluate_range_alert(dataset, window)
    report["stuck_values"] = evaluate_stuck_values(dataset, window)
    report["pair_check"] = evaluate_pair_check(dataset, window)
    report["cross_check"] = evaluate_cross_check(dataset, window)
    if invariants is not None:
        report["invariants"] = evaluate_invariants(dataset, window, invariants)
    return report
