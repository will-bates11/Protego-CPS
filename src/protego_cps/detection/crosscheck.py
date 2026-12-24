"""
The cross-check: a field whose readings the other fields do not explain.

A relation model (see protego_cps.processing.detectors) predicts each field
from all the others and from every field's own recent values. A reading that
is changed and then held is soon explained by its own past, and one threshold
serves every field, so the field that is hardest to predict sets it for all.
The cross-check is a second opinion that shares neither: it predicts each
field from the other fields alone, now and LAGS records ago, and judges each
field by a limit of its own.

A layer's feature definition turns it on with "cross_check" (see
protego_cps.feature_config). Training (learn) then fits, over records whose
source has enough earlier records:

- per field, a ridge regression on the other fields' readings of the same
  record and of the records LAGS earlier. Its error is in the field's training
  standard deviations, averaged over the last SMOOTH_SECONDS;
- per field, a limit from held-out errors: training is cut into FOLDS
  consecutive parts, each judged by a model of the others, and the limit is
  the largest error of any part, raised by how far it exceeds the second
  largest, since a lone extreme says that training did not see them all;
- one factor on all the limits: the smallest, not below 1, with which the
  training parts, each judged by the others' limits, raise at most one alarm
  per ALARM_BUCKETS buckets of BUCKET_SECONDS (one in two days).

A field that does not vary in training explains nothing and is not judged.
The result is saved in the signed model.

In detection (CrossCheckTracker) a record is flagged when a field's error
passes its limit times the factor times (1 + margin). Such a record is a
strong anomaly in its layer (see protego_cps.detection.correlation). A plant
that moves to a new way of running shifts some fields' errors for good, so an
error is divided by FORGIVENESS times its usual size over the last
HISTORY_BUCKETS buckets once that is above the limit: a lasting shift is
reported when it begins and then no longer. An attack that lasts for hours is
forgiven likewise, and one that grows slowly enough is never reported: the
relation model and the physical limits, which forgive nothing, stay in force.

A source is judged once it has sent the records its lags and average need. A
record lacking a finite reading of any field, or whose event time is not after
the source's latest (late, or delivered twice), is neither judged nor
followed. Learning pools every source of the model, so the check suits
sources of one kind. A process that moves slowly compared with how often it
reports leaves few independent parts to learn limits from, and the check
alarms in its normal operation (measured on BATADAL, see docs/DETECTION.md).

Memory is bounded: per source, the last readings (30 records and the average's)
and one error per field and bucket of the history, for at most MAX_SOURCES
sources per layer, the longest unseen dropped first.
"""

import base64
import binascii
import logging
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.detection.stuck import _readings, _seconds, _sources

logger = logging.getLogger(__name__)

# Earlier records whose readings help to predict a field.
LAGS = (1, 5, 30)
# Added to the diagonal of the correlation matrix, as for the relation model.
RIDGE = 0.01
# Errors are averaged over this long, at most MAX_SMOOTH records.
SMOOTH_SECONDS = 10.0
MAX_SMOOTH = 100
FOLDS = 8
# Records training needs, after those only used as history: 50 per fold.
MIN_RECORDS = 400
# The least limit, in standard deviations: a field predicted exactly in
# training is not flagged for a difference in the last digits.
FLOOR = 0.02
BUCKET_SECONDS = 60.0
HISTORY_BUCKETS = 120
# Buckets of history needed before a shift is forgiven.
MIN_HISTORY = 30
FORGIVENESS = 2.0
ALARM_BUCKETS = 2880
# Flagged buckets with at most one quiet bucket between them are one alarm,
# as for incidents.
ALARM_GAP = 2
FACTORS = np.round(np.geomspace(1.0, 20.0, 48), 3)
MAX_SOURCES = 2000
# Bounds standardised readings, so that an absurd one cannot overflow.
CLIP = 1e6
MAX_STATISTIC = 1e300
MAX_INTERVAL = 1e9
CHUNK = 20_000

_DEPTH = max(LAGS)


def _standard(values: np.ndarray, center: np.ndarray, scale: np.ndarray) -> np.ndarray:
    return np.clip((values - center) / scale, -CLIP, CLIP)


def _errors(standard: np.ndarray, weights: np.ndarray, smooth: int) -> np.ndarray:
    """
    The size of each field's averaged error in one source's consecutive records.
    :param standard: Standardised readings, shape (records, fields).
    :param weights: Shape (fields, fields * (1 + len(LAGS))): the error of
        each field from this record's readings, then from those at each lag.
    :return: One row per record from _DEPTH + smooth - 1 on.
    """
    rows, width = standard.shape
    errors = np.zeros((rows - _DEPTH, width))
    for i, lag in enumerate((0, *LAGS)):
        errors += standard[_DEPTH - lag : rows - lag] @ weights[:, i * width : (i + 1) * width].T
    if smooth > 1:
        # Over each window on its own, not a running sum: an extreme error
        # leaves nothing behind, and the split into cycles does not matter.
        errors = np.lib.stride_tricks.sliding_window_view(errors, smooth, axis=0).mean(axis=-1)
    return np.abs(errors)


def _peaks(buckets: np.ndarray, sizes: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """The largest row per bucket. :param buckets: Non-decreasing, one per row of sizes."""
    starts = np.flatnonzero(np.r_[True, np.diff(buckets) != 0])
    return buckets[starts], np.maximum.reduceat(sizes, starts, axis=0)


def _forgiven(buckets: np.ndarray, ratios: np.ndarray, wanted: np.ndarray) -> np.ndarray:
    """
    What a record's error over its limit is divided by, per wanted bucket and field.
    :param buckets: Increasing buckets of one source's history.
    :param ratios: The largest error over the limit in each of them.
    """
    divisors = np.ones((len(wanted), ratios.shape[1]), dtype=np.float32)
    first = np.searchsorted(buckets, wanted - HISTORY_BUCKETS)
    last = np.searchsorted(buckets, wanted)
    for i, (a, b) in enumerate(zip(first, last, strict=True)):
        if b - a >= MIN_HISTORY:
            usual = np.median(ratios[a:b], axis=0)
            divisors[i] = np.maximum(1.0, FORGIVENESS * usual)
    return divisors


# Learning


class _Sums:
    """What a regression over some records needs of them."""

    def __init__(self, inputs: int):
        self.count = 0
        self.total = np.zeros(inputs)
        self.products = np.zeros((inputs, inputs))

    def add(self, standard: np.ndarray) -> None:
        rows = len(standard)
        inputs = np.hstack([standard[_DEPTH - lag : rows - lag] for lag in (0, *LAGS)])
        self.count += len(inputs)
        self.total += inputs.sum(axis=0)
        self.products += inputs.T @ inputs

    def without(self, other: "_Sums | None") -> "_Sums":
        rest = _Sums(len(self.total))
        rest.count = self.count - (other.count if other else 0)
        rest.total = self.total - (other.total if other else 0)
        rest.products = self.products - (other.products if other else 0)
        return rest


def _regress(sums: _Sums, fields: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Predict each field from the others, now and at each lag.
    :return: (mean, standard deviation, weights as in _errors), the first two
        per field in the units of the records summed.
    """
    mean = sums.total / sums.count
    covariance = sums.products / sums.count - np.outer(mean, mean)
    deviation = np.sqrt(np.maximum(np.diag(covariance)[:fields], 0.0))
    deviation = np.where(deviation > 1e-6, deviation, 1.0)
    scales = np.tile(deviation, 1 + len(LAGS))
    correlation = covariance / np.outer(scales, scales)
    # For a set A of the inputs (a field, now and lagged) and the inverse P,
    # inv(P[A, A]) @ P[A] is each of A less its ridge regression on the rest,
    # so one inverse serves every field.
    inverse = np.linalg.inv(correlation + RIDGE * np.eye(len(correlation)))
    own = np.arange(fields)[:, None] + fields * np.arange(1 + len(LAGS))
    blocks = inverse[own[:, :, None], own[:, None, :]]
    weights = np.linalg.solve(blocks, inverse[own])[:, 0, :]
    # Exactly: the field itself, and nothing of its own past.
    np.put_along_axis(weights, own, 0.0, axis=1)
    weights[np.arange(fields), np.arange(fields)] = 1.0
    return mean[:fields], deviation, weights


def _limits(largest: np.ndarray) -> np.ndarray:
    """Per field, the limit from each fold's largest error, shape (folds, fields)."""
    ordered = np.maximum(np.sort(largest, axis=0), FLOOR)
    return ordered[-1] * ordered[-1] / ordered[-2]


def _alarms(scores: list[tuple[np.ndarray, np.ndarray]], factor: float) -> int:
    count = 0
    for buckets, score in scores:
        flagged = buckets[score > factor]
        if len(flagged):
            count += 1 + int((np.diff(flagged) > ALARM_GAP).sum())
    return count


def _factor(scores: list[tuple[np.ndarray, np.ndarray]]) -> float:
    """The smallest factor from which held-out training raises few enough alarms."""
    allowed = sum(len(buckets) for buckets, _ in scores) / ALARM_BUCKETS
    over = [i for i, factor in enumerate(FACTORS) if _alarms(scores, factor) > allowed]
    if not over:
        return float(FACTORS[0])
    if over[-1] + 1 == len(FACTORS):
        logger.warning(
            "The cross-check still alarms in its own training records at its widest limits: "
            "the fields do not explain each other, and it will alarm in normal operation"
        )
        return float(FACTORS[-1])
    return float(FACTORS[over[-1] + 1])


def _by_source(records: pd.DataFrame, fields: Sequence[str]) -> list[tuple[np.ndarray, np.ndarray]]:
    """(readings, seconds) per source: complete records only, each later than the one before."""
    values = _readings(records, fields)
    complete = ~np.isnan(values).any(axis=1)
    values = values[complete]
    seconds = _seconds(records)[complete]
    codes, _ = pd.factorize(_sources(records)[complete], sort=True)
    ids = records["id"].to_numpy()[complete] if "id" in records else np.arange(len(values))
    order = np.lexsort((ids, seconds, codes))
    found = []
    for rows in np.split(order, np.flatnonzero(np.diff(codes[order])) + 1):
        times = seconds[rows]
        rows = rows[np.r_[True, np.diff(times) > 0]] if len(rows) else rows
        found.append((values[rows], seconds[rows]))
    return found


def learn(records: pd.DataFrame, fields: Sequence[str]) -> dict[str, Any] | None:
    """
    The cross-check, from a model's training records (see the module docstring).
    :return: {"lags", "interval": seconds between records, "smooth": records
        averaged, "center" and "scale" per field, "weights": base64 of
        little-endian doubles (see _errors), "limits" per field, None where
        the field is not judged, "factor"}; None, with a warning, when the
        records do not allow it.
    """
    width = len(fields)
    parts = _by_source(records, fields)
    gaps = [np.diff(seconds) for _, seconds in parts if len(seconds) > 1]
    # Rounded: event times in seconds since 1970 hold about a microsecond.
    interval = max(round(float(np.median(np.concatenate(gaps))), 6), 1e-6) if gaps else 1.0
    smooth = min(max(1, round(SMOOTH_SECONDS / interval)), MAX_SMOOTH)
    before = _DEPTH + smooth - 1
    parts = [part for part in parts if len(part[0]) > before]
    count = sum(len(values) - before for values, _ in parts)
    if count < MIN_RECORDS:
        logger.warning(
            "The cross-check is not learned: too few training records (%d with %d earlier "
            "ones of their source; %d are needed)",
            count,
            before,
            MIN_RECORDS,
        )
        return None
    total = sum(len(values) for values, _ in parts)
    center = np.sum([values.sum(axis=0) for values, _ in parts], axis=0) / total
    squares = [((values - center) ** 2).sum(axis=0) for values, _ in parts]
    scale = np.sqrt(np.sum(squares, axis=0) / total)
    varies = scale > 1e-6 * np.maximum(1.0, np.abs(center))
    if varies.sum() < 2:
        logger.warning("The cross-check is not learned: fewer than two fields vary in training")
        return None
    scale = np.where(varies, scale, 1.0)

    # The folds: equal shares of the judged records, by source and time. Each
    # is a list of (readings, seconds), beginning with the history it needs.
    edges = np.round(np.linspace(0, count, FOLDS + 1)).astype(int)
    folds: list[list[tuple[np.ndarray, np.ndarray]]] = [[] for _ in range(FOLDS)]
    position = 0
    for values, seconds in parts:
        judged = len(values) - before
        for k in range(FOLDS):
            a, b = np.clip(edges[k : k + 2] - position, 0, judged)
            if b > a:
                folds[k].append((values[a : b + before], seconds[a + before : b + before]))
        position += judged

    sums = []
    for pieces in folds:
        part = _Sums(width * (1 + len(LAGS)))
        for values, _ in pieces:
            for a in range(0, len(values) - before, CHUNK):
                rows = values[a + smooth - 1 : a + before + CHUNK]
                part.add(_standard(rows, center, scale))
        sums.append(part)
    everything = _Sums(width * (1 + len(LAGS)))
    for part in sums:
        everything.count += part.count
        everything.total += part.total
        everything.products += part.products

    bucket = max(BUCKET_SECONDS, interval)
    peaks: list[list[tuple[np.ndarray, np.ndarray]]] = []
    for pieces, part in zip(folds, sums, strict=True):
        mean, deviation, weights = _regress(everything.without(part), width)
        found = []
        for values, seconds in pieces:
            sizes = []
            for a in range(0, len(seconds), CHUNK):
                rows = _standard(values[a : a + before + CHUNK], center, scale)
                errors = _errors((rows - mean) / deviation, weights, smooth)
                sizes.append(
                    _peaks(np.floor(seconds[a : a + CHUNK] / bucket).astype(np.int64), errors)
                )
            joined = _peaks(np.concatenate([s[0] for s in sizes]), np.vstack([s[1] for s in sizes]))
            found.append(joined)
        peaks.append(found)
    largest = np.array([np.max([size.max(axis=0) for _, size in found], axis=0) for found in peaks])
    scores = []
    for k, found in enumerate(peaks):
        limits = _limits(np.delete(largest, k, axis=0))
        for buckets, size in found:
            ratios = (size / limits).astype(np.float32)
            ratios = ratios / _forgiven(buckets, ratios, buckets)
            scores.append((buckets, ratios[:, varies].max(axis=1)))

    mean, deviation, weights = _regress(everything, width)
    limits = _limits(largest)
    return {
        "lags": list(LAGS),
        "interval": interval,
        "smooth": smooth,
        "center": [float(value) for value in center + scale * mean],
        "scale": [float(value) for value in scale * deviation],
        "weights": base64.b64encode(weights.astype("<f8").tobytes()).decode("ascii"),
        "limits": [float(v) if judged else None for v, judged in zip(limits, varies, strict=True)],
        "factor": _factor(scores),
    }


# The saved check


def _number(value: Any, low: float, high: float) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and bool(np.isfinite(value))
        and low <= value <= high
    )


def _decoded(text: Any, fields: int) -> np.ndarray | None:
    """The saved weights, or None if they are not what learn writes."""
    size = fields * fields * (1 + len(LAGS))
    if not isinstance(text, str) or len(text) != 4 * -(-size * 8 // 3):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != size * 8:
        return None
    weights = np.frombuffer(raw, dtype="<f8").reshape(fields, -1)
    if not np.isfinite(weights).all() or np.abs(weights).max(initial=0.0) > CLIP:
        return None
    return weights


def valid(saved: Any, fields: int) -> bool:
    """Whether a model's saved cross-check (see learn) is well formed, for `fields` fields."""
    keys = {"lags", "interval", "smooth", "center", "scale", "weights", "limits", "factor"}
    if not isinstance(saved, Mapping) or set(saved) != keys:
        return False
    if saved["lags"] != list(LAGS):
        return False
    if not _number(saved["interval"], 1e-6, MAX_INTERVAL):
        return False
    if type(saved["smooth"]) is not int or not 1 <= saved["smooth"] <= MAX_SMOOTH:
        return False
    if not _number(saved["factor"], float(FACTORS[0]), float(FACTORS[-1])):
        return False
    for key in ("center", "scale", "limits"):
        if not isinstance(saved[key], list) or len(saved[key]) != fields:
            return False
    if not all(_number(value, -MAX_STATISTIC, MAX_STATISTIC) for value in saved["center"]):
        return False
    if not all(_number(value, 0, MAX_STATISTIC) and value > 0 for value in saved["scale"]):
        return False
    if not all(limit is None or _number(limit, FLOOR, MAX_STATISTIC) for limit in saved["limits"]):
        return False
    return _decoded(saved["weights"], fields) is not None


def history_seconds(saved: Mapping[str, Any]) -> float:
    """How far back a source's records matter for judging its next one."""
    bucket = max(BUCKET_SECONDS, saved["interval"])
    records = _DEPTH + saved["smooth"]
    return (HISTORY_BUCKETS + 1) * bucket + records * saved["interval"]


# Detection


class _Source:
    """What judging a source's next record needs."""

    __slots__ = ("tail", "latest", "peaks", "model", "seen")

    def __init__(self, fields: int):
        # Its latest readings, oldest first.
        self.tail = np.empty((0, fields))
        self.latest = -np.inf
        # (bucket, largest error over the limit per field), oldest first; the
        # last may still grow.
        self.peaks: list[tuple[int, np.ndarray]] = []
        # The saved check whose limits the peaks are in units of.
        self.model: Any = None
        self.seen = 0


class CrossCheckTracker:
    """Follows each source's records, per layer, to judge them by a model's cross-check."""

    def __init__(self, max_sources: int = MAX_SOURCES):
        self.max_sources = max_sources
        self._sources: dict[str, dict[str, _Source]] = {}
        self._clock = 0

    def check(
        self,
        layer: str,
        records: pd.DataFrame,
        fields: Sequence[str],
        saved: Mapping[str, Any] | None,
        margin: float = 0.0,
        excepted: Sequence[str] = (),
    ) -> np.ndarray:
        """
        Follow records of one layer scored by one model and flag unexplained readings.
        :param saved: The model's cross-check (see learn); None judges nothing.
        :param margin: How far beyond its limit an error must lie, as a share of the limit.
        :param excepted: Fields not judged; they still help to predict the others.
        :return: Boolean array of shape (records, fields), in the frame's order.
        """
        flags = np.zeros((len(records), len(fields)), dtype=bool)
        if not saved or records.empty:
            return flags
        weights = _decoded(saved["weights"], len(fields))
        if weights is None:
            return flags
        center, scale = np.array(saved["center"]), np.array(saved["scale"])
        limits = np.array(
            [
                np.inf if limit is None or field in excepted else limit
                for field, limit in zip(fields, saved["limits"], strict=True)
            ]
        )
        threshold = saved["factor"] * (1 + margin)
        smooth = saved["smooth"]
        bucket = max(BUCKET_SECONDS, saved["interval"])
        before = _DEPTH + smooth - 1

        values = _readings(records, fields)
        seconds = _seconds(records)
        codes, names = pd.factorize(_sources(records))
        ids = records["id"].to_numpy() if "id" in records else np.arange(len(records))
        order = np.lexsort((ids, seconds, codes))
        order = order[~np.isnan(values[order]).any(axis=1)]
        memories = self._sources.setdefault(layer, {})
        for rows in np.split(order, np.flatnonzero(np.diff(codes[order])) + 1):
            if not len(rows):
                continue
            source = str(names[codes[rows[0]]])
            memory = memories.get(source)
            if memory is None or memory.tail.shape[1] != len(fields):
                memory = memories[source] = _Source(len(fields))
            if memory.model is not saved:
                memory.model, memory.peaks = saved, []
            self._clock += 1
            memory.seen = self._clock
            # Only records after the source's latest, each later than the one before.
            times = seconds[rows]
            later = times > np.maximum.accumulate(np.r_[memory.latest, times[:-1]])
            rows = rows[later]
            if not len(rows):
                continue
            followed = np.vstack([memory.tail, values[rows]])
            memory.latest = float(seconds[rows[-1]])
            for a in range(max(len(memory.tail) - before, 0), len(followed) - before, CHUNK):
                part = _standard(followed[a : a + before + CHUNK], center, scale)
                ratios = (_errors(part, weights, smooth) / limits).astype(np.float32)
                judged = rows[a + before - len(memory.tail) :][: len(ratios)]
                at = np.floor(seconds[judged] / bucket).astype(np.int64)
                flags[judged] = self._judge(memory, at, ratios) > threshold
            memory.tail = followed[-before:].copy()
        if len(memories) > self.max_sources:
            for source in sorted(memories, key=lambda s: memories[s].seen)[
                : len(memories) - self.max_sources
            ]:
                del memories[source]
        return flags

    @staticmethod
    def _judge(memory: _Source, buckets: np.ndarray, ratios: np.ndarray) -> np.ndarray:
        """Forgive a source's lasting shifts, and add the records to its history."""
        found, sizes = _peaks(buckets, ratios)
        if memory.peaks:
            known = np.array([bucket for bucket, _ in memory.peaks], dtype=np.int64)
            sizes = np.vstack([np.array([size for _, size in memory.peaks]), sizes])
            history, sizes = _peaks(np.r_[known, found], sizes)
        else:
            history = found
        divisors = _forgiven(history, sizes, found)
        kept = history >= history[-1] - HISTORY_BUCKETS
        memory.peaks = [
            (int(b), size.copy()) for b, size in zip(history[kept], sizes[kept], strict=True)
        ]
        return np.asarray(ratios / divisors[np.searchsorted(found, buckets)])
