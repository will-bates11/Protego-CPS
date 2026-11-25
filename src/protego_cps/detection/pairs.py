"""
Paired fields: two fields that report the same quantity (issue #142).

Plants often report a quantity twice: a transmitter and the controller's
copy of it, a valve's demand and its position, two transmitters on one line.
In normal operation the two follow each other. Someone who changes one of
them, or what one of them reports, makes them disagree, and each reading may
still be within everything a model has seen.

A layer's feature definition turns the check on with "pair_check" (see
protego_cps.feature_config): pairs named there, and, with "correlation",
every pair of fields whose readings correlate at least that strongly in the
model's training records. Fields with fewer than MIN_DISTINCT different
readings (constants, on/off signals) are not paired by correlation, and at
most MAX_PAIRS pairs are kept, the most strongly correlated first.

Training (learn) records, per pair, each field's mean and standard deviation
over the records that carry both, the sign of their correlation, and the
largest difference between the two standardised readings: the ceiling. A
pair with fewer than MIN_RECORDS such records, or a field that does not vary
in them, is not learned. They are saved in the signed model.

In detection (disagreeing) a record is flagged when a pair's standardised
readings differ by more than the ceiling times (1 + margin). Such a record
is a strong anomaly in its layer (see protego_cps.detection.correlation). A
record without a finite reading of both fields is not judged for that pair.

The statistics pool every source the model was trained on, so the check
suits sources of one kind; a pair that relates differently from source to
source has a wide ceiling and finds little. Two fields that merely moved
together in training (a level and the valve that held it) also correlate:
"correlation" is for a first look, and the pairs worth keeping are then
named. Someone who controls both readings can keep them consistent; the
check narrows what can be changed unseen, it does not close it.
"""

import logging
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.feature_config import DEFAULT_PAIR_MARGIN, MAX_FIELD_PAIRS, MIN_PAIR_CORRELATION

logger = logging.getLogger(__name__)

DEFAULT_MARGIN = DEFAULT_PAIR_MARGIN
MAX_PAIRS = MAX_FIELD_PAIRS

# Records carrying both readings that a pair needs to be learned.
MIN_RECORDS = 100
# Different readings a field needs to be paired by correlation.
MIN_DISTINCT = 3
# Added to every threshold, in standard deviations: a pair identical in
# training (ceiling 0) is not flagged for a difference in the last digits.
FLOOR = 1e-6
MAX_STATISTIC = 1e300


def _readings(records: pd.DataFrame, fields: Sequence[str]) -> np.ndarray:
    columns = [
        pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
        if f in records
        else np.full(len(records), np.nan)
        for f in fields
    ]
    values = np.column_stack(columns) if columns else np.empty((len(records), 0))
    return np.where(np.isfinite(values), values, np.nan)


def _statistics(a: np.ndarray, b: np.ndarray) -> dict[str, Any] | None:
    """One pair's statistics from its training readings; None when it cannot be learned."""
    both = ~np.isnan(a) & ~np.isnan(b)
    if int(both.sum()) < MIN_RECORDS:
        return None
    a, b = a[both], b[both]
    center = [float(a.mean()), float(b.mean())]
    scale = [float(a.std()), float(b.std())]
    if not all(np.isfinite(scale)) or min(scale) <= 0:
        return None
    za, zb = (a - center[0]) / scale[0], (b - center[1]) / scale[1]
    correlation = float(np.clip((za * zb).mean(), -1.0, 1.0))
    sign = -1 if correlation < 0 else 1
    ceiling = float(np.abs(za - sign * zb).max())
    if not np.isfinite(ceiling):
        return None
    return {
        "center": center,
        "scale": scale,
        "sign": sign,
        "ceiling": ceiling,
        "correlation": correlation,
    }


def _found(values: np.ndarray, correlation: float) -> list[tuple[int, int, float]]:
    """Pairs of columns correlating at least `correlation`, strongest first: (i, j, |r|)."""
    candidates = [
        j
        for j in range(values.shape[1])
        if len(np.unique(values[~np.isnan(values[:, j]), j])) >= MIN_DISTINCT
    ]
    if len(candidates) < 2:
        return []
    table = pd.DataFrame(values[:, candidates]).corr(min_periods=MIN_RECORDS).to_numpy()
    found = []
    for x in range(len(candidates)):
        for y in range(x + 1, len(candidates)):
            r = table[x, y]
            if np.isfinite(r) and abs(r) >= correlation:
                found.append((candidates[x], candidates[y], abs(float(r))))
    # Strongest first; field order settles ties, so the result is reproducible.
    return sorted(found, key=lambda pair: (-pair[2], pair[0], pair[1]))


def learn(
    records: pd.DataFrame,
    fields: Sequence[str],
    named: Sequence[Sequence[str]] = (),
    correlation: float | None = None,
) -> dict[str, Any]:
    """
    The paired-field check, from a model's training records (see the module docstring).
    :param named: Pairs of field names to learn whatever their correlation.
    :param correlation: Also learn every pair correlating at least this
        strongly; None learns the named pairs only.
    :return: {"named": the named pairs, "correlation": as given, "pairs":
        [{"fields": [a, b], "center", "scale", "sign", "ceiling",
        "correlation"}, ...]}, named pairs first, then found ones, strongest first.
    """
    fields = list(fields)
    values = _readings(records, fields)
    index = {field: j for j, field in enumerate(fields)}
    chosen: list[tuple[int, int]] = []
    for a, b in named:
        if a in index and b in index and a != b:
            chosen.append((index[a], index[b]))
    wanted = len(chosen)
    if correlation is not None:
        taken = {frozenset(pair) for pair in chosen}
        for i, j, _ in _found(values, correlation):
            if frozenset((i, j)) not in taken:
                chosen.append((i, j))
    pairs: list[dict[str, Any]] = []
    for position, (i, j) in enumerate(chosen):
        if len(pairs) >= MAX_PAIRS:
            break
        statistics = _statistics(values[:, i], values[:, j])
        if statistics is None:
            if position < wanted:
                logger.warning(
                    "The pair %s, %s is not checked: fewer than %d training records carry "
                    "both readings, or one of them does not vary",
                    fields[i],
                    fields[j],
                    MIN_RECORDS,
                )
            continue
        pairs.append({"fields": [fields[i], fields[j]], **statistics})
    return {
        "named": [[str(a), str(b)] for a, b in named],
        "correlation": None if correlation is None else float(correlation),
        "pairs": pairs,
    }


def _number(value: Any, low: float, high: float) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and bool(np.isfinite(value))
        and low <= value <= high
    )


def _names(value: Any, fields: Sequence[str]) -> bool:
    return (
        isinstance(value, list)
        and len(value) == 2
        and all(isinstance(name, str) and name in fields for name in value)
        and value[0] != value[1]
    )


def valid(saved: Any, fields: Sequence[str]) -> bool:
    """Whether a model's saved paired-field check (see learn) is well formed for its fields."""
    if not isinstance(saved, Mapping) or set(saved) != {"named", "correlation", "pairs"}:
        return False
    named, correlation, pairs = saved["named"], saved["correlation"], saved["pairs"]
    if not isinstance(named, list) or len(named) > MAX_PAIRS:
        return False
    if not all(_names(pair, fields) for pair in named):
        return False
    if correlation is not None and not _number(correlation, MIN_PAIR_CORRELATION, 1.0):
        return False
    if not isinstance(pairs, list) or len(pairs) > MAX_PAIRS:
        return False
    keys = {"fields", "center", "scale", "sign", "ceiling", "correlation"}
    for pair in pairs:
        if not isinstance(pair, Mapping) or set(pair) != keys or not _names(pair["fields"], fields):
            return False
        center, scale = pair["center"], pair["scale"]
        if not isinstance(center, list) or not isinstance(scale, list):
            return False
        if len(center) != 2 or len(scale) != 2:
            return False
        if not all(_number(value, -MAX_STATISTIC, MAX_STATISTIC) for value in center):
            return False
        if not all(_number(value, 0, MAX_STATISTIC) and value > 0 for value in scale):
            return False
        if pair["sign"] not in (-1, 1) or isinstance(pair["sign"], bool):
            return False
        if not _number(pair["ceiling"], 0, MAX_STATISTIC):
            return False
        if not _number(pair["correlation"], -1.0, 1.0):
            return False
    return True


def labels(saved: Mapping[str, Any] | None) -> list[str]:
    """The saved pairs as "a~b", in order."""
    if not saved:
        return []
    return [f"{pair['fields'][0]}~{pair['fields'][1]}" for pair in saved.get("pairs", [])]


def disagreeing(
    records: pd.DataFrame, saved: Mapping[str, Any] | None, margin: float = DEFAULT_MARGIN
) -> np.ndarray:
    """
    Which records have a pair whose readings disagree.
    :param saved: The model's paired-field check (see learn); None judges nothing.
    :param margin: How far beyond its training ceiling a difference must lie,
        as a share of the ceiling.
    :return: Boolean array of shape (records, saved pairs), in the frame's order.
    """
    pairs = list(saved.get("pairs", [])) if saved else []
    flags = np.zeros((len(records), len(pairs)), dtype=bool)
    if not pairs or records.empty:
        return flags
    names = sorted({name for pair in pairs for name in pair["fields"]})
    values = _readings(records, names)
    column = {name: j for j, name in enumerate(names)}
    for k, pair in enumerate(pairs):
        a = values[:, column[pair["fields"][0]]]
        b = values[:, column[pair["fields"][1]]]
        za = (a - pair["center"][0]) / pair["scale"][0]
        zb = (b - pair["center"][1]) / pair["scale"][1]
        with np.errstate(invalid="ignore"):
            # NaN (a missing reading) compares false: not judged.
            flags[:, k] = np.abs(za - pair["sign"] * zb) > pair["ceiling"] * (1 + margin) + FLOOR
    return flags
