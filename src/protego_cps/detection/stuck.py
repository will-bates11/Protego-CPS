"""
Stuck values: a field of a source that stops changing (issue #122).

A reading frozen at a normal value (a failed or spoofed sensor, a held
signal) stays within everything a model has seen, so values cannot show it,
and relations show it only when the other fields move enough meanwhile. What
does show it is that the field has not changed for longer than it ever did
in training.

Training records, per source and field, the longest run of consecutive
records with the same reading: its length in records and its duration in
seconds (the ceilings). A field that never changes in a source's training
records has no ceiling there and is not judged, and neither is a source with
fewer than MIN_RECORDS training records. The largest ceilings over the
judged sources are kept as well, for sources that training did not see; a
field that never changed in one of them is not judged there either.
They are saved in the signed model (learn).

In detection, where STUCK_VALUE_FACTOR turns the check on, a field is stuck
when its current run is longer than `factor` times its ceiling in records
and in seconds, and more than MARGIN_RECORDS records longer: both, so a
source that reports faster or slower than in training does not trip the
check, and the margin, so a field that changed
with every record in training is not stuck after two equal readings. Every
record of the run beyond that point is a strong anomaly in its layer (see
protego_cps.detection.correlation), so a freeze is reported for as long as
it lasts. A missing reading ends a run and is never stuck. A record whose
event time is not after the source's latest (delivered twice, or late) is
left out: it neither extends nor ends a run.

Slowly sampled or quantised fields (a level in whole percent, a parked
valve) hold their value for long stretches in normal operation; the
training ceiling covers what training saw of that, the factor the rest.
Fields that behave differently than in training can be excepted in the
feature definition (see protego_cps.feature_config).

Memory is bounded: each source keeps, per field, the reading, the length and
the start of the current run, for at most MAX_SOURCES sources per layer, the
longest unseen dropped first. A restart begins every run afresh, so a freeze
in progress is reported later, never sooner.
"""

from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

# The default of STUCK_VALUE_FACTOR: off. Ceilings learned from a few hours or
# days of training are often passed in normal operation later (measured on
# HAI, see docs/DETECTION.md), so a site turns the check on once its training
# covers how long its fields hold still.
DEFAULT_FACTOR = 0.0
# A run is stuck only when more than this many records longer than its ceiling.
MARGIN_RECORDS = 10
# A source is judged by its own ceilings only with at least this many training records.
MIN_RECORDS = 100
# Sources whose own ceilings a model keeps, and whose runs a layer follows.
MAX_LEARNED_SOURCES = 1000
MAX_SOURCES = 10_000
# The key of the ceilings for sources training did not see.
ANY_SOURCE = "*"
MAX_RUN_RECORDS = 10**12
MAX_RUN_SECONDS = 1e12


def _readings(records: pd.DataFrame, fields: Sequence[str]) -> np.ndarray:
    columns = [
        pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
        if f in records
        else np.full(len(records), np.nan)
        for f in fields
    ]
    values = np.column_stack(columns) if columns else np.empty((len(records), 0))
    return np.where(np.isfinite(values), values, np.nan)


def _seconds(records: pd.DataFrame) -> np.ndarray:
    """Event times in seconds; positions when the records have none."""
    if "timestamp" not in records:
        return np.arange(len(records), dtype=float)
    stamps = pd.to_datetime(records["timestamp"]).to_numpy(dtype="datetime64[ns]")
    return stamps.astype(np.int64) / 1e9


def _sources(records: pd.DataFrame) -> np.ndarray:
    if "source_id" not in records:
        return np.full(len(records), "unknown", dtype=object)
    return records["source_id"].fillna("unknown").astype(str).to_numpy(dtype=object)


def run_lengths(
    values: np.ndarray,
    seconds: np.ndarray,
    before: tuple[np.ndarray, np.ndarray, np.ndarray] | None = None,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Per record and field of one source, in order: how many consecutive records
    up to and including it hold its reading, and for how many seconds.
    :param values: Readings, shape (records, fields); NaN where missing.
    :param before: The runs the source's earlier records ended in: (reading,
        records, start in seconds) per field; None when there are none.
    :return: (records, seconds), each of the shape of values; 0 for a missing
        reading.
    """
    n, width = values.shape
    position = np.arange(n)[:, None]
    changed = np.ones((n, width), dtype=bool)
    with np.errstate(invalid="ignore"):
        changed[1:] = values[1:] != values[:-1]
        if before is not None and n:
            changed[0] = values[0] != before[0]
    # NaN differs from everything, itself included: a missing reading starts
    # a run of its own, and so does the reading after it.
    last = np.maximum.accumulate(np.where(changed, position, -1), axis=0)
    started = last >= 0
    first = np.where(started, last, 0)
    count = position - first + 1
    start = np.take_along_axis(np.broadcast_to(seconds[:, None], (n, width)), first, axis=0)
    if before is not None:
        count = np.where(started, count, position + 1 + before[1][None, :])
        start = np.where(started, start, before[2][None, :])
    duration = seconds[:, None] - start
    missing = np.isnan(values)
    return np.where(missing, 0, count), np.where(missing, 0.0, duration)


def _ceilings(values: np.ndarray, seconds: np.ndarray) -> tuple[list[Any], list[Any]]:
    """One source's longest runs per field; None for a field that never changes."""
    count, duration = run_lengths(values, seconds)
    records: list[Any] = []
    lasting: list[Any] = []
    for j in range(values.shape[1]):
        longest = int(count[:, j].max(initial=0))
        present = int((~np.isnan(values[:, j])).sum())
        if longest == 0 or longest >= present:
            records.append(None)
            lasting.append(None)
        else:
            records.append(longest)
            lasting.append(float(duration[:, j].max(initial=0.0)))
    return records, lasting


def learn(records: pd.DataFrame, fields: Sequence[str]) -> dict[str, Any]:
    """
    The stuck-value check, from a model's training records (see the module docstring).
    :return: {"records": {source: per field, the longest run in records, None
        where the field is not judged}, "seconds": the same in seconds}, for
        at most MAX_LEARNED_SOURCES sources (those last seen most recently)
        and ANY_SOURCE, the largest of each over the judged sources (None for
        a field any of them does not judge).
    """
    columns = [c for c in ("timestamp", "id") if c in records]
    ordered = records.sort_values(columns, kind="stable") if columns else records
    values = _readings(ordered, fields)
    seconds = _seconds(ordered)
    sources = _sources(ordered)
    found: dict[str, tuple[list[Any], list[Any]]] = {}
    for source in pd.unique(sources):
        rows = sources == source
        if rows.sum() >= MIN_RECORDS:
            found[str(source)] = _ceilings(values[rows], seconds[rows])
    overall_records: list[Any] = [None] * len(fields)
    overall_seconds: list[Any] = [None] * len(fields)
    for j in range(len(fields)):
        runs = [(counts[j], lasting[j]) for counts, lasting in found.values()]
        # A field that never changed in one source may hold as long in another.
        if runs and all(count is not None for count, _ in runs):
            overall_records[j] = max(count for count, _ in runs)
            overall_seconds[j] = max(duration for _, duration in runs)
    if len(found) > MAX_LEARNED_SOURCES:
        latest = pd.Series(seconds).groupby(sources).max()
        kept = set(latest.loc[list(found)].nlargest(MAX_LEARNED_SOURCES).index)
        found = {source: runs for source, runs in found.items() if source in kept}
    learned: dict[str, Any] = {"records": {}, "seconds": {}}
    for source in sorted(found):
        learned["records"][source], learned["seconds"][source] = found[source]
    if found:
        learned["records"][ANY_SOURCE] = overall_records
        learned["seconds"][ANY_SOURCE] = overall_seconds
    return learned


def _number(value: Any, high: float) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and bool(np.isfinite(value))
        and 0 <= value <= high
    )


def valid(saved: Any, fields: int) -> bool:
    """Whether a model's saved stuck-value check (see learn) is well formed, for `fields` fields."""
    if not isinstance(saved, Mapping) or set(saved) != {"records", "seconds"}:
        return False
    records, seconds = saved["records"], saved["seconds"]
    if not isinstance(records, Mapping) or not isinstance(seconds, Mapping):
        return False
    if set(records) != set(seconds) or len(records) > MAX_LEARNED_SOURCES + 1:
        return False
    for source, counts in records.items():
        lasting = seconds[source]
        if not isinstance(source, str) or not isinstance(counts, list):
            return False
        if not isinstance(lasting, list) or not len(counts) == len(lasting) == fields:
            return False
        for count, duration in zip(counts, lasting, strict=True):
            if count is None and duration is None:
                continue
            if (
                not isinstance(count, int)
                or not _number(count, MAX_RUN_RECORDS)
                or count < 1
                or not _number(duration, MAX_RUN_SECONDS)
            ):
                return False
    return True


class _Runs:
    """One source's current runs."""

    __slots__ = ("values", "counts", "starts", "latest", "seen")

    def __init__(self, fields: int, seen: int):
        self.values = np.full(fields, np.nan)
        self.counts = np.zeros(fields, dtype=np.int64)
        self.starts = np.zeros(fields)
        self.latest = -np.inf
        self.seen = seen


class StuckTracker:
    """The current run of each field of each source, per layer, to flag stuck values."""

    def __init__(self, max_sources: int = MAX_SOURCES):
        self.max_sources = max_sources
        self._runs: dict[str, dict[str, _Runs]] = {}
        self._clock = 0

    def check(
        self,
        layer: str,
        records: pd.DataFrame,
        fields: Sequence[str],
        saved: Mapping[str, Any] | None,
        factor: float,
        excepted: Sequence[str] = (),
    ) -> np.ndarray:
        """
        Follow records of one layer scored by one model and flag stuck values.
        :param saved: The model's stuck-value check (see learn); None judges nothing.
        :param factor: How many times its ceiling a run must exceed; 0 judges nothing.
        :param excepted: Fields not judged.
        :return: Boolean array of shape (records, fields), in the frame's order.
        """
        flags = np.zeros((len(records), len(fields)), dtype=bool)
        if not saved or not saved.get("records") or factor <= 0 or records.empty:
            return flags
        judged = np.array([field not in excepted for field in fields], dtype=bool)
        values = _readings(records, fields)
        seconds = _seconds(records)
        sources = _sources(records)
        codes, names = pd.factorize(sources)
        ids = records["id"].to_numpy() if "id" in records else np.arange(len(records))
        # By source, then event time, then id: each source's records in order.
        order = np.lexsort((ids, seconds, codes))
        bounds = np.flatnonzero(np.diff(codes[order])) + 1
        memories = self._runs.setdefault(layer, {})
        fallback = saved["records"].get(ANY_SOURCE)
        for rows in np.split(order, bounds):
            source = str(names[codes[rows[0]]])
            ceilings = saved["records"].get(source, fallback)
            lasting = saved["seconds"].get(source, saved["seconds"].get(ANY_SOURCE))
            if ceilings is None or lasting is None or len(ceilings) != len(fields):
                continue
            memory = memories.get(source)
            if memory is None or len(memory.values) != len(fields):
                memory = memories[source] = _Runs(len(fields), self._clock)
            self._clock += 1
            memory.seen = self._clock
            # Only records after the source's latest, each later than the one before.
            times = seconds[rows]
            later = times > np.maximum.accumulate(np.r_[memory.latest, times[:-1]])
            rows, times = rows[later], times[later]
            if not len(rows):
                continue
            before = (memory.values, memory.counts, memory.starts)
            count, duration = run_lengths(values[rows], times, before)
            limit_records = np.array(
                [np.inf if c is None else max(factor * c, c + MARGIN_RECORDS) for c in ceilings]
            )
            limit_seconds = np.array([np.inf if d is None else factor * d for d in lasting])
            flags[rows] = (count > limit_records) & (duration > limit_seconds) & judged
            memory.values = values[rows[-1]].copy()
            memory.counts = count[-1].astype(np.int64)
            memory.starts = times[-1] - duration[-1]
            memory.latest = float(times[-1])
        if len(memories) > self.max_sources:
            for source in sorted(memories, key=lambda s: memories[s].seen)[
                : len(memories) - self.max_sources
            ]:
                del memories[source]
        return flags
