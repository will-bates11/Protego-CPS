"""
Replayed readings: records that repeat an earlier record of their source
(issues #82 and #87).

An attacker who reports an earlier normal record of a source, copied, hides
what is happening in that layer from every model, since the copy looks
normal. Readings of most sources carry measurement noise, so they never
repeat once anything has changed; a source whose readings are quantised or
discrete (valve states, setpoints) repeats them as a matter of course.

Readings are compared at the resolution the source shows in training: each
field rounded to the finest grid step of its non-zero training readings (see
resolution), so a copy altered by less than half a step, below what the
source can report, still matches. A record repeats when its rounded readings
equal those of one of the source's earlier records, with a different event
time (a record delivered twice, or a dataset overlapping itself, keeps its
time; a replay does not), but not those of the record just before it (a
reading that holds steady is not a replay). Earlier records are those among
the source's last `lookback` records, all kept, and those of the last
`long_hours` hours, of which one in LONG_SAMPLE is kept, chosen by content
so a replayed copy is chosen exactly when its original was: a replay of n
records of that age is caught with probability 1 - (1 - 1/LONG_SAMPLE)^n.

The check is learned at training time, from the training records, which are
clean (screened by the model in service where there is one): a source is
judged when it has at least MIN_RECORDS training records and none of them
repeats, by the rule above, one within `lookback` records or `long_hours`
hours. The judged sources, the resolution and the horizons are saved in the
signed model (learn). In detection, a record of a judged source that
repeats, and lies within the training range (a replayed record is a copy of
normal operation), is a strong anomaly in its layer (see
protego_cps.detection.correlation).

Memory is bounded: each judged source keeps the hashes and times of its last
`lookback` records and of its kept records of the last `long_hours` hours
(16 bytes each, at most MAX_LONG_ENTRIES of the latter), for at most
MAX_SOURCES sources per layer, the longest unseen dropped first.

Runs (issue #88). Two replays escape the rule above: one of a source whose
readings repeat by nature (it is not judged), and one whose copies are
altered by a step or more of the resolution (no reading repeats). Both copy
a stretch of the source's records in order, so they are caught as a run:
consecutive records each matching the record a fixed number of records
earlier (the offset, 1 to `lookback`), on every field, exactly or within
`tolerance` resolution steps. A run's score is how many of its records
change from the one before; records that hold steady add nothing, so a
source sitting still does not score. The highest score a source's training
records reach, per offset and either way of matching, is its ceiling; in
detection a run scoring more than twice it, and more than RUN_MARGIN above it,
is a replay, flagged like a repeat. The margin allows for detection seeing
far more pairs of records than training did, so chance runs a little
longer than training's. A
source is run-judged with at least MIN_RECORDS training records and a
ceiling of at most MAX_CEILING. Records with the same event time never
match (a record delivered twice keeps its time). Each run-judged source
keeps its last `lookback` records' readings on the resolution grid (8 bytes
a field), for at most RUN_MAX_SOURCES sources per layer.
"""

from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.layers import MAX_READING
from protego_cps.processing.detectors import reading_steps

# Records of each source compared against; the default of REPLAY_LOOKBACK_RECORDS.
DEFAULT_LOOKBACK = 600
MAX_LOOKBACK = 10_000
# Hours of each source's records compared against, sampled; REPLAY_LONG_HOURS.
DEFAULT_LONG_HOURS = 24
MAX_LONG_HOURS = 168
# One record in this many is kept for the long horizon, chosen by its hash.
LONG_SAMPLE = 16
MAX_LONG_ENTRIES = 50_000
# A source is judged only with at least this many training records.
MIN_RECORDS = 100
# As history features keep (see protego_cps.processing.features).
MAX_SOURCES = 10_000
# Runs: matching within this many resolution steps (REPLAY_TOLERANCE_STEPS) and exactly.
DEFAULT_TOLERANCE = 4
MAX_TOLERANCE = 1000
# A source whose training runs score more than this is not run-judged.
MAX_CEILING = 50
# Sources per layer whose last `lookback` readings are kept for the run check.
RUN_MAX_SOURCES = 1000
# A run flags when it scores more than twice its ceiling and at least this much more.
RUN_MARGIN = 2


def exceeds(score: int, ceiling: int | None) -> bool:
    """Whether a run's score marks a replay, against its source's ceiling (see above)."""
    return ceiling is not None and score > max(2 * ceiling, ceiling + RUN_MARGIN)


# A field's resolution: the finest grid step of this share of its readings.
RESOLUTION_QUANTILE = 0.001
# How resolution is learned, saved with the model as "resolution" (see learn):
# 1 (models without the key, before #106) over all readings; 2 over non-zero
# readings only. Zero lies on every grid, so it gets the finest step and says
# nothing about a field's resolution: under rule 1, a field exactly 0 in 0.1%
# of its readings (a valve often closed, a pump often off) got the finest
# step, 1e-9, whatever its other readings showed, which made matching within
# a few steps matching exactly.
RESOLUTION_RULE = 2
RESOLUTION_RULES = (1, 2)
_HOUR_NS = 3600 * 10**9


def resolution(
    records: pd.DataFrame, fields: Sequence[str], rule: int = RESOLUTION_RULE
) -> list[float]:
    """
    Per field, the finest decimal grid step its training readings lie on (see
    reading_steps), by resolution rule `rule` (see RESOLUTION_RULE). Under
    rule 2, a field with no non-zero reading gets the finest step, as zero
    does; a field with no reading at all gets 0 (no rounding) under either.
    """
    if rule not in RESOLUTION_RULES:
        raise ValueError(f"unknown resolution rule {rule!r}")
    steps = []
    for f in fields:
        values = pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
        values = values[np.isfinite(values)]
        if rule == 2 and len(values):
            nonzero = values[values != 0]
            # Always zero: reading_steps' finest step, as rule 1 gives it.
            values = nonzero if len(nonzero) else values
        step = (
            float(np.quantile(reading_steps(values), RESOLUTION_QUANTILE)) if len(values) else 0.0
        )
        steps.append(step)
    return steps


def record_keys(
    records: pd.DataFrame, fields: Sequence[str], steps: Sequence[float] | None = None
) -> np.ndarray:
    """
    A 64-bit hash of each record's readings of `fields`, as floats, rounded to
    `steps` where given (a step of 0 leaves a field as it is); missing ones count too.
    """
    columns = {}
    for i, f in enumerate(fields):
        values = (
            pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
            if f in records
            else np.full(len(records), np.nan)
        )
        step = steps[i] if steps is not None else 0.0
        # Bounded first: an absurd reading over a fine step overflows (#126).
        values = np.clip(values, -MAX_READING, MAX_READING)
        columns[str(i)] = np.round(values / step) if step > 0 else values
    return pd.util.hash_pandas_object(pd.DataFrame(columns), index=False).to_numpy(dtype=np.uint64)


def _times(records: pd.DataFrame) -> np.ndarray:
    """Event times as integer nanoseconds; positions when the records have none."""
    if "timestamp" not in records:
        return np.arange(len(records), dtype=np.int64)
    return pd.to_datetime(records["timestamp"]).to_numpy(dtype="datetime64[ns]").astype(np.int64)


def repeat_flags(keys, times, lookback: int, long_hours: int = 0) -> np.ndarray:
    """
    Per record of one source, in order, whether it repeats an earlier one (see
    the module docstring), keeping every record, as training does.
    """
    horizon = long_hours * _HOUR_NS
    last: dict[int, tuple[int, int]] = {}
    previous = None
    flags = []
    for i, (key, time) in enumerate(zip(keys, times, strict=True)):
        key, time = int(key), int(time)
        seen = last.get(key)
        flags.append(
            seen is not None
            and key != previous
            and seen[1] != time
            and (i - seen[0] <= lookback or abs(time - seen[1]) <= horizon)
        )
        last[key] = (i, time)
        previous = key
    return np.asarray(flags, dtype=bool)


def grid(records: pd.DataFrame, fields: Sequence[str], steps: Sequence[float]) -> np.ndarray:
    """Readings on the resolution grid, as floats; a missing reading never matches."""
    rows = np.empty((len(records), len(fields)), dtype=float)
    for i, f in enumerate(fields):
        values = (
            pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
            if f in records
            else np.full(len(records), np.nan)
        )
        step = steps[i] if i < len(steps) else 0.0
        values = np.clip(values, -MAX_READING, MAX_READING)
        rows[:, i] = np.round(values / step) if step > 0 else values
    return rows


def _changes(rows: np.ndarray) -> np.ndarray:
    """Per record, 1 when it differs from the one before (the first counts as a change)."""
    change = np.ones(len(rows), dtype=np.int64)
    if len(rows) > 1:
        with np.errstate(invalid="ignore"):
            change[1:] = ~(rows[1:] == rows[:-1]).all(axis=1)
    return change


def run_ceilings(
    rows: np.ndarray, times: np.ndarray, lookback: int, tolerance: float
) -> tuple[int, int]:
    """
    The highest run score in one source's records, in order, exactly and within
    `tolerance` grid steps (see the module docstring).
    """
    n = len(rows)
    change = _changes(rows)
    best = [0, 0]
    for offset in range(1, min(lookback, n - 1) + 1):
        with np.errstate(invalid="ignore"):
            gap = np.abs(rows[offset:] - rows[:-offset]).max(axis=1)
        other_time = times[offset:] != times[:-offset]
        for k, limit in enumerate((0.0, tolerance)):
            match = (gap <= limit) & other_time
            scored = np.cumsum(change[offset:] * match)
            score = scored - np.maximum.accumulate(np.where(match, 0, scored))
            best[k] = max(best[k], int(score.max(initial=0)))
    return best[0], best[1]


def _ordered(records: pd.DataFrame) -> pd.DataFrame:
    columns = [c for c in ("timestamp", "id") if c in records]
    return records.sort_values(columns, kind="stable") if columns else records


def _sources(records: pd.DataFrame) -> pd.Series:
    if "source_id" not in records:
        return pd.Series("unknown", index=records.index)
    return records["source_id"].fillna("unknown").astype(str)


def learn(
    records: pd.DataFrame,
    fields: Sequence[str],
    lookback: int,
    long_hours: int = DEFAULT_LONG_HOURS,
    tolerance: float | None = DEFAULT_TOLERANCE,
    rule: int = RESOLUTION_RULE,
) -> dict[str, Any]:
    """
    The repeat check, from a model's training records (see the module docstring).
    :param rule: The resolution rule (see RESOLUTION_RULE); an earlier one only
        to learn an older model's check again (train --reproduce).
    :return: {"lookback", "long_hours", "steps" (per field), "sources" (sorted
        judged source ids, at most MAX_SOURCES, those last seen most recently),
        "runs": {"tolerance", "ceilings": {source: [exactly, within tolerance],
        None where it scores above MAX_CEILING}}, for at most RUN_MAX_SOURCES
        sources; no "runs" when tolerance is None, as before #88; "resolution":
        the rule, absent for rule 1, as before #106}.
    """
    ordered = _ordered(records)
    steps = resolution(ordered, fields, rule)
    keys = record_keys(ordered, fields, steps)
    times = _times(ordered)
    sources = _sources(ordered).to_numpy()
    readings = grid(ordered, fields, steps)
    judged = []
    ceilings: dict[str, list[int | None]] = {}
    for source in pd.unique(sources):
        rows = sources == source
        if rows.sum() < MIN_RECORDS:
            continue
        if not repeat_flags(keys[rows], times[rows], lookback, long_hours).any():
            judged.append(str(source))
        if tolerance is None:
            continue
        found = run_ceilings(readings[rows], times[rows], lookback, tolerance)
        if any(c <= MAX_CEILING for c in found):
            ceilings[str(source)] = [c if c <= MAX_CEILING else None for c in found]
    if "timestamp" in ordered and (len(judged) > MAX_SOURCES or len(ceilings) > RUN_MAX_SOURCES):
        latest = ordered.assign(_source=sources).groupby("_source")["timestamp"].max()
        if len(judged) > MAX_SOURCES:
            judged = list(latest.loc[judged].nlargest(MAX_SOURCES).index)
        if len(ceilings) > RUN_MAX_SOURCES:
            kept = set(latest.loc[list(ceilings)].nlargest(RUN_MAX_SOURCES).index)
            ceilings = {s: c for s, c in ceilings.items() if s in kept}
    learned: dict[str, Any] = {
        "lookback": int(lookback),
        "long_hours": int(long_hours),
        "steps": steps,
        "sources": sorted(judged),
    }
    if tolerance is not None:
        learned["runs"] = {"tolerance": tolerance, "ceilings": dict(sorted(ceilings.items()))}
    if rule != 1:
        learned["resolution"] = rule
    return learned


def _count(value: Any, low: int, high: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and low <= value <= high


def valid(saved: Any) -> bool:
    """
    Whether a model's saved repeat check (see learn) is well formed. Models
    trained before #87 carry only "lookback" and "sources": exact readings,
    no long horizon; models trained before #88 carry no "runs"; models
    trained before #106 carry no "resolution" (rule 1).
    """
    if not isinstance(saved, Mapping):
        return False
    shapes = (
        {"lookback", "sources"},
        {"lookback", "long_hours", "steps", "sources"},
        {"lookback", "long_hours", "steps", "sources", "runs"},
    )
    keys = set(saved) - {"resolution"} if "steps" in saved else set(saved)
    if keys not in shapes or ("runs" in saved and not _valid_runs(saved["runs"])):
        return False
    # Rule 1 is written by leaving the key out, so only later rules are accepted in it.
    if "resolution" in saved and (
        type(saved["resolution"]) is not int or saved["resolution"] not in RESOLUTION_RULES[1:]
    ):
        return False
    sources = saved["sources"]
    steps = saved.get("steps", [])
    return (
        _count(saved["lookback"], 1, MAX_LOOKBACK)
        and _count(saved.get("long_hours", 0), 0, MAX_LONG_HOURS)
        and isinstance(sources, list)
        and len(sources) <= MAX_SOURCES
        and all(isinstance(s, str) for s in sources)
        and isinstance(steps, list)
        and len(steps) <= 1000
        and all(
            isinstance(s, int | float) and not isinstance(s, bool) and 0 <= s < 1e12 for s in steps
        )
    )


def _valid_runs(runs: Any) -> bool:
    if not isinstance(runs, Mapping) or set(runs) != {"tolerance", "ceilings"}:
        return False
    tolerance, ceilings = runs["tolerance"], runs["ceilings"]
    return (
        isinstance(tolerance, int | float)
        and not isinstance(tolerance, bool)
        and 0 <= tolerance <= MAX_TOLERANCE
        and isinstance(ceilings, Mapping)
        and len(ceilings) <= RUN_MAX_SOURCES
        and all(
            isinstance(source, str)
            and isinstance(pair, list)
            and len(pair) == 2
            and all(c is None or _count(c, 0, MAX_CEILING) for c in pair)
            for source, pair in ceilings.items()
        )
    )


class _Runs:
    """One source's last `lookback` readings on the grid, and the current run on each offset."""

    __slots__ = ("rows", "times", "size", "position", "previous", "scores", "seen")

    def __init__(self, lookback: int, fields: int, seen: int):
        self.rows = np.zeros((lookback, fields), dtype=float)
        self.times = np.zeros(lookback, dtype=np.int64)
        self.size = 0
        self.position = 0
        self.previous: np.ndarray | None = None
        # Per offset (1 to lookback), the score of the run ending at the last record,
        # exactly and within the tolerance.
        self.scores = np.zeros((2, lookback), dtype=np.int64)
        self.seen = seen

    def add(self, row: np.ndarray, time: int, tolerance: float) -> tuple[int, int]:
        """Add a record; :return: the highest run score now, exactly and within tolerance."""
        lookback = len(self.times)
        change = 1
        if self.previous is not None:
            with np.errstate(invalid="ignore"):
                change = int(not (row == self.previous).all())
        offsets = np.arange(1, self.size + 1)
        earlier = (self.position - offsets) % lookback
        with np.errstate(invalid="ignore"):
            gap = np.abs(self.rows[earlier] - row).max(axis=1) if self.size else np.zeros(0)
        other_time = self.times[earlier] != time
        best = [0, 0]
        for k, limit in enumerate((0.0, tolerance)):
            match = (gap <= limit) & other_time
            # A run on offset d pairs each record with the one d earlier, so the
            # new record continues the run its predecessor had on the same offset.
            current = np.where(match, self.scores[k, : self.size] + change, 0)
            self.scores[k, : self.size] = current
            self.scores[k, self.size :] = 0
            best[k] = int(current.max(initial=0))
        self.rows[self.position] = row
        self.times[self.position] = time
        self.position = (self.position + 1) % lookback
        self.size = min(self.size + 1, lookback)
        self.previous = row.copy()
        return best[0], best[1]


class _Memory:
    """One source's recent records: all of the last `lookback`, sampled ones of `long_hours`."""

    __slots__ = (
        "keys",
        "times",
        "size",
        "position",
        "previous",
        "seen",
        "long_keys",
        "long_times",
        "long_size",
        "horizon",
    )

    def __init__(self, lookback: int, long_hours: int, seen: int):
        self.keys = np.zeros(lookback, dtype=np.uint64)
        self.times = np.zeros(lookback, dtype=np.int64)
        self.size = 0
        self.position = 0
        self.previous: int | None = None
        self.seen = seen
        self.long_keys = np.zeros(64, dtype=np.uint64)
        self.long_times = np.zeros(64, dtype=np.int64)
        self.long_size = 0
        self.horizon = long_hours * _HOUR_NS

    def add(self, key: int, time: int) -> bool:
        """Add a record; :return: whether it repeats an earlier one (see the module docstring)."""
        repeated = False
        if key != self.previous:
            same = self.keys[: self.size] == key
            repeated = bool((self.times[: self.size][same] != time).any())
            if not repeated and self.horizon and key % LONG_SAMPLE == 0:
                same = self.long_keys[: self.long_size] == key
                gaps = np.abs(self.long_times[: self.long_size][same] - time)
                repeated = bool(((gaps > 0) & (gaps <= self.horizon)).any())
        self.keys[self.position] = key
        self.times[self.position] = time
        self.position = (self.position + 1) % len(self.keys)
        self.size = min(self.size + 1, len(self.keys))
        self.previous = key
        if self.horizon and key % LONG_SAMPLE == 0:
            self._keep(key, time)
        return repeated

    def _keep(self, key: int, time: int) -> None:
        if self.long_size == len(self.long_keys):
            # Full: drop what has left the horizon, keep at most MAX_LONG_ENTRIES
            # of the rest, and grow when that is not enough (amortized).
            size = self.long_size
            times = self.long_times[:size]
            keep = times >= max(int(times.max()), time) - self.horizon
            keep &= np.arange(size) >= size - (MAX_LONG_ENTRIES - 1)
            kept = int(keep.sum())
            capacity = len(self.long_keys)
            if kept >= capacity // 2:
                capacity = min(capacity * 2, MAX_LONG_ENTRIES)
            keys = np.zeros(capacity, dtype=np.uint64)
            new_times = np.zeros(capacity, dtype=np.int64)
            keys[:kept] = self.long_keys[:size][keep]
            new_times[:kept] = times[keep]
            self.long_keys, self.long_times, self.long_size = keys, new_times, kept
        self.long_keys[self.long_size] = key
        self.long_times[self.long_size] = time
        self.long_size += 1


class RepeatTracker:
    """The recent records of each judged source, per layer, to flag repeats."""

    def __init__(self, max_sources: int = MAX_SOURCES, run_max_sources: int = RUN_MAX_SOURCES):
        self.max_sources = max_sources
        self.run_max_sources = run_max_sources
        self._rings: dict[str, dict[str, _Memory]] = {}
        self._runs: dict[str, dict[str, _Runs]] = {}
        self._clock = 0

    def check(
        self,
        layer: str,
        records: pd.DataFrame,
        fields: Sequence[str],
        saved: Mapping[str, Any] | None,
    ) -> np.ndarray:
        """
        Follow records of one layer scored by one model, in order, and flag repeats.
        :param saved: The model's repeat check (see learn); None judges no source.
        :return: Per record, in the frame's order, whether it repeats.
        """
        flags = np.zeros(len(records), dtype=bool)
        if saved is None or records.empty:
            return flags
        runs = saved.get("runs")
        in_runs = np.zeros(len(records), dtype=bool)
        if runs and runs["ceilings"] and saved.get("steps") and len(saved["steps"]) == len(fields):
            in_runs = self._check_runs(layer, records, fields, saved, runs)
        judged = set(saved["sources"])
        lookback = int(saved["lookback"])
        long_hours = int(saved.get("long_hours", 0))
        steps = saved.get("steps") or None
        if steps is not None and len(steps) != len(fields):
            steps = None
        rings = self._rings.setdefault(layer, {})
        keys = record_keys(records, fields, steps)
        times = _times(records)
        sources = _sources(records).to_numpy()
        order = np.argsort(
            records["id"].to_numpy() if "id" in records else np.arange(len(records)),
            kind="stable",
        )
        for i in order:
            source = str(sources[i])
            if source not in judged:
                continue
            memory = rings.get(source)
            if (
                memory is None
                or len(memory.keys) != lookback
                or memory.horizon != long_hours * _HOUR_NS
            ):
                memory = rings[source] = _Memory(lookback, long_hours, self._clock)
            self._clock += 1
            memory.seen = self._clock
            flags[i] = memory.add(int(keys[i]), int(times[i]))
        if len(rings) > self.max_sources:
            for source in sorted(rings, key=lambda s: rings[s].seen)[
                : len(rings) - self.max_sources
            ]:
                del rings[source]
        return flags | in_runs

    def _check_runs(self, layer, records, fields, saved, runs) -> np.ndarray:
        """Flag records that end a run scoring above their source's ceilings."""
        flags = np.zeros(len(records), dtype=bool)
        ceilings = runs["ceilings"]
        tolerance = float(runs["tolerance"])
        lookback = int(saved["lookback"])
        readings = grid(records, fields, saved["steps"])
        times = _times(records)
        sources = _sources(records).to_numpy()
        memories = self._runs.setdefault(layer, {})
        order = np.argsort(
            records["id"].to_numpy() if "id" in records else np.arange(len(records)),
            kind="stable",
        )
        for i in order:
            source = str(sources[i])
            limits = ceilings.get(source)
            if limits is None:
                continue
            memory = memories.get(source)
            if (
                memory is None
                or len(memory.times) != lookback
                or memory.rows.shape[1] != len(fields)
            ):
                memory = memories[source] = _Runs(lookback, len(fields), self._clock)
            self._clock += 1
            memory.seen = self._clock
            scores = memory.add(readings[i], int(times[i]), tolerance)
            flags[i] = any(
                exceeds(score, limit) for score, limit in zip(scores, limits, strict=True)
            )
        if len(memories) > self.run_max_sources:
            for source in sorted(memories, key=lambda s: memories[s].seen)[
                : len(memories) - self.run_max_sources
            ]:
                del memories[source]
        return flags
