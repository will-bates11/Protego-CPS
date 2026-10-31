"""
Replayed readings: records that repeat an earlier record of their source
(issues #82 and #87).

An attacker who reports an earlier normal record of a source, copied, hides
what is happening in that layer from every model, since the copy looks
normal. Readings of most sources carry measurement noise, so they never
repeat once anything has changed; a source whose readings are quantised or
discrete (valve states, setpoints) repeats them as a matter of course.

Readings are compared at the resolution the source shows in training: each
field rounded to its finest grid step in the training records (see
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
"""

from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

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
# A field's resolution: the finest grid step of this share of its readings.
RESOLUTION_QUANTILE = 0.001
_HOUR_NS = 3600 * 10**9


def resolution(records: pd.DataFrame, fields: Sequence[str]) -> list[float]:
    """Per field, the finest decimal grid step its training readings lie on (see reading_steps)."""
    steps = []
    for f in fields:
        values = pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
        values = values[np.isfinite(values)]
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
) -> dict[str, Any]:
    """
    The repeat check, from a model's training records (see the module docstring).
    :return: {"lookback", "long_hours", "steps" (per field), "sources" (sorted
        judged source ids, at most MAX_SOURCES, those last seen most recently)}.
    """
    ordered = _ordered(records)
    steps = resolution(ordered, fields)
    keys = record_keys(ordered, fields, steps)
    times = _times(ordered)
    sources = _sources(ordered).to_numpy()
    judged = []
    for source in pd.unique(sources):
        rows = sources == source
        if rows.sum() < MIN_RECORDS:
            continue
        if not repeat_flags(keys[rows], times[rows], lookback, long_hours).any():
            judged.append(str(source))
    if len(judged) > MAX_SOURCES and "timestamp" in ordered:
        latest = ordered.assign(_source=sources).groupby("_source")["timestamp"].max()
        judged = list(latest.loc[judged].nlargest(MAX_SOURCES).index)
    return {
        "lookback": int(lookback),
        "long_hours": int(long_hours),
        "steps": steps,
        "sources": sorted(judged),
    }


def _count(value: Any, low: int, high: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and low <= value <= high


def valid(saved: Any) -> bool:
    """
    Whether a model's saved repeat check (see learn) is well formed. Models
    trained before #87 carry only "lookback" and "sources": exact readings,
    no long horizon.
    """
    if not isinstance(saved, Mapping):
        return False
    if set(saved) not in ({"lookback", "sources"}, {"lookback", "long_hours", "steps", "sources"}):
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

    def __init__(self, max_sources: int = MAX_SOURCES):
        self.max_sources = max_sources
        self._rings: dict[str, dict[str, _Memory]] = {}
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
        return flags
