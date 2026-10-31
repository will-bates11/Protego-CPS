"""
Replayed readings: records that repeat an earlier record of their source
exactly (issue #82).

An attacker who reports an earlier normal record of a source, copied, hides
what is happening in that layer from every model, since the copy looks
normal. Readings of most sources carry measurement noise, so they never
repeat exactly once anything has changed; a source whose readings are
quantised or discrete (valve states, setpoints) repeats them as a matter of
course.

So the check is learned at training time, from the training records, which
are clean (screened by the model in service where there is one): a source
is judged when it has at least MIN_RECORDS training records and none of them
repeats one of the source's previous `lookback` records after its readings
changed. The judged sources and the lookback are saved in the signed model
(learn). In detection, a record of a judged source is flagged as repeated
when its readings, the layer's fields exactly, equal one of the source's
previous `lookback` records but not the record just before it (a reading
that holds steady is not a replay), and they lie within the training range
(a replayed record is a copy of normal operation, and operation the model
never saw is reported by the training range instead). A flagged record is a
strong anomaly in its layer (see protego_cps.detection.correlation).

Memory is bounded: each judged source keeps the hashes of its last
`lookback` records (8 bytes each), for at most MAX_SOURCES sources per
layer, the longest unseen dropped first.
"""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

# Records of each source compared against; the default of REPLAY_LOOKBACK_RECORDS.
DEFAULT_LOOKBACK = 600
MAX_LOOKBACK = 10_000
# A source is judged only with at least this many training records.
MIN_RECORDS = 100
# As history features keep (see protego_cps.processing.features).
MAX_SOURCES = 10_000


def record_keys(records: pd.DataFrame, fields: Sequence[str]) -> np.ndarray:
    """A 64-bit hash of each record's readings of `fields`, as floats; missing ones count too."""
    values = pd.DataFrame(
        {
            str(i): pd.to_numeric(records[f], errors="coerce").to_numpy(dtype=float)
            if f in records
            else np.full(len(records), np.nan)
            for i, f in enumerate(fields)
        }
    )
    return pd.util.hash_pandas_object(values, index=False).to_numpy(dtype=np.uint64)


def repeat_flags(keys: Iterable[int], lookback: int) -> np.ndarray:
    """
    Per record of one source, in order, whether it repeats one of the previous
    `lookback` records but not the one just before it.
    """
    last: dict[int, int] = {}
    previous = None
    flags = []
    for i, key in enumerate(keys):
        seen = last.get(key)
        flags.append(seen is not None and i - seen <= lookback and key != previous)
        last[key] = i
        previous = key
    return np.asarray(flags, dtype=bool)


def _ordered(records: pd.DataFrame) -> pd.DataFrame:
    columns = [c for c in ("timestamp", "id") if c in records]
    return records.sort_values(columns, kind="stable") if columns else records


def _sources(records: pd.DataFrame) -> pd.Series:
    if "source_id" not in records:
        return pd.Series("unknown", index=records.index)
    return records["source_id"].fillna("unknown").astype(str)


def learn(records: pd.DataFrame, fields: Sequence[str], lookback: int) -> dict[str, Any]:
    """
    The sources to judge, from a model's training records (see the module docstring).
    :return: {"lookback": lookback, "sources": sorted source ids}, at most
        MAX_SOURCES of them (those last seen most recently).
    """
    ordered = _ordered(records)
    keys = record_keys(ordered, fields)
    sources = _sources(ordered).to_numpy()
    judged = []
    for source in pd.unique(sources):
        rows = sources == source
        if rows.sum() >= MIN_RECORDS and not repeat_flags(keys[rows], lookback).any():
            judged.append(str(source))
    if len(judged) > MAX_SOURCES and "timestamp" in ordered:
        latest = ordered.assign(_source=sources).groupby("_source")["timestamp"].max()
        judged = list(latest.loc[judged].nlargest(MAX_SOURCES).index)
    return {"lookback": int(lookback), "sources": sorted(judged)}


def valid(saved: Any) -> bool:
    """Whether a model's saved repeat check (see learn) is well formed."""
    if not isinstance(saved, Mapping) or set(saved) != {"lookback", "sources"}:
        return False
    lookback, sources = saved["lookback"], saved["sources"]
    if isinstance(lookback, bool) or not isinstance(lookback, int):
        return False
    return (
        1 <= lookback <= MAX_LOOKBACK
        and isinstance(sources, list)
        and len(sources) <= MAX_SOURCES
        and all(isinstance(s, str) for s in sources)
    )


class _Ring:
    __slots__ = ("keys", "size", "position", "previous", "seen")

    def __init__(self, lookback: int, seen: int):
        self.keys = np.zeros(lookback, dtype=np.uint64)
        self.size = 0
        self.position = 0
        self.previous: int | None = None
        self.seen = seen

    def add(self, key: int) -> bool:
        """Add a record's key; :return: whether it repeats an earlier one but not the last."""
        repeated = key != self.previous and bool((self.keys[: self.size] == key).any())
        self.keys[self.position] = key
        self.position = (self.position + 1) % len(self.keys)
        self.size = min(self.size + 1, len(self.keys))
        self.previous = key
        return repeated


class RepeatTracker:
    """The recent records of each judged source, per layer, to flag repeats."""

    def __init__(self, max_sources: int = MAX_SOURCES):
        self.max_sources = max_sources
        self._rings: dict[str, dict[str, _Ring]] = {}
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
        rings = self._rings.setdefault(layer, {})
        keys = record_keys(records, fields)
        sources = _sources(records).to_numpy()
        order = np.argsort(
            records["id"].to_numpy() if "id" in records else np.arange(len(records)),
            kind="stable",
        )
        for i in order:
            source = str(sources[i])
            if source not in judged:
                continue
            ring = rings.get(source)
            if ring is None or len(ring.keys) != lookback:
                ring = rings[source] = _Ring(lookback, self._clock)
            self._clock += 1
            ring.seen = self._clock
            flags[i] = ring.add(int(keys[i]))
        if len(rings) > self.max_sources:
            for source in sorted(rings, key=lambda s: rings[s].seen)[
                : len(rings) - self.max_sources
            ]:
                del rings[source]
        return flags
