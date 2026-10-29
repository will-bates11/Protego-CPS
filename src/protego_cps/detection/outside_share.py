"""
Which sources keep running outside their model's training range.

A small share of records outside the training range is common even where a
model works (on the public datasets, 15 to 18% of normal readings on
Tennessee Eastman and BATADAL), so a warning on the first such record says
little. OutsideShare keeps, per source, how many of its scored records were
outside the range over the last period of event time, and reports a source
once that share stays at or above a threshold: the source has moved to
operation the model was not trained on.

A source is reported when, over the last `period` of its own event time:
- its records cover the whole period (it has been seen for at least that long);
- it has at least `min_records` records; and
- at least `share` of them were outside the training range.

It is cleared once its share falls below half the threshold, so a source near
the threshold does not flap between the two.

The period is kept as BUCKETS buckets per source, so memory is bounded by the
number of sources (at most `max_sources`, the least recently seen dropped
first), not by their record rates.
"""

import math
from collections import Counter, OrderedDict
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

BUCKETS = 12
MIN_RECORDS = 30
MAX_SOURCES = 10_000


@dataclass
class _Source:
    # Bucket number -> [records, records outside the range].
    buckets: dict[int, list[int]] = field(default_factory=dict)
    first: int = 0
    latest: int = 0
    reported: bool = False
    # Fields outside the range, over the source's records since last cleared.
    fields: Counter = field(default_factory=Counter)


@dataclass(frozen=True)
class Change:
    """
    A source starting or ceasing to run outside the training range.
    :ivar reported: True when the source is now reported, False when cleared.
    :ivar share: Its share of records outside the range over the period.
    :ivar records: Its records over the period.
    :ivar fields: The fields most often outside the range, most frequent first.
    """

    source: str
    reported: bool
    share: float
    records: int
    fields: tuple[str, ...]


class OutsideShare:
    def __init__(
        self,
        period_seconds: float = 3600.0,
        share: float = 0.5,
        min_records: int = MIN_RECORDS,
        max_sources: int = MAX_SOURCES,
    ):
        if not period_seconds > 0 or not 0 < share <= 1:
            raise ValueError("period_seconds must be positive and share in (0, 1]")
        self.period_seconds = float(period_seconds)
        self.share = float(share)
        self.min_records = int(min_records)
        self.max_sources = int(max_sources)
        self._bucket_seconds = self.period_seconds / BUCKETS
        self._sources: OrderedDict[str, _Source] = OrderedDict()

    def reset(self) -> None:
        """Forget every source, for example when a new model is loaded."""
        self._sources.clear()

    @property
    def reported(self) -> int:
        """How many sources are reported now."""
        return sum(1 for state in self._sources.values() if state.reported)

    def add(self, sources, timestamps, outside, fields=None) -> list[Change]:
        """
        Count scored records and report the sources whose state changed.
        :param sources: Each record's source_id.
        :param timestamps: Each record's event time.
        :param outside: Whether each record had a reading outside the range.
        :param fields: For each record, the fields outside the range (optional).
        :return: The sources newly reported or cleared by these records.
        """
        frame = pd.DataFrame(
            {
                "source": pd.Series(list(sources), dtype=object).astype(str).to_numpy(),
                # Seconds since the epoch, whatever unit pandas stores times in.
                "bucket": np.floor(
                    (pd.to_datetime(pd.Series(list(timestamps))) - pd.Timestamp(0))
                    .dt.total_seconds()
                    .to_numpy()
                    / self._bucket_seconds
                ).astype(np.int64),
                "outside": np.asarray(list(outside), dtype=bool),
            }
        )
        if frame.empty:
            return []
        names = list(fields) if fields is not None else None
        changes = []
        for key, rows in frame.groupby("source", sort=False):
            source = str(key)
            state = self._sources.get(source)
            buckets = rows["bucket"].to_numpy()
            if state is None:
                state = _Source(first=int(buckets.min()), latest=int(buckets.max()))
                self._sources[source] = state
            self._sources.move_to_end(source)
            totals = rows.groupby("bucket")["outside"].agg(["size", "sum"])
            for bucket, size, out in zip(
                totals.index.to_numpy(),
                totals["size"].to_numpy(),
                totals["sum"].to_numpy(),
                strict=True,
            ):
                counts = state.buckets.setdefault(int(bucket), [0, 0])
                counts[0] += int(size)
                counts[1] += int(out)
            state.first = min(state.first, int(buckets.min()))
            state.latest = max(state.latest, int(buckets.max()))
            if names is not None:
                for i in rows.index[rows["outside"].to_numpy()]:
                    state.fields.update(names[i])
            change = self._check(source, state)
            if change is not None:
                changes.append(change)
        while len(self._sources) > self.max_sources:
            self._sources.popitem(last=False)
        return changes

    def _check(self, source: str, state: _Source) -> Change | None:
        oldest = state.latest - BUCKETS + 1
        for bucket in [b for b in state.buckets if b < oldest]:
            del state.buckets[bucket]
        records = sum(counts[0] for counts in state.buckets.values())
        outside = sum(counts[1] for counts in state.buckets.values())
        share = outside / records if records else 0.0
        covered = state.first <= oldest
        if not state.reported and covered and records >= self.min_records:
            # Compare in integers: share * records can carry rounding error.
            if outside >= math.ceil(self.share * records - 1e-9):
                state.reported = True
                fields = tuple(name for name, _ in state.fields.most_common(5))
                return Change(source, True, share, records, fields)
        elif state.reported and share < self.share / 2:
            state.reported = False
            state.fields.clear()
            return Change(source, False, share, records, ())
        return None
