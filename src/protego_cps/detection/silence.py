"""
Sources that stop sending records in a layer (issue #84).

An attacker who suppresses a layer of a source while acting leaves detection
fewer layers to correlate, and one who suppresses every layer leaves nothing.
The tracker notices the absence itself.

It follows each (layer, source) pair over the correlation buckets that have
closed, in event time. A bucket counts against a source when it holds no
record of the source in the layer although the pipeline evidently delivered
records then: from other sources in the layer, or from the same source in
another layer. A bucket with no record anywhere says nothing (an ingestion
outage is reported by the ingestion metrics, not as a silence of every
source). A source is silent once that has lasted for its threshold: at least
min_buckets, and twice the longest such run seen while it was being learned,
so a source that normally skips buckets is not reported for doing so.

A source is learned before it is judged: until it has records in at least
LEARN_RECORDS_BUCKETS buckets spanning at least learn_buckets. After that
its threshold is fixed, so an attacker cannot raise it by stretching
silences one at a time. State is kept for at most max_sources sources per
layer, dropping the longest unseen first. The detection service saves it in
its checkpoint (see state and restore), so a restart neither forgets an
ongoing silence nor learns every source again.
"""

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

# A source is judged once it has records in this many buckets.
LEARN_RECORDS_BUCKETS = 10
# As history features keep (see protego_cps.processing.features).
MAX_SOURCES = 10_000
# Ended silences kept per source, so late findings in them are still marked.
HISTORY = 4
# Version of the saved state (see SilenceTracker.state).
STATE_VERSION = 1

logger = logging.getLogger(__name__)


@dataclass
class Silence:
    """
    A source sending nothing in a layer.
    :ivar start: The first bucket without its records.
    :ivar detected: The bucket at which it reached the threshold.
    :ivar end: The first bucket with its records again; None while it lasts.
    """

    layer: str
    source: str
    start: pd.Timestamp
    detected: pd.Timestamp
    end: pd.Timestamp | None = None

    def overlaps(self, start: pd.Timestamp, end: pd.Timestamp) -> bool:
        """Whether the silence covers part of [start, end)."""
        return self.start < end and (self.end is None or self.end > start)


@dataclass
class _Source:
    first: pd.Timestamp
    last: pd.Timestamp
    buckets: int = 1
    run: int = 0
    run_start: pd.Timestamp | None = None
    longest: int = 0
    learned: bool = False
    silence: Silence | None = None
    history: list[Silence] = field(default_factory=list)


class SilenceTracker:
    """
    :param hop_seconds: Bucket length (the correlation hop).
    :param min_buckets: Shortest silence reported, in buckets.
    :param learn_buckets: Span of buckets a source is learned over before it is judged.
    :param max_sources: Sources followed per layer.
    """

    def __init__(
        self,
        hop_seconds: float,
        min_buckets: int,
        learn_buckets: int,
        max_sources: int = MAX_SOURCES,
    ):
        if min_buckets < 1:
            raise ValueError("min_buckets must be at least 1")
        self.hop = pd.Timedelta(seconds=hop_seconds)
        self.min_buckets = min_buckets
        self.learn_buckets = learn_buckets
        self.max_sources = max_sources
        self._sources: dict[str, dict[str, _Source]] = {}
        self._done: pd.Timestamp | None = None

    def threshold(self, state: _Source) -> int:
        return max(self.min_buckets, 2 * state.longest)

    @property
    def done(self) -> pd.Timestamp | None:
        """The last bucket followed."""
        return self._done

    def update(
        self,
        present: Mapping[str, Mapping[pd.Timestamp, Iterable[str]]],
        until: pd.Timestamp | None = None,
        delivered: Mapping[str, Iterable[pd.Timestamp]] | None = None,
    ) -> tuple[list[Silence], list[Silence]]:
        """
        Follow the buckets that closed: those after the last one followed, up to until.
        :param present: Per layer, per bucket start, the sources with records in it.
        :param until: The last closed bucket; None follows every bucket given.
        :param delivered: Per layer, buckets known to hold records of sources
            not in `present`: with detection divided into shards, those of
            other shards. They are evidence that the pipeline delivered.
        :return: (silences that started, silences that ended).
        """
        delivered_sets = {
            layer: {pd.Timestamp(b) for b in buckets}
            for layer, buckets in (delivered or {}).items()
        }
        candidates = [pd.Timestamp(b) for by_bucket in present.values() for b in by_bucket]
        candidates += [b for buckets in delivered_sets.values() for b in buckets]
        buckets = sorted(
            {
                b
                for b in candidates
                if (self._done is None or b > self._done) and (until is None or b <= until)
            }
        )
        started: list[Silence] = []
        ended: list[Silence] = []
        for bucket in buckets:
            seen = {
                layer: {str(s) for s in by_bucket.get(bucket, ())}
                for layer, by_bucket in present.items()
            }
            anywhere = set().union(*seen.values()) if seen else set()
            for layer, sources in seen.items():
                elsewhere = bucket in delivered_sets.get(layer, ())
                self._follow(layer, bucket, sources, anywhere, elsewhere, started, ended)
            self._done = bucket
        return started, ended

    def _follow(self, layer, bucket, sources, anywhere, elsewhere, started, ended):
        known = self._sources.setdefault(layer, {})
        for source in sources:
            state = known.get(source)
            if state is None:
                known[source] = _Source(first=bucket, last=bucket)
                continue
            if state.silence is not None:
                state.silence.end = bucket
                ended.append(state.silence)
                state.history.append(state.silence)
                del state.history[:-HISTORY]
                state.silence = None
            elif not state.learned:
                state.longest = max(state.longest, state.run)
            state.run, state.run_start = 0, None
            state.last = bucket
            state.buckets += 1
            if (
                not state.learned
                and state.buckets >= LEARN_RECORDS_BUCKETS
                and (bucket - state.first) / self.hop >= self.learn_buckets
            ):
                state.learned = True
        for source, state in known.items():
            if source in sources or state.last >= bucket:
                continue
            # Evidence that records were delivered for this bucket.
            if not (sources or elsewhere or source in anywhere):
                continue
            if state.run == 0:
                state.run_start = bucket
            state.run += 1
            if (
                state.learned
                and state.silence is None
                and state.run >= self.threshold(state)
                and state.run_start is not None
            ):
                state.silence = Silence(layer, source, state.run_start, bucket)
                started.append(state.silence)
        if len(known) > self.max_sources:
            for source in sorted(known, key=lambda s: known[s].last)[
                : len(known) - self.max_sources
            ]:
                del known[source]

    def silent_layers(self, source: str, start: pd.Timestamp, end: pd.Timestamp) -> list[str]:
        """The layers in which the source was silent during part of [start, end)."""
        layers = []
        for layer, known in self._sources.items():
            state = known.get(source)
            if state is None:
                continue
            silences = [*state.history, *([state.silence] if state.silence else [])]
            if any(s.overlaps(start, end) for s in silences):
                layers.append(layer)
        return layers

    def silent(self, layer: str) -> int:
        """Sources silent in the layer now."""
        return sum(s.silence is not None for s in self._sources.get(layer, {}).values())

    # Saving and restoring. Times are saved as integer nanoseconds since the
    # epoch (bucket starts, naive UTC), so a restored bucket compares equal.

    def state(self) -> dict[str, Any]:
        """The tracker's state, JSON-serializable, for the detection checkpoint."""
        return {
            "version": STATE_VERSION,
            "hop_ns": self.hop.value,
            "done": None if self._done is None else self._done.value,
            "layers": {
                layer: {source: _save(state) for source, state in known.items()}
                for layer, known in self._sources.items()
            },
        }

    def restore(self, saved: Any) -> bool:
        """
        Replace the state with one saved by state(). A state saved with another
        bucket length, of another version or malformed is not used: the
        tracker starts afresh, and the reason is logged.
        :return: Whether the saved state was used.
        """
        if not isinstance(saved, Mapping) or saved.get("version") != STATE_VERSION:
            logger.warning("Saved silence tracking is of an unknown version; starting afresh")
            return False
        if saved.get("hop_ns") != self.hop.value:
            logger.warning(
                "Correlation window settings changed since silence tracking was saved; "
                "every source is learned again"
            )
            return False
        try:
            done = saved.get("done")
            sources = {
                str(layer): {
                    str(source): _load(str(layer), str(source), entry)
                    for source, entry in known.items()
                }
                for layer, known in saved["layers"].items()
            }
            restored_done = None if done is None else _time(done)
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            logger.warning("Saved silence tracking is malformed; starting afresh")
            return False
        for layer, known in sources.items():
            if len(known) > self.max_sources:
                keep = sorted(known, key=lambda s: known[s].last)[-self.max_sources :]
                sources[layer] = {s: known[s] for s in keep}
        self._sources = sources
        self._done = restored_done
        return True


def _time(value: Any) -> pd.Timestamp:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("time must be an integer")
    return pd.Timestamp(value)


def _optional(value: Any) -> pd.Timestamp | None:
    return None if value is None else _time(value)


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("count must be a non-negative integer")
    return value


def _save_silence(s: Silence) -> list[Any]:
    return [s.start.value, s.detected.value, None if s.end is None else s.end.value]


def _load_silence(layer: str, source: str, entry: Any) -> Silence:
    start, detected, end = entry
    return Silence(layer, source, _time(start), _time(detected), _optional(end))


def _save(state: _Source) -> dict[str, Any]:
    return {
        "first": state.first.value,
        "last": state.last.value,
        "buckets": state.buckets,
        "run": state.run,
        "run_start": None if state.run_start is None else state.run_start.value,
        "longest": state.longest,
        "learned": state.learned,
        "silence": None if state.silence is None else _save_silence(state.silence),
        "history": [_save_silence(s) for s in state.history],
    }


def _load(layer: str, source: str, entry: Mapping[str, Any]) -> _Source:
    if not isinstance(entry["learned"], bool):
        raise TypeError("learned must be a boolean")
    silence = entry["silence"]
    history = entry["history"]
    if not isinstance(history, list):
        raise TypeError("history must be a list")
    return _Source(
        first=_time(entry["first"]),
        last=_time(entry["last"]),
        buckets=_count(entry["buckets"]),
        run=_count(entry["run"]),
        run_start=_optional(entry["run_start"]),
        longest=_count(entry["longest"]),
        learned=entry["learned"],
        silence=None if silence is None else _load_silence(layer, source, silence),
        history=[_load_silence(layer, source, s) for s in history[-HISTORY:]],
    )
