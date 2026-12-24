"""
A limit on source ids never seen before (issue #127).

Every source the detection service judges costs it state and, when its
readings are anomalous, a finding. Whoever can write records can invent
source ids, and a flood of them would fill the windows with sources and the
findings table with findings, delaying everything else. SOURCE_TOPICS_FILE
stops ids nobody declared at ingestion; this is the bound when it is not
set, or when the declared patterns are wide.

The service asks this gate about each batch. A source it has judged before
is known and always passes, in every layer. Per window of the service's own
clock (not event time, which the sender chooses), at most `limit`
(DETECT_MAX_NEW_SOURCES) new sources are admitted, over all layers
together, and become known: a source is judged in every layer or in none.
Records of further new sources are not judged: they are counted, and keep
no state. A real fleet growing faster than the limit is admitted over the
following windows, `limit` sources per window.

While records are refused there is a flood: one finding of kind
"source_flood", high severity, source_id null, the layers with refused
records in "layers", from the first refusal to the latest, with the counts
under "flood". It is stored when the flood is noticed and alerted on once;
later cycles revise the stored finding's layers and counts in place. The
flood ends when a whole window passes without a refusal; a later one is a
new finding.

Known sources are kept for at most MAX_KNOWN_SOURCES ids, the least recently
seen dropped first: a source dropped that way counts as new when it sends
again. The state is saved in the detection checkpoint, so a restart neither
forgets the sources nor reports a flood again. Ids are remembered as short
digests, so what is kept and saved does not grow with the length of the ids
a sender chooses.
"""

import hashlib
import logging
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.findings import SOURCE_FLOOD
from protego_cps.layers import LAYERS

FLOOD_ID_DOMAIN = "protego-cps.source-flood.v1"
# Version of the saved state (see NewSourceGate.state).
STATE_VERSION = 1
# Known source ids kept per detection service (per shard, when sharded): twice
# the sources the service keeps other state for per layer.
MAX_KNOWN_SOURCES = 20_000
# Refused source ids remembered to count a flood's distinct sources; beyond
# this the count is a lower bound.
MAX_COUNTED_SOURCES = 100_000
# Refused source ids listed in a flood finding.
SAMPLE_SOURCES = 10

logger = logging.getLogger(__name__)


def _digest(source: str) -> str:
    """
    What a source id is remembered by: 64 bits of BLAKE2b. Two ids sharing one
    would only let the second pass as known.
    """
    return hashlib.blake2b(source.encode("utf-8", "backslashreplace"), digest_size=8).hexdigest()


def _saved_time(value: Any) -> pd.Timestamp:
    """
    A time from a saved state. pandas reads "NaT" and None as a time that is
    missing, which compares false with every other, instead of refusing them.
    :raises ValueError: If the value is not a time.
    """
    stamp = pd.Timestamp(value)
    if not isinstance(stamp, pd.Timestamp):
        raise ValueError("not a time")
    return stamp


def flood_id(scope: str, since: str) -> str:
    """The finding_id of a flood: per detection scope and first refusal."""
    return hashlib.sha256(f"{FLOOD_ID_DOMAIN}|{scope}|{since}".encode()).hexdigest()


@dataclass
class Flood:
    """Records refused, from the first refusal to the latest."""

    since: pd.Timestamp
    last: pd.Timestamp
    # Refused records per layer.
    records: dict[str, int] = field(default_factory=dict)
    sources: int = 0
    # False once the distinct sources can only be counted from below.
    exact: bool = True
    sample: list[str] = field(default_factory=list)
    # Whether records were refused in the current window.
    current: bool = True
    # Whether the stored finding is behind these counts.
    changed: bool = True
    counted: set[str] = field(default_factory=set)


def merge_flood(stored: dict[str, Any], new: dict[str, Any], now: str) -> dict[str, Any] | None:
    """
    The stored flood finding with the latest counts, or None when it has them.
    The revision is not alerted on: a flood is announced once.
    """
    keys = ("flood", "layers", "window_end")
    if all(stored.get(key) == new.get(key) for key in keys):
        return None
    merged = dict(stored)
    for key in keys:
        merged[key] = new.get(key)
    merged["revision"] = int(stored.get("revision", 1)) + 1
    merged["revised_at"] = now
    return merged


class NewSourceGate:
    """
    Admit at most `limit` new sources per window (see the module docstring).
    :param limit: New sources admitted per window, over all layers.
    :param window_seconds: Length of a window, on the service's clock.
    :param scope: The detection checkpoint scope, which tells the floods of
        shards apart.
    """

    def __init__(
        self,
        limit: int,
        window_seconds: float,
        scope: str = "default",
        max_known: int = MAX_KNOWN_SOURCES,
    ):
        if limit < 1:
            raise ValueError("limit must be at least 1")
        self.limit = int(limit)
        self.window = pd.Timedelta(seconds=window_seconds)
        self.scope = scope
        self.max_known = max(int(max_known), 1)
        self._known: OrderedDict[str, None] = OrderedDict()
        self._window_start: pd.Timestamp | None = None
        self._admitted = 0
        self._flood: Flood | None = None
        # Floods begun since the service last looked, for its counter.
        self.started = 0

    def __len__(self) -> int:
        return len(self._known)

    def knows(self, sources: Iterable[str]) -> np.ndarray:
        """Per source, whether it is known; nothing is admitted or counted."""
        return np.fromiter((_digest(str(s)) in self._known for s in sources), dtype=bool)

    def seed(self, sources: Iterable[str]) -> None:
        """Take sources as known without counting them as new: those judged before."""
        for source in sources:
            key = _digest(str(source))
            self._known[key] = None
            self._known.move_to_end(key)
        self._trim()

    @property
    def flooded(self) -> bool:
        """Whether a flood is going on."""
        return self._flood is not None

    def _trim(self) -> None:
        while len(self._known) > self.max_known:
            self._known.popitem(last=False)

    def _roll(self, now: pd.Timestamp) -> None:
        start = now.floor(self.window)
        previous = self._window_start
        if previous is not None and start <= previous:
            return
        self._window_start = start
        self._admitted = 0
        flood = self._flood
        if flood is None:
            return
        # Over when the window that just ended, or a whole one since, had no refusal.
        if previous is not None and flood.current and start - previous <= self.window:
            flood.current = False
            return
        self._flood = None
        logger.info(
            "The flood of new source ids is over: %d records of %s%d sources were not "
            "judged, from %s to %s",
            sum(flood.records.values()),
            "" if flood.exact else "at least ",
            flood.sources,
            flood.since.isoformat(),
            flood.last.isoformat(),
        )

    def tick(self, now: Any) -> None:
        """
        A detection cycle, with or without records: a flood ends by the clock
        when nothing arrives any more. An idle gate keeps its state as it is,
        so the checkpoint does not change with every window.
        """
        if self._flood is not None or self._admitted:
            self._roll(pd.Timestamp(now))

    def admit(self, layer: str, sources: pd.Series, now: Any) -> np.ndarray:
        """
        One batch of a layer's records, in the order they were stored.
        :param sources: The source id of each record, as strings.
        :return: Per record, whether its source is judged.
        """
        now = pd.Timestamp(now)
        self._roll(now)
        codes, names = pd.factorize(sources, sort=False)
        judged = np.ones(len(names), dtype=bool)
        for i, name in enumerate(names):
            key = _digest(str(name))
            if key in self._known:
                self._known.move_to_end(key)
            elif self._admitted < self.limit:
                self._known[key] = None
                self._admitted += 1
            else:
                judged[i] = False
        self._trim()
        keep = judged[codes]
        if not judged.all():
            self._refuse(layer, [str(n) for n in names[~judged]], int((~keep).sum()), now)
        return keep

    def _refuse(self, layer: str, sources: list[str], records: int, now: pd.Timestamp) -> None:
        flood = self._flood
        if flood is None:
            flood = self._flood = Flood(since=now, last=now)
            self.started += 1
            logger.warning(
                "More than %d new source ids appeared within %ss (DETECT_MAX_NEW_SOURCES): "
                "records of further new sources are counted, not judged, until fewer "
                "appear. First refused, in the %s layer: %s",
                self.limit,
                self.window.total_seconds(),
                layer,
                ", ".join(repr(s) for s in sources[:SAMPLE_SOURCES]),
            )
        flood.last = max(flood.last, now)
        flood.records[layer] = flood.records.get(layer, 0) + records
        flood.current = True
        flood.changed = True
        for source in sources:
            if len(flood.sample) < SAMPLE_SOURCES and source not in flood.sample:
                flood.sample.append(source)
            key = _digest(source)
            if key in flood.counted:
                continue
            if len(flood.counted) >= MAX_COUNTED_SOURCES:
                # Cannot tell a source refused before from a new one any more.
                flood.exact = False
            else:
                flood.counted.add(key)
            flood.sources += 1

    def events(self) -> list[dict[str, Any]]:
        """The flood finding to store this cycle, if its counts changed."""
        flood = self._flood
        if flood is None or not flood.changed:
            return []
        flood.changed = False
        since = flood.since.isoformat()
        layers = [layer for layer in LAYERS if flood.records.get(layer)]
        return [
            {
                "kind": SOURCE_FLOOD,
                "source_id": None,
                "window_start": since,
                "window_end": flood.last.isoformat(),
                "layers": layers,
                "layer_count": 0,
                "correlated": False,
                "severity": "high",
                "per_layer": {},
                "finding_id": flood_id(self.scope, since),
                "alert_reason": SOURCE_FLOOD,
                "flood": {
                    "records": sum(flood.records.values()),
                    "records_by_layer": {layer: flood.records[layer] for layer in layers},
                    "sources": flood.sources,
                    "sources_exact": flood.exact,
                    "sample_sources": list(flood.sample),
                    "max_new_sources": self.limit,
                },
            }
        ]

    def state(self) -> dict[str, Any]:
        """JSON-serializable state for the detection checkpoint."""
        return {
            "version": STATE_VERSION,
            "known": list(self._known),
            "window": self._window_start.isoformat() if self._window_start is not None else None,
            "admitted": self._admitted,
            "flood": None
            if self._flood is None
            else {
                "since": self._flood.since.isoformat(),
                "last": self._flood.last.isoformat(),
                "records": dict(self._flood.records),
                "sources": self._flood.sources,
                "exact": self._flood.exact,
                "sample": list(self._flood.sample),
                "current": self._flood.current,
            },
        }

    def restore(self, state: Any) -> bool:
        """
        Continue from a saved state; a malformed one is ignored, as if new.
        :return: Whether the state was restored.
        """
        try:
            if not isinstance(state, Mapping) or state.get("version") != STATE_VERSION:
                raise ValueError("unknown version")
            known = [str(source) for source in list(state["known"])]
            window = _saved_time(state["window"]) if state.get("window") else None
            admitted = int(state["admitted"])
            flood = None
            saved = state["flood"]
            if saved is not None:
                flood = Flood(
                    since=_saved_time(saved["since"]),
                    last=_saved_time(saved["last"]),
                    records={
                        str(layer): int(n)
                        for layer, n in dict(saved["records"]).items()
                        if layer in LAYERS
                    },
                    sources=int(saved["sources"]),
                    # The refused ids themselves are not saved: a source refused
                    # before the restart is counted again when it returns.
                    exact=False,
                    sample=[str(s) for s in list(saved["sample"])][:SAMPLE_SOURCES],
                    current=bool(saved["current"]),
                    changed=False,
                )
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            logger.warning("Ignoring the saved new-source state (%s)", e)
            return False
        self._known = OrderedDict((source, None) for source in known)
        self._trim()
        self._window_start, self._admitted, self._flood = window, admitted, flood
        return True
