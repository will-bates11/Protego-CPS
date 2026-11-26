"""
Combining single readings into records (issue #117).

Some plants publish one reading per MQTT message, a topic per tag. Ingestion
needs every field of a layer in one record, so the bridge holds a source's
readings until it has one of each mapped field, and sends them as one record.

Only complete sets become records. A set is complete when every field has a
reading and their event times lie within the subscription's window; the
record's event time is the latest of them. A reading is never used twice and
a value is never repeated: a tag that stops publishing leaves its source
without records, which the silence check then reports, and a tag frozen at
one value still arrives as its own readings for the stuck-value check.
Carrying the last value forward instead would hide both.

A reading is dropped, and counted, when a newer reading of the same field
arrives before the set is complete, when it is older than the newest reading
of its set by more than the window, or when it has waited longer than the
window (see sweep).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from protego_cps.bridge.mqtt_mapping import Readings, Rejected

# Sources with an incomplete set held at once. Source ids can come from the
# topic, which whoever may publish to the broker chooses.
MAX_PENDING_SOURCES = 10_000


@dataclass
class _Held:
    value: float
    event_time: datetime
    received: datetime


class Combiner:
    def __init__(self, max_sources: int = MAX_PENDING_SOURCES):
        self.max_sources = max_sources
        # (subscription's topic filter, source_id) -> (window, field -> reading)
        self._pending: dict[tuple[str, str], tuple[timedelta, dict[str, _Held]]] = {}

    def __len__(self) -> int:
        return len(self._pending)

    def add(
        self,
        topic_filter: str,
        readings: Readings,
        source_id: str,
        field: str,
        value: float,
        event_time: datetime,
        received: datetime,
    ) -> tuple[dict[str, float] | None, datetime | None, int]:
        """
        Take one reading.
        :return: (the completed record's fields or None, its event time, how
            many held readings this one caused to be dropped).
        :raises Rejected: "too_many_sources" when the reading would start a set
            for one source more than max_sources.
        """
        key = (topic_filter, source_id)
        entry = self._pending.get(key)
        if entry is None:
            if len(self._pending) >= self.max_sources:
                raise Rejected("too_many_sources")
            entry = self._pending[key] = (timedelta(seconds=readings.window_seconds), {})
        window, held = entry
        dropped = 1 if field in held else 0
        held[field] = _Held(value, event_time, received)
        newest = max(h.event_time for h in held.values())
        for name in [n for n, h in held.items() if newest - h.event_time > window]:
            del held[name]
            dropped += 1
        if len(held) < len(readings.fields):
            return None, None, dropped
        del self._pending[key]
        return {name: held[name].value for name, _ in readings.fields}, newest, dropped

    def sweep(self, now: datetime) -> tuple[int, str | None]:
        """
        Drop readings received more than their window before `now`.
        :return: (how many were dropped, one source they belonged to).
        """
        dropped = 0
        first = None
        for key in list(self._pending):
            window, held = self._pending[key]
            for name in [n for n, h in held.items() if now - h.received > window]:
                del held[name]
                dropped += 1
                first = first or key[1]
            if not held:
                del self._pending[key]
        return dropped, first
