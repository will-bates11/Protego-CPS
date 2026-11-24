"""
Injected manipulations for evaluating a configuration on a site's own
attack-free records (issue #120).

Which feature definition detects best depends on the plant, and a site has
no labelled attacks to tell by. This module changes single fields of
attack-free records in simple, labelled ways, so that the models a site
would run can be compared on the same events (see
protego_cps.cli.main.run_injected, which trains them on the earlier part of
the records and runs the detection service over the later, manipulated part).

Each event changes one field of one source for EVENT_WINDOWS correlation
windows, in one of four ways:

- freeze: the field stays at its value when the event starts;
- bias: the field is shifted by BIAS_SD standard deviations of its training
  readings, up or down;
- ramp: the field drifts away, reaching RAMP_SD standard deviations at the
  end of the event;
- replay: the field repeats the source's own readings from three event
  lengths earlier.

Only fields with more than MIN_DISTINCT distinct training readings are
manipulated: a standard deviation means little for a field that switches
between a few states. Events are placed on one timeline: no two overlap,
whatever their sources and layers, and at least one event length of
untouched records separates them, so a finding can be attributed to one
event and cross-layer correlation is not helped by two events at once.
Everything is drawn from one seed.

These are single-field changes of simple shapes. Real attacks usually move
several fields through the process, so the shares detected here rank
configurations on comparable events; they do not predict how many real
attacks would be detected.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
import pandas as pd

CAVEAT = (
    "Injected events change one field in a simple shape. Real attacks usually move several "
    "fields through the process, so these shares rank configurations on comparable events; "
    "they do not predict how many real attacks would be detected."
)
TYPES = ("freeze", "bias", "ramp", "replay")
# Correlation windows an event lasts.
EVENT_WINDOWS = 5
MAX_EVENTS = 80
# A field is manipulated only with more distinct training readings than this.
MIN_DISTINCT = 10
BIAS_SD = 2.0
RAMP_SD = 3.0
# An event needs at least this many records of its source.
MIN_EVENT_RECORDS = 3


@dataclass(frozen=True)
class Event:
    """One injected manipulation."""

    type: str
    layer: str
    source_id: str
    field: str
    start: pd.Timestamp
    end: pd.Timestamp
    records: int
    # Mean absolute change, in standard deviations of the field's training readings.
    effect_sd: float
    # Whether a manipulated reading left the field's training minimum and maximum.
    outside_training: bool

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["start"], data["end"] = self.start.isoformat(), self.end.isoformat()
        return data


def split_time(frames: Mapping[str, pd.DataFrame], train_share: float) -> pd.Timestamp:
    """The time before which records train: `train_share` of the way through the records' span."""
    stamps = [pd.to_datetime(f["timestamp"]) for f in frames.values() if len(f)]
    if not stamps:
        raise ValueError("no records")
    first = min(s.min() for s in stamps)
    last = max(s.max() for s in stamps)
    return pd.Timestamp(first + (last - first) * train_share)


def _sources(frame: pd.DataFrame) -> np.ndarray:
    return frame["source_id"].fillna("unknown").astype(str).to_numpy(dtype=object)


def field_statistics(
    train: pd.DataFrame, fields: Sequence[str]
) -> dict[str, tuple[float, float, float]]:
    """
    Per field that can be manipulated (more than MIN_DISTINCT distinct
    training readings and a positive spread): its training standard
    deviation, minimum and maximum.
    """
    found = {}
    for field in fields:
        if field not in train:
            continue
        values = pd.to_numeric(train[field], errors="coerce").to_numpy(dtype=float)
        values = values[np.isfinite(values)]
        if len(np.unique(values)) <= MIN_DISTINCT:
            continue
        spread = float(values.std())
        if spread > 0:
            found[field] = (spread, float(values.min()), float(values.max()))
    return found


def _candidates(frames, window_seconds, rng):
    """Stretches of one source's records an event could take: (start, end, layer, source, rows)."""
    length = pd.Timedelta(seconds=EVENT_WINDOWS * window_seconds)
    found = []
    for layer in sorted(frames):
        frame = frames[layer]
        if frame.empty:
            continue
        stamps = pd.to_datetime(frame["timestamp"]).to_numpy(dtype="datetime64[ns]")
        sources = _sources(frame)
        for source in sorted(set(sources)):
            rows = np.flatnonzero(sources == source)
            rows = rows[np.argsort(stamps[rows], kind="stable")]
            times = stamps[rows]
            # Room before the first event for a replay's earlier readings.
            start = pd.Timestamp(times[0]) + 3 * length
            last = pd.Timestamp(times[-1]) - length
            while start <= last:
                end = start + length
                low = int(np.searchsorted(times, start.to_datetime64(), side="left"))
                high = int(np.searchsorted(times, end.to_datetime64(), side="left"))
                if high - low >= MIN_EVENT_RECORDS:
                    found.append((start, end, layer, source, rows[low:high], rows[:low]))
                start = end + length * (1 + float(rng.random()))
    return found


def plan(
    test: Mapping[str, pd.DataFrame],
    window_seconds: float,
    rng: np.random.Generator,
    max_events: int = MAX_EVENTS,
) -> list[tuple[Any, ...]]:
    """
    Choose the stretches of records to manipulate: at most `max_events`, spread
    evenly over the test period, none overlapping another in time and each at
    least one event length after the one before.
    """
    length = pd.Timedelta(seconds=EVENT_WINDOWS * window_seconds)
    candidates = _candidates(test, window_seconds, rng)
    # Shuffled first, so that sources and layers sharing a start time take turns.
    order = rng.permutation(len(candidates))
    candidates = sorted((candidates[i] for i in order), key=lambda c: c[0])
    kept: list[tuple[Any, ...]] = []
    free_from = None
    for candidate in candidates:
        if free_from is None or candidate[0] >= free_from:
            kept.append(candidate)
            free_from = candidate[1] + length
    if len(kept) > max_events:
        chosen = np.linspace(0, len(kept) - 1, max_events).round().astype(int)
        kept = [kept[i] for i in chosen]
    return kept


def _changed(kind, values, earlier, spread, sign):
    if kind == "freeze":
        return np.full_like(values, values[0])
    if kind == "bias":
        return values + sign * BIAS_SD * spread
    if kind == "ramp":
        return values + sign * RAMP_SD * spread * np.linspace(0, 1, len(values))
    # Replay: the readings three event lengths earlier, or the latest before the event.
    count = len(values)
    if len(earlier) >= 3 * count:
        return earlier[len(earlier) - 3 * count : len(earlier) - 2 * count].copy()
    if len(earlier) >= count:
        return earlier[-count:].copy()
    return np.resize(earlier, count) if len(earlier) else values.copy()


def inject(
    train: Mapping[str, pd.DataFrame],
    test: Mapping[str, pd.DataFrame],
    fields_of: Callable[[str, str], Sequence[str]],
    window_seconds: float,
    seed: int = 0,
    max_events: int = MAX_EVENTS,
) -> tuple[dict[str, pd.DataFrame], list[Event], dict[str, np.ndarray]]:
    """
    Manipulate single fields of the test records (see the module docstring).
    :param train: Layer -> the records the models train on, for the fields'
        spread and range; never changed.
    :param test: Layer -> the later records; copies are changed.
    :param fields_of: (layer, source id) -> the fields of the model scoring that source.
    :return: (layer -> the manipulated test records; the events, in time
        order; layer -> per test record, whether an event changed it).
    """
    rng = np.random.default_rng(seed)
    changed = {layer: frame.copy() for layer, frame in test.items()}
    attacked = {layer: np.zeros(len(frame), dtype=bool) for layer, frame in test.items()}
    statistics: dict[tuple[str, tuple[str, ...]], dict[str, tuple[float, float, float]]] = {}
    events: list[Event] = []
    number = 0
    for start, end, layer, source, rows, before in plan(test, window_seconds, rng, max_events):
        names = tuple(fields_of(layer, source))
        key = (layer, names)
        if key not in statistics:
            statistics[key] = field_statistics(train.get(layer, pd.DataFrame()), names)
        usable = sorted(statistics[key])
        frame = changed[layer]
        usable = [f for f in usable if f in frame]
        if not usable:
            continue
        field = usable[int(rng.integers(len(usable)))]
        spread, low, high = statistics[key][field]
        sign = 1.0 if rng.random() < 0.5 else -1.0
        column = pd.to_numeric(frame[field], errors="coerce").to_numpy(dtype=float).copy()
        values = column[rows]
        if not np.isfinite(values).all():
            continue
        # A replay repeats what the source reported, not an earlier event's values.
        original = pd.to_numeric(test[layer][field], errors="coerce").to_numpy(dtype=float)
        earlier = original[before]
        earlier = earlier[np.isfinite(earlier)]
        kind = TYPES[number % len(TYPES)]
        number += 1
        new = _changed(kind, values, earlier, spread, sign)
        column[rows] = new
        frame[field] = column
        attacked[layer][rows] = True
        events.append(
            Event(
                type=kind,
                layer=layer,
                source_id=source,
                field=field,
                start=pd.Timestamp(start),
                end=pd.Timestamp(end),
                records=len(rows),
                effect_sd=round(float(np.mean(np.abs(new - values)) / spread), 3),
                outside_training=bool(((new < low) | (new > high)).any()),
            )
        )
    return changed, events, attacked


def _overlaps(finding, start, end):
    return (
        pd.Timestamp(finding["window_start"]) <= end and pd.Timestamp(finding["window_end"]) > start
    )


def outcome(
    findings: Sequence[Mapping[str, Any]],
    events: Sequence[Event],
    window_seconds: float,
    alerted: Callable[[Mapping[str, Any]], bool],
    episodes: Callable[[list[Any]], int],
) -> dict[str, Any]:
    """
    Events detected, per type, and false alarms.

    An event is detected when its source has a finding in a window during the
    event or the one after it, and alerted when such a finding would be sent
    as an alert (see `alerted`). Findings of a source outside its events are
    false alarms, counted as findings and as episodes (see `episodes`).
    :param findings: Findings about sources (kind "anomaly").
    """
    grace = pd.Timedelta(seconds=window_seconds)
    by_type: dict[str, dict[str, Any]] = {
        kind: {"events": 0, "detected": 0, "alerted": 0} for kind in TYPES
    }
    by_source: dict[str, list[Mapping[str, Any]]] = {}
    for finding in findings:
        by_source.setdefault(str(finding["source_id"]), []).append(finding)
    spans: dict[str, list[tuple[pd.Timestamp, pd.Timestamp]]] = {}
    for event in events:
        hits = [
            f
            for f in by_source.get(event.source_id, [])
            if _overlaps(f, event.start, event.end + grace)
        ]
        counts = by_type[event.type]
        counts["events"] += 1
        counts["detected"] += bool(hits)
        counts["alerted"] += any(alerted(f) for f in hits)
        spans.setdefault(event.source_id, []).append((event.start, event.end + grace))
    for counts in by_type.values():
        counts["share_detected"] = (
            round(counts["detected"] / counts["events"], 4) if counts["events"] else None
        )
    false = [
        f
        for f in findings
        if not any(_overlaps(f, s, e) for s, e in spans.get(str(f["source_id"]), []))
    ]
    total = len(events)
    detected = sum(c["detected"] for c in by_type.values())
    return {
        "events": total,
        "detected": detected,
        "share_detected": round(detected / total, 4) if total else None,
        "alerted": sum(c["alerted"] for c in by_type.values()),
        "by_type": by_type,
        "events_outside_training": sum(e.outside_training for e in events),
        "detected_outside_training": _detected_where(events, by_source, grace, True),
        "detected_within_training": _detected_where(events, by_source, grace, False),
        "false_alarms": len(false),
        "false_alarm_episodes": episodes(list(false)),
        "false_alarms_alerted": sum(bool(alerted(f)) for f in false),
    }


def _detected_where(events, by_source, grace, outside):
    chosen = [e for e in events if e.outside_training == outside]
    hits = sum(
        any(_overlaps(f, e.start, e.end + grace) for f in by_source.get(e.source_id, []))
        for e in chosen
    )
    return {"events": len(chosen), "detected": hits}


def clean_outside_training(
    train: Mapping[str, pd.DataFrame],
    test: Mapping[str, pd.DataFrame],
    attacked: Mapping[str, np.ndarray],
    fields: Mapping[str, Sequence[str]],
) -> float | None:
    """
    The share of untouched test records with a reading outside its field's
    training minimum and maximum. Where it is high, the test period ran as
    training did not, and the results say little about the configuration.
    """
    outside, total = 0, 0
    for layer, frame in test.items():
        clean = frame[~attacked[layer]]
        flags = np.zeros(len(clean), dtype=bool)
        for field in fields.get(layer, ()):
            if field not in clean or field not in train.get(layer, pd.DataFrame()):
                continue
            known = pd.to_numeric(train[layer][field], errors="coerce").to_numpy(dtype=float)
            known = known[np.isfinite(known)]
            if not len(known):
                continue
            values = pd.to_numeric(clean[field], errors="coerce").to_numpy(dtype=float)
            with np.errstate(invalid="ignore"):
                flags |= (values < known.min()) | (values > known.max())
        outside += int(flags.sum())
        total += len(clean)
    return round(outside / total, 4) if total else None
