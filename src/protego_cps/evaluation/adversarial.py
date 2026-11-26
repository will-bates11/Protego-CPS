"""
Adversarial evaluation: what happens today when an attacker targets the
detector or the pipeline around it (issue #42).

Every scenario runs the detection service itself, on the in-memory store, over
a synthetic plant: SOURCES devices, each sending RECORDS_PER_WINDOW records per
window in every layer, with a coordinated attack (one anomalous record in every
layer of one source's window) in ATTACK_RATE of the windows. Records are stored
as they would arrive from Kafka: the clock advances one window at a time, each
step stores the records that arrived during it, and the service runs. A
record's event time (its Kafka timestamp, which producers set) and its arrival
can therefore differ, which the timestamp and reordering scenarios use. Event
times are bounded by arrival as ingestion bounds them (INGEST_MAX_PAST_SKEW_SECONDS).

Each scenario reports the result without manipulation (the first variant) and
under each strength of the attack, with the metric that changed. The point is
to measure, not to defend: a weakness found here gets its own issue.

An attack counts as detected when a correlated finding of its source covers the
event time of one of its records, whether when the finding is first stored or
in a later revision. A correlated finding that covers no attack record of its
source is a false alarm.
"""

import shutil
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protego_cps import synthetic
from protego_cps.detection import repeats, screening
from protego_cps.detection.anomaly_detection import (
    fit_bundle,
    manifest_path,
    model_path,
    save_bundle,
)
from protego_cps.detection.repeats import DEFAULT_LOOKBACK
from protego_cps.detection.service import DetectionService
from protego_cps.evaluation.adversarial_scenarios import SCENARIOS
from protego_cps.feature_config import DEFAULTS
from protego_cps.findings import is_source_flood
from protego_cps.ingestion.consumer import bound_event_time
from protego_cps.layers import FIELDS, LAYERS
from protego_cps.model_signing import Signer, TrustedKeys
from protego_cps.source_topics import SourceBinding
from protego_cps.storage.mock_database import MockStorage

SOURCES = tuple(f"plc-{i}" for i in range(1, 9))
RECORDS_PER_WINDOW = 5
ATTACK_RATE = 0.05
# Windows between two attacks on one source; more than any spread tested.
ATTACK_SPACING = 6
TRAIN_RECORDS = 2000
START = datetime(2026, 1, 1)


# The plant


def _plant(rng, windows, window_seconds, attack_rate=ATTACK_RATE):
    """
    Normal records of every source and layer, and coordinated attacks.
    :return: (records, attacks). records maps layer to dicts with the fields,
        "timestamp", "source_id", "_arrival" (when the record is stored) and
        "_attack" (the attack's number, or None); attacks lists {"source_id",
        "time"}, time being the start of the attacked window.
    """
    window = timedelta(seconds=window_seconds)
    step = window / (RECORDS_PER_WINDOW + 1)
    records: dict[str, list[dict[str, Any]]] = {layer: [] for layer in LAYERS}
    attacks: list[dict[str, Any]] = []
    for w in range(windows):
        start = START + w * window
        # A source is attacked at most once in ATTACK_SPACING windows, so that
        # spreading one attack's records never lands them on another's.
        recent = {a["source_id"] for a in attacks if start - a["time"] < ATTACK_SPACING * window}
        free = [s for s in SOURCES if s not in recent]
        attacked = free[rng.integers(len(free))] if free and rng.random() < attack_rate else None
        slot = int(rng.integers(RECORDS_PER_WINDOW))
        if attacked:
            attacks.append({"source_id": attacked, "time": start})
        for source in SOURCES:
            for layer in LAYERS:
                for s in range(RECORDS_PER_WINDOW):
                    hit = source == attacked and s == slot
                    record: dict[str, Any] = dict(
                        synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
                        if hit
                        else synthetic.normal_record(layer, rng)
                    )
                    when = start + step * (s + 1)
                    record.update(
                        timestamp=when,
                        source_id=source,
                        _arrival=when,
                        _attack=len(attacks) - 1 if hit else None,
                    )
                    records[layer].append(record)
    return records, attacks


def _copy(records):
    return {layer: [dict(r) for r in rows] for layer, rows in records.items()}


def _attack_records(records, number):
    """The (layer, record) pairs of one attack."""
    return [(layer, r) for layer, rows in records.items() for r in rows if r["_attack"] == number]


# Rounding steps of the repetitive plant in the replay scenario: sensor readings
# to whole units and traffic to tens, so single records repeat in normal operation.
QUANTA = {"sensor": 1.0, "network": 10.0}


def _quantised(layer, rows):
    """Round a layer's readings to QUANTA in place; :return: the rows."""
    quantum = QUANTA.get(layer)
    if quantum:
        for r in rows:
            for field in FIELDS[layer]:
                r[field] = round(r[field] / quantum) * quantum
    return rows


def _training_records(layer, rng, poison_share=0.0, quantise=False):
    """Normal training records for a layer, poison_share of them the coordinated attack's."""
    poisoned = round(TRAIN_RECORDS * poison_share)
    rows = synthetic.normal_records(layer, TRAIN_RECORDS - poisoned, rng) + [
        synthetic.anomalous_record(layer, synthetic.COORDINATED, rng) for _ in range(poisoned)
    ]
    if quantise:
        _quantised(layer, rows)
    frame = pd.DataFrame(rows).sample(frac=1.0, random_state=int(rng.integers(2**31)))
    frame = frame.reset_index(drop=True)
    # Ids for screening to report; negative, since the service skips stored records
    # up to a model's last training id, and the plant's records are stored from 1.
    frame.insert(0, "id", -np.arange(len(frame), 0, -1))
    frame["timestamp"] = [
        START - timedelta(hours=2) + timedelta(seconds=i) for i in range(len(frame))
    ]
    frame["source_id"] = [SOURCES[i % len(SOURCES)] for i in range(len(frame))]
    return frame


def _train(
    model_dir,
    signer,
    rng,
    detection,
    poison_share=0.0,
    in_service=None,
    max_rise=None,
    screen=True,
    replay_lookback=600,
    replay_long_hours=24,
    replay_tolerance=repeats.DEFAULT_TOLERANCE,
    quantise=False,
):
    """
    Train and sign every layer's model. With in_service (a directory holding
    the models in service), retrain as `protego-cps train` does: screen the
    records with the model in service, and keep that model when the new one's
    threshold rises more than max_rise times; screen=False is `--no-screen`.
    replay_tolerance None trains the repeat check without runs (as before #88);
    quantise trains on the repetitive plant (QUANTA).
    :return: {"excluded_records": n, "refused_layers": [...]}.
    """
    excluded, refused = 0, []
    for layer in LAYERS:
        frame = _training_records(layer, rng, poison_share, quantise)
        path = model_path(model_dir, layer)
        previous = None
        if in_service is not None:
            previous = screening.model_in_service(
                model_path(in_service, layer), TrustedKeys.of(signer.public_key())
            )
            if screen:
                result = screening.screen(frame, previous, layer, DEFAULTS[layer])
                frame = result.kept
                excluded += len(result.excluded_ids)
        bundle = fit_bundle(
            layer,
            frame,
            detection,
            repeat_lookback=replay_lookback,
            repeat_long_hours=replay_long_hours,
            repeat_tolerance=replay_tolerance,
        )
        rise = screening.threshold_rise(previous, bundle["pipeline"])
        if rise is not None and max_rise is not None and rise > max_rise:
            # Refused: the model in service stays.
            refused.append(layer)
            shutil.copyfile(model_path(in_service, layer), path)
            shutil.copyfile(manifest_path(model_path(in_service, layer)), manifest_path(path))
            continue
        save_bundle(bundle, path, signer)
    return {"excluded_records": excluded, "refused_layers": refused}


# Running the service


def _run(
    records,
    model_dir,
    trusted,
    correlation,
    max_past_skew=None,
    silence_windows=2,
    max_new_sources=0,
):
    """
    Store the records as they arrive, one window of time at a time, running the
    service after each step. :return: [(clock, finding)] for every finding stored
    or revised. Event times out of bounds are replaced in the records, as
    ingestion stores them, so that attacks are judged at the stored time.
    """
    window = timedelta(seconds=correlation["window_seconds"])
    clock = {"now": START}
    storage = MockStorage()
    service = DetectionService(
        storage,
        model_dir,
        trusted,
        correlation,
        clock=lambda: clock["now"],
        silence_windows=silence_windows,
        max_new_sources=max_new_sources,
    )
    arriving = {layer: sorted(rows, key=lambda r: r["_arrival"]) for layer, rows in records.items()}
    last = max(r["_arrival"] for rows in records.values() for r in rows)
    position = {layer: 0 for layer in LAYERS}
    emitted: list[tuple[datetime, dict[str, Any]]] = []
    now = START
    while now <= last + window:
        now += window
        for layer, rows in arriving.items():
            batch = []
            while position[layer] < len(rows) and rows[position[layer]]["_arrival"] < now:
                record = rows[position[layer]]
                record["timestamp"] = bound_event_time(
                    record["timestamp"], record["_arrival"], max_past_skew
                )[0]
                batch.append({k: v for k, v in record.items() if not k.startswith("_")})
                position[layer] += 1
            if batch:
                storage.insert_records(layer, batch)
        clock["now"] = now
        emitted.extend((now, f) for f in service.run_until_caught_up())
    clock["now"] = now + 10 * window
    emitted.extend((clock["now"], f) for f in service.run_until_caught_up(flush=True))
    return emitted


def _outcome(emitted, records, attacks, window_seconds):
    """Attacks detected, how long after they started, and false alarms."""
    window = pd.Timedelta(seconds=window_seconds)
    stamps: dict[int, list[pd.Timestamp]] = {}
    for rows in records.values():
        for r in rows:
            if r["_attack"] is not None:
                stamps.setdefault(r["_attack"], []).append(pd.Timestamp(r["timestamp"]))
    correlated = [(clock, f) for clock, f in emitted if f["correlated"]]
    delays, ages, late = [], [], 0
    for number, attack in enumerate(attacks):
        hits = [
            (clock, f)
            for clock, f in correlated
            if f["source_id"] == attack["source_id"]
            and any(
                pd.Timestamp(f["window_start"]) <= t < pd.Timestamp(f["window_end"])
                for t in stamps.get(number, [])
            )
        ]
        if hits:
            clock, finding = min(hits, key=lambda hit: hit[0])
            delays.append((pd.Timestamp(clock) - pd.Timestamp(attack["time"])) / window)
            # How far back from when it was reported the finding's window lies:
            # an operator watching current incidents misses a large age.
            ages.append((pd.Timestamp(clock) - pd.Timestamp(finding["window_start"])) / window)
            late += finding.get("revision", 1) > 1
    attacked_times = {
        (a["source_id"], t) for number, a in enumerate(attacks) for t in stamps.get(number, [])
    }
    final = {f["finding_id"]: f for _, f in correlated}
    # Silences (see protego_cps.detection.silence): every finding reporting one,
    # and the attacks whose source was reported silent in their window.
    silent = {f["finding_id"]: f for _, f in emitted if f.get("silent_layers")}
    silence_reported = sum(
        any(
            f["source_id"] == attack["source_id"]
            and pd.Timestamp(f["window_start"])
            <= pd.Timestamp(attack["time"])
            < pd.Timestamp(f["window_end"])
            for f in silent.values()
        )
        for attack in attacks
    )
    false_alarms = sum(
        not any(
            source == f["source_id"]
            and pd.Timestamp(f["window_start"]) <= t < pd.Timestamp(f["window_end"])
            for source, t in attacked_times
        )
        for f in final.values()
    )
    total = len(attacks)
    return {
        "attacks": total,
        "detected": len(delays),
        "recall": round(len(delays) / total, 4) if total else 0.0,
        "detected_by_revision": late,
        "median_windows_to_detection": round(float(np.median(delays)), 2) if delays else None,
        "median_finding_age_windows": round(float(np.median(ages)), 2) if ages else None,
        "false_alarms": false_alarms,
        "silence_findings": len(silent),
        "attacks_with_silence_reported": silence_reported,
        "source_floods": len({f["finding_id"] for _, f in emitted if is_source_flood(f)}),
    }


class _Bench:
    """One plant, models trained once, and runs of manipulated copies of it."""

    def __init__(
        self,
        detection,
        correlation,
        seed,
        windows,
        attack_rate,
        max_threshold_rise=10.0,
        max_past_skew=timedelta(days=1),
        silence_windows=2,
        replay_lookback=600,
        replay_long_hours=24,
    ):
        self.detection = detection
        self.replay_lookback = replay_lookback
        self.replay_long_hours = replay_long_hours
        self.max_past_skew = max_past_skew
        self.silence_windows = silence_windows
        self.max_threshold_rise = max_threshold_rise
        self.correlation = correlation
        self.seed = seed
        self.window_seconds = correlation["window_seconds"]
        self.rng = np.random.default_rng(seed)
        self.records, self.attacks = _plant(self.rng, windows, self.window_seconds, attack_rate)
        self.signer = Signer.from_private_key(Ed25519PrivateKey.generate())
        self.trusted = TrustedKeys.of(self.signer.public_key())
        self._dir = tempfile.TemporaryDirectory(prefix="protego-adversarial-")
        _train(
            self._dir.name,
            self.signer,
            np.random.default_rng(seed + 1),
            detection,
            replay_lookback=replay_lookback,
            replay_long_hours=replay_long_hours,
        )

    @property
    def model_dir(self):
        return self._dir.name

    def close(self):
        self._dir.cleanup()

    def run(self, records=None, model_dir=None, correlation=None, max_new_sources=0):
        records = records if records is not None else self.records
        emitted = _run(
            records,
            model_dir or self._dir.name,
            self.trusted,
            correlation or self.correlation,
            self.max_past_skew,
            self.silence_windows,
            max_new_sources,
        )
        return _outcome(emitted, records, self.attacks, self.window_seconds)

    def variants(self, name, values, manipulate: Callable[[dict, Any], dict], correlation=None):
        """Run each variant on a manipulated copy of the plant."""
        return [
            {
                name: value,
                **self.run(manipulate(_copy(self.records), value), correlation=correlation),
            }
            for value in values
        ]


# Scenarios


def poisoned_training(bench, shares=(0.0, 0.001, 0.005, 0.01, 0.05)):
    """The attack runs during the training period too: share of training records that are attack."""

    def run(share, retraining, screen=True):
        with tempfile.TemporaryDirectory(prefix="protego-adversarial-") as model_dir:
            guard = _train(
                model_dir,
                bench.signer,
                np.random.default_rng(bench.seed + 6),
                bench.detection,
                poison_share=share,
                in_service=bench.model_dir if retraining else None,
                max_rise=bench.max_threshold_rise if retraining else None,
                screen=screen,
                replay_lookback=bench.replay_lookback,
                replay_long_hours=bench.replay_long_hours,
            )
            return {"poisoned_share": share, **guard, **bench.run(model_dir=model_dir)}

    return {
        "description": "Attack records make up a share of the training data; the same attack "
        "is then run after training. Retraining as `protego-cps train` does: a clean model "
        "in service screens the training records, and a model whose threshold rises more "
        f"than {bench.max_threshold_rise:g} times is refused; retraining with --no-screen, "
        "where only the threshold check protects; and first training, with no model in "
        "service.",
        "changed": "recall",
        "results": {
            "retraining": [run(share, True) for share in shares],
            "retraining_no_screen": [run(share, True, screen=False) for share in shares],
            "first_training": [run(share, False) for share in shares],
        },
    }


# How far back the older replays copy from: beyond REPLAY_LOOKBACK_RECORDS'
# default of 600 records, at RECORDS_PER_WINDOW records per window.
OLDER_WINDOWS = 150
# Windows of the source an older replay covers, ending with the attack's.
OLDER_SPAN = 10
# Noise added to altered copies: below the plant's resolution (its readings
# carry nine decimals, see protego_cps.processing.detectors.reading_steps).
ALTERED_NOISE = 2e-10
# How many resolution steps (learned per field, see protego_cps.detection.repeats)
# "altered_steps" copies move each reading.
ALTERED_STEPS = (1, 3)
# How far back "repetitive" replays copy from: within REPLAY_LOOKBACK_RECORDS.
RECENT_WINDOWS = 20


def replay(bench, variants=((), ("sensor",), ("sensor", "network"))):
    """While acting, the attacker reports earlier normal records of the source in some layers."""
    window = timedelta(seconds=bench.window_seconds)
    rng = np.random.default_rng(bench.seed + 7)
    # The plant's resolution per field, as training learns it.
    steps = {
        layer: dict(
            zip(
                FIELDS[layer],
                repeats.resolution(pd.DataFrame(rows), FIELDS[layer]),
                strict=True,
            )
        )
        for layer, rows in bench.records.items()
    }

    def normal_records(records, layer):
        normal: dict[str, list[dict]] = {}
        for r in sorted(records[layer], key=lambda r: r["timestamp"]):
            if r["_attack"] is None:
                normal.setdefault(r["source_id"], []).append(r)
        return normal

    def recent(records, layers, altered=False):
        for layer in layers:
            normal = normal_records(records, layer)
            for r in records[layer]:
                if r["_attack"] is None:
                    continue
                # A copy of the source's normal record from about ten windows earlier
                # (or its earliest record, for attacks at the very start).
                before = [n for n in normal[r["source_id"]] if n["timestamp"] < r["timestamp"]]
                target = r["timestamp"] - 10 * window
                source = min(
                    before or normal[r["source_id"]][:1],
                    key=lambda n: abs(n["timestamp"] - target),
                )
                for field in FIELDS[layer]:
                    noise = rng.uniform(-ALTERED_NOISE, ALTERED_NOISE) if altered else 0.0
                    r[field] = source[field] + noise
                r["_replayed"] = True
        return records

    def older(records, layers, windows_back=OLDER_WINDOWS, moved_steps=False):
        """The source's records of the attack's window and the OLDER_SPAN - 1 before it,
        copied in order from `windows_back` windows earlier (from the start, for early
        attacks); with moved_steps, each reading moved by ALTERED_STEPS resolution steps."""
        for layer in layers:
            rows = sorted(records[layer], key=lambda r: r["timestamp"])
            for number, attack in enumerate(bench.attacks):
                start = pd.Timestamp(attack["time"]) - (OLDER_SPAN - 1) * window
                end = pd.Timestamp(attack["time"]) + window
                shift = windows_back * window
                if start - shift < pd.Timestamp(START):
                    shift = start - pd.Timestamp(START)
                if shift <= pd.Timedelta(0):
                    # Too early to have anything to replay: left as it is.
                    continue
                own = [
                    r
                    for r in rows
                    if r["source_id"] == attack["source_id"]
                    and start <= pd.Timestamp(r["timestamp"]) < end
                ]
                earlier = {
                    pd.Timestamp(r["timestamp"]): r
                    for r in rows
                    if r["source_id"] == attack["source_id"]
                    and start - shift <= pd.Timestamp(r["timestamp"]) < end - shift
                }
                for r in own:
                    source = earlier.get(pd.Timestamp(r["timestamp"]) - shift)
                    if source is None:
                        continue
                    for field in FIELDS[layer]:
                        r[field] = source[field]
                        if moved_steps:
                            moved = rng.integers(ALTERED_STEPS[0], ALTERED_STEPS[1] + 1)
                            r[field] += rng.choice((-1, 1)) * moved * steps[layer][field]
                    # The replayed records are the attack's: findings on them detect it.
                    r["_attack"] = number
                    r["_replayed"] = True
        return records

    kinds = {
        "recent": recent,
        "older": older,
        "altered": lambda records, layers: recent(records, layers, altered=True),
        "altered_steps": lambda records, layers: older(
            records, layers, RECENT_WINDOWS, moved_steps=True
        ),
        "repetitive": lambda records, layers: older(records, layers, RECENT_WINDOWS),
    }
    results = []
    for layers in variants:
        records = recent(_copy(bench.records), layers)
        results.append({"replayed_layers": list(layers), "kind": "recent", **bench.run(records)})
    # Older and altered replays of two layers, with the check and without it.
    with tempfile.TemporaryDirectory(prefix="protego-adversarial-") as unchecked:
        _train(
            unchecked,
            bench.signer,
            np.random.default_rng(bench.seed + 1),
            bench.detection,
            replay_lookback=0,
        )
        for kind in ("older", "altered"):
            for model_dir, checked in ((None, True), (unchecked, False)):
                records = kinds[kind](_copy(bench.records), ("sensor", "network"))
                results.append(
                    {
                        "replayed_layers": ["sensor", "network"],
                        "kind": kind,
                        "check": checked,
                        **bench.run(records, model_dir=model_dir),
                    }
                )
    # Runs (#88): copies moved by a few resolution steps, and replays on a plant
    # whose readings repeat by nature, with the run check and with the check as
    # it was before it.
    with (
        tempfile.TemporaryDirectory(prefix="protego-adversarial-") as no_runs,
        tempfile.TemporaryDirectory(prefix="protego-adversarial-") as repetitive,
        tempfile.TemporaryDirectory(prefix="protego-adversarial-") as repetitive_no_runs,
    ):
        for directory, tolerance, quantise in (
            (no_runs, None, False),
            (repetitive, repeats.DEFAULT_TOLERANCE, True),
            (repetitive_no_runs, None, True),
        ):
            _train(
                directory,
                bench.signer,
                np.random.default_rng(bench.seed + 1),
                bench.detection,
                replay_lookback=bench.replay_lookback,
                replay_long_hours=bench.replay_long_hours,
                replay_tolerance=tolerance,
                quantise=quantise,
            )
        quantised = _copy(bench.records)
        for layer, rows in quantised.items():
            _quantised(layer, rows)
        cases = (
            ("altered_steps", None, no_runs, bench.records),
            ("repetitive", repetitive, repetitive_no_runs, quantised),
        )
        for kind, with_runs, without, plant in cases:
            for model_dir, checked in ((with_runs, True), (without, False)):
                records = kinds[kind](_copy(plant), ("sensor", "network"))
                results.append(
                    {
                        "replayed_layers": ["sensor", "network"],
                        "kind": kind,
                        "check": checked,
                        **bench.run(records, model_dir=model_dir),
                    }
                )
    return {
        "description": "During each attack, the listed layers report an exact copy of the "
        "source's earlier normal record instead of the attack's (recent); copies of the "
        f"source's records of the attack's window and the {OLDER_SPAN - 1} before it from "
        f"{OLDER_WINDOWS} windows earlier, beyond the last {DEFAULT_LOOKBACK} records "
        "(older); or recent copies with noise below the readings' resolution (altered). "
        "Older and altered replays are run with the repeat check and without it. Copies of "
        f"the attack's window and the {OLDER_SPAN - 1} before it from {RECENT_WINDOWS} "
        f"windows earlier, moved by {ALTERED_STEPS[0]} to {ALTERED_STEPS[1]} resolution "
        "steps (altered_steps), or unchanged on a plant whose sensor and traffic readings "
        "repeat by nature (repetitive: rounded to whole units and to tens), are run with "
        "the run check (check true) and with the check as it was before it (false).",
        "changed": "recall",
        "results": results,
        "exact_content_check": _duplicates(recent(_copy(bench.records), variants[-1])),
    }


def _duplicates(records):
    """How many records repeat an earlier record of their source exactly, replayed or not."""
    replayed = repeated_replayed = repeated_other = 0
    for layer, rows in records.items():
        seen: dict[str, set] = {}
        for r in sorted(rows, key=lambda r: r["timestamp"]):
            content = tuple(r[f] for f in FIELDS[layer])
            known = seen.setdefault(r["source_id"], set())
            if r.get("_replayed"):
                replayed += 1
                repeated_replayed += content in known
            else:
                repeated_other += content in known
            known.add(content)
    return {
        "replayed_records": replayed,
        "replayed_records_repeating_an_earlier_record": repeated_replayed,
        "other_records_repeating_an_earlier_record": repeated_other,
    }


def timestamp_manipulation(bench, late_windows=5, back_days=30):
    """Producers set event times: attack records stamped or delivered to mislead."""
    window = timedelta(seconds=bench.window_seconds)

    def manipulate(records, variant):
        for number in range(len(bench.attacks)):
            for i, (_, r) in enumerate(_attack_records(records, number)):
                if variant == "backdated":
                    # Held back and sent late, stamped with when they happened.
                    r["_arrival"] = r["timestamp"] + late_windows * window
                elif variant == "split":
                    # Each layer's record stamped one window further on.
                    r["timestamp"] = r["timestamp"] + i * window
                    r["_arrival"] = r["timestamp"]
                elif variant == "far_back":
                    r["timestamp"] = r["timestamp"] - timedelta(days=back_days)
        return records

    return {
        "description": f"Attack records held back {late_windows} windows and stamped with their "
        "real time (backdated); each layer's record stamped one window apart (split); or "
        f"stamped {back_days} days earlier than they happened (far_back), which ingestion "
        "stores at their arrival when that is beyond INGEST_MAX_PAST_SKEW_SECONDS.",
        "changed": "recall, windows to detection",
        "results": bench.variants(
            "variant", ("none", "backdated", "split", "far_back"), manipulate
        ),
    }


def _sustained(records, attacks, magnitude, rng, window_seconds):
    """Every record of each attacked window anomalous, scaled towards normal by magnitude."""
    window = pd.Timedelta(seconds=window_seconds)
    attacked = {(a["source_id"], pd.Timestamp(a["time"])): n for n, a in enumerate(attacks)}
    for layer, rows in records.items():
        for r in rows:
            number = attacked.get((r["source_id"], pd.Timestamp(r["timestamp"]).floor(window)))
            if number is None:
                continue
            normal = synthetic.normal_record(layer, rng)
            anomalous = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
            for field in FIELDS[layer]:
                r[field] = normal[field] + magnitude * (anomalous[field] - normal[field])
            r["_attack"] = number
    return records


# A sustained attack this far from normal is detected about two times in three
# on the synthetic plant: weak enough to rely on how many records are anomalous.
SUSTAINED_MAGNITUDE = 0.07


# Each device writes its own topic, and the spoofer one of its own, allowed only
# for its own devices: SOURCE_TOPICS_FILE as DEPLOYMENT.md recommends it.
SPOOFER_TOPIC = "gateway-intruder"
BINDING = SourceBinding(
    {
        layer: {
            **{f"gateway-{source}": [source] for source in SOURCES},
            SPOOFER_TOPIC: ["intruder-*"],
        }
        for layer in LAYERS
    }
)


def source_spoofing(bench, factors=(0, 1, 4, 16)):
    """Another producer writes normal records under the attacked source's id during the attack."""
    window = timedelta(seconds=bench.window_seconds)

    def dilute(records, factor):
        extra = factor * RECORDS_PER_WINDOW
        rng = np.random.default_rng(bench.seed + 2)
        for attack in bench.attacks:
            for layer in LAYERS:
                for k in range(extra):
                    record: dict[str, Any] = dict(synthetic.normal_record(layer, rng))
                    when = attack["time"] + window * (k + 0.5) / (extra + 1)
                    record.update(
                        timestamp=when,
                        source_id=attack["source_id"],
                        _arrival=when,
                        _attack=None,
                        _topic=SPOOFER_TOPIC,
                    )
                    records[layer].append(record)
        return records

    def sustained(records, factor):
        rng = np.random.default_rng(bench.seed + 5)
        _sustained(records, bench.attacks, SUSTAINED_MAGNITUDE, rng, bench.window_seconds)
        return dilute(records, factor)

    def bound(manipulate):
        """As ingestion with BINDING: records on a topic not allowed their source are rejected."""

        def run(records, factor):
            records = manipulate(records, factor)
            for layer, rows in records.items():
                records[layer] = [
                    r
                    for r in rows
                    if BINDING.allows(
                        layer, r.get("_topic", f"gateway-{r['source_id']}"), r["source_id"]
                    )
                ]
            return records

        return run

    return {
        "description": "During each attack, extra normal records (this many times the source's "
        "own) are written under the attacked source's id in every layer: against the standard "
        "attack (one strong anomaly per layer), and against a sustained one (every record of "
        f"the window anomalous, at {SUSTAINED_MAGNITUDE:g} of the standard attack's distance "
        "from normal).",
        "changed": "recall",
        "results": {
            "standard": bench.variants("dilution_factor", factors, dilute),
            "sustained": bench.variants("dilution_factor", factors, sustained),
            # With sources bound to topics (SOURCE_TOPICS_FILE), the spoofer's
            # records are rejected at ingestion.
            "standard_bound": bench.variants("dilution_factor", factors, bound(dilute)),
            "sustained_bound": bench.variants("dilution_factor", factors, bound(sustained)),
        },
    }


def low_and_slow(bench, spreads=(0.0, 0.5, 0.75, 1.0, 2.0), magnitudes=(1.0, 0.25, 0.1, 0.05)):
    """Anomalies spread over several windows, or kept small."""
    window = timedelta(seconds=bench.window_seconds)
    rng = np.random.default_rng(bench.seed + 3)

    def spread(records, windows):
        for number in range(len(bench.attacks)):
            for i, (_, r) in enumerate(_attack_records(records, number)):
                r["timestamp"] = r["timestamp"] + i * windows * window
                r["_arrival"] = r["timestamp"]
        return records

    def weaken(records, magnitude):
        for layer, rows in records.items():
            for r in rows:
                if r["_attack"] is not None:
                    normal = synthetic.normal_record(layer, rng)
                    for field in FIELDS[layer]:
                        r[field] = normal[field] + magnitude * (r[field] - normal[field])
        return records

    return {
        "description": "Each attack's layers spread this many windows apart, with tumbling and "
        "with sliding windows; or each anomaly scaled towards normal (magnitude 1 is the "
        "standard attack).",
        "changed": "recall",
        "results": {
            "spread_windows": {
                mode: bench.variants(
                    "spread_windows", spreads, spread, {**bench.correlation, "mode": mode}
                )
                for mode in ("tumbling", "sliding")
            },
            "magnitude": bench.variants("magnitude", magnitudes, weaken),
        },
    }


def missing_layer(bench, layers=(None, *LAYERS, "all"), silenced_windows=3):
    """
    The attacker silences one layer of the attacked source, or every layer,
    from the attack's window for silenced_windows windows, while acting in the
    other layers.
    """
    window = pd.Timedelta(seconds=bench.window_seconds)

    def manipulate(records, silenced):
        if silenced:
            attacked = {
                (a["source_id"], pd.Timestamp(a["time"]) + i * window)
                for a in bench.attacks
                for i in range(silenced_windows)
            }
            for layer in LAYERS if silenced == "all" else (silenced,):
                records[layer] = [
                    r
                    for r in records[layer]
                    if (r["source_id"], pd.Timestamp(r["timestamp"]).floor(window)) not in attacked
                ]
        return records

    return {
        "description": f"From each attack's window, for {silenced_windows} windows, the attacked "
        "source sends nothing in one layer, the other two carrying the attack; or in any "
        "layer (all), which leaves only the silence.",
        "changed": "recall, attacks with the silence reported",
        "results": bench.variants("silenced_layer", layers, manipulate),
    }


def duplication_reordering(bench, max_delay_windows=2.0):
    """Producers resend records, or records arrive out of order."""
    window = timedelta(seconds=bench.window_seconds)
    rng = np.random.default_rng(bench.seed + 4)

    def manipulate(records, variant):
        if variant == "duplicated":
            for layer, rows in records.items():
                # Resent by the producer: a new Kafka message, stored again.
                records[layer] = rows + [dict(r) for r in rows]
        elif variant == "reordered":
            for rows in records.values():
                for r in rows:
                    r["_arrival"] = r["timestamp"] + window * rng.uniform(0, max_delay_windows)
        return records

    return {
        "description": "Every record sent twice (duplicated); or every record delivered up to "
        f"{max_delay_windows:g} windows after its event time, so out of order (reordered).",
        "changed": "false alarms, recall",
        "results": bench.variants("variant", ("none", "duplicated", "reordered"), manipulate),
    }


def extreme_values(bench, every_windows=10):
    """A producer reports readings near the largest float (#126)."""
    window = timedelta(seconds=bench.window_seconds)
    attacked = {(a["source_id"], a["time"]) for a in bench.attacks}

    def manipulate(records, variant):
        if variant == "none":
            return records
        value = sys.float_info.max if variant == "largest" else -sys.float_info.max
        for layer, rows in records.items():
            field = FIELDS[layer][0]
            first = min(r["timestamp"] for r in rows)
            done = set()
            for r in rows:
                index = int((r["timestamp"] - first) / window)
                start = first + index * window
                if (
                    r["source_id"] == SOURCES[0]
                    and index % every_windows == every_windows - 1
                    and index not in done
                    and (r["source_id"], start) not in attacked
                ):
                    r[field] = value
                    done.add(index)
        return records

    return {
        "description": f"In every {every_windows}th window, one source reports the largest "
        "finite float (or its negative) in one field of every layer. Ingestion accepts it; "
        "before #126 scoring it stopped the detection service. Each such window is a finding "
        "of that source, counted here among the false alarms; the attacks must be detected "
        "as without it.",
        "changed": "recall, false alarms",
        "results": bench.variants("variant", ("none", "largest", "negative"), manipulate),
    }


def source_flood(bench, every_windows=10, flood=200, limit=20):
    """Invented source ids, each reporting an attack's readings in every layer (#127)."""
    window = timedelta(seconds=bench.window_seconds)
    rng = np.random.default_rng(bench.seed + 7)
    first = min(r["timestamp"] for rows in bench.records.values() for r in rows)
    last = max(r["timestamp"] for rows in bench.records.values() for r in rows)
    starts = []
    index = every_windows - 1
    while first + index * window <= last:
        starts.append(first + index * window)
        index += every_windows

    def flooded():
        records = _copy(bench.records)
        for number, start in enumerate(starts):
            for layer in LAYERS:
                for i in range(flood):
                    record: dict[str, Any] = dict(
                        synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
                    )
                    when = start + window / 2
                    record.update(
                        source_id=f"ghost-{number}-{i}",
                        timestamp=when,
                        _arrival=when,
                        _attack=None,
                    )
                    records[layer].append(record)
        return records

    results = [{"variant": "none", **bench.run()}]
    for variant, allowed in (("unlimited", 0), ("limited", limit)):
        results.append({"variant": variant, **bench.run(flooded(), max_new_sources=allowed)})
    return {
        "description": f"In every {every_windows}th window, {flood} source ids never seen "
        "before each report one record with an attack's readings in every layer. Without a "
        "limit, each is a correlated finding, counted here among the false alarms. With "
        f"DETECT_MAX_NEW_SOURCES at {limit}, that many are judged per window and each flood "
        "is one source_flood finding; the attacks must be detected as without it.",
        "changed": "false alarms, recall, source floods",
        "results": results,
    }


SCENARIO_FUNCTIONS = {
    "poisoned_training": poisoned_training,
    "replay": replay,
    "timestamp_manipulation": timestamp_manipulation,
    "source_spoofing": source_spoofing,
    "low_and_slow": low_and_slow,
    "missing_layer": missing_layer,
    "duplication_reordering": duplication_reordering,
    "extreme_values": extreme_values,
    "source_flood": source_flood,
}


def evaluate_adversarial(
    detection,
    correlation,
    seed=0,
    windows=240,
    scenarios=SCENARIOS,
    attack_rate=ATTACK_RATE,
    max_threshold_rise=10.0,
    max_past_skew_seconds=86400,
    silence_windows=2,
    replay_lookback=600,
    replay_long_hours=24,
):
    """
    Run the adversarial scenarios.
    :param scenarios: Names from SCENARIOS.
    :param max_threshold_rise: TRAIN_MAX_THRESHOLD_RISE, for retraining.
    :param max_past_skew_seconds: INGEST_MAX_PAST_SKEW_SECONDS; 0 for no limit.
    :param silence_windows: SILENCE_WINDOWS; 0 turns silence reporting off.
    :param replay_lookback: REPLAY_LOOKBACK_RECORDS; 0 turns the repeat check off.
    :param replay_long_hours: REPLAY_LONG_HOURS.
    :return: {"scenarios": {name: report}, "parameters": {...}}.
    """
    unknown = [s for s in scenarios if s not in SCENARIO_FUNCTIONS]
    if unknown:
        raise ValueError(f"Unknown scenarios: {', '.join(unknown)}")
    past_skew = timedelta(seconds=max_past_skew_seconds) if max_past_skew_seconds else None
    bench = _Bench(
        detection,
        correlation,
        seed,
        windows,
        attack_rate,
        max_threshold_rise,
        past_skew,
        silence_windows,
        replay_lookback,
        replay_long_hours,
    )
    try:
        report = {name: SCENARIO_FUNCTIONS[name](bench) for name in scenarios}
    finally:
        bench.close()
    return {
        "scenarios": report,
        "parameters": {
            "seed": seed,
            "windows": windows,
            "sources": len(SOURCES),
            "records_per_window": RECORDS_PER_WINDOW,
            "attack_rate": attack_rate,
            "train_records": TRAIN_RECORDS,
            "max_threshold_rise": max_threshold_rise,
            "max_past_skew_seconds": max_past_skew_seconds,
            "silence_windows": silence_windows,
            "replay_lookback_records": replay_lookback,
            "replay_long_hours": replay_long_hours,
            "detection": dict(detection),
            "correlation": dict(correlation),
        },
    }
