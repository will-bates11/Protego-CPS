"""
Offline evaluation of the detectors on synthetic, labelled data.

Models are trained on normal data only and evaluated on a separate labelled
timeline, so detection is never scored on its own training data. Reports
per-layer record metrics and window-level metrics for correlated incidents.
"""

from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd

from protego_cps import synthetic
from protego_cps.detection.correlation import correlate, hop_seconds
from protego_cps.layers import LAYERS
from protego_cps.processing.features import build_pipeline, calibrate, score_records


def _metrics(truth, predicted):
    truth = np.asarray(truth, dtype=bool)
    predicted = np.asarray(predicted, dtype=bool)
    tp = int((truth & predicted).sum())
    fp = int((~truth & predicted).sum())
    fn = int((truth & ~predicted).sum())
    tn = int((~truth & ~predicted).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def _flagged_windows(findings, scored, window_seconds):
    """Tumbling window starts that hold a record of a correlated finding."""
    times = {
        (layer, int(i)): t
        for layer, frame in scored.items()
        for i, t in zip(frame["id"], frame["timestamp"], strict=True)
    }
    window = pd.Timedelta(seconds=window_seconds)
    return {
        pd.Timestamp(times[(layer, rid)]).floor(window)
        for f in findings
        if f["correlated"]
        for layer, stats in f["per_layer"].items()
        for rid in stats["record_ids"]
    }


def evaluate(
    detection,
    correlation,
    seed=0,
    train_rows=2000,
    windows=500,
    records_per_window=5,
    single_rate=0.05,
    coordinated_rate=0.05,
):
    """
    Train on synthetic normal data and evaluate on a labelled timeline.
    :param detection: DETECTION settings dict.
    :param correlation: CORRELATION settings dict (window_seconds, min_layers).
    :return: Report dict with "layers" (per-layer metrics), "correlation"
        (window-level metrics for coordinated incidents) and "parameters". A
        window counts as flagged when it holds a record of a correlated finding,
        so sliding findings, which can span several windows, are counted where
        their anomalies are.
    """
    rng = np.random.default_rng(seed)
    window_seconds = correlation["window_seconds"]
    start = datetime(2026, 1, 1)

    pipelines, calibration = {}, {}
    for layer in LAYERS:
        train = pd.DataFrame(synthetic.normal_records(layer, train_rows, rng))
        pipelines[layer] = build_pipeline(layer, detection).fit(train)
        calibration[layer] = calibrate(layer, detection, train, pipelines[layer])

    records, incidents = synthetic.labelled_timeline(
        windows, records_per_window, window_seconds, single_rate, coordinated_rate, rng, start
    )

    report: dict[str, Any] = {"layers": {}}
    scored = {}
    for layer in LAYERS:
        frame = pd.DataFrame(records[layer])
        frame.insert(0, "id", np.arange(1, len(frame) + 1))
        result = score_records(pipelines[layer], frame)
        scored[layer] = result
        report["layers"][layer] = _metrics(frame["label"], result["is_anomaly"])

    findings = correlate(
        scored,
        window_seconds,
        correlation["min_layers"],
        calibration=calibration,
        alpha=correlation["alpha"],
        hop_seconds=hop_seconds(correlation),
    )
    window_starts = [start + pd.Timedelta(seconds=w * window_seconds) for w in range(windows)]
    coordinated = {
        pd.Timestamp(i["window_start"]) for i in incidents if i["kind"] == synthetic.COORDINATED
    }
    flagged = _flagged_windows(findings, scored, window_seconds)
    report["correlation"] = _metrics(
        [pd.Timestamp(w) in coordinated for w in window_starts],
        [pd.Timestamp(w) in flagged for w in window_starts],
    )
    report["parameters"] = {
        "seed": seed,
        "train_rows": train_rows,
        "windows": windows,
        "records_per_window": records_per_window,
        "single_rate": single_rate,
        "coordinated_rate": coordinated_rate,
        "detection": dict(detection),
        "correlation": dict(correlation),
    }
    return report


IMPERSONATION = "impersonation"


def _device_class_timeline(windows, records_per_window, window_seconds, attack_rate, rng, start):
    """
    Records for one pump and one boiler. In attacked windows one record per layer
    of the pump carries values that are normal for a boiler but not for a pump.
    :return: (records by layer, set of attacked pump window starts)
    """
    step = timedelta(seconds=window_seconds / (records_per_window + 1))
    records: dict[str, list[dict]] = {layer: [] for layer in LAYERS}
    attacked = set()
    for w in range(windows):
        window_start = start + timedelta(seconds=w * window_seconds)
        attack = rng.random() < attack_rate
        if attack:
            attacked.add(pd.Timestamp(window_start))
        for source, profile in (("pump-1", "pump"), ("boiler-1", "boiler")):
            for layer in LAYERS:
                slot = rng.integers(0, records_per_window) if attack and profile == "pump" else -1
                for i in range(records_per_window):
                    record: dict[str, Any]
                    if i == slot:
                        record = dict(synthetic.normal_record(layer, rng, "boiler"))
                        record.update(label=1, scenario=IMPERSONATION)
                    else:
                        record = dict(synthetic.normal_record(layer, rng, profile))
                        record.update(label=0, scenario="normal")
                    record.update(source_id=source, timestamp=window_start + step * (i + 1))
                    records[layer].append(record)
    return records, attacked


def evaluate_device_classes(
    detection,
    correlation,
    seed=0,
    train_rows=2000,
    windows=300,
    records_per_window=5,
    attack_rate=0.1,
):
    """
    Compare one shared model per layer with per-device-class models.

    Two devices with different normal ranges (a pump and a boiler, six times
    larger) are monitored. The attack gives the pump values that are normal
    for a boiler: a shared model trained on both devices considers them
    normal, a pump model does not.
    :return: Report with "shared" and "per_class" entries, each holding
        per-layer record metrics and window-level correlation metrics, and
        "parameters".
    """
    rng = np.random.default_rng(seed)
    window_seconds = correlation["window_seconds"]
    start = datetime(2026, 1, 1)
    classes = {"pump-1": "pump", "boiler-1": "boiler"}

    shared, class_models = {}, {}
    for layer in LAYERS:
        train = {
            profile: pd.DataFrame(synthetic.normal_records(layer, train_rows, rng, profile))
            for profile in ("pump", "boiler")
        }
        union = pd.concat(train.values(), ignore_index=True)
        pipeline = build_pipeline(layer, detection).fit(union)
        shared[layer] = (pipeline, calibrate(layer, detection, union, pipeline))
        for profile, frame in train.items():
            pipeline = build_pipeline(layer, detection).fit(frame)
            class_models[(layer, profile)] = (
                pipeline,
                calibrate(layer, detection, frame, pipeline),
            )

    records, attacked = _device_class_timeline(
        windows, records_per_window, window_seconds, attack_rate, rng, start
    )
    frames = {}
    for layer in LAYERS:
        frame = pd.DataFrame(records[layer])
        frame.insert(0, "id", np.arange(1, len(frame) + 1))
        frames[layer] = frame

    truth_keys = [
        (source, pd.Timestamp(start + timedelta(seconds=w * window_seconds)))
        for source in classes
        for w in range(windows)
    ]
    truth = [source == "pump-1" and when in attacked for source, when in truth_keys]

    def report(scored, calibration, source_calibration=None):
        findings = correlate(
            scored,
            window_seconds,
            correlation["min_layers"],
            calibration=calibration,
            alpha=correlation["alpha"],
            source_calibration=source_calibration,
            hop_seconds=hop_seconds(correlation),
        )
        flagged = {
            (f["source_id"], pd.Timestamp(f["window_start"])) for f in findings if f["correlated"]
        }
        return {
            "layers": {
                layer: _metrics(frames[layer]["label"], scored[layer]["is_anomaly"])
                for layer in LAYERS
            },
            "correlation": _metrics(truth, [key in flagged for key in truth_keys]),
        }

    shared_scored = {layer: score_records(shared[layer][0], frames[layer]) for layer in LAYERS}
    class_scored = {}
    for layer in LAYERS:
        parts = []
        for source, profile in classes.items():
            rows = frames[layer][frames[layer]["source_id"] == source]
            parts.append(score_records(class_models[(layer, profile)][0], rows))
        class_scored[layer] = pd.concat(parts).sort_index()

    return {
        "shared": report(shared_scored, {layer: shared[layer][1] for layer in LAYERS}),
        "per_class": report(
            class_scored,
            {layer: shared[layer][1] for layer in LAYERS},
            {
                layer: {source: class_models[(layer, p)][1] for source, p in classes.items()}
                for layer in LAYERS
            },
        ),
        "parameters": {
            "seed": seed,
            "train_rows": train_rows,
            "windows": windows,
            "records_per_window": records_per_window,
            "attack_rate": attack_rate,
            "device_classes": classes,
            "detection": dict(detection),
            "correlation": dict(correlation),
        },
    }


STRADDLE = "straddling_attack"


def _straddling_attacks(records, windows, window_seconds, attack_rate, rng, start):
    """
    Add two-layer attacks whose anomalies fall either side of a window boundary.

    For each attacked boundary the network and application layers get one
    anomalous record each, between 5% and 50% of a window apart, one before
    and one after the boundary, in random order. (Sensor spikes in this data
    are rarely severe enough to be significant as the only anomaly in a
    window of a few records, whatever the windowing, so pairs involving the
    sensor layer would measure the detector rather than the windows.)
    :return: {incident number: [(layer, index into records[layer])]}
    """
    incidents: dict[int, list[tuple[str, int]]] = {}
    window = timedelta(seconds=window_seconds)
    for w in range(1, windows, 2):
        if rng.random() >= attack_rate:
            continue
        boundary = start + w * window
        gap = window * rng.uniform(0.05, 0.5)
        before = gap * rng.uniform(0.1, 0.9)
        first, second = ("network", "application")[:: rng.choice([1, -1])]
        members = []
        for layer, when in ((first, boundary - before), (second, boundary - before + gap)):
            record: dict[str, Any] = dict(
                synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
            )
            record.update(label=1, scenario=STRADDLE, timestamp=when)
            records[layer].append(record)
            members.append((layer, len(records[layer]) - 1))
        incidents[len(incidents)] = members
    return incidents


def _incident_report(findings, frames, incidents, windows):
    """Incident-level results: detected incidents, findings per incident, false alarms."""
    owner = {
        (layer, int(frames[layer]["id"].iloc[index])): number
        for number, members in incidents.items()
        for layer, index in members
    }
    hits: dict[int, int] = {}
    false_alarms = 0
    for f in findings:
        if not f["correlated"]:
            continue
        matched = {
            owner[(layer, rid)]
            for layer, stats in f["per_layer"].items()
            for rid in stats["record_ids"]
            if (layer, rid) in owner
        }
        if not matched:
            false_alarms += 1
        for number in matched:
            hits[number] = hits.get(number, 0) + 1
    total = len(incidents)
    return {
        "incidents": total,
        "detected": len(hits),
        "recall": round(len(hits) / total, 4) if total else 0.0,
        "correlated_findings_per_detected_incident": (
            round(sum(hits.values()) / len(hits), 4) if hits else 0.0
        ),
        "false_alarms": false_alarms,
        "false_alarms_per_1000_windows": round(1000 * false_alarms / windows, 3),
    }


def evaluate_windowing(
    detection,
    correlation,
    seed=0,
    train_rows=2000,
    windows=500,
    records_per_window=5,
    single_rate=0.05,
    coordinated_rate=0.05,
    straddle_rate=0.2,
):
    """
    Compare tumbling and sliding correlation windows on the same data.

    Two scenarios: the standard timeline (coordinated attacks inside one
    window, plus single-layer anomalies), and a timeline without them where
    two-layer attacks straddle a tumbling window boundary.
    :return: {"tumbling": {...}, "sliding": {...}, "parameters": {...}}; each mode
        holds "aligned" (window-level metrics as in evaluate(), plus incident
        results) and "straddling" (incident results).
    """
    rng = np.random.default_rng(seed)
    window_seconds = correlation["window_seconds"]
    start = datetime(2026, 1, 1)

    pipelines, calibration = {}, {}
    for layer in LAYERS:
        train = pd.DataFrame(synthetic.normal_records(layer, train_rows, rng))
        pipelines[layer] = build_pipeline(layer, detection).fit(train)
        calibration[layer] = calibrate(layer, detection, train, pipelines[layer])

    def frames_of(records):
        frames = {}
        for layer in LAYERS:
            frame = pd.DataFrame(records[layer]).sort_values("timestamp", kind="stable")
            frame = frame.reset_index(drop=True)
            frame.insert(0, "id", np.arange(1, len(frame) + 1))
            frames[layer] = frame
        return frames

    aligned_records, aligned_incidents = synthetic.labelled_timeline(
        windows, records_per_window, window_seconds, single_rate, coordinated_rate, rng, start
    )
    for layer in LAYERS:
        for index, record in enumerate(aligned_records[layer]):
            record["_index"] = index
    aligned = frames_of(aligned_records)
    window = pd.Timedelta(seconds=window_seconds)
    coordinated_windows = [
        pd.Timestamp(i["window_start"])
        for i in aligned_incidents
        if i["kind"] == synthetic.COORDINATED
    ]
    aligned_members: dict[int, list[tuple[str, int]]] = {}
    for number, when in enumerate(coordinated_windows):
        aligned_members[number] = [
            (layer, int(row))
            for layer in LAYERS
            for row in aligned[layer].index[
                (aligned[layer]["label"] == 1)
                & (aligned[layer]["timestamp"] >= when)
                & (aligned[layer]["timestamp"] < when + window)
            ]
        ]

    straddle_records, _ = synthetic.labelled_timeline(
        windows, records_per_window, window_seconds, 0.0, 0.0, rng, start
    )
    straddle_incidents = _straddling_attacks(
        straddle_records, windows, window_seconds, straddle_rate, rng, start
    )
    # Record positions before sorting identify each attack's records.
    for layer in LAYERS:
        for index, record in enumerate(straddle_records[layer]):
            record["_index"] = index
    straddle = frames_of(straddle_records)
    position = {
        layer: {int(i): row for row, i in enumerate(straddle[layer]["_index"])} for layer in LAYERS
    }
    straddle_members = {
        number: [(layer, position[layer][index]) for layer, index in members]
        for number, members in straddle_incidents.items()
    }

    scored_aligned = {layer: score_records(pipelines[layer], aligned[layer]) for layer in LAYERS}
    scored_straddle = {layer: score_records(pipelines[layer], straddle[layer]) for layer in LAYERS}
    window_list = [start + pd.Timedelta(seconds=w * window_seconds) for w in range(windows)]
    truth = [pd.Timestamp(w) in set(coordinated_windows) for w in window_list]

    report: dict[str, Any] = {}
    for mode in ("tumbling", "sliding"):
        hop = hop_seconds({**correlation, "mode": mode})

        def run(scored, hop=hop):
            return correlate(
                scored,
                window_seconds,
                correlation["min_layers"],
                calibration=calibration,
                alpha=correlation["alpha"],
                hop_seconds=hop,
            )

        aligned_findings = run(scored_aligned)
        flagged = _flagged_windows(aligned_findings, scored_aligned, window_seconds)
        report[mode] = {
            "aligned": {
                "windows": _metrics(truth, [pd.Timestamp(w) in flagged for w in window_list]),
                "incidents": _incident_report(aligned_findings, aligned, aligned_members, windows),
            },
            "straddling": _incident_report(
                run(scored_straddle), straddle, straddle_members, windows
            ),
        }
    report["parameters"] = {
        "seed": seed,
        "train_rows": train_rows,
        "windows": windows,
        "records_per_window": records_per_window,
        "single_rate": single_rate,
        "coordinated_rate": coordinated_rate,
        "straddle_rate": straddle_rate,
        "detection": dict(detection),
        "correlation": dict(correlation),
    }
    return report
