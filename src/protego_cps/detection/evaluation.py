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
from protego_cps.detection.correlation import correlate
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
        (window-level metrics for coordinated incidents) and "parameters".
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
    )
    window_starts = [start + pd.Timedelta(seconds=w * window_seconds) for w in range(windows)]
    coordinated = {
        pd.Timestamp(i["window_start"]) for i in incidents if i["kind"] == synthetic.COORDINATED
    }
    flagged = {pd.Timestamp(f["window_start"]) for f in findings if f["correlated"]}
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
