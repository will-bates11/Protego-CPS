"""
Offline evaluation of the detectors on synthetic, labelled data.

Models are trained on normal data only and evaluated on a separate labelled
timeline, so detection is never scored on its own training data. Reports
per-layer record metrics and window-level metrics for correlated incidents.
"""

from datetime import datetime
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
