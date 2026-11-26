"""
Enhanced time-series aware precision and recall (eTaPR).

Hwang, Shin, Kim, Yun and Lee, "Do you know existing accuracy metrics
overrate time-series anomaly detections?", ACM SAC 2022
(https://doi.org/10.1145/3477314.3507024). HAI's benchmark reports it, so
computing it here makes Protego's results comparable with published ones.

Labels and predictions are per-record booleans in time order. Each maximal
run of True is a range: an anomaly in the labels, a prediction in the
predictions. A prediction scores by how much of it overlaps anomalies, an
anomaly by how much of it predictions cover:

- Pruning: an anomaly covered by less than theta_r of its length, and a
  prediction overlapping anomalies by less than theta_p of its length, are
  dropped from the overlaps (not from the counts), repeatedly until nothing
  changes. A prediction that grazes an anomaly therefore does not earn it
  credit, nor the anomaly credit for the prediction.
- eTaR: mean over anomalies of (d + d * p) / 2, where d is 1 when the
  anomaly is detected (covered by at least theta_r) and p is its covered
  share, at most 1.
- eTaP: the same over predictions with theta_p, weighted by the square root
  of each prediction's length, so many short false alarms cost more than a
  few long ones of the same total length.

With delta above 0, predictions within delta times an anomaly's length after
it also count, with a weight decaying from 1 to 0 (a detector may lag an
attack's end). The default, delta 0, is the reference implementation's
(https://github.com/saurf4ng/eTaPR), whose results the tests reproduce.
"""

from dataclasses import dataclass

import numpy as np

THETA_P = 0.5
THETA_R = 0.1


@dataclass(frozen=True)
class ETaPR:
    precision: float
    recall: float
    f1: float
    # Shares of anomalies detected and of prediction weight that is correct.
    detected: float
    correct: float
    anomalies: int
    predictions: int


def ranges(flags) -> np.ndarray:
    """:return: (n, 2) array of each run of True's first and last index."""
    flags = np.asarray(flags, dtype=bool)
    edges = np.diff(np.concatenate([[False], flags, [False]]).astype(np.int8))
    return np.column_stack([np.flatnonzero(edges == 1), np.flatnonzero(edges == -1) - 1])


def _overlap(first, last, starts, ends):
    """Per pair of (first, last) and (starts, ends) ranges, their common length."""
    low = np.maximum(first[:, None], starts[None, :])
    high = np.minimum(last[:, None], ends[None, :])
    return np.maximum(high - low + 1, 0).astype(float)


def _subsequent(anomalies, predictions, delta):
    """Per anomaly and prediction, the decaying credit after the anomaly's end."""
    scores = np.zeros((len(anomalies), len(predictions)))
    for i, (first, last) in enumerate(anomalies):
        start = last + 1
        end = start + int(delta * (last - first))
        # As the reference: cut short only when it would pass the next anomaly's start.
        if i + 1 < len(anomalies) and end > anomalies[i + 1, 0]:
            end = anomalies[i + 1, 0] - 1
        if end <= start:
            continue
        times = np.arange(start, end + 1)
        weights = 1 / (1 + np.exp(-6 + (times - start) * 12 / (end - start)))
        cumulative = np.concatenate([[0.0], np.cumsum(weights)])
        low = np.clip(np.maximum(predictions[:, 0], start) - start, 0, len(times))
        high = np.clip(np.minimum(predictions[:, 1], end) - start + 1, 0, len(times))
        scores[i] = np.where(high > low, cumulative[high] - cumulative[np.minimum(low, high)], 0.0)
    return scores


def etapr(labels, predicted, theta_p=THETA_P, theta_r=THETA_R, delta=0.0) -> ETaPR:
    """
    :param labels: Per record, whether it belongs to an anomaly (attack).
    :param predicted: Per record, whether the detector flagged it.
    """
    if not (0 <= theta_p <= 1 and 0 <= theta_r <= 1 and 0 <= delta <= 1):
        raise ValueError("theta_p, theta_r and delta must be in [0, 1]")
    labels = np.asarray(labels, dtype=bool)
    predicted = np.asarray(predicted, dtype=bool)
    if labels.shape != predicted.shape:
        raise ValueError("labels and predictions must have the same length")
    anomalies, predictions = ranges(labels), ranges(predicted)
    if not len(anomalies) or not len(predictions):
        return ETaPR(0.0, 0.0, 0.0, 0.0, 0.0, len(anomalies), len(predictions))
    anomaly_length = (anomalies[:, 1] - anomalies[:, 0] + 1).astype(float)
    prediction_length = (predictions[:, 1] - predictions[:, 0] + 1).astype(float)
    scores = _overlap(anomalies[:, 0], anomalies[:, 1], predictions[:, 0], predictions[:, 1])
    if delta > 0:
        scores += _subsequent(anomalies, predictions, delta)
    while True:
        recall_share = scores.sum(axis=1) / anomaly_length
        weak_anomalies = (recall_share > 0) & (recall_share < theta_r)
        scores[weak_anomalies] = 0.0
        precision_share = scores.sum(axis=0) / prediction_length
        weak_predictions = (precision_share > 0) & (precision_share < theta_p)
        scores[:, weak_predictions] = 0.0
        if not weak_anomalies.any() and not weak_predictions.any():
            break
    recall_share = scores.sum(axis=1) / anomaly_length
    detected = recall_share >= theta_r
    recall = float(np.mean(detected * (1 + np.minimum(recall_share, 1.0)) / 2))
    precision_share = scores.sum(axis=0) / prediction_length
    correct = precision_share >= theta_p
    weight = np.sqrt(prediction_length)
    precision = float(np.sum(weight * correct * (1 + precision_share) / 2) / weight.sum())
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return ETaPR(
        precision,
        recall,
        f1,
        float(detected.mean()),
        float(np.sum(weight * correct) / weight.sum()),
        len(anomalies),
        len(predictions),
    )
