"""
Cross-layer correlation of anomalies by event time.

Anomalous records from each layer are grouped into fixed (tumbling) time
windows of CORRELATION_WINDOW_SECONDS, aligned to the Unix epoch. Every
window containing at least one anomaly becomes a finding; windows where at
least CORRELATION_MIN_LAYERS layers are anomalous are marked correlated.

Single-layer findings are kept at low severity rather than dropped, since a
spoofed sensor or a quiet network intrusion may only show in one layer.

Because windows are fixed, related anomalies either side of a window
boundary land in different windows. Choose a window comfortably larger
than the expected spread between layers.
"""

import logging

import pandas as pd

from protego_cps.layers import LAYERS

logger = logging.getLogger(__name__)

# Record ids kept per layer in a finding; the count is always exact.
MAX_RECORD_IDS = 100


def _severity(layer_count):
    if layer_count >= len(LAYERS):
        return "high"
    if layer_count >= 2:
        return "medium"
    return "low"


def correlate(scored, window_seconds=60, min_layers=2):
    """
    Correlate anomalies across layers by time window.
    :param scored: Mapping of layer to a DataFrame with "timestamp", "score" and
        "is_anomaly" (and optionally "id"), as returned by score_records.
    :param window_seconds: Window length in seconds.
    :param min_layers: Layers that must be anomalous in a window to mark it correlated.
    :return: List of findings ordered by window start. Each finding has
        window_start and window_end (ISO strings), layers, layer_count,
        correlated, severity, and per_layer {layer: {count, min_score, record_ids}}.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if not 1 <= min_layers <= len(LAYERS):
        raise ValueError(f"min_layers must be between 1 and {len(LAYERS)}")
    unknown = set(scored) - set(LAYERS)
    if unknown:
        raise ValueError(f"Unknown layer: {', '.join(sorted(unknown))}")

    window = pd.Timedelta(seconds=window_seconds)
    windows = {}
    for layer, frame in scored.items():
        if frame is None or frame.empty:
            continue
        anomalies = frame[frame["is_anomaly"].astype(bool)]
        if anomalies.empty:
            continue
        starts = pd.to_datetime(anomalies["timestamp"]).dt.floor(window)
        for start, group in anomalies.groupby(starts.values):
            ids = group["id"].astype(int).tolist() if "id" in group else []
            windows.setdefault(pd.Timestamp(start), {})[layer] = {
                "count": int(len(group)),
                "min_score": float(group["score"].min()),
                "record_ids": ids[:MAX_RECORD_IDS],
            }

    findings = []
    for start in sorted(windows):
        per_layer = windows[start]
        layers = [layer for layer in LAYERS if layer in per_layer]
        findings.append(
            {
                "window_start": start.isoformat(),
                "window_end": (start + window).isoformat(),
                "layers": layers,
                "layer_count": len(layers),
                "correlated": len(layers) >= min_layers,
                "severity": _severity(len(layers)),
                "per_layer": {layer: per_layer[layer] for layer in layers},
            }
        )
    correlated = sum(f["correlated"] for f in findings)
    logger.info("Correlation: %d windows with anomalies, %d correlated", len(findings), correlated)
    return findings
