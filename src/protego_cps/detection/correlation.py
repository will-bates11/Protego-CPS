"""
Cross-layer correlation of anomalies by event time.

Records from each layer are grouped into fixed (tumbling) time windows of
CORRELATION_WINDOW_SECONDS, aligned to the Unix epoch. Within a window a
layer is significant when either:

- its number of anomalous records is unlikely under the layer's false
  positive rate p (measured on held-out training data) given how many
  records the window holds: the binomial probability of that many or more
  false positives is at most alpha. With the default alpha of "auto"
  (alpha = p) the count must be at least as surprising as a single false
  positive, so one anomalous record in a sparse window is significant while
  a busy window of 60 records needs about four; or
- one of its records scores at or below the layer's strong-anomaly
  threshold, so a single severe anomaly is not lost in a busy window.

Records carry a source_id (the producing device, host or service; "unknown"
when not sent) and are correlated per source: layers of one source in the
same window correlate, different sources do not.

Every window with a significant layer becomes a finding; windows where at
least CORRELATION_MIN_LAYERS layers are significant are marked correlated.
Testing against the window's record count keeps the correlated false alarm
rate low when readings are frequent, where a plain "any anomaly in the
window" rule would fire on ordinary false positives.

Single-layer findings are kept at low severity, since a spoofed sensor or a
quiet network intrusion may only show in one layer.

Because windows are fixed, related anomalies either side of a window
boundary land in different windows. Choose a window comfortably larger than
the expected spread between layers.
"""

import logging
from collections.abc import Mapping
from typing import Any

import pandas as pd
from scipy.stats import binom

from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS

logger = logging.getLogger(__name__)

# Record ids kept per layer in a finding; the count is always exact.
MAX_RECORD_IDS = 100


def _severity(layer_count):
    if layer_count >= len(LAYERS):
        return "high"
    if layer_count >= 2:
        return "medium"
    return "low"


def window_starts(timestamps: pd.Series, window_seconds: float) -> pd.Series:
    """Floor timestamps to their window start."""
    return pd.to_datetime(timestamps).dt.floor(pd.Timedelta(seconds=window_seconds))


def _sources(frame):
    if "source_id" in frame.columns:
        return frame["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
    return pd.Series(DEFAULT_SOURCE_ID, index=frame.index)


def window_totals(
    frame: pd.DataFrame | None, window_seconds: float
) -> dict[tuple[str, pd.Timestamp], int]:
    """Count a layer's records per (source_id, window start)."""
    if frame is None or frame.empty:
        return {}
    keys = pd.DataFrame(
        {"source": _sources(frame), "start": window_starts(frame["timestamp"], window_seconds)}
    )
    counts = keys.groupby(["source", "start"]).size().reset_index(name="n")
    return {
        (str(source), pd.Timestamp(start)): int(n)
        for source, start, n in zip(counts["source"], counts["start"], counts["n"], strict=True)
    }


def _layer_window(group, total, calibration, alpha):
    count = int(len(group))
    min_score = float(group["score"].min())
    total = max(int(total), count)
    if calibration is None:
        # Without calibration every anomaly is significant.
        p_value, strong, significant = None, False, True
    else:
        fp_rate = calibration["fp_rate"]
        level = fp_rate if alpha == "auto" else alpha
        # Probability of at least `count` false positives among `total` records.
        p_value = float(binom.sf(count - 1, total, fp_rate))
        strong = min_score <= calibration["strong_threshold"]
        # Small tolerance: with one record the tail probability equals fp_rate exactly.
        significant = strong or p_value <= level * (1 + 1e-9)
    ids = group["id"].astype(int).tolist() if "id" in group else []
    return significant, {
        "count": count,
        "records": total,
        "min_score": min_score,
        "p_value": p_value,
        "strong": bool(strong),
        "record_ids": ids[:MAX_RECORD_IDS],
    }


def correlate(
    scored: Mapping[str, pd.DataFrame | None],
    window_seconds: float = 60,
    min_layers: int = 2,
    calibration: Mapping[str, Mapping[str, float]] | None = None,
    alpha: float | str = "auto",
    totals: Mapping[str, Mapping[tuple[str, pd.Timestamp], int]] | None = None,
    source_calibration: Mapping[str, Mapping[str, Mapping[str, float]]] | None = None,
) -> list[dict[str, Any]]:
    """
    Correlate anomalies across layers by time window.
    :param scored: Mapping of layer to a DataFrame with "timestamp", "score" and
        "is_anomaly" (and optionally "id"), as returned by score_records.
    :param window_seconds: Window length in seconds.
    :param min_layers: Significant layers needed to mark a window correlated.
    :param calibration: Optional mapping of layer to {"fp_rate", "strong_threshold"}
        from the layer's model. A layer without calibration treats any anomaly
        as significant.
    :param alpha: Significance level for the per-layer window test, or "auto"
        to use each layer's false positive rate.
    :param totals: Optional mapping of layer to {(source_id, window start): record count}.
        When omitted the counts are taken from `scored`, which must then hold
        every record, not only anomalies.
    :param source_calibration: Optional mapping of layer to {source_id: calibration}
        for sources scored by a device class model; other sources use `calibration`.
    :return: List of findings ordered by window start and source. Each finding
        has source_id, window_start and window_end (ISO strings), layers, layer_count,
        correlated, severity, and per_layer {layer: {count, records, min_score,
        p_value, strong, record_ids}} for the significant layers.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if not 1 <= min_layers <= len(LAYERS):
        raise ValueError(f"min_layers must be between 1 and {len(LAYERS)}")
    unknown = set(scored) - set(LAYERS)
    if unknown:
        raise ValueError(f"Unknown layer: {', '.join(sorted(unknown))}")
    calibration = calibration or {}
    source_calibration = source_calibration or {}

    window = pd.Timedelta(seconds=window_seconds)
    windows: dict[tuple[pd.Timestamp, str], dict[str, dict]] = {}
    for layer, frame in scored.items():
        if frame is None or frame.empty:
            continue
        layer_totals = (
            totals.get(layer, {}) if totals is not None else window_totals(frame, window_seconds)
        )
        anomalies = frame[frame["is_anomaly"].astype(bool)]
        if anomalies.empty:
            continue
        keys = [
            _sources(anomalies).values,
            window_starts(anomalies["timestamp"], window_seconds).values,
        ]
        overrides = source_calibration.get(layer, {})
        for key, group in anomalies.groupby(keys):
            raw_source, raw_start = key
            source, start = str(raw_source), pd.Timestamp(str(raw_start))
            layer_calibration = overrides.get(source, calibration.get(layer))
            significant, stats = _layer_window(
                group, layer_totals.get((source, start), 0), layer_calibration, alpha
            )
            if significant:
                windows.setdefault((start, source), {})[layer] = stats

    findings = []
    for start, source in sorted(windows):
        per_layer = windows[(start, source)]
        layers = [layer for layer in LAYERS if layer in per_layer]
        findings.append(
            {
                "source_id": source,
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
    logger.info("Correlation: %d windows with findings, %d correlated", len(findings), correlated)
    return findings
