"""
Cross-layer correlation of anomalies by event time.

Records from each layer are grouped into time windows of
CORRELATION_WINDOW_SECONDS, aligned to the Unix epoch. With
CORRELATION_MODE=tumbling (the default) windows are fixed and do not
overlap. With CORRELATION_MODE=sliding a window starts every quarter window,
so each record falls into four overlapping windows and any two anomalies at
most three quarters of a window apart share a window, wherever the
boundaries fall.

Within a window a layer is significant when either:

- its number of anomalous records is unlikely under the layer's false
  positive rate p (measured on held-out training data) given how many
  records the window holds: the binomial probability of that many or more
  false positives is at most alpha. The default of 1e-9 needs a deviation
  that persists over several records. With alpha "auto" (alpha = p) the
  count must be at least as surprising as a single false positive, so one
  anomalous record is significant in a window that holds no other, while a
  window of 5 to 60 records needs two at the default rate; or
- one of its records scores at or below the layer's strong-anomaly
  threshold, so a single severe anomaly is not lost in a busy window.

Records carry a source_id (the producing device, host or service; "unknown"
when not sent) and are correlated per source: layers of one source in the
same window correlate, different sources do not.

Every window with a significant layer becomes a finding; windows where at
least CORRELATION_MIN_LAYERS layers are significant are marked correlated.
Testing against the window's record count keeps the correlated false alarm
rate low when readings are frequent, where a plain "any anomaly in the
window" rule would fire on ordinary false positives. Overlapping sliding
windows are reduced to their best windows so that one attack is reported
once (see FindingMerger).

Single-layer findings are kept at low severity, since a spoofed sensor or a
quiet network intrusion may only show in one layer; one with a reading beyond
a configured physical limit is medium (see protego_cps.findings.beyond_limits).

An attack whose layers fall in different windows, spread over time or
stamped into different windows, would never correlate. With
CORRELATION_LOOKBACK_WINDOWS (see FindingLinker), the layers significant in a
source's findings up to that many windows before or after a finding count
towards its correlation and severity too (linked_layers), each finding
keeping its own window.

With tumbling windows, related anomalies either side of a window boundary
land in different windows. Sliding windows avoid that, at the cost of more
correlated false alarms when windows are busy, since unrelated anomalies
further apart can now share a window.
"""

import logging
from collections.abc import Callable, Mapping
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import binom

from protego_cps.findings import MAX_RECORD_IDS, finding_id, finding_severity
from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS

logger = logging.getLogger(__name__)

# Sliding windows start this many times per window length.
SLIDING_STEPS = 4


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
    """Count a layer's records per (source_id, start of a window_seconds bucket)."""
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


def _bucket_stats(anomalies, keys):
    """
    A layer's anomalies summed up per (source, bucket start), in one pass: a
    frame per bucket costs about a millisecond, which a flood of source ids
    multiplies (#127).
    :return: {(source, start): (count, repeated, beyond_limits, min_score, ids,
        outside_range, stuck, disagreeing, unexplained)},
        ids being the bucket's record ids in the frame's order, or None.
    """
    grouped = anomalies.groupby(keys)
    number = grouped.ngroup().to_numpy()
    order = np.argsort(number, kind="stable")
    index = grouped.size().index
    starts = np.r_[0, np.cumsum(np.bincount(number, minlength=len(index)))]
    scores = anomalies["score"].to_numpy(dtype=float)[order]

    def summed(column):
        if column not in anomalies:
            return None
        values = pd.to_numeric(anomalies[column], errors="coerce").fillna(0).to_numpy(dtype=float)
        return np.add.reduceat(values[order], starts[:-1])

    repeated, beyond = summed("repeated"), summed("beyond_limits")
    ranged, held = summed("outside_range"), summed("stuck")
    split, odd = summed("disagreeing"), summed("unexplained")
    ids = anomalies["id"].to_numpy()[order] if "id" in anomalies else None
    # The lowest score of each bucket, missing scores aside.
    lowest = np.fmin.reduceat(scores, starts[:-1])
    return {
        (str(source), pd.Timestamp(str(start))): (
            int(starts[i + 1] - starts[i]),
            int(repeated[i]) if repeated is not None else 0,
            int(beyond[i]) if beyond is not None else 0,
            float(lowest[i]),
            ids[starts[i] : starts[i + 1]] if ids is not None else None,
            int(ranged[i]) if ranged is not None else 0,
            int(held[i]) if held is not None else 0,
            int(split[i]) if split is not None else 0,
            int(odd[i]) if odd is not None else 0,
        )
        for i, (source, start) in enumerate(index)
    }


def _layer_window(parts, total, calibration, alpha, tails):
    """Judge one source's window in a layer from its buckets (see _bucket_stats)."""
    count = sum(part[0] for part in parts)
    repeated = sum(part[1] for part in parts)
    beyond = sum(part[2] for part in parts)
    ranged = sum(part[5] for part in parts)
    held = sum(part[6] for part in parts)
    split = sum(part[7] for part in parts)
    odd = sum(part[8] for part in parts)
    min_score = float(np.fmin.reduce([part[3] for part in parts]))
    total = max(int(total), count)
    if calibration is None:
        # Without calibration every anomaly is significant.
        p_value, strong, significant = None, False, True
    else:
        fp_rate = calibration["fp_rate"]
        level = fp_rate if alpha == "auto" else alpha
        # Probability of at least `count` false positives among `total` records.
        # Remembered within a call: many sources share the same counts, and
        # each evaluation of the distribution costs about 0.1 ms.
        key = (count, total, fp_rate)
        p_value = tails.get(key)
        if p_value is None:
            p_value = tails[key] = float(binom.sf(count - 1, total, fp_rate))
        # A replayed reading (see protego_cps.detection.repeats), one beyond its
        # field's physical limits, one outside the training range of a field
        # with a range alert, a stuck one (see protego_cps.detection.stuck), one
        # that disagrees with its paired field (see protego_cps.detection.pairs),
        # or one that the other fields do not explain (see
        # protego_cps.detection.crosscheck) counts as strong.
        strong = (
            min_score <= calibration["strong_threshold"]
            or repeated > 0
            or beyond > 0
            or ranged > 0
            or held > 0
            or split > 0
            or odd > 0
        )
        # Small tolerance: with one record the tail probability equals fp_rate exactly.
        significant = strong or p_value <= level * (1 + 1e-9)
    ids: list[int] = []
    if significant:
        for part in parts:
            if part[4] is not None and len(ids) < MAX_RECORD_IDS:
                ids.extend(int(i) for i in part[4][: MAX_RECORD_IDS - len(ids)])
    return significant, {
        "count": count,
        "records": total,
        "min_score": min_score,
        "p_value": p_value,
        "strong": bool(strong),
        "repeated": repeated,
        "beyond_limits": beyond,
        "outside_range": ranged,
        "stuck": held,
        "disagreeing": split,
        "unexplained": odd,
        "record_ids": ids,
    }


def _hop(window_seconds, hop_seconds):
    hop = window_seconds if hop_seconds is None else hop_seconds
    if hop <= 0:
        raise ValueError("hop_seconds must be positive")
    steps = round(window_seconds / hop)
    if steps < 1 or abs(steps * hop - window_seconds) > 1e-9 * window_seconds:
        raise ValueError("window_seconds must be a whole multiple of hop_seconds")
    return hop, steps


def window_findings(
    scored: Mapping[str, pd.DataFrame | None],
    window_seconds: float = 60,
    min_layers: int = 2,
    calibration: Mapping[str, Mapping[str, float]] | None = None,
    alpha: float | str = "auto",
    totals: Mapping[str, Mapping[tuple[str, pd.Timestamp], int]] | None = None,
    source_calibration: Mapping[str, Mapping[str, Mapping[str, float]]] | None = None,
    hop_seconds: float | None = None,
    include: Callable[[pd.Timestamp], bool] | None = None,
) -> list[dict[str, Any]]:
    """
    Evaluate every window that holds an anomaly, without merging overlapping windows.

    Windows start on a grid of hop_seconds (default window_seconds: tumbling
    windows) and are window_seconds long, so with a smaller hop each record
    falls into window_seconds / hop_seconds overlapping windows.
    :param totals: Record counts per (source_id, bucket start), where buckets are
        hop_seconds long (see window_totals); computed from `scored` if omitted.
    :param include: Optional predicate on a window start; only matching windows
        are evaluated.
    :return: One finding per (window, source) with a significant layer; see correlate().
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if not 1 <= min_layers <= len(LAYERS):
        raise ValueError(f"min_layers must be between 1 and {len(LAYERS)}")
    unknown = set(scored) - set(LAYERS)
    if unknown:
        raise ValueError(f"Unknown layer: {', '.join(sorted(unknown))}")
    hop, steps = _hop(window_seconds, hop_seconds)
    calibration = calibration or {}
    source_calibration = source_calibration or {}

    window = pd.Timedelta(seconds=window_seconds)
    hop_delta = pd.Timedelta(seconds=hop)
    windows: dict[tuple[pd.Timestamp, str], dict[str, dict]] = {}
    tails: dict[tuple[int, int, float], float] = {}
    for layer, frame in scored.items():
        if frame is None or frame.empty:
            continue
        layer_totals = totals.get(layer, {}) if totals is not None else window_totals(frame, hop)
        anomalies = frame[frame["is_anomaly"].astype(bool)]
        if anomalies.empty:
            continue
        keys = [_sources(anomalies).values, window_starts(anomalies["timestamp"], hop).values]
        buckets = _bucket_stats(anomalies, keys)
        candidates = sorted(
            {
                (source, start - j * hop_delta)
                for source, start in buckets
                for j in range(steps)
                if include is None or include(start - j * hop_delta)
            }
        )
        overrides = source_calibration.get(layer, {})
        for source, start in candidates:
            members = [start + i * hop_delta for i in range(steps)]
            parts = [buckets[(source, m)] for m in members if (source, m) in buckets]
            total = sum(layer_totals.get((source, m), 0) for m in members)
            layer_calibration = overrides.get(source, calibration.get(layer))
            significant, stats = _layer_window(parts, total, layer_calibration, alpha, tails)
            if significant:
                windows.setdefault((start, source), {})[layer] = stats

    findings = []
    for start, source in sorted(windows):
        per_layer = windows[(start, source)]
        layers = [layer for layer in LAYERS if layer in per_layer]
        finding = {
            "source_id": source,
            "window_start": start.isoformat(),
            "window_end": (start + window).isoformat(),
            "layers": layers,
            "layer_count": len(layers),
            "correlated": len(layers) >= min_layers,
            "per_layer": {layer: per_layer[layer] for layer in layers},
        }
        finding["severity"] = finding_severity(finding)
        findings.append(finding)
    return findings


def _rank(finding):
    anomalies = sum(stats["count"] for stats in finding["per_layer"].values())
    return (-finding["layer_count"], anomalies, finding["window_start"])


def _select(group, window):
    """
    Keep the best windows of a group of overlapping windows.

    Windows are taken best first (most significant layers, then fewest
    anomalous records, so unrelated anomalies nearby are left out, then
    earliest), and a window is kept unless it overlaps one already kept.
    """
    kept: list[dict[str, Any]] = []
    for finding in sorted(group, key=_rank):
        start = pd.Timestamp(finding["window_start"])
        if all(abs(start - pd.Timestamp(k["window_start"])) >= window for k in kept):
            kept.append(finding)
    return sorted(kept, key=lambda f: f["window_start"])


class FindingMerger:
    """
    Report each anomaly once when windows overlap.

    Sliding windows put each record into several windows, so one attack can
    make several overlapping windows significant. Findings are added in
    window-start order and grouped per source into chains of overlapping
    windows (starts less than window_seconds apart). A completed chain is
    reduced to its best windows: most significant layers first, then fewest
    anomalous records, then earliest, dropping any window that overlaps one
    already kept. Tumbling windows never overlap, so their findings pass
    through unchanged.
    """

    def __init__(self, window_seconds: float, hop_seconds: float | None = None):
        self.window = pd.Timedelta(seconds=window_seconds)
        hop, _ = _hop(window_seconds, hop_seconds)
        self.hop = pd.Timedelta(seconds=hop)
        self._chains: dict[str, list[dict[str, Any]]] = {}

    def add(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add findings; :return: merged findings for chains that another window ended."""
        emitted = []
        for finding in sorted(findings, key=lambda f: (f["window_start"], f["source_id"])):
            chain = self._chains.get(finding["source_id"])
            start = pd.Timestamp(finding["window_start"])
            if chain and start - pd.Timestamp(chain[-1]["window_start"]) < self.window:
                chain.append(finding)
                continue
            if chain:
                emitted.extend(_select(chain, self.window))
            self._chains[finding["source_id"]] = [finding]
        return emitted

    def state(self) -> dict[str, list[dict[str, Any]]]:
        """The chains still held back, per source (JSON-serializable)."""
        return {source: list(chain) for source, chain in self._chains.items()}

    def restore(self, chains: Mapping[str, list[dict[str, Any]]]) -> None:
        """Replace the held chains, for example from a saved checkpoint."""
        self._chains = {str(source): list(chain) for source, chain in chains.items() if chain}

    def flush(self, horizon: pd.Timestamp | None = None) -> list[dict[str, Any]]:
        """
        Emit chains that no later window can extend.
        :param horizon: Start of the last window that has been evaluated; None emits all.
        """
        emitted = []
        for source in sorted(self._chains):
            chain = self._chains[source]
            last = pd.Timestamp(chain[-1]["window_start"])
            if horizon is None or last + self.window - self.hop <= horizon:
                emitted.extend(_select(chain, self.window))
                del self._chains[source]
        return sorted(emitted, key=lambda f: (f["window_start"], f["source_id"]))


def correlate(
    scored: Mapping[str, pd.DataFrame | None],
    window_seconds: float = 60,
    min_layers: int = 2,
    calibration: Mapping[str, Mapping[str, float]] | None = None,
    alpha: float | str = "auto",
    totals: Mapping[str, Mapping[tuple[str, pd.Timestamp], int]] | None = None,
    source_calibration: Mapping[str, Mapping[str, Mapping[str, float]]] | None = None,
    hop_seconds: float | None = None,
    lookback_windows: int = 0,
) -> list[dict[str, Any]]:
    """
    Correlate anomalies across layers by time window.
    :param scored: Mapping of layer to a DataFrame with "timestamp", "score" and
        "is_anomaly" (and optionally "id" and "source_id"), as returned by score_records.
    :param window_seconds: Window length in seconds.
    :param min_layers: Significant layers needed to mark a window correlated.
    :param calibration: Optional mapping of layer to {"fp_rate", "strong_threshold"}
        from the layer's model. A layer without calibration treats any anomaly
        as significant.
    :param alpha: Significance level for the per-layer window test, or "auto"
        to use each layer's false positive rate.
    :param totals: Optional mapping of layer to {(source_id, bucket start): record count},
        with buckets hop_seconds long. When omitted the counts are taken from
        `scored`, which must then hold every record, not only anomalies.
    :param source_calibration: Optional mapping of layer to {source_id: calibration}
        for sources scored by a device class model; other sources use `calibration`.
    :param hop_seconds: Distance between window starts; defaults to window_seconds
        (tumbling windows). A smaller hop gives sliding windows; of overlapping
        windows only the best are reported (see FindingMerger).
    :param lookback_windows: Link each source's findings this many windows
        apart (see FindingLinker); 0 links none.
    :return: List of findings ordered by window start and source. Each finding
        has source_id, window_start and window_end (ISO strings), layers, layer_count,
        correlated, severity, and per_layer {layer: {count, records, min_score,
        p_value, strong, record_ids}} for the significant layers.
    """
    findings = window_findings(
        scored,
        window_seconds,
        min_layers,
        calibration=calibration,
        alpha=alpha,
        totals=totals,
        source_calibration=source_calibration,
        hop_seconds=hop_seconds,
    )
    merger = FindingMerger(window_seconds, hop_seconds)
    merged = merger.add(findings) + merger.flush()
    merged.sort(key=lambda f: (f["window_start"], f["source_id"]))
    hop, _ = _hop(window_seconds, hop_seconds)
    linker = FindingLinker(
        window_seconds,
        lookback_windows,
        min_layers,
        "sliding" if hop < window_seconds else "tumbling",
    )
    merged = linker.link(merged)
    correlated = sum(f["correlated"] for f in merged)
    logger.info("Correlation: %d windows with findings, %d correlated", len(merged), correlated)
    return merged


class FindingLinker:
    """
    Link a source's findings across nearby windows.

    Each finding is compared with the source's findings whose windows start
    at most lookback_windows windows before or after its own, among those
    linked so far (later findings, as of late records, link back to earlier
    ones and earlier ones forward). Their significant layers that the finding
    lacks become its linked_layers, with their finding ids in
    linked_findings; together with its own layers they count towards
    `correlated` (at least min_layers) and severity. Only findings with a
    significant layer of their own are linked: one that only reports a
    silence (see protego_cps.detection.silence) is not. Findings are kept for
    lookback_windows windows behind the latest, for at most max_sources
    sources, those seen longest ago dropped first.
    """

    def __init__(
        self,
        window_seconds: float,
        lookback_windows: int,
        min_layers: int,
        mode: str = "tumbling",
        max_sources: int = 10_000,
    ):
        self.window = pd.Timedelta(seconds=window_seconds)
        self.lookback = lookback_windows
        self.min_layers = min_layers
        self.mode = mode
        self.max_sources = max_sources
        # Per source: [window_start (ISO), window_end (ISO), [layers]].
        self._recent: dict[str, list[list[Any]]] = {}

    def link(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add linked_layers and linked_findings to findings, and update correlated and severity."""
        if not self.lookback:
            return findings
        span = self.lookback * self.window
        for f in sorted(findings, key=lambda f: f["window_start"]):
            if not f["layers"]:
                continue
            source = f["source_id"]
            start = pd.Timestamp(f["window_start"])
            recent = self._recent.setdefault(source, [])
            own = set(f["layers"])
            linked: set[str] = set(f.get("linked_layers") or ())
            ids = list(f.get("linked_findings") or ())
            for other_start, other_end, layers in recent:
                if other_start == f["window_start"]:
                    continue
                if abs(pd.Timestamp(other_start) - start) > span:
                    continue
                extra = set(layers) - own
                if extra:
                    linked |= extra
                    other = finding_id(source, other_start, other_end, self.mode)
                    if other not in ids:
                        ids.append(other)
            if linked:
                f["linked_layers"] = [layer for layer in LAYERS if layer in linked]
                f["linked_findings"] = ids
                f["correlated"] = bool(f["correlated"]) or len(own | linked) >= self.min_layers
                f["severity"] = finding_severity(f)
            recent.append([f["window_start"], f["window_end"], list(f["layers"])])
        self._prune()
        return findings

    def _prune(self):
        latest = max(
            (pd.Timestamp(r[0]) for recent in self._recent.values() for r in recent),
            default=None,
        )
        if latest is None:
            return
        horizon = latest - self.lookback * self.window
        for source in list(self._recent):
            kept = [r for r in self._recent[source] if pd.Timestamp(r[0]) >= horizon]
            if kept:
                self._recent[source] = kept
            else:
                del self._recent[source]
        if len(self._recent) > self.max_sources:
            newest = {s: max(r[0] for r in recent) for s, recent in self._recent.items()}
            for source in sorted(newest, key=newest.__getitem__)[
                : len(self._recent) - self.max_sources
            ]:
                del self._recent[source]

    def state(self) -> dict[str, Any]:
        """The findings kept, JSON-serializable, for the detection checkpoint."""
        return {"lookback": self.lookback, "recent": self._recent}

    def restore(self, saved: Any) -> bool:
        """
        Continue from state(); a state saved with another lookback, or malformed,
        is not used. :return: Whether it was used.
        """
        if not isinstance(saved, Mapping) or saved.get("lookback") != self.lookback:
            return False
        recent = saved.get("recent")
        if not isinstance(recent, Mapping):
            return False
        restored: dict[str, list[list[Any]]] = {}
        for source, entries in recent.items():
            if not isinstance(entries, list):
                return False
            for entry in entries:
                valid = (
                    isinstance(entry, list)
                    and len(entry) == 3
                    and all(isinstance(x, str) for x in entry[:2])
                    and isinstance(entry[2], list)
                    and all(layer in LAYERS for layer in entry[2])
                )
                if not valid:
                    return False
                try:
                    pd.Timestamp(entry[0])
                except (ValueError, TypeError):
                    return False
            restored[str(source)] = [list(e) for e in entries]
        self._recent = restored
        self._prune()
        return True


def hop_seconds(correlation: Mapping[str, Any]) -> float:
    """Distance between window starts for CORRELATION settings (mode and window_seconds)."""
    window = correlation["window_seconds"]
    return window / SLIDING_STEPS if correlation.get("mode", "tumbling") == "sliding" else window
