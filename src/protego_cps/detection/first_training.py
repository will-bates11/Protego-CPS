"""
A report on the first training of a model (issue #105).

Retraining is guarded by the model in service (see
protego_cps.detection.screening), but the first training has none: whatever
its window holds becomes normal for it and for every later model, which
screening then protects. An attacker active during commissioning, a faulty
sensor or a test run left in the data is learned silently.

Nothing in the records alone tells such a window apart from normal operation,
so the first training is not refused. It reports what stands out instead, in
the new model's signed provenance ("first_training") and as warnings, for an
operator to check before relying on the model:

- sources whose training records the new model itself flags far more often
  than the other sources' (FLAGGED_RATIO times their share, and at least
  MIN_FLAGGED records): unusual data concentrated in a source;
- gaps: a source's longest pause between records, when it is at least
  GAP_RATIO times its usual interval, so part of the window is missing;
- flat lines: a field of a source that holds one value for at least
  FLAT_SHARE of the source's records (and MIN_FLAT records) while it takes
  other values elsewhere, as a frozen or replaced sensor does.

Each list keeps at most MAX_ITEMS entries, the most striking first, with the
full count beside it, so the manifest stays small.
"""

import logging
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.feature_config import LayerFeatures
from protego_cps.processing.features import add_history, score_records

FLAGGED_RATIO = 5.0
MIN_FLAGGED = 5
GAP_RATIO = 60.0
FLAT_SHARE = 0.25
MIN_FLAT = 100
MAX_ITEMS = 10

logger = logging.getLogger(__name__)


def _sources(records: pd.DataFrame) -> pd.Series:
    if "source_id" not in records:
        return pd.Series("unknown", index=records.index)
    return records["source_id"].fillna("unknown").astype(str)


def _flagged(records, pipeline, layer, features):
    frame = records
    if not all(name in frame.columns for name in features.history_names()):
        frame = add_history(frame, layer, features)
    flags = score_records(pipeline, frame)["is_anomaly"].to_numpy(dtype=bool)
    sources = _sources(records).to_numpy()
    total, overall = int(flags.sum()), float(flags.mean()) if len(flags) else 0.0
    noted: list[dict[str, Any]] = []
    for source in pd.unique(sources):
        rows = sources == source
        size, count = int(rows.sum()), int(flags[rows].sum())
        if size == len(flags):
            break  # a single source: no rest to compare it with
        share = count / size
        # Compared with the other sources, not all records: a source that is
        # most of the window would otherwise hide in its own share.
        rest = (total - count) / (len(flags) - size)
        if count >= MIN_FLAGGED and share >= FLAGGED_RATIO * rest:
            noted.append(
                {
                    "source": str(source),
                    "records": size,
                    "flagged": count,
                    "share": round(share, 6),
                    "share_of_the_rest": round(rest, 6),
                }
            )
    noted.sort(key=lambda item: (-item["share"], item["source"]))
    return overall, noted


def _gaps(records):
    if "timestamp" not in records:
        return []
    noted: list[dict[str, Any]] = []
    times = pd.to_datetime(records["timestamp"])
    for source, stamps in times.groupby(_sources(records), sort=False):
        ordered = np.sort(stamps.to_numpy(dtype="datetime64[ns]")).astype(np.int64)
        if len(ordered) < 3:
            continue
        steps = np.diff(ordered)
        usual = float(np.median(steps))
        longest = int(steps.max())
        if usual > 0 and longest >= GAP_RATIO * usual:
            at = int(np.argmax(steps))
            noted.append(
                {
                    "source": str(source),
                    "longest_gap_seconds": round(longest / 1e9, 3),
                    "usual_interval_seconds": round(usual / 1e9, 3),
                    "after": pd.Timestamp(ordered[at]).isoformat(),
                }
            )
    noted.sort(key=lambda item: (-item["longest_gap_seconds"], item["source"]))
    return noted


def _flat(records, fields):
    noted: list[dict[str, Any]] = []
    ordered = records.sort_values("timestamp") if "timestamp" in records else records
    for source, group in ordered.groupby(_sources(ordered), sort=False):
        n = len(group)
        for field in fields:
            if field not in group:
                continue
            values = pd.to_numeric(group[field], errors="coerce").to_numpy(dtype=float)
            if np.isnan(values).all() or np.nanmin(values) == np.nanmax(values):
                continue  # constant throughout: nothing it moved away from
            # Longest run of one value, NaN never equal to anything.
            same = np.concatenate([[False], values[1:] == values[:-1]])
            run_ids = np.cumsum(~same)
            lengths = np.bincount(run_ids)
            longest = int(lengths.max())
            if longest >= MIN_FLAT and longest >= FLAT_SHARE * n:
                start = int(np.flatnonzero(run_ids == int(lengths.argmax()))[0])
                noted.append(
                    {
                        "source": str(source),
                        "field": field,
                        "records": longest,
                        "share": round(longest / n, 4),
                        "value": float(values[start]),
                        "since": (
                            pd.Timestamp(group["timestamp"].iloc[start]).isoformat()
                            if "timestamp" in group
                            else None
                        ),
                    }
                )
    noted.sort(key=lambda item: (-item["share"], item["source"], item["field"]))
    return noted


def _capped(items):
    return {"count": len(items), "items": items[:MAX_ITEMS]}


def report(
    records: pd.DataFrame, pipeline: Any, layer: str, features: LayerFeatures
) -> dict[str, Any]:
    """
    What stands out in a first training (see the module docstring).
    :param records: The records the model was trained on.
    :param pipeline: The model trained on them.
    """
    overall, flagged = _flagged(records, pipeline, layer, features)
    return {
        "records": int(len(records)),
        "sources": int(_sources(records).nunique()),
        "flagged_share": round(overall, 6),
        "flagged_sources": _capped(flagged),
        "gaps": _capped(_gaps(records)),
        "flat_lines": _capped(_flat(records, list(features.fields))),
    }


def log(label: str, result: dict[str, Any]) -> None:
    """Warn about what the report found, or say that nothing stood out."""
    flagged, gaps, flat = result["flagged_sources"], result["gaps"], result["flat_lines"]
    if not (flagged["count"] or gaps["count"] or flat["count"]):
        logger.info(
            "%s: first training, no model in service to screen with; nothing stood out in "
            "its %d records (report in the model's provenance)",
            label,
            result["records"],
        )
        return

    def names(part, key="source"):
        shown = ", ".join(
            f"{item[key]}" + (f" ({item['field']})" if "field" in item else "")
            for item in part["items"]
        )
        more = part["count"] - len(part["items"])
        return shown + (f" and {more} more" if more > 0 else "")

    found = []
    if flagged["count"]:
        found.append(f"sources the new model flags unusually often: {names(flagged)}")
    if gaps["count"]:
        found.append(f"long gaps in the records of: {names(gaps)}")
    if flat["count"]:
        found.append(f"fields holding one value for long: {names(flat)}")
    logger.warning(
        "%s: first training, no model in service to screen with; check the training window "
        "before relying on the model, since what it holds becomes normal: %s",
        label,
        "; ".join(found),
    )
