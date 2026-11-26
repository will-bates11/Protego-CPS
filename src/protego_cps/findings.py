"""
Finding identity and merging.

A finding is identified by its source, window and correlation mode, not by
its content: evaluating the same window again, from a restart, a replay or
records that arrived late, produces the same finding id. Storage keeps one
row per id and merges new evidence into it:

- layers become the union of both findings' significant layers;
- per layer, the stronger evidence is kept (a strong anomaly first, then the
  lower tail probability), and the anomalous record ids of both are listed,
  up to MAX_RECORD_IDS;
- silent_layers, the layers its source sent nothing in during the window
  (see protego_cps.detection.silence), become the union of both, as do
  linked_layers and linked_findings, from the source's nearby windows (see
  protego_cps.detection.correlation.FindingLinker);
- layer_count is recomputed from the merged layers, correlated from them and
  the linked layers (once correlated, a finding stays so), and severity from
  all three (see finding_severity);
- revision increases, and revised_at is set, only when the merged content
  differs from what was stored. Re-evaluating identical evidence changes
  nothing.
- alert_revision is the latest revision worth alerting on: the first one, or
  a later one that raised severity or made the finding correlated. Exporters
  deliver a finding when their last delivered revision is below it. When
  findings are grouped into incidents, storage replaces this with the
  incident's rule (see protego_cps.incidents), and a finding that is not
  alerted on has none.

The id deliberately leaves out the layers and the model versions: a late
anomaly in another layer, or a retrained model, revises the incident
instead of creating a second one.
"""

import hashlib
from dataclasses import dataclass
from typing import Any

from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS

FINDING_ID_DOMAIN = "protego-cps.finding.v1"
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
# Record ids kept per layer in a finding; the count is always exact.
MAX_RECORD_IDS = 100
# Kinds of finding: anomalies of a source, and the loss and recovery of a whole
# layer's feed (see protego_cps.detection.feed). Feed events are stored once,
# outside incidents, and delivered by every exporter whatever its minimum
# severity, so a recovery always follows its loss.
ANOMALY = "anomaly"
FEED_LOST = "feed_lost"
FEED_RESTORED = "feed_restored"
FEED_KINDS = (FEED_LOST, FEED_RESTORED)
# A flood of source ids never seen before, beyond DETECT_MAX_NEW_SOURCES (see
# protego_cps.detection.new_sources): stored once per flood, outside incidents,
# and revised in place while the flood goes on.
SOURCE_FLOOD = "source_flood"
# Stored records the detection service could not score, because scoring them
# raised (see DetectionService._score_isolating): skipped, and reported once
# per layer and cycle, outside incidents, so that a defect in scoring neither
# stops detection for every source nor hides the records that triggered it.
SCORING_FAILED = "scoring_failed"
# Findings that are not about one source.
SERVICE_KINDS = (*FEED_KINDS, SOURCE_FLOOD, SCORING_FAILED)


def is_feed_event(finding: Any) -> bool:
    return isinstance(finding, dict) and finding.get("kind") in FEED_KINDS


def is_source_flood(finding: Any) -> bool:
    return isinstance(finding, dict) and finding.get("kind") == SOURCE_FLOOD


def is_scoring_failure(finding: Any) -> bool:
    return isinstance(finding, dict) and finding.get("kind") == SCORING_FAILED


def is_service_event(finding: Any) -> bool:
    """Whether a finding is about the service's input as a whole, not about one source."""
    return isinstance(finding, dict) and finding.get("kind") in SERVICE_KINDS


def severity(layer_count: int) -> str:
    """Severity by the number of layers involved: significant, or silent (see merge_findings)."""
    if layer_count >= len(LAYERS):
        return "high"
    if layer_count >= 2:
        return "medium"
    return "low"


def finding_severity(finding: dict[str, Any]) -> str:
    """
    Severity of a finding by the layers involved: significant, silent (see
    protego_cps.detection.silence) and linked from nearby windows (see
    protego_cps.detection.correlation.FindingLinker). One layer is low, two
    medium, all three high; a reading beyond a physical limit makes it at
    least medium (see beyond_limits).
    """
    involved = (
        set(finding.get("layers") or ())
        | set(finding.get("silent_layers") or ())
        | set(finding.get("linked_layers") or ())
    )
    by_layers = severity(len(involved))
    if by_layers == "low" and beyond_limits(finding):
        return "medium"
    return by_layers


def beyond_limits(finding: dict[str, Any]) -> bool:
    """
    Whether a record of the finding has a reading beyond a configured physical
    limit (see "Physical limits" in docs/DETECTION.md). The site declared such a
    reading impossible, so it is a fault or a manipulation whatever the other
    layers show, and the finding is at least medium (issue #148).
    """
    per_layer = finding.get("per_layer") or {}
    return any((stats or {}).get("beyond_limits") for stats in per_layer.values())


def finding_id(source_id: str | None, window_start: str, window_end: str, mode: str) -> str:
    """
    The stable id of the finding for one source, window and correlation mode.

    SHA-256 over the fields joined with "|"; the migration that assigned ids
    to existing findings (0005) computes the same value in SQL.
    """
    parts = [FINDING_ID_DOMAIN, source_id or DEFAULT_SOURCE_ID, window_start, window_end, mode]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _strength(stats: dict[str, Any]) -> tuple[int, float]:
    p_value = stats.get("p_value")
    return (0 if stats.get("strong") else 1, 1.0 if p_value is None else float(p_value))


def _merge_layer(existing: dict[str, Any] | None, new: dict[str, Any] | None) -> dict[str, Any]:
    candidates: list[dict[str, Any]] = [s for s in (existing, new) if s is not None]
    strongest = min(candidates, key=_strength)
    best = dict(strongest)
    ids: list[int] = []
    for stats in [best, *candidates]:
        for record_id in stats.get("record_ids", []):
            if record_id not in ids:
                ids.append(record_id)
    best["record_ids"] = ids[:MAX_RECORD_IDS]
    # Severity depends on it (see beyond_limits): a revision with stronger
    # evidence of another kind must not drop the limit violation.
    if any("beyond_limits" in stats for stats in candidates):
        best["beyond_limits"] = max(int(stats.get("beyond_limits") or 0) for stats in candidates)
    return best


def merge_findings(
    existing: dict[str, Any], new: dict[str, Any], min_layers: int, now: str
) -> dict[str, Any] | None:
    """
    Merge new evidence for the same finding id into the stored finding.
    :param min_layers: Significant layers needed for a finding to be correlated.
    :param now: ISO timestamp recorded as revised_at when the content changes.
    :return: The merged finding, or None when the stored finding already holds
        this evidence.
    """
    old_layers = existing.get("per_layer", {})
    new_layers = new.get("per_layer", {})
    layers = [layer for layer in LAYERS if layer in old_layers or layer in new_layers]
    per_layer = {
        layer: _merge_layer(old_layers.get(layer), new_layers.get(layer)) for layer in layers
    }

    def union(key):
        old = existing.get(key) or []
        added = new.get(key) or []
        return [layer for layer in LAYERS if layer in old or layer in added]

    silent = union("silent_layers")
    linked = union("linked_layers")
    linked_ids = list(existing.get("linked_findings") or [])
    linked_ids += [i for i in new.get("linked_findings") or [] if i not in linked_ids]
    if (
        layers == existing.get("layers")
        and per_layer == old_layers
        and silent == [layer for layer in LAYERS if layer in (existing.get("silent_layers") or [])]
        and linked == [layer for layer in LAYERS if layer in (existing.get("linked_layers") or [])]
        and linked_ids == list(existing.get("linked_findings") or [])
    ):
        return None
    merged = dict(existing)
    merged["layers"] = layers
    merged["per_layer"] = per_layer
    merged["layer_count"] = len(layers)
    merged["correlated"] = (
        bool(existing.get("correlated")) or len(set(layers) | set(linked)) >= min_layers
    )
    if silent or "silent_layers" in existing or "silent_layers" in new:
        merged["silent_layers"] = silent
    if linked or "linked_layers" in existing or "linked_layers" in new:
        merged["linked_layers"] = linked
        merged["linked_findings"] = linked_ids
    merged["severity"] = finding_severity(merged)
    # The first model to score a layer stays recorded, as with model_versions.
    for key in ("model_versions", "model_runs"):
        if key == "model_versions" or key in existing or key in new:
            known = dict(new.get(key) or {})
            known.update(existing.get(key) or {})
            merged[key] = known
    merged["revision"] = int(existing.get("revision", 1)) + 1
    merged["revised_at"] = now
    # The revision to alert on: this one if it raised severity or made the
    # finding correlated, otherwise the one alerted on before.
    if escalated(existing, merged):
        merged["alert_revision"] = merged["revision"]
    else:
        # None when the finding joined an incident without an alert (see
        # protego_cps.incidents) and grouping has since been turned off.
        previous = existing.get("alert_revision", existing.get("revision", 1))
        merged["alert_revision"] = None if previous is None else int(previous)
    return merged


def escalated(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """Whether a revision raised the severity or made the finding correlated."""
    return SEVERITY_RANK[after["severity"]] > SEVERITY_RANK[before["severity"]] or (
        bool(after.get("correlated")) and not before.get("correlated")
    )


@dataclass
class StoredFinding:
    """
    What storing a finding did.
    :ivar status: "new", "revised" (merged into a stored finding and changed it) or
        "unchanged" (the stored finding already held this evidence).
    :ivar finding: The finding as stored.
    :ivar previous: The stored finding before a revision.
    :ivar incident: For a new finding grouped into incidents, "opened" when it
        opened one and "joined" when it joined one (see protego_cps.incidents).
    """

    status: str
    finding: dict[str, Any]
    previous: dict[str, Any] | None = None
    incident: str | None = None

    @property
    def alerted(self) -> bool:
        """Whether this revision of the finding is to be alerted on."""
        alert_revision = self.finding.get("alert_revision")
        return (
            self.status != "unchanged"
            and alert_revision is not None
            and int(alert_revision) == int(self.finding.get("revision", 1))
        )
