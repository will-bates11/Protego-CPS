"""
Incidents: a source's findings close together in time, alerted on as one.

An anomaly that lasts many correlation windows produces a finding per window.
Alerting on each would page an operator once per window, so findings are
grouped into incidents as they are stored:

- a finding joins an incident of the same source when its window starts no
  later than `gap` after the incident's last window ends, and ends no earlier
  than `gap` before its first window starts. With a gap of one window, findings
  in consecutive windows, or with one quiet window between them, are one
  incident. A finding that reaches several incidents (a late finding between
  two) joins the earliest; incidents are never merged, because their alerts may
  already have been delivered;
- otherwise the finding opens a new incident;
- an incident's severity is the highest of its findings', and it is correlated
  once any of its findings is.

Only a finding that opens an incident, or that raises the incident's severity
or makes it correlated (when it joins, or when a later revision of it does),
is alerted on. The other findings are stored in full but not alerted on.

The incident id is derived from the id of the finding that opened it, so
storing the same findings again (after a restart or a replay) gives the same
incidents. The dataset evaluation counts false alarm episodes with group(),
which applies the same rule to findings in time order.
"""

import hashlib
from dataclasses import dataclass
from typing import Any

import pandas as pd

from protego_cps.findings import SEVERITY_RANK
from protego_cps.layers import DEFAULT_SOURCE_ID

INCIDENT_ID_DOMAIN = "protego-cps.incident.v1"
OPENED = "opened"
ESCALATED = "escalated"


def incident_id(opening_finding_id: str) -> str:
    """The id of the incident a finding opened."""
    return hashlib.sha256(f"{INCIDENT_ID_DOMAIN}|{opening_finding_id}".encode()).hexdigest()


def source_of(finding: dict[str, Any]) -> str:
    """The source a finding's incident is kept for; findings without one share the default."""
    return finding.get("source_id") or DEFAULT_SOURCE_ID


def _time(value: Any) -> pd.Timestamp:
    return pd.Timestamp(value)


def reaches(incident: dict[str, Any], finding: dict[str, Any], gap: pd.Timedelta) -> bool:
    """Whether a finding's window is within `gap` of an incident's windows."""
    return _time(finding["window_start"]) <= _time(incident["last_window_end"]) + gap and _time(
        finding["window_end"]
    ) + gap >= _time(incident["first_window_start"])


def choose(
    incidents: list[dict[str, Any]], finding: dict[str, Any], gap: pd.Timedelta
) -> dict[str, Any] | None:
    """The earliest of a source's incidents that the finding reaches, or None."""
    reached = [i for i in incidents if reaches(i, finding, gap)]
    if not reached:
        return None
    return min(reached, key=lambda i: (_time(i["first_window_start"]), i["incident_id"]))


def _escalates(incident: dict[str, Any], finding: dict[str, Any]) -> bool:
    return SEVERITY_RANK[finding["severity"]] > SEVERITY_RANK[incident["severity"]] or (
        bool(finding.get("correlated")) and not incident["correlated"]
    )


def _absorb(incident: dict[str, Any], finding: dict[str, Any], new: bool) -> dict[str, Any]:
    updated = dict(incident)
    updated["first_window_start"] = min(
        _time(incident["first_window_start"]), _time(finding["window_start"])
    ).isoformat()
    updated["last_window_end"] = max(
        _time(incident["last_window_end"]), _time(finding["window_end"])
    ).isoformat()
    if SEVERITY_RANK[finding["severity"]] > SEVERITY_RANK[incident["severity"]]:
        updated["severity"] = finding["severity"]
    updated["correlated"] = bool(incident["correlated"]) or bool(finding.get("correlated"))
    if new:
        updated["findings"] = int(incident["findings"]) + 1
    return updated


@dataclass
class Grouping:
    """
    Where a finding went.
    :ivar incident: The incident as it should be stored.
    :ivar opened: Whether the finding opened the incident (a new incident row).
    :ivar reason: OPENED or ESCALATED when this finding revision is alerted on, else None.
    """

    incident: dict[str, Any]
    opened: bool
    reason: str | None


def group_new(finding: dict[str, Any], candidate: dict[str, Any] | None) -> Grouping:
    """
    Group a finding stored for the first time.
    :param candidate: The incident chosen for it (see choose), or None.
    """
    if candidate is None:
        incident = {
            "incident_id": incident_id(finding["finding_id"]),
            "source_id": source_of(finding),
            "first_window_start": _time(finding["window_start"]).isoformat(),
            "last_window_end": _time(finding["window_end"]).isoformat(),
            "severity": finding["severity"],
            "correlated": bool(finding.get("correlated")),
            "findings": 1,
            "opened_by": finding["finding_id"],
        }
        return Grouping(incident, True, OPENED)
    reason = ESCALATED if _escalates(candidate, finding) else None
    return Grouping(_absorb(candidate, finding, new=True), False, reason)


def group_revision(merged: dict[str, Any], incident: dict[str, Any]) -> Grouping:
    """Update a finding's incident with a revision of that finding."""
    reason = ESCALATED if _escalates(incident, merged) else None
    return Grouping(_absorb(incident, merged, new=False), False, reason)


def label(finding: dict[str, Any], grouping: Grouping, previous: dict[str, Any] | None) -> None:
    """
    Record the grouping in a finding: its incident, and which revision to alert on.
    :param previous: The stored finding when `finding` is a revision of it.
    """
    finding["incident_id"] = grouping.incident["incident_id"]
    if grouping.reason is not None:
        finding["alert_revision"] = int(finding.get("revision", 1))
        finding["alert_reason"] = grouping.reason
    elif previous is None:
        finding["alert_revision"] = None
        finding["alert_reason"] = None
    else:
        finding["alert_revision"] = previous.get("alert_revision")
        finding["alert_reason"] = previous.get("alert_reason")


def group(findings: list[dict[str, Any]], gap_seconds: float) -> list[dict[str, Any]]:
    """
    Group findings into incidents offline, in window order, as storage does online.
    :return: The incidents, each with first_window_start, last_window_end,
        severity, correlated, findings (count) and source_id.
    """
    gap = pd.Timedelta(seconds=gap_seconds)
    by_source: dict[str, list[dict[str, Any]]] = {}
    ordered = sorted(
        enumerate(findings),
        key=lambda item: (_time(item[1]["window_start"]), _time(item[1]["window_end"]), item[0]),
    )
    for index, finding in ordered:
        finding = dict(finding)
        finding["finding_id"] = finding.get("finding_id") or str(index)
        finding["severity"] = finding.get("severity") or "low"
        finding["source_id"] = source_of(finding)
        incidents = by_source.setdefault(finding["source_id"], [])
        candidate = choose(incidents, finding, gap)
        grouping = group_new(finding, candidate)
        if candidate is None:
            incidents.append(grouping.incident)
        else:
            incidents[incidents.index(candidate)] = grouping.incident
    return [incident for incidents in by_source.values() for incident in incidents]
