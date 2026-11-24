"""
Output of `protego-cps findings` and `protego-cps incidents` (issue #101).

Both commands only read: the storage queries run in read-only transactions,
and in the compose stack they connect as protego_viewer, a member of
protego_view, which can read findings and incidents and nothing else.

A finding is shown with the fields of the alert format (see
protego_cps.detection.alerts), as a table or, with --json, one alert object
per line; an incident with the fields of cps_data.incidents that the STIX
export also carries, and its number of findings.
"""

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

SEVERITIES = ("low", "medium", "high")
FINDING_KINDS = ("anomaly", "feed_lost", "feed_restored", "source_flood", "scoring_failed")
MAX_LIMIT = 1000
INCIDENT_FIELDS = (
    "incident_id",
    "source_id",
    "severity",
    "correlated",
    "findings",
    "first_window_start",
    "last_window_end",
)
_RELATIVE = re.compile(r"([1-9][0-9]{0,5})([mhd])")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}
# Terminal control characters in stored text are shown as "?" in tables, so a
# crafted source id cannot move the cursor or recolour an operator's terminal.
_UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# What the SOURCE column shows for findings that are not about one source.
_NO_SOURCE = {
    "feed_lost": "(feed)",
    "feed_restored": "(feed)",
    "source_flood": "(flood)",
    "scoring_failed": "(scoring)",
}


def parse_since(text: str) -> timedelta | datetime:
    """
    --since: an age (30m, 24h, 7d) or a time in ISO 8601, naive (UTC) or
    with an offset.
    :return: A timedelta for an age, or a naive UTC datetime.
    :raises ValueError: Saying what is accepted.
    """
    match = _RELATIVE.fullmatch(text)
    if match:
        return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError("must be an age such as 30m, 24h or 7d, or an ISO 8601 time") from None
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC).replace(tzinfo=None)
    return moment


def since_time(value: timedelta | datetime | None, now: datetime) -> datetime | None:
    """The naive UTC time --since stands for."""
    if isinstance(value, timedelta):
        return now - value
    return value


def severities_from(minimum: str | None) -> list[str] | None:
    """The severities at or above --min-severity; None for all."""
    if minimum is None:
        return None
    return list(SEVERITIES[SEVERITIES.index(minimum) :])


def _cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        value = ",".join(str(item) for item in value)
    return _UNPRINTABLE.sub("?", str(value))


def _table(header: list[str], rows: list[list[str]]) -> str:
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(header)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(header, widths, strict=True)).rstrip()]
    lines += ["  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in rows]
    return "\n".join(lines)


def findings_output(findings: list[dict[str, Any]], as_json: bool) -> str:
    """Findings as a table, or as one alert object per line."""
    # Imported here: the argument parser imports this module, and must not
    # load the Kafka client to print --help.
    from protego_cps.detection.alerts import build_alert

    alerts = [build_alert(finding) for finding in findings]
    if as_json:
        return "\n".join(json.dumps(alert, sort_keys=True) for alert in alerts)
    if not alerts:
        return "No findings match."
    header = [
        "WINDOW START",
        "SOURCE",
        "KIND",
        "SEVERITY",
        "CORRELATED",
        "LAYERS",
        "REV",
        "INCIDENT",
    ]
    rows = [
        [
            _cell(a["window_start"]),
            _cell(a["source_id"] if a["source_id"] is not None else _NO_SOURCE.get(a["kind"], "-")),
            _cell(a["kind"]),
            _cell(a["severity"]),
            _cell(a["correlated"]),
            _cell(a["layers"]),
            _cell(a["revision"]),
            _cell((a["incident_id"] or "")[:12] or None),
        ]
        for a in alerts
    ]
    return _table(header, rows)


def incidents_output(incidents: list[dict[str, Any]], as_json: bool) -> str:
    """Incidents as a table, or as one object per line."""
    chosen = [{name: incident.get(name) for name in INCIDENT_FIELDS} for incident in incidents]
    if as_json:
        return "\n".join(json.dumps(item, sort_keys=True) for item in chosen)
    if not chosen:
        return "No incidents match."
    header = [
        "INCIDENT",
        "SOURCE",
        "SEVERITY",
        "CORRELATED",
        "FINDINGS",
        "FIRST WINDOW START",
        "LAST WINDOW END",
    ]
    rows = [
        [
            _cell((item["incident_id"] or "")[:12] or None),
            _cell(item["source_id"]),
            _cell(item["severity"]),
            _cell(item["correlated"]),
            _cell(item["findings"]),
            _cell(item["first_window_start"]),
            _cell(item["last_window_end"]),
        ]
        for item in chosen
    ]
    return _table(header, rows)
