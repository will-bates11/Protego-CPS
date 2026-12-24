"""
Export incidents as STIX 2.1 (ALERT_TAXII_URL or ALERT_STIX_DIR).

An exporter over the alert outbox (see protego_cps.detection.alerts). One
Protego incident (see protego_cps.incidents) is one STIX `incident` object,
as it is one alert episode on the Kafka topic. Each alertable finding of the
incident (the one that opened it, and each that escalated it) publishes the
incident again: the same id, a later `modified` and the findings so far, which
is how STIX versions an object. Findings that join without escalating are not
exported, and a finding stored without an incident (before incidents existed,
or with ALERT_INCIDENT_GAP_WINDOWS off) is an incident of its own, keyed by
its finding_id.

Every bundle holds:

- the `identity` of the Protego project, which defines the extension;
- the `extension-definition` of the incident's property extension, whose JSON
  schema is docs/stix/incident-extension-v1.json in the repository;
- the `identity` of this Protego instance (ALERT_STIX_IDENTITY), which
  creates the incidents;
- the `incident`, with the extension: incident_id, source_id, device_class,
  severity and correlated (the highest of its alertable findings),
  first_window_start, last_window_end, and one entry per alertable finding.

A feed event (see protego_cps.detection.feed) is not about a source and
belongs to no incident: a loss of a layer's feed is one STIX `incident` of
its own, keyed by its feed_id, published when the loss is noticed and again,
as a later version, when the records come back. It carries a second
extension, docs/stix/feed-extension-v1.json: feed_id, layer, state ("lost" or
"restored"), since (the last records before the loss), lost_detected_at and,
once restored, restored_at.

A source flood (see protego_cps.detection.new_sources) is likewise an
`incident` of its own, published once, when the flood is noticed, with a
third extension, docs/stix/source-flood-extension-v1.json: flood_id, layers,
since, until, max_new_sources, and the records and sources not judged so far
with a sample of their ids.

Records the service could not score (see DetectionService._score_isolating)
are an `incident` too, one per layer and detection cycle with such records,
with a fourth extension, docs/stix/scoring-failure-extension-v1.json:
failure_id, layers, first_record, last_record, records, sources,
sample_sources, record_ids and errors (the types of the errors).

Ids are deterministic (UUIDv5 under the project's namespace), so replays and
re-deliveries never create new objects. The runtime builds plain JSON; tests
validate it with the OASIS stix2-validator.

Delivery: a POST of the objects to a TAXII 2.1 collection, accepted on a 2xx
response, or one file per incident version in a directory, accepted once
written and fsynced.
"""

import asyncio
import base64
import json
import logging
import os
import ssl
import uuid
from typing import Any
from urllib import error, request

import pandas as pd

from protego_cps.detection.alerts import OutboxExporter, _utcnow
from protego_cps.detection.syslog_export import default_hostname
from protego_cps.findings import (
    FEED_RESTORED,
    SEVERITY_RANK,
    is_feed_event,
    is_scoring_failure,
    is_service_event,
    is_source_flood,
)
from protego_cps.layers import LAYERS

logger = logging.getLogger(__name__)

NAMESPACE = uuid.UUID("74c20521-9473-4d2a-b5ad-fb5ac71abbe4")
SPEC = "2.1"
# When the project's own objects were defined; fixed, so their ids and versions never change.
DEFINED = "2026-10-31T00:00:00.000Z"
SCHEMA_URL = (
    "https://github.com/will-bates11/Protego-CPS/blob/main/docs/stix/incident-extension-v1.json"
)
PROJECT_IDENTITY_ID = f"identity--{uuid.uuid5(NAMESPACE, 'project')}"
EXTENSION_ID = f"extension-definition--{uuid.uuid5(NAMESPACE, 'incident-extension-v1')}"
FEED_EXTENSION_ID = f"extension-definition--{uuid.uuid5(NAMESPACE, 'feed-extension-v1')}"
FEED_SCHEMA_URL = SCHEMA_URL.replace("incident-extension-v1", "feed-extension-v1")
FLOOD_EXTENSION_ID = f"extension-definition--{uuid.uuid5(NAMESPACE, 'source-flood-extension-v1')}"
FLOOD_SCHEMA_URL = SCHEMA_URL.replace("incident-extension-v1", "source-flood-extension-v1")
SCORING_EXTENSION_ID = (
    f"extension-definition--{uuid.uuid5(NAMESPACE, 'scoring-failure-extension-v1')}"
)
SCORING_SCHEMA_URL = SCHEMA_URL.replace("incident-extension-v1", "scoring-failure-extension-v1")
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
TAXII_SECONDS = 30.0
MAX_RESPONSE_BYTES = 64 * 1024
# The collection rejected the content itself; sending it again cannot succeed.
REJECTED_STATUSES = frozenset({400, 413, 415, 422})

PROJECT_IDENTITY = {
    "type": "identity",
    "spec_version": SPEC,
    "id": PROJECT_IDENTITY_ID,
    "created": DEFINED,
    "modified": DEFINED,
    "name": "Protego CPS project",
    "identity_class": "organization",
}
EXTENSION_DEFINITION = {
    "type": "extension-definition",
    "spec_version": SPEC,
    "id": EXTENSION_ID,
    "created_by_ref": PROJECT_IDENTITY_ID,
    "created": DEFINED,
    "modified": DEFINED,
    "name": "Protego CPS incident",
    "description": (
        "A Protego CPS incident: one source's anomaly findings close together in time, "
        "with the findings that opened or escalated it."
    ),
    "schema": SCHEMA_URL,
    "version": "1.0.0",
    "extension_types": ["property-extension"],
}
FEED_EXTENSION_DEFINITION = {
    "type": "extension-definition",
    "spec_version": SPEC,
    "id": FEED_EXTENSION_ID,
    "created_by_ref": PROJECT_IDENTITY_ID,
    "created": DEFINED,
    "modified": DEFINED,
    "name": "Protego CPS data feed loss",
    "description": (
        "The loss of a whole layer's data feed seen by Protego CPS: no records of the layer "
        "arrived for a while, and, once they arrive again, its recovery."
    ),
    "schema": FEED_SCHEMA_URL,
    "version": "1.0.0",
    "extension_types": ["property-extension"],
}
FLOOD_EXTENSION_DEFINITION = {
    "type": "extension-definition",
    "spec_version": SPEC,
    "id": FLOOD_EXTENSION_ID,
    "created_by_ref": PROJECT_IDENTITY_ID,
    "created": DEFINED,
    "modified": DEFINED,
    "name": "Protego CPS source flood",
    "description": (
        "A flood of source ids Protego CPS had never seen before: more appeared within a "
        "window than it is set to admit, and the records of the further ones "
        "were not judged."
    ),
    "schema": FLOOD_SCHEMA_URL,
    "version": "1.0.0",
    "extension_types": ["property-extension"],
}
SCORING_EXTENSION_DEFINITION = {
    "type": "extension-definition",
    "spec_version": SPEC,
    "id": SCORING_EXTENSION_ID,
    "created_by_ref": PROJECT_IDENTITY_ID,
    "created": DEFINED,
    "modified": DEFINED,
    "name": "Protego CPS scoring failure",
    "description": (
        "Stored records Protego CPS could not score, because scoring them raised an "
        "error: they were skipped, and every other record was scored."
    ),
    "schema": SCORING_SCHEMA_URL,
    "version": "1.0.0",
    "extension_types": ["property-extension"],
}


class StixRejected(ValueError):
    """The destination rejected the content; it is not sent again."""


def timestamp(value: Any) -> str:
    """A STIX timestamp, UTC with millisecond precision."""
    stamp = pd.Timestamp(value)
    stamp = stamp.tz_localize("UTC") if stamp.tzinfo is None else stamp.tz_convert("UTC")
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + f"{stamp.microsecond // 1000:03d}Z"


def instance_identity(name: str) -> dict[str, Any]:
    return {
        "type": "identity",
        "spec_version": SPEC,
        "id": f"identity--{uuid.uuid5(NAMESPACE, 'instance|' + name)}",
        "created": DEFINED,
        "modified": DEFINED,
        "name": name,
        "identity_class": "system",
    }


def incident_key(finding: dict[str, Any]) -> str:
    """
    The Protego incident a finding belongs to, the loss a feed event belongs
    to, or its own id when it has neither.
    """
    if is_feed_event(finding):
        return "feed|" + str(finding["feed_id"])
    if is_source_flood(finding):
        return "flood|" + str(finding["finding_id"])
    if is_scoring_failure(finding):
        return "scoring|" + str(finding["finding_id"])
    return str(finding.get("incident_id") or finding["finding_id"])


def feed_incident_object(events: list[dict[str, Any]], identity_id: str) -> dict[str, Any]:
    """
    The current version of one loss of a layer's feed.
    :param events: Its feed events; a recovery alone is enough, since it
        carries when the loss was noticed.
    """
    latest = max(events, key=lambda e: (pd.Timestamp(e["detected_at"]), e["kind"]))
    layer = latest["layers"][0]
    since = pd.Timestamp(latest["window_start"])
    restored = latest["kind"] == FEED_RESTORED
    lost_detected = pd.Timestamp(latest["lost_detected_at"] if restored else latest["detected_at"])
    extension: dict[str, Any] = {
        "extension_type": "property-extension",
        "feed_id": latest["feed_id"],
        "layer": layer,
        "state": "restored" if restored else "lost",
        "since": timestamp(since),
        "lost_detected_at": timestamp(lost_detected),
    }
    if restored:
        extension["restored_at"] = timestamp(latest["window_end"])
        description = (
            f"No {layer} records arrived from {timestamp(since)} until "
            f"{timestamp(latest['window_end'])}; the loss was noticed at "
            f"{timestamp(lost_detected)}."
        )
    else:
        description = (
            f"No {layer} records have arrived since {timestamp(since)}; noticed at "
            f"{timestamp(lost_detected)}."
        )
    return {
        "type": "incident",
        "spec_version": SPEC,
        "id": incident_stix_id(incident_key(latest)),
        "created": timestamp(lost_detected),
        "modified": timestamp(max(lost_detected, pd.Timestamp(latest["detected_at"]))),
        "created_by_ref": identity_id,
        "name": f"CPS data feed {'restored' if restored else 'lost'} ({layer})",
        "description": description,
        "extensions": {FEED_EXTENSION_ID: extension},
    }


def flood_incident_object(finding: dict[str, Any], identity_id: str) -> dict[str, Any]:
    """One flood of new source ids, as it stood when it was alerted on."""
    layers = _layers(finding)
    flood = finding.get("flood") or {}
    since = timestamp(finding["window_start"])
    sources = int(flood.get("sources", 0))
    exact = bool(flood.get("sources_exact"))
    extension: dict[str, Any] = {
        "extension_type": "property-extension",
        "flood_id": finding["finding_id"],
        "layers": layers,
        "since": since,
        "until": timestamp(finding["window_end"]),
        "max_new_sources": int(flood.get("max_new_sources", 0)),
        "records": int(flood.get("records", 0)),
        "sources": sources,
        "sources_exact": exact,
        "sample_sources": [str(s) for s in flood.get("sample_sources") or []],
    }
    detected = pd.Timestamp(finding["detected_at"])
    return {
        "type": "incident",
        "spec_version": SPEC,
        "id": incident_stix_id(incident_key(finding)),
        "created": timestamp(detected),
        "modified": timestamp(max(detected, _changed_at(finding))),
        "created_by_ref": identity_id,
        "name": f"CPS source flood ({', '.join(layers)})",
        "description": (
            f"More than {extension['max_new_sources']} new source ids appeared within a "
            f"window; since {since}, {extension['records']} {', '.join(layers)} records of "
            f"{'' if exact else 'at least '}{sources} further sources were not judged."
        ),
        "extensions": {FLOOD_EXTENSION_ID: extension},
    }


def scoring_incident_object(finding: dict[str, Any], identity_id: str) -> dict[str, Any]:
    """Records of one layer that could not be scored in one detection cycle."""
    layers = _layers(finding)
    unscored = finding.get("unscored") or {}
    errors = [str(e) for e in unscored.get("errors") or []]
    extension: dict[str, Any] = {
        "extension_type": "property-extension",
        "failure_id": finding["finding_id"],
        "layers": layers,
        "first_record": timestamp(finding["window_start"]),
        "last_record": timestamp(finding["window_end"]),
        "records": int(unscored.get("records", 0)),
        "sources": int(unscored.get("sources", 0)),
        "sample_sources": [str(s) for s in unscored.get("sample_sources") or []],
        "record_ids": [int(i) for i in unscored.get("record_ids") or []],
        "errors": errors,
    }
    detected = pd.Timestamp(finding["detected_at"])
    return {
        "type": "incident",
        "spec_version": SPEC,
        "id": incident_stix_id(incident_key(finding)),
        "created": timestamp(detected),
        "modified": timestamp(max(detected, _changed_at(finding))),
        "created_by_ref": identity_id,
        "name": f"CPS records not scored ({', '.join(layers)})",
        "description": (
            f"{extension['records']} {', '.join(layers)} records of {extension['sources']} "
            f"sources could not be scored ({', '.join(errors)}) and were skipped."
        ),
        "extensions": {SCORING_EXTENSION_ID: extension},
    }


def incident_stix_id(key: str) -> str:
    return f"incident--{uuid.uuid5(NAMESPACE, 'incident|' + key)}"


def _changed_at(finding: dict[str, Any]) -> pd.Timestamp:
    return pd.Timestamp(finding.get("revised_at") or finding["detected_at"])


def _layers(finding: dict[str, Any]) -> list[str]:
    present = set(finding.get("layers") or [])
    return [layer for layer in LAYERS if layer in present]


def incident_object(findings: list[dict[str, Any]], identity_id: str) -> dict[str, Any]:
    """
    The current version of one incident.
    :param findings: Its alertable findings, in the order they were alerted.
    """
    first = findings[0]
    key = incident_key(first)
    severity = max((f["severity"] for f in findings), key=SEVERITY_RANK.__getitem__)
    correlated = any(bool(f.get("correlated")) for f in findings)
    created = pd.Timestamp(first["detected_at"])
    modified = max([created, *(_changed_at(f) for f in findings)])
    layers = [layer for layer in LAYERS if any(layer in f.get("layers", []) for f in findings)]
    source = first.get("source_id")
    kind = "Correlated CPS anomaly" if correlated else "CPS anomaly"
    start = min(pd.Timestamp(f["window_start"]) for f in findings)
    end = max(pd.Timestamp(f["window_end"]) for f in findings)
    extension: dict[str, Any] = {
        "extension_type": "property-extension",
        "incident_id": key,
        "source_id": source,
        "severity": severity,
        "correlated": correlated,
        "first_window_start": timestamp(start),
        "last_window_end": timestamp(end),
        "findings": [
            {
                "finding_id": f["finding_id"],
                "revision": int(f.get("revision", 1)),
                "window_start": timestamp(f["window_start"]),
                "window_end": timestamp(f["window_end"]),
                "layers": _layers(f),
                "severity": f["severity"],
                "correlated": bool(f.get("correlated")),
                **({"alert_reason": f["alert_reason"]} if f.get("alert_reason") else {}),
            }
            for f in findings
        ],
    }
    if first.get("device_class"):
        extension["device_class"] = first["device_class"]
    return {
        "type": "incident",
        "spec_version": SPEC,
        "id": incident_stix_id(key),
        "created": timestamp(created),
        "modified": timestamp(modified),
        "created_by_ref": identity_id,
        "name": f"{kind} at {source} ({', '.join(layers)})",
        "description": (
            f"{severity.capitalize()} {'correlated ' if correlated else ''}anomaly of "
            f"{source} in {', '.join(layers)}, {timestamp(start)} to {timestamp(end)}, "
            f"over {len(findings)} alerted finding{'s' if len(findings) != 1 else ''}."
        ),
        "extensions": {EXTENSION_ID: extension},
    }


def bundle(findings: list[dict[str, Any]], identity: dict[str, Any]) -> dict[str, Any]:
    """A bundle with the incident's current version and the objects it refers to."""
    if is_feed_event(findings[0]):
        incident = feed_incident_object(findings, identity["id"])
        definition = FEED_EXTENSION_DEFINITION
    elif is_source_flood(findings[0]):
        incident = flood_incident_object(findings[-1], identity["id"])
        definition = FLOOD_EXTENSION_DEFINITION
    elif is_scoring_failure(findings[0]):
        incident = scoring_incident_object(findings[-1], identity["id"])
        definition = SCORING_EXTENSION_DEFINITION
    else:
        incident = incident_object(findings, identity["id"])
        definition = EXTENSION_DEFINITION
    version = uuid.uuid5(NAMESPACE, f"bundle|{incident['id']}|{incident['modified']}")
    return {
        "type": "bundle",
        "id": f"bundle--{version}",
        "objects": [PROJECT_IDENTITY, definition, identity, incident],
    }


# Destinations


class _NoRedirect(request.HTTPRedirectHandler):
    """Refuse redirects: one would carry the credentials to wherever it points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class TaxiiCollection:
    """POST objects to a TAXII 2.1 collection (its URL, ending in the collection id)."""

    def __init__(self, url, token=None, user=None, password=None, cafile=None):
        if not url.startswith("https://"):
            raise ValueError("ALERT_TAXII_URL must be an https:// URL")
        if "@" in url.split("/", 3)[2]:
            raise ValueError("ALERT_TAXII_URL must not hold credentials")
        self.url = url.rstrip("/") + "/objects/"
        self.authorization: str | None = None
        if token:
            self.authorization = f"Bearer {token}"
        elif user:
            pair = f"{user}:{password or ''}".encode()
            self.authorization = "Basic " + base64.b64encode(pair).decode("ascii")
        self.context = ssl.create_default_context(cafile=cafile)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = request.build_opener(request.HTTPSHandler(context=self.context), _NoRedirect)

    def __str__(self):
        return f"TAXII collection {self.url[: -len('objects/')]}"

    def send(self, content: dict[str, Any], name: str) -> None:
        body = json.dumps({"objects": content["objects"]}).encode()
        headers = {"Accept": TAXII_MEDIA_TYPE, "Content-Type": TAXII_MEDIA_TYPE}
        if self.authorization:
            headers["Authorization"] = self.authorization
        post = request.Request(self.url, data=body, headers=headers, method="POST")  # noqa: S310
        try:
            with self._opener.open(post, timeout=TAXII_SECONDS) as response:
                status = json.loads(response.read(MAX_RESPONSE_BYTES) or b"{}")
        except error.HTTPError as e:
            if e.code in REJECTED_STATUSES:
                raise StixRejected(f"HTTP {e.code} {e.reason}") from None
            raise ConnectionError(f"HTTP {e.code} {e.reason}") from None
        except json.JSONDecodeError:
            return
        failures = status.get("failure_count", 0) if isinstance(status, dict) else 0
        if isinstance(failures, int) and failures > 0:
            raise StixRejected(f"the collection reported {failures} failed objects")


class StixDirectory:
    """Write each bundle to its own file, for transfer to air-gapped systems."""

    def __init__(self, path):
        self.path = path

    def __str__(self):
        return f"STIX directory {self.path}"

    def send(self, content: dict[str, Any], name: str) -> None:
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        target = os.path.join(self.path, name)
        temporary = f"{target}.{os.getpid()}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as f:
                f.write(json.dumps(content, indent=2, sort_keys=True).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, target)
        except BaseException:
            try:
                os.remove(temporary)
            except FileNotFoundError:
                pass
            raise
        if os.name == "nt":
            # Windows does not open directories as files, so the rename cannot
            # be flushed: a power failure right after it may lose the file.
            return
        directory = os.open(self.path, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class StixExporter(OutboxExporter):
    """Deliver incidents as STIX 2.1 bundles (see the module docstring)."""

    exporter = "stix"
    message_errors = (StixRejected, TypeError, KeyError)

    def __init__(self, target, min_severity, identity=None, max_age_hours=24.0, clock=_utcnow):
        super().__init__(min_severity, max_age_hours, clock)
        self.target = target
        self.identity = instance_identity(identity or f"Protego CPS on {default_hostname()}")

    @property
    def destination(self) -> str:
        return str(self.target)

    async def _deliver_batch(self, storage, batch) -> int:
        """Send each incident in the batch once, in its current version."""
        incidents: dict[str, list[dict[str, Any]]] = {}
        for finding in batch:
            incidents.setdefault(incident_key(finding), []).append(finding)
        sent = 0
        for key, pending in incidents.items():
            try:
                if is_service_event(pending[0]):
                    # The loss's events in this batch; the latest is its current version.
                    findings = pending
                else:
                    findings = await asyncio.to_thread(self._findings, storage, pending[0], key)
                content = bundle(findings, self.identity)
                incident = content["objects"][-1]
                name = f"{incident['id']}--{incident['modified'].replace(':', '')}.json"
                await asyncio.to_thread(self.target.send, content, name)
            except self.message_errors as e:
                for finding in pending:
                    await self._fail(storage, finding, e)
                continue
            except Exception:
                self._errored()
                raise
            for finding in pending:
                await self._mark(storage, finding)
            self._delivered(len(pending))
            sent += len(pending)
        return sent

    @staticmethod
    def _findings(storage, finding, key):
        if not finding.get("incident_id"):
            return [finding]
        return storage.incident_alerts(key) or [finding]
