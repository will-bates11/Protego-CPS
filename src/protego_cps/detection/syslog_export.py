"""
Export alerts to a SIEM over syslog, as CEF or JSON (ALERT_SYSLOG_URL).

An exporter over the alert outbox (see protego_cps.detection.alerts): each
alertable finding revision is one RFC 5424 message, sent over TLS (RFC 5425,
`tls://host:6514`) or, only when set explicitly, over UDP (RFC 5426,
`udp://host:514`, for labs). Plain TCP without TLS is not offered.

RFC 5425 has no acknowledgement, so a message sent over TLS counts as
delivered once the connection is still healthy after it was written: the
connection is checked before the next batch is written, and at the start of
each delivery pass. When it was reset or closed by then, the messages written
since the last check stay pending and are sent again on a new connection. A
UDP message counts as delivered when it is sent.

The CEF mapping is the contract with SIEM content:

    CEF:0|Protego|Protego CPS|<version>|protego-cps:<layers>|<name>|<severity>|<extensions>

signatureId is "protego-cps:" and the finding's layers in fixed order joined
with "+" (7 possible values); name "Correlated CPS anomaly (sensor, network)"
or "CPS anomaly (sensor)"; severity low 3, medium 6, high 9. Extensions: rt
(when this revision was detected: revised_at, or detected_at for the first),
start and end (the window), all in ms since the epoch;
externalId (finding_id), cat (correlated or single-layer), cn1 revision, cs1
sourceId, cs2 layers, cs3 deviceClass, cs4 correlationMode, cs5 incidentId,
cs6 alertReason (each csN with its csNLabel), dvchost and msg. source_id is not
put in shost or src: it names a device or service, not a network address.

Feed events (see protego_cps.detection.feed) have signatureId
"protego-cps:feed_lost" or "protego-cps:feed_restored", name "CPS data feed
lost (sensor)" or "CPS data feed restored (sensor)", cat "feed", start and end
the time without records, cs6 their kind, and cs1 and cs3 empty.

Source floods (see protego_cps.detection.new_sources) have signatureId
"protego-cps:source_flood", name "CPS source flood (sensor, network)", cat "flood",
start and end the first and latest refused record, cs6 "source_flood", cs1
and cs3 empty, and the counts in msg.

Scoring failures (see DetectionService._score_isolating) have signatureId
"protego-cps:scoring_failed", name "CPS records not scored (sensor)", cat
"scoring", start and end the first and last record that could not be scored,
cs6 "scoring_failed", cs1 and cs3 empty, and the counts and some of the
sources in msg.

Header values escape "\\" and "|", extension values "\\", "=", CR and LF (as
\\r and \\n); CR and LF in header values become spaces. Each value is limited
to 1023 characters after escaping.
"""

import asyncio
import json
import logging
import os
import re
import socket
import ssl
from dataclasses import dataclass
from importlib import metadata
from typing import Any
from urllib.parse import urlsplit

import pandas as pd

from protego_cps.detection.alerts import OutboxExporter, _utcnow, build_alert
from protego_cps.findings import (
    FEED_LOST,
    is_feed_event,
    is_scoring_failure,
    is_service_event,
    is_source_flood,
)
from protego_cps.layers import LAYERS

logger = logging.getLogger(__name__)

APP_NAME = "protego-cps"
MSGID = "finding"
FACILITIES = {
    "user": 1,
    "daemon": 3,
    "auth": 4,
    "authpriv": 10,
    **{f"local{i}": 16 + i for i in range(8)},
}
# Syslog severity per finding severity: critical, warning, notice.
SYSLOG_SEVERITY = {"high": 2, "medium": 4, "low": 5}
CEF_SEVERITY = {"low": 3, "medium": 6, "high": 9}
DEFAULT_PORTS = {"tls": 6514, "udp": 514}
FORMATS = ("cef", "json")
MAX_VALUE = 1023
# RFC 5424 HOSTNAME: printable US-ASCII without spaces, at most 255 characters.
HOSTNAME = re.compile(r"[\x21-\x7e]{1,255}")
# A UDP datagram larger than this would be fragmented or dropped on many paths.
MAX_UDP_BYTES = 8192
CONNECT_SECONDS = 10.0
WRITE_SECONDS = 10.0
# How long the connection is watched for a reset or close before it counts as healthy.
CHECK_SECONDS = 0.2


def _version() -> str:
    try:
        return metadata.version("protego-cps")
    except metadata.PackageNotFoundError:
        return "unknown"


VERSION = _version()


@dataclass(frozen=True)
class SyslogTarget:
    transport: str
    host: str
    port: int


def parse_url(url: str) -> SyslogTarget:
    """
    Parse ALERT_SYSLOG_URL.
    :raises ValueError: Saying why the URL is not accepted.
    """
    parts = urlsplit(url)
    if parts.scheme not in DEFAULT_PORTS:
        raise ValueError("must start with tls:// or udp:// (plain TCP is not offered)")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise ValueError("must be tls://host:port or udp://host:port")
    try:
        port = parts.port or DEFAULT_PORTS[parts.scheme]
    except ValueError:
        raise ValueError("has an invalid port") from None
    if not parts.hostname:
        raise ValueError("names no host")
    return SyslogTarget(parts.scheme, parts.hostname, port)


def default_hostname() -> str:
    name = socket.gethostname()
    return name if HOSTNAME.fullmatch(name) else "-"


# CEF


def _limit(escaped: str) -> str:
    """Cut an escaped value to MAX_VALUE characters without splitting an escape."""
    if len(escaped) <= MAX_VALUE:
        return escaped
    cut = escaped[:MAX_VALUE]
    # An odd run of trailing backslashes is half an escape.
    trailing = len(cut) - len(cut.rstrip("\\"))
    return cut[:-1] if trailing % 2 else cut


def escape_header(value: Any) -> str:
    text = re.sub(r"[\r\n]", " ", str(value))
    return _limit(text.replace("\\", "\\\\").replace("|", "\\|"))


def escape_extension(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\\", "\\\\").replace("=", "\\=")
    return _limit(text.replace("\r", "\\r").replace("\n", "\\n"))


def _ms(value: Any) -> int | str:
    if not value:
        return ""
    stamp = pd.Timestamp(value)
    if stamp.tzinfo is None:
        stamp = stamp.tz_localize("UTC")
    return int(stamp.timestamp() * 1000)


def ordered_layers(finding: dict[str, Any]) -> list[str]:
    layers = set(finding.get("layers") or [])
    return [layer for layer in LAYERS if layer in layers]


def signature_id(finding: dict[str, Any]) -> str:
    if is_service_event(finding):
        return f"protego-cps:{finding['kind']}"
    return "protego-cps:" + "+".join(ordered_layers(finding))


def event_name(finding: dict[str, Any]) -> str:
    layers = ", ".join(ordered_layers(finding))
    if is_feed_event(finding):
        state = "lost" if finding["kind"] == FEED_LOST else "restored"
        return f"CPS data feed {state} ({layers})"
    if is_source_flood(finding):
        return f"CPS source flood ({layers})"
    if is_scoring_failure(finding):
        return f"CPS records not scored ({layers})"
    kind = "Correlated CPS anomaly" if finding.get("correlated") else "CPS anomaly"
    return f"{kind} ({layers})"


def _summary(finding: dict[str, Any], severity: str, layers: list[str]) -> str:
    window = f"{finding.get('window_start')} to {finding.get('window_end')}"
    if is_feed_event(finding):
        if finding["kind"] == FEED_LOST:
            return (
                f"no {', '.join(layers)} records have arrived since {finding.get('window_start')}"
            )
        return f"{', '.join(layers)} records arrive again, after none from {window}"
    if is_source_flood(finding):
        flood = finding.get("flood") or {}
        return (
            f"more than {flood.get('max_new_sources')} new source ids appeared within a "
            f"window; {flood.get('records')} {', '.join(layers)} records of "
            f"{'' if flood.get('sources_exact') else 'at least '}{flood.get('sources')} "
            f"further sources not judged since {finding.get('window_start')}"
        )
    if is_scoring_failure(finding):
        unscored = finding.get("unscored") or {}
        return (
            f"{unscored.get('records')} {', '.join(layers)} records of "
            f"{unscored.get('sources')} sources could not be scored "
            f"({', '.join(unscored.get('errors') or [])}) and were skipped; sources "
            f"{', '.join(str(s) for s in unscored.get('sample_sources') or [])}"
        )
    return (
        f"{severity} {'correlated' if finding.get('correlated') else 'single-layer'} finding "
        f"for {finding.get('source_id')}: {', '.join(layers)} in window {window}"
    )


def _category(finding: dict[str, Any]) -> str:
    if is_feed_event(finding):
        return "feed"
    if is_source_flood(finding):
        return "flood"
    if is_scoring_failure(finding):
        return "scoring"
    return "correlated" if finding.get("correlated") else "single-layer"


def detected(finding: dict[str, Any]) -> Any:
    """When this revision of the finding was detected."""
    return finding.get("revised_at") or finding.get("detected_at")


def cef(finding: dict[str, Any], hostname: str) -> str:
    """The CEF event for one finding revision (see the module docstring)."""
    severity = str(finding.get("severity"))
    layers = ordered_layers(finding)
    summary = _summary(finding, severity, layers)
    extensions = [
        ("rt", _ms(detected(finding))),
        ("start", _ms(finding.get("window_start"))),
        ("end", _ms(finding.get("window_end"))),
        ("externalId", finding.get("finding_id")),
        ("cat", _category(finding)),
        ("cn1", finding.get("revision")),
        ("cn1Label", "revision"),
        ("cs1", finding.get("source_id")),
        ("cs1Label", "sourceId"),
        ("cs2", ",".join(layers)),
        ("cs2Label", "layers"),
        ("cs3", finding.get("device_class")),
        ("cs3Label", "deviceClass"),
        ("cs4", finding.get("correlation_mode")),
        ("cs4Label", "correlationMode"),
        ("cs5", finding.get("incident_id")),
        ("cs5Label", "incidentId"),
        ("cs6", finding.get("alert_reason")),
        ("cs6Label", "alertReason"),
        ("dvchost", hostname),
        ("msg", summary),
    ]
    header = [
        "Protego",
        "Protego CPS",
        VERSION,
        signature_id(finding),
        event_name(finding),
        CEF_SEVERITY.get(severity, 0),
    ]
    head = "|".join(escape_header(value) for value in header)
    extension = " ".join(f"{key}={escape_extension(value)}" for key, value in extensions)
    return f"CEF:0|{head}|{extension}"


# RFC 5424


def _timestamp(value: Any) -> str:
    if not value:
        return "-"
    stamp = pd.Timestamp(value)
    stamp = stamp.tz_localize("UTC") if stamp.tzinfo is None else stamp.tz_convert("UTC")
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def syslog_message(
    finding: dict[str, Any], hostname: str, facility: int, message_format: str
) -> bytes:
    """One RFC 5424 message: no structured data, the CEF event or alert JSON as MSG."""
    severity = SYSLOG_SEVERITY.get(str(finding.get("severity")), 5)
    if message_format == "json":
        body = json.dumps(build_alert(finding), separators=(",", ":"), sort_keys=True)
    else:
        body = cef(finding, hostname)
    header = (
        f"<{facility * 8 + severity}>1 {_timestamp(detected(finding))} {hostname} "
        f"{APP_NAME} {os.getpid()} {MSGID} -"
    )
    return f"{header} {body}".encode()


def frame(message: bytes) -> bytes:
    """Octet-counting framing (RFC 5425 section 4.3)."""
    return str(len(message)).encode("ascii") + b" " + message


# The exporter


class SyslogExporter(OutboxExporter):
    """Deliver alerts as syslog messages (see the module docstring)."""

    exporter = "syslog"

    def __init__(
        self,
        url,
        min_severity,
        hostname=None,
        facility="local4",
        message_format="cef",
        cafile=None,
        certfile=None,
        keyfile=None,
        max_age_hours=24.0,
        clock=_utcnow,
    ):
        super().__init__(min_severity, max_age_hours, clock)
        self.target = parse_url(url)
        self.hostname = hostname or default_hostname()
        self.facility = FACILITIES[facility]
        self.format = message_format
        self._context = None
        if self.target.transport == "tls":
            context = ssl.create_default_context(cafile=cafile)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if certfile:
                context.load_cert_chain(certfile, keyfile)
            self._context = context
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        # Written on the current connection since it was last found healthy.
        self._unconfirmed: list[dict[str, Any]] = []
        self._socket: socket.socket | None = None

    @property
    def destination(self) -> str:
        return f"syslog {self.target.transport}://{self.target.host}:{self.target.port}"

    async def start(self):
        if self.target.transport == "udp":
            logger.warning(
                "Sending alerts to %s over UDP: messages can be lost or forged in transit; "
                "use tls:// outside a lab",
                self.destination,
            )
        await super().start()

    async def stop(self):
        # Messages written since the last check stay pending and are sent again
        # after a restart: at least once.
        self._unconfirmed = []
        await self._close()
        if self._socket is not None:
            self._socket.close()
            self._socket = None

    async def _close(self):
        writer, self._reader, self._writer = self._writer, None, None
        if writer is None:
            return
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=CHECK_SECONDS)
        except (TimeoutError, OSError, ssl.SSLError):
            pass

    async def _connect(self) -> asyncio.StreamWriter:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                self.target.host,
                self.target.port,
                ssl=self._context,
                server_hostname=self.target.host,
            ),
            timeout=CONNECT_SECONDS,
        )
        self._reader, self._writer = reader, writer
        logger.info("Connected to %s", self.destination)
        return writer

    async def _healthy(self) -> bool:
        """Whether the connection was neither reset nor closed by the receiver."""
        if self._reader is None or self._writer is None or self._writer.is_closing():
            return False
        try:
            data = await asyncio.wait_for(self._reader.read(4096), timeout=CHECK_SECONDS)
        except TimeoutError:
            return True
        except (OSError, ssl.SSLError, asyncio.IncompleteReadError):
            return False
        # A receiver sends nothing; an empty read is the end of the connection.
        return bool(data)

    async def _confirm(self, storage):
        """Record the messages written since the last check, if the connection held."""
        if not self._unconfirmed:
            return
        written, self._unconfirmed = self._unconfirmed, []
        if not await self._healthy():
            await self._close()
            self._errored()
            logger.warning(
                "The connection to %s was closed or reset; sending %d alerts again",
                self.destination,
                len(written),
            )
            return
        for finding in written:
            await self._mark(storage, finding)
        self._delivered(len(written))

    async def _before_batch(self, storage):
        await self._confirm(storage)

    async def deliver(self, storage) -> int:
        await self._confirm(storage)
        return await super().deliver(storage)

    def _message(self, finding) -> bytes:
        return syslog_message(finding, self.hostname, self.facility, self.format)

    async def _deliver_batch(self, storage, batch) -> int:
        if self.target.transport == "udp":
            return await super()._deliver_batch(storage, batch)
        sent = 0
        for finding in batch:
            try:
                message = frame(self._message(finding))
            except (TypeError, ValueError) as e:
                await self._fail(storage, finding, e)
                continue
            try:
                writer = self._writer or await self._connect()
                writer.write(message)
                await asyncio.wait_for(writer.drain(), timeout=WRITE_SECONDS)
            except Exception:
                # Nothing written on this connection counts; send it all again.
                self._unconfirmed = []
                await self._close()
                self._errored()
                raise
            self._unconfirmed.append(finding)
            sent += 1
        return sent

    async def _send(self, finding, alert):
        """UDP: one datagram per alert, delivered once sent."""
        message = self._message(finding)
        if len(message) > MAX_UDP_BYTES:
            raise ValueError(f"message of {len(message)} bytes is too large for UDP")
        await asyncio.to_thread(self._send_datagram, message)

    def _send_datagram(self, message):
        if self._socket is None:
            family, kind, proto, _, address = socket.getaddrinfo(
                self.target.host, self.target.port, type=socket.SOCK_DGRAM
            )[0]
            sock = socket.socket(family, kind, proto)
            sock.connect(address)
            self._socket = sock
        self._socket.send(message)
