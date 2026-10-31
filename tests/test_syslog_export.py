"""Syslog/CEF alert export (#44)."""

import asyncio
import itertools
import json
import re
import socket
import ssl

import pytest
from test_alert_delivery import _finding, _store
from tls_helpers import CertificateAuthority

from protego_cps import metrics
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.detection import syslog_export
from protego_cps.detection.syslog_export import (
    MAX_VALUE,
    SyslogExporter,
    cef,
    escape_extension,
    frame,
    parse_url,
    signature_id,
    syslog_message,
)
from protego_cps.layers import LAYERS


def finding(identity="f1", layers=("sensor", "network"), **extra):
    found = _finding(identity, layers)
    found.update(
        detected_at="2026-01-01T12:01:05.250",
        correlation_mode="tumbling",
        device_class="pump",
        incident_id="inc-1",
        alert_reason="opened",
        window_start="2026-01-01T12:00:00",
        window_end="2026-01-01T12:01:00",
    )
    found.update(extra)
    return found


# A parser of the CEF grammar, independent of the code under test.

HEADER_FIELDS = ("vendor", "product", "version", "signature", "name", "severity")


def parse_cef(text):
    assert text.startswith("CEF:0|")
    rest = text[len("CEF:0|") :]
    header, i, current = [], 0, ""
    while len(header) < 6:
        char = rest[i]
        if char == "\\":
            assert rest[i + 1] in "\\|", f"invalid header escape {rest[i : i + 2]!r}"
            current += rest[i + 1]
            i += 2
        elif char == "|":
            header.append(current)
            current = ""
            i += 1
        else:
            assert char not in "\r\n"
            current += char
            i += 1
    extension = rest[i:]
    assert "\r" not in extension and "\n" not in extension
    # Keys are where an unescaped "=" follows a word that starts the text or a space.
    pairs = {}
    starts = [m for m in re.finditer(r"(?:^| )([A-Za-z0-9]+)=", extension)]
    starts = [m for m in starts if not _escaped(extension, m.end() - 1)]
    for m, following in itertools.zip_longest(starts, starts[1:]):
        raw = extension[m.end() : following.start() if following else len(extension)]
        pairs[m.group(1)] = _unescape(raw)
    return dict(zip(HEADER_FIELDS, header, strict=True)), pairs


def _escaped(text, position):
    backslashes = len(text[:position]) - len(text[:position].rstrip("\\"))
    return backslashes % 2 == 1


def _unescape(raw):
    out, i = "", 0
    while i < len(raw):
        if raw[i] == "\\":
            nxt = raw[i + 1]
            out += {"n": "\n", "r": "\r"}.get(nxt, nxt)
            assert nxt in "\\=nr", f"invalid extension escape {raw[i : i + 2]!r}"
            i += 2
        else:
            assert raw[i] != "=", "unescaped = in a value"
            out += raw[i]
            i += 1
    return out


def test_cef_carries_the_mapping():
    header, ext = parse_cef(cef(finding(), "detector-1"))
    assert header == {
        "vendor": "Protego",
        "product": "Protego CPS",
        "version": syslog_export.VERSION,
        "signature": "protego-cps:sensor+network",
        "name": "Correlated CPS anomaly (sensor, network)",
        "severity": "6",
    }
    assert ext["rt"] == "1767268865250"
    assert ext["start"] == "1767268800000" and ext["end"] == "1767268860000"
    assert ext["externalId"] == "f1" and ext["cat"] == "correlated"
    assert (ext["cn1"], ext["cn1Label"]) == ("1", "revision")
    labels = {ext[f"cs{i}Label"]: ext[f"cs{i}"] for i in range(1, 7)}
    assert labels == {
        "sourceId": "plc-7",
        "layers": "sensor,network",
        "deviceClass": "pump",
        "correlationMode": "tumbling",
        "incidentId": "inc-1",
        "alertReason": "opened",
    }
    assert ext["dvchost"] == "detector-1"
    assert "plc-7" in ext["msg"] and "shost" not in ext and "src" not in ext


def test_a_revision_carries_when_it_was_detected():
    revised = finding(revision=2, revised_at="2026-01-01T12:03:00", alert_reason="escalated")
    _, ext = parse_cef(cef(revised, "h"))
    assert ext["rt"] == "1767268980000" and ext["cn1"] == "2" and ext["cs6"] == "escalated"
    assert b" 2026-01-01T12:03:00.000000Z " in syslog_message(revised, "h", 20, "cef")


def test_single_layer_names_and_the_seven_signatures():
    header, ext = parse_cef(cef(finding(layers=("application",), correlated=False), "h"))
    assert header["name"] == "CPS anomaly (application)" and ext["cat"] == "single-layer"
    combos = {
        signature_id({"layers": list(c)})
        for n in (1, 2, 3)
        for c in itertools.permutations(LAYERS, n)
    }
    assert combos == {
        "protego-cps:sensor",
        "protego-cps:network",
        "protego-cps:application",
        "protego-cps:sensor+network",
        "protego-cps:sensor+application",
        "protego-cps:network+application",
        "protego-cps:sensor+network+application",
    }


HOSTILE = [
    "a|b",
    "a=b",
    "back\\slash",
    "trailing\\",
    "line\nbreak",
    "carriage\rreturn",
    " key=value cs1=evil",
    "\\=\\|\\n",
    "unicode é中",
]


@pytest.mark.parametrize("value", HOSTILE)
def test_hostile_values_survive_every_field(value):
    hostile = finding(
        identity=value,
        source_id=value,
        device_class=value,
        correlation_mode=value,
        incident_id=value,
        alert_reason=value,
    )
    header, ext = parse_cef(cef(hostile, value.replace("\n", "").replace("\r", "") or "h"))
    assert ext["externalId"] == value and ext["cs1"] == value and ext["cs3"] == value
    assert ext["cs4"] == value and ext["cs5"] == value and ext["cs6"] == value
    assert set(ext) >= {"rt", "msg", "dvchost", "cs6Label"}
    assert len(header) == 6


def test_values_are_limited_without_splitting_an_escape():
    for value in ("x" * 5000, "\\" * 5000, "=" * 5000, "a" + "\\" * 3000):
        escaped = escape_extension(value)
        assert len(escaped) <= MAX_VALUE
        assert not _escaped(escaped + "x", len(escaped))
        _, ext = parse_cef(cef(finding(source_id=value), "h"))
        assert value.startswith(ext["cs1"])


def test_rfc5424_message_and_framing():
    message = syslog_message(finding(severity="high"), "detector-1", 20, "cef")
    match = re.fullmatch(
        rb"<(\d+)>1 (\S+) detector-1 protego-cps (\d+) finding - (CEF:0\|.*)", message, re.S
    )
    assert match and int(match.group(1)) == 20 * 8 + 2
    assert match.group(2) == b"2026-01-01T12:01:05.250000Z"
    assert int(syslog_message(finding(severity="low"), "h", 20, "cef")[1:4]) == 20 * 8 + 5
    framed = frame(message)
    length, _, rest = framed.partition(b" ")
    assert int(length) == len(rest) == len(message)
    body = syslog_message(finding(), "h", 1, "json").split(b" - ", 1)[1]
    alert = json.loads(body)
    assert alert["schema"] == "protego-cps.alert.v1" and alert["incident_id"] == "inc-1"


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("tcp://siem:514", "tls:// or udp://"),
        ("http://siem", "tls:// or udp://"),
        ("tls://:6514", "no host"),
        ("tls://siem:99999", "invalid port"),
        ("tls://siem/path", "host:port"),
        ("tls://user@siem", "host:port"),
    ],
)
def test_only_tls_and_udp_urls_are_accepted(url, message):
    with pytest.raises(ValueError, match=message):
        parse_url(url)
    assert parse_url("tls://siem").port == 6514 and parse_url("udp://[::1]").port == 514


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"ALERT_SYSLOG_URL": "tcp://siem:514"}, "ALERT_SYSLOG_URL must start"),
        ({"ALERT_SYSLOG_URL": "tls://siem", "ALERT_SYSLOG_HOSTNAME": "a b"}, "HOSTNAME"),
        ({"ALERT_SYSLOG_URL": "tls://siem", "ALERT_SYSLOG_FACILITY": "kern"}, "FACILITY"),
        ({"ALERT_SYSLOG_URL": "tls://siem", "ALERT_SYSLOG_FORMAT": "leef"}, "FORMAT"),
        ({"ALERT_SYSLOG_URL": "tls://siem", "ALERT_SYSLOG_CAFILE": "/nonexistent"}, "read"),
    ],
)
def test_syslog_settings_are_validated(env, message):
    with pytest.raises(ConfigError, match=message):
        load_settings({"DB_MOCK": "true", **env})


def test_udp_tls_files_and_key_without_cert_are_refused(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    base = {"DB_MOCK": "true"}
    with pytest.raises(ConfigError, match="need a tls:// URL"):
        load_settings({**base, "ALERT_SYSLOG_URL": "udp://siem", "ALERT_SYSLOG_CAFILE": str(ca)})
    with pytest.raises(ConfigError, match="KEYFILE needs"):
        load_settings({**base, "ALERT_SYSLOG_URL": "tls://siem", "ALERT_SYSLOG_KEYFILE": str(ca)})
    settings = load_settings({**base, "ALERT_SYSLOG_URL": "udp://siem"})
    assert settings.alerts["syslog"]["facility"] == "local4"
    assert load_settings(base).alerts["syslog"] is None


# Delivery over TLS, against a local receiver


class Receiver:
    """A TLS syslog receiver: collects octet-counted messages; can drop connections."""

    def __init__(self, context):
        self.context = context
        self.messages: list[bytes] = []
        self.connections = 0
        self.drop_after = None
        self._writers = []

    async def start(self):
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=self.context)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _serve(self, reader, writer):
        self.connections += 1
        self._writers.append(writer)
        try:
            while True:
                length = await reader.readuntil(b" ")
                self.messages.append(await reader.readexactly(int(length[:-1])))
                if self.drop_after is not None and len(self.messages) >= self.drop_after:
                    self.drop_after = None
                    writer.transport.abort()
                    return
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError):
            pass

    async def stop(self):
        for writer in self._writers:
            writer.transport.abort()
        self.server.close()
        await self.server.wait_closed()


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    directory = tmp_path_factory.mktemp("pki")
    ca = CertificateAuthority(directory)
    other = CertificateAuthority(directory, "Other CA")
    return {
        "ca": ca.paths.cert,
        "server": ca.issue("server"),
        "client": ca.issue("client", server=False),
        "untrusted": other.issue("untrusted"),
    }


def server_context(issued, client_ca=None):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(issued.cert, issued.key)
    if client_ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(client_ca)
    return context


def exporter(port, pki, **options):
    return SyslogExporter(
        f"tls://localhost:{port}", "low", hostname="detector-1", cafile=str(pki["ca"]), **options
    )


async def deliver_twice(sender, storage):
    """Deliver, then let the next pass confirm what the first wrote."""
    sent = await sender.deliver(storage)
    await asyncio.sleep(0.05)
    await sender.deliver(storage)
    return sent


def pending(storage):
    return [f["finding_id"] for f in storage.pending_alerts("syslog", ["low", "medium", "high"])]


def test_tls_delivery_is_recorded_once_the_connection_held(storage, pki):
    _store(storage, finding("a"), finding("b", window="12:05:00"))

    async def scenario():
        receiver = await Receiver(server_context(pki["server"])).start()
        sender = exporter(receiver.port, pki)
        before = metrics.ALERTS_DELIVERED.value(exporter="syslog")
        try:
            assert await sender.deliver(storage) == 2
            # Written, not yet confirmed: still pending.
            assert pending(storage) == ["a", "b"]
            await asyncio.sleep(0.05)
            await sender.deliver(storage)
            assert pending(storage) == []
            assert metrics.ALERTS_DELIVERED.value(exporter="syslog") == before + 2
        finally:
            await sender.stop()
            await receiver.stop()
        return receiver

    receiver = asyncio.run(scenario())
    assert len(receiver.messages) == 2 and receiver.connections == 1
    assert b"CEF:0|Protego|Protego CPS|" in receiver.messages[0]
    assert b"externalId=a " in receiver.messages[0]


def test_a_reset_connection_sends_the_alerts_again(storage, pki):
    _store(storage, finding("a"), finding("b", window="12:05:00"))

    async def scenario():
        receiver = await Receiver(server_context(pki["server"])).start()
        receiver.drop_after = 2
        sender = exporter(receiver.port, pki)
        errors = metrics.ALERT_DELIVERY_ERRORS.value(exporter="syslog")
        try:
            await sender.deliver(storage)
            await asyncio.sleep(0.1)
            # The reset is noticed before anything is recorded; both go again.
            assert await sender.deliver(storage) == 2
            assert metrics.ALERT_DELIVERY_ERRORS.value(exporter="syslog") == errors + 1
            assert pending(storage) == ["a", "b"]
            await asyncio.sleep(0.05)
            await sender.deliver(storage)
            assert pending(storage) == []
        finally:
            await sender.stop()
            await receiver.stop()
        return receiver

    receiver = asyncio.run(scenario())
    assert receiver.connections == 2
    ids = [re.search(rb"externalId=(\w+)", m).group(1) for m in receiver.messages]
    assert ids == [b"a", b"b", b"a", b"b"]


def test_an_untrusted_certificate_is_refused_and_nothing_is_recorded(storage, pki):
    _store(storage, finding("a"))

    async def scenario():
        receiver = await Receiver(server_context(pki["untrusted"])).start()
        sender = exporter(receiver.port, pki)
        try:
            with pytest.raises(ssl.SSLCertVerificationError):
                await sender.deliver(storage)
        finally:
            await sender.stop()
            await receiver.stop()
        return receiver

    receiver = asyncio.run(scenario())
    assert receiver.messages == [] and pending(storage) == ["a"]


def test_the_server_name_is_verified(storage, pki):
    _store(storage, finding("a"))

    async def scenario():
        receiver = await Receiver(server_context(pki["server"])).start()
        # The certificate names localhost and 127.0.0.1, not this name.
        sender = SyslogExporter(f"tls://127.0.0.2:{receiver.port}", "low", cafile=str(pki["ca"]))
        try:
            with pytest.raises((ssl.SSLCertVerificationError, OSError)):
                await sender.deliver(storage)
        finally:
            await sender.stop()
            await receiver.stop()

    asyncio.run(scenario())
    assert pending(storage) == ["a"]


def test_client_certificates_for_mutual_tls(storage, pki):
    _store(storage, finding("a"))

    async def scenario():
        context = server_context(pki["server"], client_ca=pki["ca"])
        receiver = await Receiver(context).start()
        client = pki["client"]
        sender = exporter(receiver.port, pki, certfile=str(client.cert), keyfile=str(client.key))
        try:
            await deliver_twice(sender, storage)
        finally:
            await sender.stop()
            await receiver.stop()
        return receiver

    assert len(asyncio.run(scenario()).messages) == 1
    assert pending(storage) == []


def test_an_unreachable_receiver_keeps_alerts_pending(storage, pki):
    _store(storage, finding("a"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    async def scenario():
        sender = exporter(port, pki)
        try:
            with pytest.raises(OSError):
                await sender.deliver(storage)
        finally:
            await sender.stop()

    asyncio.run(scenario())
    assert pending(storage) == ["a"]


def test_alerts_written_before_a_stop_are_sent_again_after_a_restart(storage, pki):
    _store(storage, finding("a"))

    async def scenario():
        receiver = await Receiver(server_context(pki["server"])).start()
        try:
            first = exporter(receiver.port, pki)
            await first.deliver(storage)
            await first.stop()
            assert pending(storage) == ["a"]
            second = exporter(receiver.port, pki)
            await deliver_twice(second, storage)
            await second.stop()
        finally:
            await receiver.stop()
        return receiver

    receiver = asyncio.run(scenario())
    assert len(receiver.messages) == 2 and pending(storage) == []


# UDP


def test_udp_sends_each_alert_as_one_datagram(storage):
    _store(
        storage, finding("a"), finding("b", window="12:05:00", severity="low", layers=("sensor",))
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        port = receiver.getsockname()[1]

        async def scenario():
            sender = SyslogExporter(f"udp://127.0.0.1:{port}", "medium", message_format="json")
            await sender.start()
            try:
                return await sender.deliver(storage)
            finally:
                await sender.stop()

        assert asyncio.run(scenario()) == 1
        message = receiver.recv(65535)
    assert json.loads(message.split(b" - ", 1)[1])["finding_id"] == "a"
    # Delivered once sent; the low finding is below ALERT_MIN_SEVERITY.
    assert storage.pending_alerts("syslog", ["medium", "high"]) == []


def test_a_message_too_large_for_udp_fails_without_blocking_the_rest(storage, monkeypatch):
    big = finding("big", source_id="x" * 120)
    ok = finding("ok", window="12:05:00")
    _store(storage, big, ok)
    limit = len(syslog_message(ok, syslog_export.default_hostname(), 20, "json")) + 50
    monkeypatch.setattr(syslog_export, "MAX_UDP_BYTES", limit)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        port = receiver.getsockname()[1]
        sender = SyslogExporter(f"udp://127.0.0.1:{port}", "low", message_format="json")
        failed = metrics.ALERTS_FAILED.value(exporter="syslog")
        asyncio.run(sender.deliver(storage))
        asyncio.run(sender.stop())
    assert metrics.ALERTS_FAILED.value(exporter="syslog") == failed + 1
    assert storage.deliveries[("big", "syslog")]["status"] == "failed"
    assert storage.deliveries[("ok", "syslog")]["status"] == "published"
