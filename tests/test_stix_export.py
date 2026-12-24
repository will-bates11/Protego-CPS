"""STIX 2.1 incident export, to a TAXII collection or a directory (#44)."""

import asyncio
import json
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jsonschema
import pytest
from stix2validator import ValidationOptions, validate_string
from test_alert_delivery import _finding
from tls_helpers import CertificateAuthority

from protego_cps import metrics
from protego_cps.cli import main
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.detection import stix_export
from protego_cps.detection.alerts import AlertPublisher
from protego_cps.detection.stix_export import (
    EXTENSION_ID,
    StixDirectory,
    StixExporter,
    TaxiiCollection,
    bundle,
    incident_stix_id,
    instance_identity,
)
from protego_cps.detection.syslog_export import SyslogExporter
from protego_cps.findings import merge_findings

SCHEMA = json.loads(
    (Path(__file__).parents[1] / "docs/stix/incident-extension-v1.json").read_text()
)
IDENTITY = instance_identity("Protego CPS on test")
CHECKPOINT = {"watermarks": {}, "horizon": None, "state": {}}
ALL = ["low", "medium", "high"]


def finding(identity, window="12:00:00", layers=("sensor",), detected="12:02:00", **extra):
    found = _finding(identity, layers, window=window)
    found.update(
        window_end=f"2026-01-01T{window[:3]}{int(window[3:5]) + 1:02d}:00",
        detected_at=f"2026-01-01T{detected}",
        correlation_mode="tumbling",
        revision=1,
    )
    found.pop("alert_revision")
    found.update(extra)
    return found


def validate(content):
    # Ids are UUIDv5 so that replays give the same objects; STIX says SHOULD be
    # UUIDv4 (check 103), and everything else is checked strictly.
    options = ValidationOptions(version="2.1", strict=True, disabled="103")
    result = validate_string(json.dumps(content), options)
    assert result.is_valid, [str(e) for e in result.errors]
    assert not result.warnings, [str(w) for w in result.warnings]


def incident_of(content):
    return content["objects"][-1]


def test_a_bundle_is_valid_stix_and_its_extension_follows_the_schema():
    content = bundle(
        [finding("f1", incident_id="inc-1", alert_reason="opened", device_class="pump")],
        IDENTITY,
    )
    validate(content)
    types = [o["type"] for o in content["objects"]]
    assert types == ["identity", "extension-definition", "identity", "incident"]
    incident = incident_of(content)
    assert incident["created_by_ref"] == IDENTITY["id"]
    extension = incident["extensions"][EXTENSION_ID]
    jsonschema.validate(extension, SCHEMA)
    assert extension["incident_id"] == "inc-1" and extension["device_class"] == "pump"
    assert extension["findings"][0]["alert_reason"] == "opened"
    assert EXTENSION_ID in SCHEMA["description"]
    assert content["objects"][1]["schema"] == SCHEMA["$id"]


def test_findings_without_an_incident_are_an_incident_of_their_own():
    content = bundle([finding("lonely", layers=("sensor", "network"), correlated=True)], IDENTITY)
    validate(content)
    incident = incident_of(content)
    extension = incident["extensions"][EXTENSION_ID]
    jsonschema.validate(extension, SCHEMA)
    assert extension["incident_id"] == "lonely" and "device_class" not in extension
    assert "alert_reason" not in extension["findings"][0]
    assert incident["id"] == incident_stix_id("lonely")
    assert incident["name"] == "Correlated CPS anomaly at plc-7 (sensor, network)"


def test_hostile_values_stay_valid_json_and_stix():
    hostile = '"; DROP\n<script>|=\\'
    content = bundle(
        [finding("f1", incident_id=hostile, source_id=hostile, device_class=hostile)], IDENTITY
    )
    validate(content)
    text = json.dumps(content)
    assert json.loads(text) == content
    assert incident_of(content)["extensions"][EXTENSION_ID]["source_id"] == hostile


def test_an_escalation_is_a_later_version_of_the_same_incident():
    opened = finding("f1", incident_id="inc-1", alert_reason="opened")
    escalated = finding(
        "f2",
        window="12:01:00",
        layers=("sensor", "network"),
        detected="12:03:00",
        incident_id="inc-1",
        alert_reason="escalated",
        severity="medium",
        correlated=True,
    )
    first = incident_of(bundle([opened], IDENTITY))
    second = incident_of(bundle([opened, escalated], IDENTITY))
    assert first["id"] == second["id"] == incident_stix_id("inc-1")
    assert first["created"] == second["created"] == "2026-01-01T12:02:00.000Z"
    assert second["modified"] > first["modified"]
    extension = second["extensions"][EXTENSION_ID]
    assert extension["severity"] == "medium" and extension["correlated"]
    assert [f["finding_id"] for f in extension["findings"]] == ["f1", "f2"]
    assert extension["last_window_end"] == "2026-01-01T12:02:00.000Z"
    # The same findings give the same bundle, byte for byte: replays create nothing new.
    assert bundle([opened, escalated], IDENTITY) == bundle([opened, escalated], IDENTITY)


# Through the outbox, with incidents


def store(storage, *findings, gap=60.0):
    def merge(stored, new):
        return merge_findings(stored, new, 2, new["detected_at"])

    return storage.save_cycle(
        [{"layer": ",".join(f["layers"]), "details": f} for f in findings],
        CHECKPOINT,
        merge=merge,
        incident_gap_seconds=gap,
    )


def files(directory):
    return sorted(p.name for p in Path(directory).glob("*.json"))


def test_one_incident_one_object_and_a_version_per_escalation(storage, tmp_path):
    sender = StixExporter(StixDirectory(str(tmp_path / "stix")), "low", identity="test")
    store(storage, finding("f1"))
    asyncio.run(sender.deliver(storage))
    # Joins without escalating: stored, not exported.
    store(storage, finding("f2", window="12:01:00", detected="12:03:00"))
    asyncio.run(sender.deliver(storage))
    assert len(files(tmp_path / "stix")) == 1
    store(
        storage,
        finding(
            "f3",
            window="12:02:00",
            layers=("sensor", "network"),
            detected="12:04:00",
            severity="medium",
            correlated=True,
        ),
    )
    asyncio.run(sender.deliver(storage))
    names = files(tmp_path / "stix")
    assert len(names) == 2
    versions = [json.loads((tmp_path / "stix" / n).read_text()) for n in names]
    incidents = [incident_of(v) for v in versions]
    for content in versions:
        validate(content)
    assert incidents[0]["id"] == incidents[1]["id"]
    ordered = sorted(incidents, key=lambda i: i["modified"])
    assert ordered[0]["modified"] < ordered[1]["modified"]
    findings = ordered[1]["extensions"][EXTENSION_ID]["findings"]
    assert [f["finding_id"] for f in findings] == ["f1", "f3"]
    assert [f["alert_reason"] for f in findings] == ["opened", "escalated"]
    assert storage.pending_alerts("stix", ALL) == []


def test_replays_and_restarts_write_the_same_versions(storage, tmp_path):
    directory = tmp_path / "stix"
    store(storage, finding("f1"))
    asyncio.run(StixExporter(StixDirectory(str(directory)), "low").deliver(storage))
    written = {n: (directory / n).read_bytes() for n in files(directory)}
    # A fresh exporter that must send the alert again (as after a crash before
    # recording it) writes the same file.
    storage.deliveries.clear()
    asyncio.run(StixExporter(StixDirectory(str(directory)), "low").deliver(storage))
    assert {n: (directory / n).read_bytes() for n in files(directory)} == written


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_directory_output_is_private(storage, tmp_path):
    directory = tmp_path / "stix"
    store(storage, finding("f1"))
    asyncio.run(StixExporter(StixDirectory(str(directory)), "low").deliver(storage))
    (name,) = files(directory)
    assert (directory / name).stat().st_mode & 0o777 == 0o600
    assert directory.stat().st_mode & 0o777 == 0o700


def test_directory_output_is_atomic(storage, tmp_path):
    directory = tmp_path / "stix"
    store(storage, finding("f1"))
    asyncio.run(StixExporter(StixDirectory(str(directory)), "low").deliver(storage))
    (name,) = files(directory)
    assert not list(directory.glob("*.tmp"))
    assert name.startswith("incident--") and ":" not in name


def test_an_unwritable_directory_keeps_alerts_pending(storage, tmp_path):
    blocked = tmp_path / "file"
    blocked.write_text("")
    store(storage, finding("f1"))
    sender = StixExporter(StixDirectory(str(blocked / "stix")), "low")
    with pytest.raises(OSError):
        asyncio.run(sender.deliver(storage))
    assert [f["finding_id"] for f in storage.pending_alerts("stix", ALL)] == ["f1"]


# TAXII


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    directory = tmp_path_factory.mktemp("taxii-pki")
    ca = CertificateAuthority(directory)
    return ca.paths.cert, ca.issue("taxii")


class Taxii:
    """A minimal TAXII 2.1 collection: records POSTs; responds as told."""

    def __init__(self, server_cert):
        self.requests = []
        self.responses = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append((self.path, dict(self.headers), json.loads(body)))
                status, payload = (
                    outer.responses.pop(0)
                    if outer.responses
                    else (202, {"status": "complete", "success_count": 4, "failure_count": 0})
                )
                data = json.dumps(payload).encode()
                self.send_response(status)
                if 300 <= status < 400:
                    # Elsewhere on the same server, so following it would be seen here.
                    self.send_header("Location", "/elsewhere/objects/")
                self.send_header("Content-Type", stix_export.TAXII_MEDIA_TYPE)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(server_cert.cert, server_cert.key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://localhost:{self.server.server_address[1]}/api/collections/c1/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def taxii(tls, monkeypatch):
    # The collection honours HTTPS_PROXY, as deployments expect; the test endpoint
    # is local, so no proxy may stand in between.
    for name in (
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    server = Taxii(tls[1])
    yield server
    server.close()


def test_taxii_receives_the_objects_with_auth(storage, taxii, tls):
    store(storage, finding("f1"))
    collection = TaxiiCollection(taxii.url, token="s3cret", cafile=str(tls[0]))
    sender = StixExporter(collection, "low", identity="test")
    assert asyncio.run(sender.deliver(storage)) == 1
    ((path, headers, body),) = taxii.requests
    assert path == "/api/collections/c1/objects/"
    assert headers["Authorization"] == "Bearer s3cret"
    assert headers["Content-Type"] == stix_export.TAXII_MEDIA_TYPE
    assert [o["type"] for o in body["objects"]][-1] == "incident"
    validate({"type": "bundle", "id": "bundle--0d6ad3a5-cec2-4f26-8d1f-5e0b9f2a8b00", **body})
    assert storage.pending_alerts("stix", ALL) == []
    assert "s3cret" not in str(collection)


def test_taxii_basic_auth(storage, taxii, tls):
    store(storage, finding("f1"))
    collection = TaxiiCollection(taxii.url, user="u", password="p", cafile=str(tls[0]))
    asyncio.run(StixExporter(collection, "low").deliver(storage))
    assert taxii.requests[0][1]["Authorization"] == "Basic dTpw"


def test_taxii_outage_retries_and_rejection_fails(storage, taxii, tls):
    store(storage, finding("f1"), finding("f2", window="12:10:00", detected="12:12:00"))
    collection = TaxiiCollection(taxii.url, cafile=str(tls[0]))
    sender = StixExporter(collection, "low")
    taxii.responses = [(503, {"title": "down"})]
    with pytest.raises(ConnectionError):
        asyncio.run(sender.deliver(storage))
    assert len(storage.pending_alerts("stix", ALL)) == 2
    failed = metrics.ALERTS_FAILED.value(exporter="stix")
    taxii.responses = [
        (400, {"title": "bad"}),
        (202, {"status": "complete", "failure_count": 0}),
    ]
    assert asyncio.run(sender.deliver(storage)) == 1
    assert metrics.ALERTS_FAILED.value(exporter="stix") == failed + 1
    assert storage.pending_alerts("stix", ALL) == []


def test_taxii_failures_in_the_status_are_rejections(storage, taxii, tls):
    store(storage, finding("f1"))
    taxii.responses = [(202, {"status": "complete", "failure_count": 1, "failures": []})]
    sender = StixExporter(TaxiiCollection(taxii.url, cafile=str(tls[0])), "low")
    asyncio.run(sender.deliver(storage))
    assert storage.deliveries[("f1", "stix")]["status"] == "failed"


def test_taxii_with_an_untrusted_certificate_is_not_sent(storage, taxii):
    store(storage, finding("f1"))
    sender = StixExporter(TaxiiCollection(taxii.url), "low")
    with pytest.raises(OSError):
        asyncio.run(sender.deliver(storage))
    assert taxii.requests == []


def test_taxii_needs_https_and_no_credentials_in_the_url():
    with pytest.raises(ValueError, match="https"):
        TaxiiCollection("http://taxii.example/api/collections/c1/")
    with pytest.raises(ValueError, match="credentials"):
        TaxiiCollection("https://u:p@taxii.example/api/collections/c1/")


def test_taxii_redirects_are_not_followed(storage, taxii, tls):
    store(storage, finding("f1"))
    taxii.responses = [(303, {"title": "elsewhere"})]
    sender = StixExporter(TaxiiCollection(taxii.url, token="t", cafile=str(tls[0])), "low")
    with pytest.raises(ConnectionError, match="303"):
        asyncio.run(sender.deliver(storage))
    assert len(taxii.requests) == 1
    assert len(storage.pending_alerts("stix", ALL)) == 1


# Settings and wiring


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"ALERT_TAXII_URL": "http://t/c/"}, "https://"),
        ({"ALERT_TAXII_URL": "https://u:p@t/c/"}, "credentials"),
        ({"ALERT_TAXII_URL": "https://t/c/", "ALERT_STIX_DIR": "/x"}, "only one"),
        ({"ALERT_TAXII_URL": "https://t/c/", "ALERT_TAXII_USER": "u"}, "go together"),
        (
            {"ALERT_TAXII_URL": "https://t/c/", "ALERT_TAXII_TOKEN": "t", "ALERT_TAXII_USER": "u"},
            "either",
        ),
        ({"ALERT_TAXII_TOKEN": "t"}, "needs ALERT_TAXII_URL"),
        ({"ALERT_STIX_DIR": "/x", "ALERT_STIX_IDENTITY": "x" * 300}, "IDENTITY"),
    ],
)
def test_stix_settings_are_validated(env, message):
    with pytest.raises(ConfigError, match=message):
        load_settings({"DB_MOCK": "true", **env})


def test_taxii_secrets_come_from_files(tmp_path):
    token = tmp_path / "token"
    token.write_text("from-file\n")
    settings = load_settings(
        {"DB_MOCK": "true", "ALERT_TAXII_URL": "https://t/c/", "ALERT_TAXII_TOKEN_FILE": str(token)}
    )
    assert settings.alerts["stix"]["token"] == "from-file"


def test_every_configured_exporter_is_built(tmp_path):
    alerts = load_settings(
        {
            "DB_MOCK": "true",
            "ALERT_TOPIC": "cps_alerts",
            "ALERT_SYSLOG_URL": "udp://127.0.0.1:5514",
            "ALERT_STIX_DIR": str(tmp_path),
        }
    ).alerts

    async def build():
        # As in the service: the Kafka producer is created inside the event loop.
        return main.alert_exporters(alerts)

    exporters = asyncio.run(build())
    assert [type(e) for e in exporters] == [AlertPublisher, SyslogExporter, StixExporter]
    assert [e.exporter for e in exporters] == ["kafka", "syslog", "stix"]
    assert main.alert_exporters({**alerts, "topic": None, "syslog": None, "stix": None}) == []


# Exporters are independent


def test_an_exporter_outage_does_not_hold_back_the_others(storage, tmp_path):
    from datetime import timedelta

    from test_alert_delivery import Producer

    blocked = tmp_path / "file"
    blocked.write_text("")
    store(storage, finding("f1"))
    kafka = AlertPublisher("cps_alerts", "low", producer_factory=Producer)
    broken = StixExporter(StixDirectory(str(blocked / "stix")), "low")
    with pytest.raises(OSError):
        asyncio.run(broken.deliver(storage))
    assert asyncio.run(kafka.deliver(storage)) == 1
    assert storage.pending_alerts("kafka", ALL) == []
    assert len(storage.pending_alerts("stix", ALL)) == 1
    # Expiry is per exporter too.
    expired = {name: metrics.ALERTS_EXPIRED.value(exporter=name) for name in ("kafka", "stix")}
    later = max(e["alert_at"] for e in storage.anomalies) + timedelta(hours=48)
    late = StixExporter(StixDirectory(str(tmp_path / "ok")), "low", clock=lambda: later)
    assert asyncio.run(late.deliver(storage)) == 0
    assert metrics.ALERTS_EXPIRED.value(exporter="stix") == expired["stix"] + 1
    assert metrics.ALERTS_EXPIRED.value(exporter="kafka") == expired["kafka"]
    assert storage.deliveries[("f1", "stix")]["status"] == "expired"


# PostgreSQL


def test_incident_alerts_in_postgresql(tmp_path):
    import os

    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    from test_postgres_storage import _database, _reset_schema

    from protego_cps.storage.postgres import PostgresStorage

    database = _database()
    _reset_schema(database)
    store_ = PostgresStorage(database)
    try:
        store_.migrate()
        store(store_, finding("f1"))
        store(store_, finding("f2", window="12:01:00", detected="12:03:00"))
        store(
            store_,
            finding(
                "f3",
                window="12:02:00",
                layers=("sensor", "network"),
                detected="12:04:00",
                severity="medium",
                correlated=True,
            ),
        )
        (incident,) = store_.list_incidents()
        alerts = store_.incident_alerts(incident["incident_id"])
        # f2 joined without escalating, so it is not an alert.
        assert [f["finding_id"] for f in alerts] == ["f1", "f3"]
        directory = tmp_path / "stix"
        sent = asyncio.run(StixExporter(StixDirectory(str(directory)), "low").deliver(store_))
        assert sent == 2 and len(files(directory)) == 1
        validate(json.loads((directory / files(directory)[0]).read_text()))
    finally:
        store_.close()
        _reset_schema(database)
