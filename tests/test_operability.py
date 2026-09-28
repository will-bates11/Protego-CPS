import asyncio
import json
import urllib.error
import urllib.request

import pytest

from protego_cps import metrics
from protego_cps.cli import health_check, main
from protego_cps.detection.alerts import ALERT_SCHEMA, AlertPublisher, build_alert, should_alert
from protego_cps.layers import LAYERS
from protego_cps.status_server import ServiceStatus, start_status_server

# metrics


def test_render_prometheus_text():
    metrics.MESSAGES_REJECTED.inc(layer="sensor", reason="invalid_json")
    metrics.MESSAGES_REJECTED.inc(2, layer="sensor", reason="invalid_json")
    metrics.DETECTION_CYCLES.inc()
    text = metrics.render()
    assert "# TYPE protego_messages_rejected_total counter" in text
    assert 'protego_messages_rejected_total{layer="sensor",reason="invalid_json"} 3' in text
    assert "protego_detection_cycles_total 1" in text
    assert text.endswith("\n")


def test_label_values_are_escaped():
    counter = metrics.Counter("test_escape_total", "test", ["label"])
    counter.inc(label='a"b\\c\nd')
    assert 'label="a\\"b\\\\c\\nd"' in "\n".join(counter.render())


def test_metric_label_validation():
    with pytest.raises(ValueError, match="expects labels"):
        metrics.RECORDS_STORED.inc(source="x")
    with pytest.raises(ValueError, match="only increase"):
        metrics.RECORDS_STORED.inc(-1, layer="sensor")


# status


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


def _all_ready(ingest=True):
    metrics.LAST_CYCLE.set(1000.0)
    for layer in LAYERS:
        metrics.MODEL_LOADED.set(1, layer=layer)
        if ingest:
            metrics.CONSUMER_UP.set(1, layer=layer)


def test_liveness_follows_the_detection_loop():
    clock = Clock(1000.0)
    status = ServiceStatus(10, ingest=False, clock=clock)
    assert status.live()  # just started
    metrics.LAST_CYCLE.set(1000.0)
    clock.now = 1059.0
    assert status.live()
    clock.now = 1061.0
    assert not status.live()


def test_readiness_needs_models_and_consumers():
    status = ServiceStatus(10, ingest=True, clock=Clock(1000.0))
    assert not status.ready()
    _all_ready()
    assert status.ready()
    metrics.CONSUMER_UP.set(0, layer="network")
    checks = status.checks()
    assert checks["consumer_network"] is False and not status.ready()


def test_readiness_without_ingest_ignores_consumers():
    status = ServiceStatus(10, ingest=False, clock=Clock(1000.0))
    _all_ready(ingest=False)
    assert status.ready()
    assert not any(name.startswith("consumer_") for name in status.checks())


def test_ingest_only_status_checks_selected_consumers():
    clock = Clock(1000.0)
    status = ServiceStatus(10, ingest=True, detect=False, layers=("sensor",), clock=clock)
    assert set(status.checks()) == {"consumer_sensor"}
    assert not status.ready()
    metrics.CONSUMER_UP.set(1, layer="sensor")
    assert status.ready()
    # No detection loop runs, so liveness does not depend on detection cycles.
    clock.now = 10_000.0
    assert status.live() and status.ready()


@pytest.fixture
def status_server():
    status = ServiceStatus(10, ingest=False, clock=Clock(1000.0))
    server = start_status_server(status, "127.0.0.1", 0)
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, response.headers.get("Content-Type"), response.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type"), e.read().decode()


def test_status_endpoints(status_server):
    code, _, body = _get(status_server + "/readyz")
    assert code == 503
    assert json.loads(body)["checks"]["model_sensor"] is False

    _all_ready(ingest=False)
    assert _get(status_server + "/healthz")[0] == 200
    code, _, body = _get(status_server + "/readyz")
    assert code == 200 and json.loads(body)["status"] == "ready"

    code, content_type, body = _get(status_server + "/metrics")
    assert code == 200 and content_type.startswith("text/plain")
    assert "protego_model_loaded" in body

    assert _get(status_server + "/nope")[0] == 404


def test_status_server_rejects_other_methods(status_server):
    request = urllib.request.Request(status_server + "/healthz", data=b"x", method="POST")
    with pytest.raises(urllib.error.HTTPError) as info:
        urllib.request.urlopen(request, timeout=5)
    assert info.value.code == 501


# health check


def test_health_check_service_mode(status_server, monkeypatch):
    port = int(status_server.rsplit(":", 1)[1])
    monkeypatch.setitem(health_check.STATUS, "port", port)
    monkeypatch.setitem(health_check.STATUS, "bind", "0.0.0.0")
    assert health_check.main(["--service"]) == 1
    _all_ready(ingest=False)
    assert health_check.main(["--service"]) == 0


def test_health_check_service_mode_needs_a_port(monkeypatch):
    monkeypatch.setitem(health_check.STATUS, "port", 0)
    ok, detail = health_check.check_service()
    assert not ok and "STATUS_PORT" in detail


def test_kafka_check_reports_connection_failure(monkeypatch):
    async def fail():
        raise ConnectionError("broker down")

    monkeypatch.setattr(health_check, "_kafka_topics", fail)
    ok, detail = health_check.check_kafka()
    assert not ok and "broker down" in detail


def test_kafka_check_reports_missing_topics(monkeypatch):
    async def topics():
        return {"sensor_data"}

    monkeypatch.setattr(health_check, "_kafka_topics", topics)
    ok, detail = health_check.check_kafka()
    assert ok and "network_data" in detail


def test_health_check_reports_mock_database(capsys):
    health_check.main(["--skip-kafka"])
    assert "mock (in-memory; development only)" in capsys.readouterr().out


# alerts

FINDING = {
    "source_id": "plc-7",
    "window_start": "2026-01-01T12:00:00",
    "window_end": "2026-01-01T12:01:00",
    "layers": ["sensor", "network"],
    "layer_count": 2,
    "correlated": True,
    "severity": "medium",
    "per_layer": {"sensor": {"count": 1}},
    "detected_at": "2026-01-01T12:02:00",
    "model_versions": {"sensor": "2026-01-01T00:00:00"},
}


def test_build_alert_format():
    alert = build_alert(FINDING)
    assert alert["schema"] == ALERT_SCHEMA
    assert alert["source_id"] == "plc-7"
    assert alert["model_versions"] == {"sensor": "2026-01-01T00:00:00"}
    assert "layer_count" not in alert
    json.dumps(alert)


@pytest.mark.parametrize(
    ("severity", "minimum", "expected"),
    [
        ("low", "medium", False),
        ("medium", "medium", True),
        ("high", "medium", True),
        ("medium", "high", False),
        ("low", "low", True),
    ],
)
def test_should_alert(severity, minimum, expected):
    assert should_alert({"severity": severity}, minimum) is expected


class FakeProducer:
    def __init__(self, fail=False):
        self.sent = []
        self.headers = []
        self.fail = fail
        self.started = self.stopped = False

    async def start(self):
        self.started = True

    async def stop(self):
        self.stopped = True

    async def send_and_wait(self, topic, value, key=None, headers=None):
        if self.fail:
            raise ConnectionError("broker down")
        self.sent.append((topic, value, key))
        self.headers.append(headers)


def test_publisher_filters_by_severity_and_keys_by_source():
    producer = FakeProducer()
    publisher = AlertPublisher("cps_alerts", "medium", producer_factory=lambda: producer)
    low = FINDING | {"severity": "low", "correlated": False}
    sent = asyncio.run(publisher.publish([FINDING, low]))
    assert sent == 1
    topic, value, key = producer.sent[0]
    assert topic == "cps_alerts" and key == b"plc-7" and value["severity"] == "medium"
    assert metrics.ALERTS_PUBLISHED.value() == 1


def test_publish_failure_is_counted_not_raised(caplog):
    publisher = AlertPublisher("cps_alerts", "low", producer_factory=lambda: FakeProducer(True))
    with caplog.at_level("ERROR"):
        assert asyncio.run(publisher.publish([FINDING])) == 0
    assert metrics.ALERT_ERRORS.value() == 1
    assert "Failed to publish medium alert for plc-7" in caplog.text


def test_detection_loop_publishes_findings(storage, monkeypatch):
    monkeypatch.setitem(main.SERVICE, "detect_interval_seconds", 0.01)
    producer = FakeProducer()
    publisher = AlertPublisher("cps_alerts", "low", producer_factory=lambda: producer)

    class OneFinding:
        calls = 0

        def run_cycle(self):
            self.calls += 1
            return ([FINDING] if self.calls == 1 else []), False

    async def run_briefly():
        task = asyncio.create_task(
            main.detect_forever(storage, ingest=False, service=OneFinding(), publisher=publisher)
        )
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run_briefly())
    assert len(producer.sent) == 1
    assert metrics.DETECTION_CYCLES.value() >= 2
    assert metrics.LAST_CYCLE.value() > 0
