"""
The MQTT bridge (issue #112): the mapping file, messages to records, and a
real broker (Eclipse Mosquitto, started by `make test`).
"""

import asyncio
import json
import logging
import os
import socket
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from protego_cps import metrics
from protego_cps.bridge.cli import fields_by_layer
from protego_cps.bridge.mqtt import BridgeStatus, MqttBridge
from protego_cps.bridge.mqtt_mapping import (
    MappingError,
    Rejected,
    load_mapping,
    parse_mapping,
    to_record,
    topic_matches,
)
from protego_cps.feature_config import DEFAULTS
from protego_cps.ingestion.consumer import parse_message

FIELDS = fields_by_layer(DEFAULTS, {})
TOPICS = {"sensor": "sensor_data", "network": "network_data", "application": "app_data"}
RECEIVED = datetime(2026, 11, 17, 12, 0, 0, tzinfo=UTC)


def _mapping(tmp_path, **overrides):
    ca = tmp_path / "ca.pem"
    ca.write_text("not checked until connecting\n")
    broker = {"host": "broker.example", "client_id": "bridge-1", "tls": {"ca_file": str(ca)}}
    broker.update(overrides.pop("broker", {}))
    data = {
        "broker": broker,
        "subscriptions": overrides.pop(
            "subscriptions",
            [
                {
                    "topic": "plant/+/process",
                    "layer": "sensor",
                    "source_id": {"topic_level": 1},
                    "fields": {"sensor_1": "a", "sensor_2": "b.c", "sensor_3": "d.0"},
                }
            ],
        ),
        **overrides,
    }
    return json.dumps(data)


# Mapping file


def test_a_mapping_is_parsed(tmp_path):
    mapping = parse_mapping(_mapping(tmp_path), FIELDS)
    assert mapping.broker.port == 8883 and mapping.broker.protocol == "5"
    assert mapping.broker.ca_file.endswith("ca.pem") and not mapping.broker.insecure_plaintext
    (subscription,) = mapping.subscriptions
    assert subscription.qos == 1 and subscription.source_level == 1
    assert dict(subscription.fields)["sensor_2"] == ("b", "c")
    assert mapping.subscription_for("plant/pump-1/process") is subscription
    assert mapping.subscription_for("plant/pump-1/other") is None


@pytest.mark.parametrize(
    "change, message",
    [
        ({"broker": {"host": "bad host"}}, "broker.host"),
        ({"broker": {"protocol": "4"}}, "broker.protocol"),
        ({"broker": {"client_id": ""}}, "broker.client_id"),
        ({"broker": {"tls": None}}, "broker.tls is required"),
        ({"broker": {"tls": {"ca_file": "/nonexistent"}}}, "ca_file does not name"),
        ({"broker": {"insecure_plaintext": True}}, "cannot both be set"),
        ({"broker": {"password_file": "/etc/hostname"}}, "needs broker.username"),
        ({"broker": {"port": 0}}, "broker.port"),
        ({"broker": {"color": "red"}}, "unknown keys"),
        ({"subscriptions": []}, "non-empty list"),
        ({"subscriptions": [{"topic": "a/#/b"}]}, "topic filter"),
        ({"subscriptions": [{"topic": "a/b+"}]}, "topic filter"),
        ({"max_payload_bytes": 10}, "max_payload_bytes"),
        ({"extra": 1}, "unknown keys"),
    ],
)
def test_invalid_mappings_are_refused(tmp_path, change, message):
    data = json.loads(_mapping(tmp_path))
    broker = change.pop("broker", None)
    if broker is not None:
        data["broker"].update(broker)
        data["broker"] = {k: v for k, v in data["broker"].items() if v is not None}
    data.update(change)
    with pytest.raises(MappingError, match=message):
        parse_mapping(json.dumps(data), FIELDS)


@pytest.mark.parametrize(
    "subscription, message",
    [
        ({"qos": 2}, "qos must be 0 or 1"),
        ({"layer": "physics"}, "layer must be one of"),
        ({"source_id": {}}, "source_id must be one of"),
        ({"source_id": {"value": "bad id!"}}, "not a valid source_id"),
        ({"source_id": {"topic_level": 3}}, "beyond the topic filter"),
        ({"topic": "plant/#", "source_id": {"topic_level": 1}}, "beyond the topic filter"),
        ({"fields": {}}, "map field names to paths"),
        ({"fields": {"traffic_1": "a"}}, "not a field of the sensor layer"),
        ({"fields": {"sensor_1": "a..b"}}, "non-empty parts"),
        ({"timestamp": {"path": "ts", "format": "rfc822"}}, "timestamp.format"),
        ({"kafka_topic": "bad topic"}, "kafka_topic"),
        ({"unknown": 1}, "unknown keys"),
    ],
)
def test_invalid_subscriptions_are_refused(tmp_path, subscription, message):
    base = {
        "topic": "plant/+/process",
        "layer": "sensor",
        "source_id": {"topic_level": 1},
        "fields": {"sensor_1": "a", "sensor_2": "b", "sensor_3": "c"},
    }
    with pytest.raises(MappingError, match=message):
        parse_mapping(_mapping(tmp_path, subscriptions=[{**base, **subscription}]), FIELDS)


def test_the_same_filter_twice_is_refused(tmp_path):
    entry = json.loads(_mapping(tmp_path))["subscriptions"][0]
    with pytest.raises(MappingError, match="listed twice"):
        parse_mapping(_mapping(tmp_path, subscriptions=[entry, entry]), FIELDS)


def test_mapping_files_are_bounded_and_must_be_utf8(tmp_path):
    path = tmp_path / "mapping.json"
    path.write_bytes(b"\xff")
    with pytest.raises(MappingError, match="not UTF-8"):
        load_mapping(str(path), FIELDS)
    path.write_bytes(b" " * (256 * 1024 + 1))
    with pytest.raises(MappingError, match="larger than"):
        load_mapping(str(path), FIELDS)
    with pytest.raises(MappingError, match="cannot be read"):
        load_mapping(str(tmp_path / "absent.json"), FIELDS)


def test_a_password_comes_from_its_file(tmp_path):
    secret = tmp_path / "password"
    secret.write_text("s3cret\n")
    broker = {"username": "bridge", "password_file": str(secret)}
    mapping = parse_mapping(_mapping(tmp_path, broker=broker), FIELDS)
    assert mapping.broker.password == "s3cret"


@pytest.mark.parametrize(
    "topic_filter, topic, expected",
    [
        ("a/+/c", "a/b/c", True),
        ("a/+/c", "a/b/d", False),
        ("a/#", "a", True),
        ("a/#", "a/b/c", True),
        ("#", "$SYS/broker", False),
        ("+/x", "$SYS/x", False),
        ("a/b", "a/b/c", False),
        ("a/+", "a", False),
    ],
)
def test_topic_filters_match_as_mqtt_says(topic_filter, topic, expected):
    assert topic_matches(topic_filter, topic) is expected


# Messages to records


def _record(tmp_path, payload, subscription_changes=None, topic="plant/pump-1/process"):
    base = json.loads(_mapping(tmp_path))["subscriptions"][0]
    base.update(subscription_changes or {})
    mapping = parse_mapping(_mapping(tmp_path, subscriptions=[base]), FIELDS)
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return to_record(mapping, mapping.subscriptions[0], topic, raw, RECEIVED)


def test_a_message_becomes_the_record_ingestion_expects(tmp_path):
    layer, record, event_time = _record(tmp_path, {"a": 1, "b": {"c": "2.5"}, "d": [3, 9]})
    assert layer == "sensor" and event_time == RECEIVED
    assert record == {"source_id": "pump-1", "sensor_1": 1.0, "sensor_2": 2.5, "sensor_3": 3.0}
    assert parse_message("sensor", json.dumps(record).encode(), 65536, ("sensor_1",))


@pytest.mark.parametrize(
    "stamp, kind, expected",
    [
        ("2026-11-17T11:59:00", "iso8601", datetime(2026, 11, 17, 11, 59, tzinfo=UTC)),
        ("2026-11-17T12:59:00+01:00", "iso8601", datetime(2026, 11, 17, 11, 59, tzinfo=UTC)),
        (1_763_380_740, "epoch_s", datetime(2025, 11, 17, 11, 59, tzinfo=UTC)),
        ("1763380740000", "epoch_ms", datetime(2025, 11, 17, 11, 59, tzinfo=UTC)),
    ],
)
def test_payload_timestamps(tmp_path, stamp, kind, expected):
    payload = {"a": 1, "b": {"c": 2}, "d": [3], "ts": stamp}
    _, _, event_time = _record(tmp_path, payload, {"timestamp": {"path": "ts", "format": kind}})
    assert event_time == expected


@pytest.mark.parametrize(
    "payload, changes, reason",
    [
        (b"{not json", None, "invalid_json"),
        (b"\xff\xfe", None, "invalid_encoding"),
        (b"[1, 2]", None, "not_an_object"),
        (b'{"a": NaN, "b": {"c": 1}, "d": [1]}', None, "non_finite_value"),
        ({"a": 1, "b": {"c": 2}}, None, "missing_field"),
        ({"a": True, "b": {"c": 2}, "d": [3]}, None, "non_numeric_value"),
        ({"a": "1e999", "b": {"c": 2}, "d": [3]}, None, "non_finite_value"),
        ({"a": [1], "b": {"c": 2}, "d": [3]}, None, "non_numeric_value"),
        ({"a": 1, "b": {"c": 2}, "d": [3]}, {"source_id": {"path": "id"}}, "missing_source_id"),
        (
            {"a": 1, "b": {"c": 2}, "d": [3], "id": "bad id!"},
            {"source_id": {"path": "id"}},
            "invalid_source_id",
        ),
        (
            {"a": 1, "b": {"c": 2}, "d": [3], "ts": "yesterday"},
            {"timestamp": {"path": "ts"}},
            "invalid_timestamp",
        ),
        ({"a": 1, "b": {"c": 2}, "d": [3]}, {"timestamp": {"path": "ts"}}, "missing_timestamp"),
        (b"{" + b" " * 70000 + b"}", None, "too_large"),
    ],
)
def test_messages_that_cannot_become_records(tmp_path, payload, changes, reason):
    with pytest.raises(Rejected, match=f"^{reason}$"):
        _record(tmp_path, payload, changes)


def test_a_topic_level_that_is_not_a_valid_source_id_is_refused(tmp_path):
    with pytest.raises(Rejected, match="invalid_source_id"):
        _record(tmp_path, {"a": 1, "b": {"c": 2}, "d": [3]}, topic="plant/bad id/process")


# The bridge, with a stand-in client and producer


class FakeProducer:
    def __init__(self, fail_after=None):
        self.sent = []
        self.fail_after = fail_after

    async def send(self, topic, value, key, timestamp_ms):
        future = asyncio.get_running_loop().create_future()
        if self.fail_after is not None and len(self.sent) >= self.fail_after:
            future.set_exception(ConnectionError("Kafka down"))
        else:
            self.sent.append((topic, value, key, timestamp_ms))
            future.set_result(None)
        return future


class Code:
    """A reason code, as paho gives one to its callbacks."""

    def __init__(self, failure=False, text="Granted QoS 1"):
        self.is_failure, self.text = failure, text

    def __str__(self):
        return self.text


class FakeClient:
    def __init__(self, messages):
        self.messages = messages
        self.acks = []
        self.callbacks = None
        self.granted = Code()
        self.on_subscribe = None

    def loop_start(self):
        on_connect, on_message = self.callbacks

        class Flags:
            session_present = False

        def deliver():
            on_connect(self, None, Flags(), Code())
            for message in self.messages:
                on_message(self, None, message)

        threading.Thread(target=deliver, daemon=True).start()

    def ack(self, mid, qos):
        self.acks.append(mid)

    def subscribe(self, filters):
        self.subscribed = filters
        if self.on_subscribe is not None:
            self.on_subscribe(self, None, 1, [self.granted] * len(filters))

    def disconnect(self):
        pass

    def loop_stop(self):
        pass


class Message:
    def __init__(self, topic, payload, mid, qos=1):
        self.topic, self.payload, self.mid, self.qos = topic, payload, mid, qos


def _bridge(tmp_path, messages, producer):
    mapping = parse_mapping(_mapping(tmp_path), FIELDS)
    client = FakeClient(messages)

    def factory(mapping, on_connect, on_disconnect, on_message):
        client.callbacks = (on_connect, on_message)
        return client

    bridge = MqttBridge(mapping, producer, TOPICS, 65536, client_factory=factory)
    return bridge, client


async def _run_until(bridge, condition, timeout=5.0):
    task = asyncio.create_task(bridge.run())
    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline and not task.done():
        await asyncio.sleep(0.01)
    task.cancel()
    # The task's own outcome is what the tests look at.
    await asyncio.gather(task, return_exceptions=True)
    return task


def test_records_are_produced_then_acknowledged_in_order(tmp_path, caplog):
    good = json.dumps({"a": 1, "b": {"c": 2}, "d": [3]}).encode()
    messages = [
        Message("plant/pump-1/process", good, 1),
        Message("plant/pump-2/process", b"{broken", 2),
        Message("other/topic", good, 3),
        Message("plant/pump-3/process", good, 4),
    ]
    producer = FakeProducer()
    bridge, client = _bridge(tmp_path, messages, producer)
    with caplog.at_level(logging.WARNING):
        asyncio.run(_run_until(bridge, lambda: len(client.acks) == 4))
    assert client.acks == [1, 2, 3, 4]
    assert [(t, v["source_id"], k) for t, v, k, _ in producer.sent] == [
        ("sensor_data", "pump-1", b"pump-1"),
        ("sensor_data", "pump-3", b"pump-3"),
    ]
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="produced") == 2
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="invalid_json") == 1
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="unmapped_topic") == 1
    # Contents are never logged.
    assert "broken" not in caplog.text and "unmapped_topic" in caplog.text


def test_nothing_is_acknowledged_when_kafka_fails(tmp_path):
    good = json.dumps({"a": 1, "b": {"c": 2}, "d": [3]}).encode()
    producer = FakeProducer(fail_after=0)
    bridge, client = _bridge(tmp_path, [Message("plant/p/process", good, 7)], producer)
    task = asyncio.run(_run_until(bridge, lambda: False, timeout=2.0))
    assert isinstance(task.exception(), ConnectionError)
    assert client.acks == []


def test_records_ingestion_would_reject_are_dropped(tmp_path):
    # Ingestion needs every field of the layer; a mapping may name fewer.
    subscription = {
        "topic": "plant/+/process",
        "layer": "sensor",
        "source_id": {"topic_level": 1},
        "fields": {"sensor_1": "a", "sensor_2": "b"},
    }
    mapping = parse_mapping(_mapping(tmp_path, subscriptions=[subscription]), FIELDS)
    bridge = MqttBridge(mapping, FakeProducer(), TOPICS, 65536)
    payload = json.dumps({"a": 1, "b": 2}).encode()
    with pytest.raises(Rejected, match="^missing_field$"):
        bridge._record("plant/p/process", payload, RECEIVED)


def test_a_reconnection_says_how_long_and_whether_the_session_was_kept(tmp_path, caplog):
    bridge, client = _bridge(tmp_path, [], FakeProducer())

    class Code:
        is_failure = False

    def flags(present):
        return type("Flags", (), {"session_present": present})()

    with caplog.at_level(logging.INFO):
        bridge._on_connect(client, None, flags(False), Code())
        assert "Reconnected" not in caplog.text and "did not keep" not in caplog.text
        bridge._on_disconnect(client, None, None, "lost")
        bridge._on_connect(client, None, flags(True), Code())
        assert "Reconnected to the MQTT broker after 0 s" in caplog.text
        assert "did not keep" not in caplog.text
        bridge._on_disconnect(client, None, None, "lost")
        bridge._on_connect(client, None, flags(False), Code())
    lost = [r for r in caplog.records if "did not keep the bridge's session" in r.getMessage()]
    assert len(lost) == 1 and lost[0].levelno == logging.WARNING


def test_connection_failures_are_named():
    import ssl

    from protego_cps.bridge.mqtt import connect_failure

    mismatch = ssl.SSLCertVerificationError(1, "certificate verify failed")
    mismatch.verify_message = "Hostname mismatch, certificate is not valid for 'broker'."
    assert connect_failure(mismatch) == (
        "certificate",
        "the broker's certificate was not accepted: Hostname mismatch, certificate is not "
        "valid for 'broker'.",
    )
    assert connect_failure(ssl.SSLError(1, "boom"))[0] == "tls"
    assert connect_failure(socket.gaierror(-2, "Name or service not known")) == (
        "name_resolution",
        "the host name does not resolve: Name or service not known",
    )
    assert connect_failure(ConnectionRefusedError(111, "Connection refused"))[0] == "refused"
    assert connect_failure(TimeoutError())[0] == "timeout"
    assert connect_failure(OSError(113, "No route to host")) == ("network", "No route to host")
    assert connect_failure(None)[0] == "unknown"


def test_a_lasting_connection_failure_is_logged_at_a_low_rate(tmp_path, caplog, monkeypatch):
    from protego_cps.bridge import mqtt as module

    bridge, client = _bridge(tmp_path, [], FakeProducer())
    now = [1000.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: now[0])

    def fail(error):
        try:
            raise error
        except OSError:
            bridge._on_connect_fail(client, None)

    with caplog.at_level(logging.WARNING):
        for _ in range(5):
            fail(ConnectionRefusedError(111, "Connection refused"))
            now[0] += 10
        assert caplog.text.count("Cannot connect") == 1
        fail(socket.gaierror(-2, "Name or service not known"))
        assert caplog.text.count("Cannot connect") == 2
        now[0] += module.FAILURE_LOG_SECONDS
        fail(socket.gaierror(-2, "Name or service not known"))
        assert caplog.text.count("Cannot connect") == 3
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="mqtt", reason="refused") == 5
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="mqtt", reason="name_resolution") == 2


def test_a_requested_stop_is_not_reported_as_a_lost_connection(tmp_path, caplog):
    bridge, client = _bridge(tmp_path, [], FakeProducer())
    with caplog.at_level(logging.INFO):
        bridge._stopping.set()
        bridge._on_disconnect(client, None, None, "Normal disconnection")
    assert "reconnecting" not in caplog.text and "(stopping)" in caplog.text


def test_a_refused_subscription_is_reported_and_keeps_the_bridge_not_ready(tmp_path, caplog):
    """
    Issue #144: a broker that refuses a subscription (no permission for the
    topic filter) answers the connection normally and then delivers nothing.
    """

    async def run(bridge):
        task = asyncio.create_task(bridge.run())
        deadline = time.monotonic() + 5
        while not bridge.connected.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        state = bridge.connected.is_set(), bridge.subscribed.is_set()
        ready = BridgeStatus(bridge, lambda: True).ready()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return state, ready

    bridge, client = _bridge(tmp_path, [], FakeProducer())
    assert asyncio.run(run(bridge)) == ((True, True), True)
    assert not bridge.subscribed.is_set()  # cleared when the bridge stops

    bridge, client = _bridge(tmp_path, [], FakeProducer())
    client.granted = Code(failure=True, text="Not authorized")
    with caplog.at_level(logging.ERROR):
        assert asyncio.run(run(bridge)) == ((True, False), False)
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "refused 1 of 1 subscription(s)" in errors[0]
    assert "plant/+/process (Not authorized)" in errors[0]


def test_a_lost_connection_is_not_subscribed_until_the_broker_answers_again(tmp_path):
    bridge, client = _bridge(tmp_path, [], FakeProducer())
    bridge.subscribed.set()
    bridge._on_disconnect(client, None, None, "Keep alive timeout")
    assert not bridge.subscribed.is_set()
    bridge.subscribed.set()
    # A new connection: not subscribed until this connection's SUBACK.
    bridge._on_connect(client, None, type("Flags", (), {"session_present": True})(), Code())
    assert bridge.connected.is_set() and not bridge.subscribed.is_set()
    bridge._on_subscribe(client, None, 1, [Code()])
    assert bridge.subscribed.is_set()


def test_bridge_status():
    class Bridge:
        connected = threading.Event()
        subscribed = threading.Event()

    status = BridgeStatus(Bridge(), lambda: True)
    assert not status.ready() and status.checks()["mqtt_connected"] is False
    Bridge.connected.set()
    # Connected is not enough: the broker delivers once it accepted the subscriptions.
    assert not status.ready() and status.checks()["mqtt_subscribed"] is False
    Bridge.subscribed.set()
    assert status.ready() and status.feed_lost() == [] and status.shards() is None


def test_the_bridge_serves_its_status_endpoints_over_http():
    """
    The status server asks its status object for everything a readiness
    report holds; a bridge has no models, feeds or shards, and must still
    answer. (/readyz raised here after #129 added models_altered.)
    """
    import json
    import urllib.error
    import urllib.request

    from protego_cps.status_server import start_status_server

    class Bridge:
        connected = threading.Event()
        subscribed = threading.Event()

    def get(path):
        try:
            with urllib.request.urlopen(f"{base}{path}", timeout=5) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    server = start_status_server(BridgeStatus(Bridge(), lambda: True), "127.0.0.1", 0)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert get("/healthz")[0] == 200
        code, body = get("/readyz")
        assert code == 503 and json.loads(body)["checks"]["mqtt_connected"] is False
        Bridge.connected.set()
        Bridge.subscribed.set()
        code, body = get("/readyz")
        report = json.loads(body)
        assert code == 200 and report["status"] == "ready"
        assert report["feed_lost"] == [] and "models_altered" not in report
        assert "shards" not in report
        assert get("/metrics")[0] == 200
    finally:
        server.shutdown()
        server.server_close()


# A real broker


def _broker_dir():
    if not os.environ.get("TEST_MQTT_HOST"):
        pytest.skip("TEST_MQTT_HOST not set; run `make test`")
    return Path(os.environ["TEST_MQTT_DIR"])


def _real_mapping(tmp_path, port_variable, protocol="5", client_id=None, **broker):
    directory = _broker_dir()
    data = {
        "broker": {
            "host": os.environ.get("TEST_MQTT_HOST_OVERRIDE") or os.environ["TEST_MQTT_HOST"],
            "port": int(os.environ[port_variable]),
            "protocol": protocol,
            "client_id": client_id or f"bridge-{os.getpid()}-{time.monotonic_ns()}",
            **broker,
        },
        "subscriptions": [
            {
                "topic": "plant/+/process",
                "layer": "sensor",
                "source_id": {"topic_level": 1},
                "fields": {"sensor_1": "a", "sensor_2": "b", "sensor_3": "c"},
                "timestamp": {"path": "ts", "format": "epoch_ms"},
            }
        ],
    }
    if "tls" in data["broker"]:
        tls = data["broker"]["tls"]
        data["broker"]["tls"] = {k: str(directory / v) for k, v in tls.items()}
    if "password_file" in data["broker"]:
        secret = tmp_path / "password"
        secret.write_text("bridge-test-password\n")
        data["broker"]["password_file"] = str(secret)
    return parse_mapping(json.dumps(data), FIELDS)


def _publish(messages):
    """Publish as the test user over TLS with a password, QoS 1, and wait for the acks."""
    import paho.mqtt.client as mqtt

    directory = _broker_dir()
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"publisher-{time.monotonic_ns()}",
        protocol=mqtt.MQTTv5,
    )
    client.tls_set(ca_certs=str(directory / "test-ca.pem"))
    client.username_pw_set("bridge", "bridge-test-password")
    client.connect(os.environ["TEST_MQTT_HOST"], int(os.environ["TEST_MQTT_TLS_PORT"]))
    client.loop_start()
    try:
        for topic, payload in messages:
            client.publish(topic, payload, qos=1).wait_for_publish(timeout=10)
    finally:
        client.disconnect()
        client.loop_stop()


def _reading(i, source="pump-1"):
    return (
        f"plant/{source}/process",
        json.dumps({"a": i, "b": 2.0, "c": 3.0, "ts": 1_763_380_740_000 + i}),
    )


async def _bridge_messages(mapping, publish, count, producer=None, timeout=15.0):
    """
    Run a bridge against the test broker: wait until it is connected and the
    broker has accepted its subscriptions (before that, what is published is
    not delivered to a new session: issue #144), publish, then wait for
    `count` records. Each wait has `timeout` seconds of its own, so a slow
    connection does not shorten the wait for receipt.
    :return: (subscribed, producer, the bridge's task)
    """
    producer = producer or FakeProducer()
    bridge = MqttBridge(mapping, producer, TOPICS, 65536)
    task = asyncio.create_task(bridge.run())
    deadline = time.monotonic() + timeout
    while not bridge.subscribed.is_set() and time.monotonic() < deadline and not task.done():
        await asyncio.sleep(0.05)
    subscribed = bridge.connected.is_set() and bridge.subscribed.is_set()
    if subscribed and publish:
        await asyncio.to_thread(_publish, publish)
    deadline = time.monotonic() + timeout
    while len(producer.sent) < count and time.monotonic() < deadline and not task.done():
        await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    return subscribed, producer, task


@pytest.mark.integration
@pytest.mark.parametrize("protocol", ["5", "3.1.1"])
def test_bridging_over_tls_with_a_password(tmp_path, protocol):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        protocol,
        tls={"ca_file": "test-ca.pem"},
        username="bridge",
        password_file="set below",
    )
    connected, producer, _ = asyncio.run(
        _bridge_messages(mapping, [_reading(i) for i in range(3)], 3)
    )
    assert connected
    assert [v for _, v, _, _ in producer.sent] == [
        {"source_id": "pump-1", "sensor_1": float(i), "sensor_2": 2.0, "sensor_3": 3.0}
        for i in range(3)
    ]
    assert [stamp for *_, stamp in producer.sent] == [1_763_380_740_000 + i for i in range(3)]


@pytest.mark.integration
def test_bridging_with_a_client_certificate(tmp_path):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_CERT_PORT",
        "3.1.1",
        tls={"ca_file": "test-ca.pem", "cert_file": "bridge.pem", "key_file": "bridge.key"},
    )
    connected, producer, _ = asyncio.run(_bridge_messages(mapping, [_reading(5)], 1))
    assert connected and producer.sent[0][1]["sensor_1"] == 5.0


@pytest.mark.integration
def test_a_broker_certificate_from_another_ca_is_refused(tmp_path, caplog):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        tls={"ca_file": "other-ca.pem"},
        username="bridge",
        password_file="set below",
    )
    with caplog.at_level(logging.INFO):
        connected, producer, _ = asyncio.run(_bridge_messages(mapping, [], 0, timeout=4.0))
    assert not connected and producer.sent == []
    # Issue #132: said once, with the cause, however often it is retried.
    failures = [r.getMessage() for r in caplog.records if "Cannot connect" in r.getMessage()]
    assert len(failures) == 1
    assert "the broker's certificate was not accepted" in failures[0]
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="mqtt", reason="certificate") >= 1
    # Stopping is not reported as a lost connection.
    assert "reconnecting" not in caplog.text


@pytest.mark.integration
def test_a_broker_certificate_for_another_host_name_is_refused(tmp_path, caplog, monkeypatch):
    real = socket.getaddrinfo

    def resolve(host, *args, **kwargs):
        # A name the broker's certificate does not carry, at the broker's address.
        return real(
            os.environ["TEST_MQTT_HOST"] if host == "broker.test" else host, *args, **kwargs
        )

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setenv("TEST_MQTT_HOST_OVERRIDE", "broker.test")
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        tls={"ca_file": "test-ca.pem"},
        username="bridge",
        password_file="set below",
    )
    with caplog.at_level(logging.WARNING):
        connected, _, _ = asyncio.run(_bridge_messages(mapping, [], 0, timeout=4.0))
    assert not connected
    failures = [r.getMessage() for r in caplog.records if "Cannot connect" in r.getMessage()]
    assert len(failures) == 1 and "broker.test" in failures[0]
    assert "certificate was not accepted" in failures[0] and "ostname" in failures[0]
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="mqtt", reason="certificate") >= 1


@pytest.mark.integration
def test_nothing_listening_is_said_once_and_counted(tmp_path, caplog):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    os.environ["TEST_MQTT_CLOSED_PORT"] = str(port)
    try:
        mapping = _real_mapping(
            tmp_path,
            "TEST_MQTT_CLOSED_PORT",
            insecure_plaintext=True,
            username="bridge",
            password_file="set below",
        )
    finally:
        del os.environ["TEST_MQTT_CLOSED_PORT"]
    with caplog.at_level(logging.WARNING):
        connected, _, _ = asyncio.run(_bridge_messages(mapping, [], 0, timeout=4.0))
    assert not connected
    failures = [r.getMessage() for r in caplog.records if "Cannot connect" in r.getMessage()]
    assert len(failures) == 1 and "connection refused" in failures[0]
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="mqtt", reason="refused") >= 2


@pytest.mark.integration
def test_a_wrong_password_is_refused(tmp_path):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        tls={"ca_file": "test-ca.pem"},
        username="intruder",
        password_file="set below",
    )
    connected, _, _ = asyncio.run(_bridge_messages(mapping, [], 0, timeout=4.0))
    assert not connected


@pytest.mark.integration
def test_plain_tcp_only_when_asked_and_with_a_warning(tmp_path, caplog):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_PLAIN_PORT",
        insecure_plaintext=True,
        username="bridge",
        password_file="set below",
    )
    with caplog.at_level(logging.WARNING):
        connected, producer, _ = asyncio.run(_bridge_messages(mapping, [_reading(1)], 1))
    assert connected and len(producer.sent) == 1
    assert "WITHOUT TLS" in caplog.text


@pytest.mark.integration
def test_messages_not_produced_are_delivered_again_after_a_restart(tmp_path):
    """At least once: the broker keeps unacknowledged messages for the bridge's session."""
    client_id = f"bridge-restart-{time.monotonic_ns()}"
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        client_id=client_id,
        tls={"ca_file": "test-ca.pem"},
        username="bridge",
        password_file="set below",
    )
    # First run: connects (creating the session), then Kafka fails on the message.
    failing = FakeProducer(fail_after=0)
    connected, _, task = asyncio.run(
        _bridge_messages(mapping, [_reading(42)], 1, producer=failing, timeout=6.0)
    )
    assert connected and failing.sent == []
    # Second run, same client id: the broker delivers the message again.
    connected, producer, _ = asyncio.run(_bridge_messages(mapping, [], 1, timeout=15.0))
    assert connected
    assert [v["sensor_1"] for _, v, _, _ in producer.sent] == [42.0]


PASSWORD_LOGIN = {
    "tls": {"ca_file": "test-ca.pem"},
    "username": "bridge",
    "password_file": "set below",
}
CERTIFICATE_LOGIN = {
    "tls": {"ca_file": "test-ca.pem", "cert_file": "bridge.pem", "key_file": "bridge.key"}
}


@pytest.mark.integration
@pytest.mark.parametrize(
    "port_variable, protocol, broker",
    [
        ("TEST_MQTT_TLS_PORT", "5", PASSWORD_LOGIN),
        ("TEST_MQTT_TLS_PORT", "3.1.1", PASSWORD_LOGIN),
        ("TEST_MQTT_CERT_PORT", "5", CERTIFICATE_LOGIN),
    ],
)
def test_messages_published_while_the_bridge_is_down_arrive_when_it_returns(
    tmp_path, port_variable, protocol, broker
):
    """Issue #131: the broker queues for the bridge's session while it is away."""
    client_id = f"bridge-offline-{time.monotonic_ns()}"
    mapping = _real_mapping(tmp_path, port_variable, protocol, client_id=client_id, **broker)
    # First run: the session and its subscription exist once a message arrived.
    connected, producer, _ = asyncio.run(_bridge_messages(mapping, [_reading(1)], 1))
    assert connected and len(producer.sent) == 1
    # The bridge is stopped; three messages are published.
    _publish([_reading(i) for i in (2, 3, 4)])
    connected, producer, _ = asyncio.run(_bridge_messages(mapping, [], 3))
    assert connected
    assert [v["sensor_1"] for _, v, _, _ in producer.sent] == [2.0, 3.0, 4.0]


# The command


def test_the_command_reports_a_bad_mapping_in_one_line(tmp_path, capsys):
    from protego_cps.bridge import cli

    path = tmp_path / "mapping.json"
    path.write_text('{"broker": {}}')
    assert cli.main(["mqtt", "--mapping", str(path)]) == 2
    err = capsys.readouterr().err.strip()
    assert err.count("\n") == 0 and "broker.host" in err and str(path) in err


def test_the_missing_extra_is_not_to_be_fetched_from_pypi(tmp_path, monkeypatch, capsys):
    """The package is not on PyPI, where anyone could offer one under its name."""
    from protego_cps.bridge import cli

    monkeypatch.setitem(sys.modules, "paho.mqtt.client", None)
    assert cli.main(["mqtt", "--mapping", str(tmp_path / "mapping.json")]) == 2
    message = capsys.readouterr().err
    assert "pip install '.[mqtt]'" in message
    assert "protego-cps[mqtt]" not in message
