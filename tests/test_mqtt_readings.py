"""
The MQTT bridge with one reading per message, a topic per tag (issue #117):
the mapping, messages to readings, combining them into records, and a real
broker (Eclipse Mosquitto, started by `make test`).
"""

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
from test_mqtt_bridge import (
    FIELDS,
    RECEIVED,
    TOPICS,
    FakeClient,
    FakeProducer,
    Message,
    _bridge_messages,
    _mapping,
    _real_mapping,
    _run_until,
)

from protego_cps import metrics
from protego_cps.bridge import mqtt
from protego_cps.bridge.mqtt import MqttBridge
from protego_cps.bridge.mqtt_combine import Combiner
from protego_cps.bridge.mqtt_mapping import (
    MappingError,
    Rejected,
    parse_mapping,
    to_reading,
)
from protego_cps.ingestion.consumer import parse_message

TAGS = {"sensor_1": "temp", "sensor_2": "pressure", "sensor_3": "flow"}
BASE = {
    "topic": "plant/+/+",
    "layer": "sensor",
    "source_id": {"topic_level": 1},
    "readings": {"topic_level": 2, "fields": TAGS},
}


def _parse(tmp_path, subscription=None, readings=None):
    data = {**BASE, **(subscription or {})}
    if readings is not None:
        data["readings"] = {**BASE["readings"], **readings}
    return parse_mapping(_mapping(tmp_path, subscriptions=[data]), FIELDS)


# Mapping file


def test_a_readings_subscription_is_parsed(tmp_path):
    mapping = _parse(tmp_path)
    readings = mapping.subscriptions[0].readings
    assert mapping.subscriptions[0].fields == ()
    assert readings.level == 2 and readings.window_seconds == 2.0
    assert readings.value_path is None
    assert readings.fields == tuple(TAGS.items())
    assert readings.field_of == {"temp": "sensor_1", "pressure": "sensor_2", "flow": "sensor_3"}


@pytest.mark.parametrize(
    "subscription, readings, message",
    [
        ({"fields": {"sensor_1": "a"}}, None, "either fields .* or readings"),
        ({"readings": []}, None, "readings must be an object"),
        ({}, {"extra": 1}, "unknown keys"),
        ({}, {"topic_level": 3}, "beyond the topic filter"),
        ({"topic": "plant/+/#"}, {}, "beyond the topic filter"),
        ({}, {"topic_level": 1}, "the level source_id is read from"),
        ({}, {"topic_level": True}, "whole number"),
        ({}, {"fields": {}}, "map field names to tags"),
        ({}, {"fields": {"traffic_1": "temp"}}, "not a field of the sensor layer"),
        ({}, {"fields": {"sensor_1": "a/b"}}, "must be a topic level"),
        ({}, {"fields": {"sensor_1": "+"}}, "must be a topic level"),
        ({}, {"fields": {"sensor_1": ""}}, "must be a topic level"),
        ({}, {"fields": {"sensor_1": 7}}, "must be a topic level"),
        ({}, {"fields": {"sensor_1": "x" * 129}}, "must be a topic level"),
        ({}, {"fields": {"sensor_1": "t", "sensor_2": "t"}}, "listed twice"),
        ({"topic": "plant/+/temp"}, {}, "never matches the tag 'pressure'"),
        ({}, {"value": "a..b"}, "non-empty parts"),
        ({}, {"window_seconds": 0}, "window_seconds must be a number"),
        ({}, {"window_seconds": 61}, "window_seconds must be a number"),
        ({}, {"window_seconds": "2"}, "window_seconds must be a number"),
        ({}, {"window_seconds": True}, "window_seconds must be a number"),
        ({"timestamp": {"path": "ts"}}, {}, "need readings.value"),
        ({"source_id": {"path": "id"}}, {}, "need readings.value"),
    ],
)
def test_invalid_readings_subscriptions_are_refused(tmp_path, subscription, readings, message):
    with pytest.raises(MappingError, match=message):
        _parse(tmp_path, subscription, readings)


def test_a_subscription_needs_fields_or_readings(tmp_path):
    data = {k: v for k, v in BASE.items() if k != "readings"}
    with pytest.raises(MappingError, match="either fields .* or readings"):
        parse_mapping(_mapping(tmp_path, subscriptions=[data]), FIELDS)


def test_the_example_mapping_is_valid(tmp_path):
    from pathlib import Path

    path = Path(__file__).parent.parent / "examples" / "mqtt-bridge" / "mapping-readings.json"
    data = json.loads(path.read_text())
    for name in ("ca", "password"):
        (tmp_path / name).write_text("example\n")
    data["broker"]["tls"]["ca_file"] = str(tmp_path / "ca")
    data["broker"]["password_file"] = str(tmp_path / "password")
    mapping = parse_mapping(json.dumps(data), FIELDS)
    readings = mapping.subscriptions[0].readings
    assert readings.value_path == ("value",) and len(readings.fields) == 3


# Messages to readings


def _reading(tmp_path, payload, topic="plant/pump-1/temp", subscription=None, readings=None):
    mapping = _parse(tmp_path, subscription, readings)
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return to_reading(mapping, mapping.subscriptions[0], topic, raw, RECEIVED)


@pytest.mark.parametrize(
    "payload, value",
    [(b"23.5", 23.5), (b'"23.5"', 23.5), (b" 7\n", 7.0), (b"-1e3", -1000.0), (b"23.", 23.0)],
)
def test_a_payload_that_is_the_number(tmp_path, payload, value):
    assert _reading(tmp_path, payload) == ("pump-1", "sensor_1", value, RECEIVED)


def test_a_payload_that_is_an_object(tmp_path):
    reading = _reading(
        tmp_path,
        {"v": {"x": "4.5"}, "ts": 1_763_380_740_250, "id": "pump-9"},
        topic="plant/any/flow",
        subscription={
            "source_id": {"path": "id"},
            "timestamp": {"path": "ts", "format": "epoch_ms"},
        },
        readings={"value": "v.x"},
    )
    assert reading == (
        "pump-9",
        "sensor_3",
        4.5,
        datetime.fromtimestamp(1_763_380_740.25, UTC),
    )


@pytest.mark.parametrize(
    "payload, topic, readings, reason",
    [
        (b"1", "plant/pump-1/status", None, "unmapped_tag"),
        (b"1", "plant/bad id!/temp", None, "invalid_source_id"),
        (b"", "plant/pump-1/temp", None, "non_numeric_value"),
        (b"on", "plant/pump-1/temp", None, "non_numeric_value"),
        (b"true", "plant/pump-1/temp", None, "non_numeric_value"),
        (b"[1]", "plant/pump-1/temp", None, "non_numeric_value"),
        (b'{"value": 1}', "plant/pump-1/temp", None, "non_numeric_value"),
        (b"NaN", "plant/pump-1/temp", None, "non_finite_value"),
        (b"inf", "plant/pump-1/temp", None, "non_finite_value"),
        (b"1e999", "plant/pump-1/temp", None, "non_finite_value"),
        (b"\xff\xfe", "plant/pump-1/temp", None, "invalid_encoding"),
        (b"1" * 70000, "plant/pump-1/temp", None, "too_large"),
        (b"23.5", "plant/pump-1/temp", {"value": "v"}, "not_an_object"),
        (b"{broken", "plant/pump-1/temp", {"value": "v"}, "invalid_json"),
        (b'{"w": 1}', "plant/pump-1/temp", {"value": "v"}, "missing_field"),
        (b'{"v": "x"}', "plant/pump-1/temp", {"value": "v"}, "non_numeric_value"),
    ],
)
def test_messages_that_cannot_become_readings(tmp_path, payload, topic, readings, reason):
    with pytest.raises(Rejected, match=f"^{reason}$"):
        _reading(tmp_path, payload, topic=topic, readings=readings)


def test_a_reading_needs_its_timestamp_when_one_is_mapped(tmp_path):
    with pytest.raises(Rejected, match="^missing_timestamp$"):
        _reading(
            tmp_path,
            {"v": 1},
            subscription={"timestamp": {"path": "ts"}},
            readings={"value": "v"},
        )


# Combining


def _at(seconds):
    return RECEIVED + timedelta(seconds=seconds)


def _add(combiner, readings, field, value, event=0.0, received=None, source="pump-1"):
    stamp = _at(event)
    return combiner.add(
        "plant/+/+", readings, source, field, value, stamp, _at(received) if received else stamp
    )


@pytest.fixture
def readings(tmp_path):
    return _parse(tmp_path).subscriptions[0].readings


def test_a_complete_set_becomes_one_record_with_the_latest_event_time(readings):
    combiner = Combiner()
    assert _add(combiner, readings, "sensor_2", 2.0, 0.4) == (None, None, 0)
    assert _add(combiner, readings, "sensor_1", 1.0, 0.9) == (None, None, 0)
    fields, event_time, dropped = _add(combiner, readings, "sensor_3", 3.0, 0.1)
    # In the mapping's order, whatever order the readings came in.
    assert list(fields.items()) == [("sensor_1", 1.0), ("sensor_2", 2.0), ("sensor_3", 3.0)]
    assert event_time == _at(0.9) and dropped == 0
    assert len(combiner) == 0


def test_a_reading_is_used_once_and_no_value_is_repeated(readings):
    combiner = Combiner()
    for i, name in enumerate(TAGS):
        fields, _, _ = _add(combiner, readings, name, float(i))
    assert fields is not None
    # The next set starts empty: two fresh readings do not complete it.
    assert _add(combiner, readings, "sensor_1", 9.0, 1.0) == (None, None, 0)
    assert _add(combiner, readings, "sensor_2", 9.0, 1.0) == (None, None, 0)
    assert len(combiner) == 1


def test_a_newer_reading_of_the_same_field_replaces_the_held_one(readings):
    combiner = Combiner()
    _add(combiner, readings, "sensor_1", 1.0, 0.0)
    assert _add(combiner, readings, "sensor_1", 1.5, 0.5) == (None, None, 1)
    _add(combiner, readings, "sensor_2", 2.0, 0.6)
    fields, event_time, _ = _add(combiner, readings, "sensor_3", 3.0, 0.7)
    assert fields["sensor_1"] == 1.5 and event_time == _at(0.7)


def test_readings_further_apart_than_the_window_are_not_combined(readings):
    combiner = Combiner()
    _add(combiner, readings, "sensor_1", 1.0, 0.0)
    _add(combiner, readings, "sensor_2", 2.0, 1.0)
    # 2.5 s after the first: that one is dropped, the set stays incomplete.
    assert _add(combiner, readings, "sensor_3", 3.0, 2.5) == (None, None, 1)
    fields, event_time, dropped = _add(combiner, readings, "sensor_1", 1.1, 2.6)
    assert fields == {"sensor_1": 1.1, "sensor_2": 2.0, "sensor_3": 3.0}
    assert event_time == _at(2.6) and dropped == 0


def test_exactly_the_window_apart_is_still_one_set(readings):
    combiner = Combiner()
    _add(combiner, readings, "sensor_1", 1.0, 0.0)
    _add(combiner, readings, "sensor_2", 2.0, 0.0)
    fields, _, dropped = _add(combiner, readings, "sensor_3", 3.0, 2.0)
    assert fields is not None and dropped == 0


def test_a_reading_older_than_its_set_is_dropped_itself(readings):
    combiner = Combiner()
    _add(combiner, readings, "sensor_1", 1.0, 10.0)
    assert _add(combiner, readings, "sensor_2", 2.0, 5.0) == (None, None, 1)
    _add(combiner, readings, "sensor_2", 2.0, 10.0)
    fields, _, _ = _add(combiner, readings, "sensor_3", 3.0, 10.0)
    assert fields is not None


def test_sources_and_subscriptions_are_kept_apart(readings):
    combiner = Combiner()
    _add(combiner, readings, "sensor_1", 1.0, source="pump-1")
    _add(combiner, readings, "sensor_2", 2.0, source="pump-2")
    assert _add(combiner, readings, "sensor_3", 3.0, source="pump-1") == (None, None, 0)
    stamp = _at(0)
    assert combiner.add("other/+/+", readings, "pump-1", "sensor_2", 2.0, stamp, stamp) == (
        None,
        None,
        0,
    )
    assert len(combiner) == 3


def test_readings_that_wait_longer_than_the_window_are_swept(readings):
    combiner = Combiner()
    _add(combiner, readings, "sensor_1", 1.0, 0.0)
    _add(combiner, readings, "sensor_2", 2.0, 1.5)
    _add(combiner, readings, "sensor_1", 1.0, 0.0, source="pump-2")
    assert combiner.sweep(_at(2.0)) == (0, None)
    assert combiner.sweep(_at(2.5)) == (2, "pump-1")
    # pump-2 has nothing left and is forgotten; pump-1 keeps its newer reading.
    assert len(combiner) == 1
    assert combiner.sweep(_at(4.0)) == (1, "pump-1")
    assert len(combiner) == 0


def test_the_sweep_goes_by_receive_time_not_event_time(readings):
    combiner = Combiner()
    # An event time far ahead cannot keep a reading held for ever.
    _add(combiner, readings, "sensor_1", 1.0, event=3600.0, received=0.5)
    assert combiner.sweep(_at(3.0)) == (1, "pump-1")


def test_the_number_of_sources_held_is_bounded(readings):
    combiner = Combiner(max_sources=2)
    _add(combiner, readings, "sensor_1", 1.0, source="a")
    _add(combiner, readings, "sensor_1", 1.0, source="b")
    with pytest.raises(Rejected, match="^too_many_sources$"):
        _add(combiner, readings, "sensor_1", 1.0, source="c")
    # A source already held is still served, and a finished set frees its place.
    _add(combiner, readings, "sensor_2", 2.0, source="a")
    assert _add(combiner, readings, "sensor_3", 3.0, source="a")[0] is not None
    _add(combiner, readings, "sensor_1", 1.0, source="c")


# The bridge


class Clock:
    def __init__(self):
        self.now = RECEIVED

    def __call__(self):
        return self.now


def _readings_bridge(tmp_path, messages, producer, clock=None, subscriptions=None):
    mapping = parse_mapping(_mapping(tmp_path, subscriptions=subscriptions or [BASE]), FIELDS)
    client = FakeClient(messages)

    def factory(mapping, on_connect, on_disconnect, on_message):
        client.callbacks = (on_connect, on_message)
        return client

    bridge = MqttBridge(
        mapping, producer, TOPICS, 65536, client_factory=factory, clock=clock or Clock()
    )
    return bridge, client


def _set(source, start, values=(1.0, 2.0, 3.0)):
    return [
        Message(f"plant/{source}/{tag}", str(value).encode(), start + i)
        for i, (tag, value) in enumerate(zip(TAGS.values(), values, strict=True))
    ]


def test_readings_are_combined_produced_and_every_message_acknowledged(tmp_path):
    messages = _set("pump-1", 1) + _set("pump-2", 4, (4.0, 5.0, 6.0))
    producer = FakeProducer()
    bridge, client = _readings_bridge(tmp_path, messages, producer)
    asyncio.run(_run_until(bridge, lambda: len(client.acks) == 6))
    assert client.acks == [1, 2, 3, 4, 5, 6]
    stamp = int(RECEIVED.timestamp() * 1000)
    assert producer.sent == [
        (
            "sensor_data",
            {"source_id": "pump-1", "sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0},
            b"pump-1",
            stamp,
        ),
        (
            "sensor_data",
            {"source_id": "pump-2", "sensor_1": 4.0, "sensor_2": 5.0, "sensor_3": 6.0},
            b"pump-2",
            stamp,
        ),
    ]
    for _, record, _, _ in producer.sent:
        assert parse_message("sensor", json.dumps(record).encode(), 65536)
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="produced") == 2
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="combined") == 6


def test_interleaved_sources_each_get_their_own_record(tmp_path):
    a, b = _set("pump-1", 1), _set("pump-2", 11, (7.0, 8.0, 9.0))
    messages = [m for pair in zip(a, b, strict=True) for m in pair]
    producer = FakeProducer()
    bridge, client = _readings_bridge(tmp_path, messages, producer)
    asyncio.run(_run_until(bridge, lambda: len(client.acks) == 6))
    assert [v["source_id"] for _, v, _, _ in producer.sent] == ["pump-1", "pump-2"]
    assert producer.sent[1][1]["sensor_3"] == 9.0


def test_a_missing_tag_gives_no_record_and_is_counted_once_swept(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(mqtt, "SWEEP_SECONDS", 0.05)
    messages = _set("pump-1", 1)[:2]
    producer = FakeProducer()
    clock = Clock()
    bridge, client = _readings_bridge(tmp_path, messages, producer, clock)

    def swept():
        if len(client.acks) == 2:
            clock.now = RECEIVED + timedelta(seconds=5)
        return metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="incomplete_set") == 2

    with caplog.at_level(logging.WARNING):
        asyncio.run(_run_until(bridge, swept))
    # Held readings are acknowledged, so the broker keeps delivering their set.
    assert client.acks == [1, 2]
    assert producer.sent == []
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="incomplete_set") == 2
    assert "did not form a complete record" in caplog.text and "pump-1" in caplog.text


def test_a_tag_that_repeats_does_not_fill_in_for_a_silent_one(tmp_path):
    # temp and pressure keep publishing, flow is silent: no record, ever.
    messages = []
    for i in range(5):
        messages += _set("pump-1", 1 + 2 * i)[:2]
    producer = FakeProducer()
    bridge, client = _readings_bridge(tmp_path, messages, producer)
    asyncio.run(_run_until(bridge, lambda: len(client.acks) == 10))
    assert producer.sent == []
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="incomplete_set") == 8


def test_bad_readings_and_other_tags_are_dropped_without_their_contents(tmp_path, caplog):
    messages = [
        Message("plant/pump-1/temp", b"secret-not-a-number", 1),
        Message("plant/pump-1/status", b"running", 2),
        Message("plant/pump-1/status", b"running", 3),
        *_set("pump-1", 4),
    ]
    producer = FakeProducer()
    bridge, client = _readings_bridge(tmp_path, messages, producer)
    with caplog.at_level(logging.WARNING):
        asyncio.run(_run_until(bridge, lambda: len(client.acks) == 6))
    assert client.acks == [1, 2, 3, 4, 5, 6]
    assert len(producer.sent) == 1
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="non_numeric_value") == 1
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="unmapped_tag") == 2
    assert "secret" not in caplog.text and "running" not in caplog.text
    assert "unmapped_tag" in caplog.text


def test_steady_drops_are_logged_at_a_low_rate(tmp_path, caplog):
    bridge, _ = _readings_bridge(tmp_path, [], FakeProducer())
    with caplog.at_level(logging.WARNING):
        bridge._note("unmapped_tag", 3, "plant/pump-1/status")
        bridge._note("unmapped_tag", 4, "plant/pump-2/status")
        bridge._note("incomplete_set", 1, "pump-1")
    assert caplog.text.count("unmapped_tag") == 1
    assert caplog.text.count("did not form a complete record") == 1
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="unmapped_tag") == 7
    caplog.clear()
    bridge._quiet["unmapped_tag"][2] -= mqtt.QUIET_LOG_SECONDS
    with caplog.at_level(logging.WARNING):
        bridge._note("unmapped_tag", 1, "plant/pump-3/status")
    # What was held back is reported with the next line.
    assert "Dropped 5 MQTT message(s)" in caplog.text and "pump-2" in caplog.text


def test_a_combined_record_ingestion_would_reject_is_dropped(tmp_path):
    # The mapping names two of the layer's three fields: no record can be valid.
    partial = {**BASE, "readings": {"topic_level": 2, "fields": {"sensor_1": "temp"}}}
    producer = FakeProducer()
    bridge, client = _readings_bridge(
        tmp_path, [Message("plant/pump-1/temp", b"1", 1)], producer, subscriptions=[partial]
    )
    asyncio.run(_run_until(bridge, lambda: len(client.acks) == 1))
    assert producer.sent == [] and client.acks == [1]


def test_whole_records_and_single_readings_in_one_mapping(tmp_path):
    whole = {
        "topic": "site/+/process",
        "layer": "sensor",
        "source_id": {"topic_level": 1},
        "fields": {"sensor_1": "a", "sensor_2": "b", "sensor_3": "c"},
    }
    messages = [
        *_set("pump-1", 1)[:2],
        Message("site/pump-9/process", json.dumps({"a": 7, "b": 8, "c": 9}).encode(), 3),
        _set("pump-1", 2)[2],
    ]
    producer = FakeProducer()
    bridge, client = _readings_bridge(tmp_path, messages, producer, subscriptions=[BASE, whole])
    asyncio.run(_run_until(bridge, lambda: len(client.acks) == 4))
    assert [v["source_id"] for _, v, _, _ in producer.sent] == ["pump-9", "pump-1"]


def test_nothing_of_a_set_is_acknowledged_past_a_kafka_failure(tmp_path):
    messages = _set("pump-1", 1)
    producer = FakeProducer(fail_after=0)
    bridge, client = _readings_bridge(tmp_path, messages, producer)
    task = asyncio.run(_run_until(bridge, lambda: False, timeout=2.0))
    assert isinstance(task.exception(), ConnectionError)
    # The reading that completed the set is not acknowledged: the broker
    # delivers it again.
    assert 3 not in client.acks


# A real broker


@pytest.mark.integration
def test_readings_over_a_real_broker(tmp_path):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        tls={"ca_file": "test-ca.pem"},
        username="bridge",
        password_file="set below",
    )
    source = f"pump-{tmp_path.name[-6:]}".replace("_", "-")
    stamp = 1_763_380_740_000
    subscription = {
        "topic": f"tags/{source}/+",
        "layer": "sensor",
        "source_id": {"topic_level": 1},
        "readings": {"topic_level": 2, "fields": TAGS, "value": "v"},
        "timestamp": {"path": "ts", "format": "epoch_ms"},
    }
    data = {
        "broker": {
            "host": mapping.broker.host,
            "port": mapping.broker.port,
            "client_id": mapping.broker.client_id,
            "tls": {"ca_file": mapping.broker.ca_file},
            "username": "bridge",
            "password_file": str(tmp_path / "password"),
        },
        "subscriptions": [subscription],
    }
    mapping = parse_mapping(json.dumps(data), FIELDS)
    publish = []
    for i in range(3):
        for j, tag in enumerate(TAGS.values()):
            payload = {"v": i * 10 + j, "ts": stamp + i * 5000 + j * 100}
            publish.append((f"tags/{source}/{tag}", json.dumps(payload)))
    # One reading of a set that never completes, and a tag the mapping does not name.
    publish.append((f"tags/{source}/temp", json.dumps({"v": 99, "ts": stamp + 60000})))
    publish.append((f"tags/{source}/status", "running"))
    connected, producer, _ = asyncio.run(_bridge_messages(mapping, publish, 3))
    assert connected
    assert [v for _, v, _, _ in producer.sent] == [
        {
            "source_id": source,
            "sensor_1": float(i * 10),
            "sensor_2": float(i * 10 + 1),
            "sensor_3": float(i * 10 + 2),
        }
        for i in range(3)
    ]
    assert [s for *_, s in producer.sent] == [stamp + i * 5000 + 200 for i in range(3)]
