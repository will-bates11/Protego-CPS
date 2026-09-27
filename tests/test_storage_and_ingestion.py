import asyncio
import json

import pytest
from aiokafka.errors import KafkaConnectionError

from protego_cps import kafka_client
from protego_cps.ingestion import (
    consumer,
    ingest_application_data,
    ingest_network_data,
    ingest_sensor_data,
)
from protego_cps.storage.mock_database import MockDatabase, mock_db


def test_mock_database_insert_and_read():
    db = MockDatabase()
    db.insert_sensor_data({"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0})
    db.insert_network_data({"traffic_1": 4.0})
    db.insert_application_data({"log_1": 5.0, "log_2": 6.0})
    db.insert_anomaly("sensor", {"score": -0.2})

    sensor = db.get_sensor_data()
    assert sensor[["sensor_1", "sensor_2", "sensor_3"]].iloc[0].tolist() == [1.0, 2.0, 3.0]
    # Missing fields are currently stored as 0.0.
    assert db.get_network_data()[["traffic_2", "traffic_3"]].iloc[0].tolist() == [0.0, 0.0]
    assert db.get_application_data()["log_2"].tolist() == [6.0]
    assert db.anomalies[0]["anomaly_layer"] == "sensor"


def test_mock_database_empty_frames():
    db = MockDatabase()
    assert db.get_sensor_data().empty
    assert db.get_network_data().empty
    assert db.get_application_data().empty


class FakeMessage:
    def __init__(self, value, offset=0):
        self.value = value
        self.topic = "t"
        self.partition = 0
        self.offset = offset


class FakeConsumer:
    """Stands in for AIOKafkaConsumer, yielding raw message values."""

    instances = []
    pending = []
    fail_start = None

    def __init__(self, topic):
        self.topic = topic
        self.raw_messages = list(FakeConsumer.pending)
        self.started = False
        self.stopped = False
        FakeConsumer.instances.append(self)

    async def start(self):
        if FakeConsumer.fail_start:
            raise FakeConsumer.fail_start
        self.started = True

    async def stop(self):
        self.stopped = True

    def __aiter__(self):
        return self._iterate()

    async def _iterate(self):
        for offset, raw in enumerate(self.raw_messages):
            yield FakeMessage(raw, offset)


@pytest.fixture
def fake_consumer(monkeypatch):
    FakeConsumer.instances = []
    FakeConsumer.pending = []
    FakeConsumer.fail_start = None
    monkeypatch.setattr(kafka_client, "create_consumer", FakeConsumer)
    consumer.rejected_messages.clear()
    yield FakeConsumer
    consumer.rejected_messages.clear()


def encode(payload):
    return json.dumps(payload).encode("utf-8")


SENSOR = {"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0}

LAYERS = [
    (ingest_sensor_data.ingest_sensor_data, "sensor_data", "sensor_data", SENSOR),
    (
        ingest_network_data.ingest_network_data,
        "network_data",
        "network_data",
        {"traffic_1": 1.0, "traffic_2": 2.0, "traffic_3": 3.0},
    ),
    (
        ingest_application_data.ingest_application_data,
        "app_data",
        "application_data",
        {"log_1": 1.0, "log_2": 2.0},
    ),
]


@pytest.mark.parametrize(("ingest", "topic", "store", "payload"), LAYERS)
def test_ingestion_stores_valid_messages(fake_consumer, ingest, topic, store, payload):
    fake_consumer.pending = [encode(payload), encode({**payload, "extra": "ignored"})]
    asyncio.run(ingest())

    instance = fake_consumer.instances[-1]
    assert instance.topic == topic
    assert instance.started and instance.stopped
    rows = getattr(mock_db, store)
    assert len(rows) == 2
    for key, value in payload.items():
        assert rows[0][key] == value
    assert "extra" not in rows[1]


def test_ingestion_survives_malformed_messages(fake_consumer):
    fake_consumer.pending = [
        b"not json",
        b"\xff\xfe",
        None,
        encode([1, 2]),
        encode({"sensor_1": 1.0}),
        encode(SENSOR),
    ]
    asyncio.run(ingest_sensor_data.ingest_sensor_data())
    assert len(mock_db.sensor_data) == 1
    assert sum(consumer.rejected_messages.values()) == 5


def test_rejected_message_payload_not_logged(fake_consumer, caplog):
    secret = {"sensor_1": "SECRET-PAYLOAD-VALUE", "sensor_2": 1, "sensor_3": 1}
    fake_consumer.pending = [encode(secret)]
    with caplog.at_level("DEBUG"):
        asyncio.run(ingest_sensor_data.ingest_sensor_data())
    assert "SECRET-PAYLOAD-VALUE" not in caplog.text
    assert "non_numeric_value" in caplog.text
    assert "offset=0" in caplog.text


def test_consumer_stopped_when_start_fails(fake_consumer):
    fake_consumer.fail_start = KafkaConnectionError("unreachable")
    with pytest.raises(KafkaConnectionError):
        asyncio.run(ingest_sensor_data.ingest_sensor_data())
    assert fake_consumer.instances[-1].stopped


def test_consume_layer_rejects_unknown_layer():
    with pytest.raises(ValueError, match="Unknown layer"):
        asyncio.run(consumer.consume_layer("physical"))


def test_consume_layer_accepts_custom_store(fake_consumer):
    stored = []
    fake_consumer.pending = [encode(SENSOR)]
    asyncio.run(consumer.consume_layer("sensor", store=stored.append))
    assert stored == [SENSOR]
    assert mock_db.sensor_data == []


# parse_message


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (None, "empty"),
        (b"x" * 101, "too_large"),
        (b"\xff\xfe\xfd", "invalid_encoding"),
        (b"{not json", "invalid_json"),
        (b"[1, 2]", "not_an_object"),
        (b'"text"', "not_an_object"),
        (b"null", "not_an_object"),
        (b'{"sensor_1": 1, "sensor_2": 2}', "missing_field"),
        (b'{"sensor_1": "1", "sensor_2": 2, "sensor_3": 3}', "non_numeric_value"),
        (b'{"sensor_1": true, "sensor_2": 2, "sensor_3": 3}', "non_numeric_value"),
        (b'{"sensor_1": null, "sensor_2": 2, "sensor_3": 3}', "non_numeric_value"),
        (b'{"sensor_1": [1], "sensor_2": 2, "sensor_3": 3}', "non_numeric_value"),
        (b'{"sensor_1": NaN, "sensor_2": 2, "sensor_3": 3}', "non_finite_value"),
        (b'{"sensor_1": Infinity, "sensor_2": 2, "sensor_3": 3}', "non_finite_value"),
        (b'{"sensor_1": 1e400, "sensor_2": 2, "sensor_3": 3}', "non_finite_value"),
    ],
)
def test_parse_message_rejects(raw, reason):
    max_bytes = 100 if reason == "too_large" else 10_000_000
    with pytest.raises(consumer.MessageRejected) as info:
        consumer.parse_message("sensor", raw, max_bytes)
    assert str(info.value) == reason


@pytest.mark.parametrize("with_fields", [False, True])
def test_parse_message_survives_deep_nesting(with_fields):
    # Whether the decoder hits its recursion limit depends on the Python
    # version (3.14 parses far deeper than 3.13). Either way the result must
    # be a normal accept or reject, never an escaping RecursionError.
    nested = b'{"a":' * 50000 + b"1" + b"}" * 50000
    prefix = b'{"sensor_1": 1, "sensor_2": 2, "sensor_3": 3, "x": ' if with_fields else b'{"x": '
    raw = prefix + nested + b"}"
    try:
        values = consumer.parse_message("sensor", raw, 10_000_000)
    except consumer.MessageRejected as e:
        assert str(e) in {"invalid_json", "missing_field"}
    else:
        assert with_fields
        assert values == SENSOR


def test_parse_message_accepts_integers_and_converts_to_float():
    values = consumer.parse_message(
        "sensor", b'{"sensor_1": 1, "sensor_2": -2.5, "sensor_3": 0}', 1000
    )
    assert values == {"sensor_1": 1.0, "sensor_2": -2.5, "sensor_3": 0.0}
    assert all(type(v) is float for v in values.values())


def test_parse_message_size_limit_is_inclusive():
    raw = encode(SENSOR)
    assert consumer.parse_message("sensor", raw, len(raw)) == SENSOR


# kafka_client


def test_connection_options_plaintext():
    kafka = kafka_client.KAFKA | {"bootstrap_servers": ["a:1", "b:2"]}
    options = kafka_client.connection_options(kafka)
    assert options == {"bootstrap_servers": ["a:1", "b:2"], "security_protocol": "PLAINTEXT"}


def test_connection_options_sasl_ssl(monkeypatch):
    captured = {}

    def fake_ssl_context(**kwargs):
        captured.update(kwargs)
        return "ctx"

    monkeypatch.setattr(kafka_client, "create_ssl_context", fake_ssl_context)
    kafka = kafka_client.KAFKA | {
        "security_protocol": "SASL_SSL",
        "ssl_cafile": "/ca.pem",
        "sasl_mechanism": "SCRAM-SHA-256",
        "sasl_username": "user",
        "sasl_password": "pw",
    }
    options = kafka_client.connection_options(kafka)
    assert options["ssl_context"] == "ctx"
    assert captured == {"cafile": "/ca.pem", "certfile": None, "keyfile": None}
    assert options["sasl_mechanism"] == "SCRAM-SHA-256"
    assert options["sasl_plain_username"] == "user"
    assert options["sasl_plain_password"] == "pw"


def test_create_consumer_uses_group_and_all_brokers():
    kafka = kafka_client.KAFKA | {"bootstrap_servers": ["a:1", "b:2"], "group_id": "g1"}

    async def build():
        return kafka_client.create_consumer("topic", kafka)

    created = asyncio.run(build())
    assert created._group_id == "g1"
    assert created._client._bootstrap_servers == ["a:1", "b:2"]
    assert created._enable_auto_commit is True


def test_producer_serializes_json():
    async def build():
        return kafka_client.create_producer()

    producer = asyncio.run(build())
    assert producer._value_serializer({"a": 1.5}) == b'{"a": 1.5}'
