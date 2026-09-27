import asyncio
import json

import pytest

from protego_cps.ingestion import (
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
    def __init__(self, value):
        self.value = value


class FakeConsumer:
    """Stands in for AIOKafkaConsumer, applying the configured deserializer."""

    instances = []
    pending = []

    def __init__(self, *topics, value_deserializer=None, **kwargs):
        self.topics = topics
        self.kwargs = kwargs
        self.deserializer = value_deserializer
        self.raw_messages = list(FakeConsumer.pending)
        self.started = False
        self.stopped = False
        FakeConsumer.instances.append(self)

    async def start(self):
        self.started = True

    async def stop(self):
        self.stopped = True

    def __aiter__(self):
        return self._iterate()

    async def _iterate(self):
        for raw in self.raw_messages:
            yield FakeMessage(self.deserializer(raw))


LAYERS = [
    (
        ingest_sensor_data,
        "ingest_sensor_data",
        "sensor_data",
        "sensor_data",
        {"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0},
    ),
    (
        ingest_network_data,
        "ingest_network_data",
        "network_data",
        "network_data",
        {"traffic_1": 1.0, "traffic_2": 2.0, "traffic_3": 3.0},
    ),
    (
        ingest_application_data,
        "ingest_application_data",
        "app_data",
        "application_data",
        {"log_1": 1.0, "log_2": 2.0},
    ),
]


@pytest.fixture
def fake_consumer(monkeypatch):
    FakeConsumer.instances = []
    FakeConsumer.pending = []
    for module, *_ in LAYERS:
        monkeypatch.setattr(module, "AIOKafkaConsumer", FakeConsumer)
    return FakeConsumer


def _run_with_messages(module, func_name, raw_messages):
    FakeConsumer.pending = raw_messages
    asyncio.run(getattr(module, func_name)())


@pytest.mark.parametrize(("module", "func_name", "topic", "store", "payload"), LAYERS)
def test_ingestion_stores_valid_messages(fake_consumer, module, func_name, topic, store, payload):
    raw = [json.dumps(payload).encode("utf-8")] * 2
    _run_with_messages(module, func_name, raw)

    consumer = fake_consumer.instances[-1]
    assert consumer.topics == (topic,)
    assert consumer.started and consumer.stopped
    rows = getattr(mock_db, store)
    assert len(rows) == 2
    for key, value in payload.items():
        assert rows[0][key] == value


@pytest.mark.xfail(strict=True, reason="A malformed message stops the consumer, see #7")
def test_ingestion_survives_malformed_message(fake_consumer):
    good = json.dumps({"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0}).encode("utf-8")
    _run_with_messages(ingest_sensor_data, "ingest_sensor_data", [b"not json", good])
    assert len(mock_db.sensor_data) == 1


def test_ingestion_stops_consumer_after_error(fake_consumer):
    with pytest.raises(json.JSONDecodeError):
        _run_with_messages(ingest_sensor_data, "ingest_sensor_data", [b"not json"])
    assert fake_consumer.instances[-1].stopped
