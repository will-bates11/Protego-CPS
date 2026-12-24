"""The Kafka client's first line about a topic the broker has yet to create (issues #147, #157)."""

import asyncio
import logging
from types import SimpleNamespace

import pytest

from protego_cps.bridge import cli as bridge_cli
from protego_cps.bridge import modbus, mqtt
from protego_cps.cli import generate_test_data
from protego_cps.config.settings import KAFKA, STATUS

CLIENT = logging.getLogger("aiokafka.cluster")


def _missing(topic):
    # As aiokafka logs it.
    CLIENT.error("Topic %s not found in cluster metadata", topic)


def _lines(caplog):
    return [(r.levelname, r.args[0]) for r in caplog.records if r.name == CLIENT.name]


class Producer:
    """Logs what the Kafka client logs for a topic that never comes to exist."""

    async def start(self):
        pass

    async def stop(self):
        pass

    async def flush(self):
        pass

    async def send(self, topic, value, **options):
        _missing(topic)


def test_the_generator_lowers_the_first_line_of_each_topic(monkeypatch, caplog):
    monkeypatch.setattr(generate_test_data, "create_producer", Producer)
    with caplog.at_level(logging.INFO):
        asyncio.run(generate_test_data.send_test_data(interval=0.001, seed=0, rounds=2))
    topics = list(KAFKA["topics"].values())
    assert _lines(caplog) == [("INFO", t) for t in topics] + [("ERROR", t) for t in topics]
    assert not CLIENT.filters


def test_the_filter_is_removed_when_the_generator_fails(monkeypatch):
    class Failing(Producer):
        async def send(self, topic, value, **options):
            raise RuntimeError("no broker")

    monkeypatch.setattr(generate_test_data, "create_producer", Failing)
    with pytest.raises(RuntimeError):
        asyncio.run(generate_test_data.send_test_data(interval=0.001, seed=0, rounds=1))
    assert not CLIENT.filters


@pytest.mark.parametrize(
    ("run", "module", "bridge_name", "entries"),
    [
        (bridge_cli._run_mqtt, mqtt, "MqttBridge", "subscriptions"),
        (bridge_cli._run_modbus, modbus, "ModbusBridge", "devices"),
    ],
)
def test_a_bridge_lowers_the_first_line_of_each_topic_it_produces_to(
    monkeypatch, caplog, run, module, bridge_name, entries
):
    sensor = KAFKA["topics"]["sensor"]

    class Bridge:
        def __init__(self, mapping, producer, topics, max_bytes):
            self.producer = producer

        async def run(self):
            for topic in (sensor, "site-a.sensor", sensor, "site-a.sensor", "another_topic"):
                await self.producer.send(topic, {})

    monkeypatch.setattr(module, bridge_name, Bridge)
    monkeypatch.setattr(bridge_cli, "record_sink", Producer)
    monkeypatch.setitem(STATUS, "port", 0)
    own_topic = SimpleNamespace(kafka_topic="site-a.sensor")
    layer_topic = SimpleNamespace(kafka_topic=None)
    with caplog.at_level(logging.INFO):
        assert asyncio.run(run(SimpleNamespace(**{entries: [own_topic, layer_topic]}))) == 0
    assert _lines(caplog) == [
        ("INFO", sensor),
        ("INFO", "site-a.sensor"),
        ("ERROR", sensor),
        ("ERROR", "site-a.sensor"),
        ("ERROR", "another_topic"),
    ]
    assert not CLIENT.filters
