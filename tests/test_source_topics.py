import json

import pytest
from test_storage_and_ingestion import (
    SENSOR,
    FakeMessage,
    encode,
    fake_consumer,  # noqa: F401 (fixture)
    run_until_drained,
)

from protego_cps import metrics, source_topics
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.ingestion import consumer, ingest_sensor_data
from protego_cps.source_topics import SourceBinding, load_source_topics, parse_source_topics

GOOD = {
    "sensor": {"sensors_gw1": ["pump-*", "boiler-1"], "sensors_gw2": ["plc-*"]},
    "network": {"network_gw1": ["*"]},
}


# Parsing


def test_a_binding_is_parsed_per_layer_and_topic():
    assert parse_source_topics(json.dumps(GOOD)) == {
        "sensor": {"sensors_gw1": ("pump-*", "boiler-1"), "sensors_gw2": ("plc-*",)},
        "network": {"network_gw1": ("*",)},
    }


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{", "not valid JSON"),
        ("[]", "non-empty JSON object"),
        ("{}", "non-empty JSON object"),
        ('{"physics": {"t": ["a"]}}', "unknown layers"),
        ('{"sensor": []}', "non-empty object of topics"),
        ('{"sensor": {}}', "non-empty object of topics"),
        ('{"sensor": {"bad topic": ["a"]}}', "topic"),
        ('{"sensor": {"t": ["a"]}, "network": {"t": ["b"]}}', "listed in both sensor and network"),
        ('{"sensor": {"t": []}}', "non-empty list of strings"),
        ('{"sensor": {"t": "a"}}', "non-empty list of strings"),
        ('{"sensor": {"t": [1]}}', "non-empty list of strings"),
        ('{"sensor": {"t": ["a b"]}}', "invalid pattern"),
    ],
)
def test_invalid_bindings_are_refused(text, message):
    with pytest.raises(ValueError, match=message):
        parse_source_topics(text)


def test_bindings_are_bounded(monkeypatch):
    monkeypatch.setattr(source_topics, "MAX_TOPICS", 1)
    with pytest.raises(ValueError, match="more than 1 topics"):
        parse_source_topics(json.dumps(GOOD))
    monkeypatch.setattr(source_topics, "MAX_TOPICS", 1000)
    monkeypatch.setattr(source_topics, "MAX_PATTERNS", 2)
    with pytest.raises(ValueError, match="more than 2 patterns"):
        parse_source_topics(json.dumps(GOOD))


def test_binding_files_are_read_safely(tmp_path, monkeypatch):
    path = tmp_path / "topics.json"
    path.write_text(json.dumps(GOOD))
    assert load_source_topics(str(path))["network"] == {"network_gw1": ("*",)}
    with pytest.raises(ValueError, match="cannot be read"):
        load_source_topics(str(tmp_path / "missing.json"))
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="not UTF-8"):
        load_source_topics(str(path))
    monkeypatch.setattr(source_topics, "MAX_FILE_BYTES", 4)
    path.write_text(json.dumps(GOOD))
    with pytest.raises(ValueError, match="larger than 4 bytes"):
        load_source_topics(str(path))


def test_the_setting_loads_the_file_and_refuses_an_invalid_one(tmp_path):
    path = tmp_path / "topics.json"
    path.write_text(json.dumps(GOOD))
    settings = load_settings({"DB_MOCK": "true", "SOURCE_TOPICS_FILE": str(path)})
    assert set(settings.source_topics) == {"sensor", "network"}
    assert load_settings({"DB_MOCK": "true"}).source_topics == {}
    path.write_text('{"sensor": {}}')
    with pytest.raises(ConfigError, match="SOURCE_TOPICS_FILE is invalid"):
        load_settings({"DB_MOCK": "true", "SOURCE_TOPICS_FILE": str(path)})


# Matching


def test_sources_are_allowed_only_on_their_topics():
    binding = SourceBinding(parse_source_topics(json.dumps(GOOD)))
    assert binding.allows("sensor", "sensors_gw1", "pump-3")
    assert binding.allows("sensor", "sensors_gw1", "boiler-1")
    assert not binding.allows("sensor", "sensors_gw1", "boiler-2")
    assert not binding.allows("sensor", "sensors_gw1", "plc-1")
    assert binding.allows("sensor", "sensors_gw2", "plc-1")
    # A topic the layer is not bound to, or none, carries nothing.
    assert not binding.allows("sensor", "network_gw1", "pump-3")
    assert not binding.allows("sensor", None, "pump-3")
    # An unbound layer allows any source on any topic.
    assert binding.allows("application", "app_data", "anything")
    assert binding.topics("sensor", "sensor_data") == ["sensors_gw1", "sensors_gw2"]
    assert binding.topics("application", "app_data") == ["app_data"]
    assert binding.bound("sensor") and not binding.bound("application")


# Ingestion


def message(topic, source):
    m = FakeMessage(encode({**SENSOR, "source_id": source}))
    m.topic = topic
    return m


def test_ingestion_rejects_a_source_on_a_topic_not_allowed_to_carry_it(monkeypatch):
    monkeypatch.setattr(consumer, "BINDING", SourceBinding({"sensor": {"gw1": ["pump-*"]}}))
    assert (
        consumer.handle_message("sensor", message("gw1", "pump-1"), 65536)["source_id"] == "pump-1"
    )
    assert consumer.handle_message("sensor", message("gw1", "plc-1"), 65536) is None
    assert consumer.handle_message("sensor", message("other", "pump-1"), 65536) is None
    rejected = metrics.MESSAGES_REJECTED.value(layer="sensor", reason="source_not_allowed")
    assert rejected == 2


def test_ingestion_consumes_the_bound_topics(fake_consumer, monkeypatch, caplog):  # noqa: F811
    monkeypatch.setattr(
        consumer, "BINDING", SourceBinding({"sensor": {"gw1": ["*"], "gw2": ["*"]}})
    )
    fake_consumer.pending = [[encode(SENSOR)]]
    with caplog.at_level("INFO"):
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert fake_consumer.instances[-1].topic == ["gw1", "gw2"]
    # The fake's messages come from topic "t", which the binding does not list.
    assert metrics.MESSAGES_REJECTED.value(layer="sensor", reason="source_not_allowed") == 1
    assert "bind sources to topics" not in caplog.text


def test_an_unbound_layer_says_so(fake_consumer, caplog):  # noqa: F811
    fake_consumer.pending = [[encode(SENSOR)]]
    with caplog.at_level("INFO"):
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert fake_consumer.instances[-1].topic == "sensor_data"
    assert "bind sources to topics with SOURCE_TOPICS_FILE" in caplog.text
