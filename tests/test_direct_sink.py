"""
Records stored without Kafka (issue #154): the sink a bridge holds in place of
a Kafka producer with INGEST_TRANSPORT=direct, on the in-memory store, on
PostgreSQL, and behind the MQTT bridge with a real broker.
"""

import asyncio
import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from test_mqtt_bridge import (
    Message,
    _bridge,
    _bridge_messages,
    _reading,
    _real_mapping,
    _run_until,
)

from protego_cps import metrics
from protego_cps.bridge import sink_check
from protego_cps.bridge.cli import main as bridge_main
from protego_cps.bridge.cli import record_sink
from protego_cps.cli import generate_test_data, health_check
from protego_cps.cli import main as cli
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import DATABASE, INGESTION, load_settings
from protego_cps.ingestion import consumer
from protego_cps.ingestion.direct import (
    DIRECT_PARTITION,
    DirectSink,
    SinkFailed,
    content_offset,
    direct_needs_database,
    layer_topics,
)
from protego_cps.source_topics import SourceBinding
from protego_cps.storage.mock_database import MockStorage

TOPICS = {"sensor": "sensor_data", "network": "network_data", "application": "app_data"}
STAMP = 1_763_380_740_000


def _now_ms():
    return int(time.time() * 1000)


def _sensor(i=0, source="pump-1"):
    return {"source_id": source, "sensor_1": float(i), "sensor_2": 2.0, "sensor_3": 3.0}


async def _send(sink, items, wait=True):
    """Start the sink, send (topic, value, timestamp_ms) items, wait for each, stop."""
    await sink.start()
    try:
        futures = [await sink.send(t, value=v, key=b"k", timestamp_ms=s) for t, v, s in items]
        if wait:
            return await asyncio.gather(*futures, return_exceptions=True)
        return futures
    finally:
        await sink.stop()


def _rows(storage, layer="sensor"):
    return storage.fetch_records(layer)


def test_a_record_is_stored_with_its_event_time(storage):
    stamp = _now_ms() - 5000
    sink = DirectSink(storage, TOPICS)
    results = asyncio.run(_send(sink, [("sensor_data", _sensor(1), stamp)]))
    assert results == [None]
    rows = _rows(storage)
    assert len(rows) == 1
    row = rows.iloc[0]
    assert (row["source_id"], row["sensor_1"]) == ("pump-1", 1.0)
    assert row["timestamp"] == datetime.fromtimestamp(stamp / 1000, UTC).replace(tzinfo=None)
    assert metrics.RECORDS_STORED.value(layer="sensor") == 1
    assert metrics.MESSAGES_CONSUMED.value(layer="sensor") == 1


def test_each_layer_goes_to_its_own_table(storage):
    network = {name: 1.0 for name in consumer.required_fields("network", "pump-1")}
    application = {name: 1.0 for name in consumer.required_fields("application", "pump-1")}
    sink = DirectSink(storage, TOPICS)
    now = _now_ms()
    asyncio.run(
        _send(
            sink,
            [
                ("sensor_data", _sensor(), now),
                ("network_data", {"source_id": "pump-1", **network}, now),
                ("app_data", {"source_id": "pump-1", **application}, now),
            ],
        )
    )
    assert [len(_rows(storage, layer)) for layer in TOPICS] == [1, 1, 1]


def test_a_record_delivered_again_is_stored_once(storage, caplog):
    stamp = _now_ms()
    sink = DirectSink(storage, TOPICS)
    with caplog.at_level(logging.INFO):
        asyncio.run(_send(sink, [("sensor_data", _sensor(1), stamp)] * 3))
        # And by a restarted bridge, with a new sink.
        asyncio.run(_send(DirectSink(storage, TOPICS), [("sensor_data", _sensor(1), stamp)]))
    assert len(_rows(storage)) == 1
    assert metrics.RECORDS_DUPLICATE.value(layer="sensor") == 3
    assert "already stored" in caplog.text


def test_the_same_reading_at_another_time_or_from_another_source_is_kept(storage):
    stamp = _now_ms()
    items = [
        ("sensor_data", _sensor(1), stamp),
        ("sensor_data", _sensor(1), stamp + 1),
        ("sensor_data", _sensor(1, "pump-2"), stamp),
    ]
    asyncio.run(_send(DirectSink(storage, TOPICS), items))
    assert len(_rows(storage)) == 3


def test_records_without_a_time_are_not_taken_for_each_other(storage):
    ticks = iter(range(1000))
    start = time.time()
    sink = DirectSink(storage, TOPICS, clock=lambda: start + next(ticks) / 1000)
    asyncio.run(_send(sink, [("sensor_data", _sensor(1), None)] * 3))
    assert len(_rows(storage)) == 3


@pytest.mark.parametrize(
    "value, reason",
    [
        ({"source_id": "pump-1", "sensor_1": 1.0}, "missing_field"),
        (
            b'{"source_id": "pump-1", "sensor_1": NaN, "sensor_2": 1, "sensor_3": 1}',
            "non_finite_value",
        ),
        (b"{broken", "invalid_json"),
        (b"\xff\xfe", "invalid_encoding"),
        ({**_sensor(), "source_id": "no spaces allowed"}, "invalid_source_id"),
        ({**_sensor(), "sensor_1": "1"}, "non_numeric_value"),
        ({**_sensor(), "padding": "x" * 5000}, "too_large"),
    ],
)
def test_what_ingestion_rejects_is_rejected_here_and_the_rest_is_stored(
    storage, caplog, value, reason
):
    sink = DirectSink(storage, TOPICS, max_bytes=4096)
    now = _now_ms()
    items = [("sensor_data", value, now), ("sensor_data", _sensor(7), now)]
    with caplog.at_level(logging.WARNING):
        results = asyncio.run(_send(sink, items))
    # A rejected record is not a failure of the sink: both futures are done.
    assert results == [None, None]
    assert list(_rows(storage)["sensor_1"]) == [7.0]
    assert metrics.MESSAGES_REJECTED.value(layer="sensor", reason=reason) == 1
    assert reason in caplog.text and "padding" not in caplog.text and "broken" not in caplog.text


def test_event_times_are_bounded_as_in_ingestion(storage):
    now = _now_ms()
    year = 366 * 86400 * 1000
    items = [("sensor_data", _sensor(1), now + year), ("sensor_data", _sensor(2), now - year)]
    asyncio.run(_send(DirectSink(storage, TOPICS), items))
    rows = _rows(storage)
    assert len(rows) == 2
    for stamp in rows["timestamp"]:
        assert abs(stamp - datetime.now(UTC).replace(tzinfo=None)) < timedelta(minutes=1)
    assert metrics.EVENT_TIMES_REPLACED.value(layer="sensor", reason="future") == 1
    assert metrics.EVENT_TIMES_REPLACED.value(layer="sensor", reason="past") == 1


def test_a_topic_of_no_layer_is_refused(storage):
    async def run():
        sink = DirectSink(storage, TOPICS)
        await sink.start()
        try:
            await sink.send("cps_alerts", value=_sensor())
        finally:
            await sink.stop()

    with pytest.raises(ValueError, match="not a topic of any layer"):
        asyncio.run(run())
    assert _rows(storage).empty


def test_sending_before_start_is_an_error(storage):
    async def run():
        await DirectSink(storage, TOPICS).send("sensor_data", value=_sensor())

    with pytest.raises(RuntimeError, match="not started"):
        asyncio.run(run())


def test_sources_are_bound_to_topics_as_in_ingestion(storage, monkeypatch):
    binding = SourceBinding({"sensor": {"plant_a": ["pump-*"], "plant_b": ["valve-1"]}})
    monkeypatch.setattr(consumer, "BINDING", binding)
    assert layer_topics(TOPICS) == {
        "plant_a": "sensor",
        "plant_b": "sensor",
        "network_data": "network",
        "app_data": "application",
    }
    now = _now_ms()
    items = [
        ("plant_a", _sensor(1, "pump-1"), now),
        # A bridge allowed on plant_b claims a source bound to plant_a.
        ("plant_b", _sensor(2, "pump-1"), now),
        ("plant_b", _sensor(3, "valve-1"), now),
    ]
    asyncio.run(_send(DirectSink(storage, TOPICS), items))
    assert sorted(_rows(storage)["sensor_1"]) == [1.0, 3.0]
    assert metrics.MESSAGES_REJECTED.value(layer="sensor", reason="source_not_allowed") == 1

    async def unbound_topic():
        sink = DirectSink(storage, TOPICS)
        await sink.start()
        try:
            # The layer's own topic is not one of its bound topics.
            await sink.send("sensor_data", value=_sensor())
        finally:
            await sink.stop()

    with pytest.raises(ValueError):
        asyncio.run(unbound_topic())


class FailingStorage(MockStorage):
    def insert_records(self, layer, records):
        raise ConnectionError("database away")


def test_a_storage_failure_fails_the_record_and_every_later_one(caplog):
    async def run():
        sink = DirectSink(FailingStorage(), TOPICS)
        await sink.start()
        try:
            future = await sink.send("sensor_data", value=_sensor(), timestamp_ms=_now_ms())
            with pytest.raises(SinkFailed, match="ConnectionError: database away"):
                await future
            with pytest.raises(SinkFailed):
                await sink.send("sensor_data", value=_sensor(), timestamp_ms=_now_ms())
            with pytest.raises(SinkFailed):
                await sink.flush()
        finally:
            await sink.stop()

    with caplog.at_level(logging.ERROR):
        asyncio.run(run())
    assert "Storing records failed: ConnectionError: database away" in caplog.text
    assert metrics.RECORDS_STORED.value(layer="sensor") == 0


def test_a_failure_nobody_waits_for_is_not_reported_as_never_retrieved(caplog):
    async def run():
        sink = DirectSink(FailingStorage(), TOPICS)
        await sink.start()
        await sink.send("sensor_data", value=_sensor(), timestamp_ms=_now_ms())
        await sink.stop()

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        asyncio.run(run())
    assert "never retrieved" not in caplog.text


class SlowStorage(MockStorage):
    def __init__(self):
        super().__init__(max_rows=1000)
        self.release = threading.Event()

    def insert_records(self, layer, records):
        self.release.wait(10)
        return super().insert_records(layer, records)


def test_a_slow_database_holds_the_sender_back_instead_of_growing_memory():
    storage = SlowStorage()

    async def run():
        sink = DirectSink(storage, TOPICS, batch_size=1, queue_size=2)
        await sink.start()
        now = _now_ms()
        try:
            # One record is being stored and two wait; the fourth must wait to be queued.
            for i in range(3):
                await sink.send("sensor_data", value=_sensor(i), timestamp_ms=now)
                await asyncio.sleep(0.05)
            fourth = asyncio.ensure_future(
                sink.send("sensor_data", value=_sensor(3), timestamp_ms=now)
            )
            await asyncio.sleep(0.2)
            held = not fourth.done()
            storage.release.set()
            await (await fourth)
            await sink.flush()
            return held
        finally:
            storage.release.set()
            await sink.stop()

    assert asyncio.run(run())
    assert len(storage.fetch_records("sensor")) == 4


def test_stop_stores_what_is_queued(storage):
    asyncio.run(
        _send(
            DirectSink(storage, TOPICS),
            [("sensor_data", _sensor(i), _now_ms()) for i in range(50)],
            wait=False,
        )
    )
    assert len(_rows(storage)) == 50


def test_content_offsets_are_stable_and_fit_a_bigint():
    raw = json.dumps(_sensor()).encode()
    assert content_offset(raw) == content_offset(raw)
    assert content_offset(raw) != content_offset(raw + b" ")
    assert 0 <= content_offset(raw) < 2**63


# Behind the MQTT bridge


def _good(i):
    return json.dumps({"a": i, "b": {"c": 2}, "d": [3]}).encode()


def test_the_mqtt_bridge_acknowledges_after_the_record_is_stored(tmp_path, storage):
    async def run():
        sink = DirectSink(storage, TOPICS)
        await sink.start()
        messages = [Message(f"plant/pump-{i}/process", _good(i), i) for i in (1, 2, 3)]
        bridge, client = _bridge(tmp_path, messages, sink)
        try:
            await _run_until(bridge, lambda: len(client.acks) == 3)
        finally:
            await sink.stop()
        return client

    client = asyncio.run(run())
    assert client.acks == [1, 2, 3]
    assert sorted(_rows(storage)["source_id"]) == ["pump-1", "pump-2", "pump-3"]
    assert metrics.BRIDGE_MESSAGES.value(bridge="mqtt", outcome="produced") == 3


def test_the_mqtt_bridge_acknowledges_nothing_when_storing_fails(tmp_path):
    async def run():
        sink = DirectSink(FailingStorage(), TOPICS)
        await sink.start()
        bridge, client = _bridge(tmp_path, [Message("plant/p/process", _good(1), 7)], sink)
        try:
            task = await _run_until(bridge, lambda: False, timeout=2.0)
        finally:
            await sink.stop()
        return task, client

    task, client = asyncio.run(run())
    assert isinstance(task.exception(), SinkFailed)
    assert client.acks == []


# Configuration and commands


def test_the_transport_setting():
    assert load_settings({"DB_MOCK": "true"}).ingestion["transport"] == "kafka"
    env = {"DB_MOCK": "true", "INGEST_TRANSPORT": "Direct"}
    assert load_settings(env).ingestion["transport"] == "direct"
    with pytest.raises(ConfigError, match="INGEST_TRANSPORT must be one of kafka, direct"):
        load_settings({"DB_MOCK": "true", "INGEST_TRANSPORT": "mqtt"})


def test_direct_needs_a_real_database():
    assert direct_needs_database({"transport": "kafka"}, {"mock": True}) is None
    assert direct_needs_database({"transport": "direct"}, {"mock": False}) is None
    assert "DB_MOCK=false" in direct_needs_database({"transport": "direct"}, {"mock": True})


def test_the_bridge_and_the_generator_refuse_direct_with_the_in_memory_store(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setitem(INGESTION, "transport", "direct")
    monkeypatch.setitem(DATABASE, "mock", True)
    mapping = tmp_path / "mapping.json"
    mapping.write_text("{}")
    assert bridge_main(["modbus", "--mapping", str(mapping)]) == 2
    assert generate_test_data.main(["--rounds", "1"]) == 2
    err = capsys.readouterr().err
    assert err.count("Configuration error: INGEST_TRANSPORT=direct stores records in") == 2


def test_the_bridge_command_needs_the_database_only_with_direct(tmp_path):
    """The command makes a Kafka bridge independent of DB_* settings, and must not a direct one."""
    from test_cli import _empty_environment, _launch_in_subprocess

    mapping = tmp_path / "mapping.json"
    mapping.write_text("{}")
    argv = ["modbus", "--mapping", str(mapping)]
    kafka = _launch_in_subprocess("bridge", argv, _empty_environment())
    assert kafka.returncode == 2 and "mapping file" in kafka.stderr
    direct = {**_empty_environment(), "INGEST_TRANSPORT": "direct"}
    result = _launch_in_subprocess("bridge", argv, direct)
    assert result.returncode == 2
    assert "DB_PASSWORD (or DB_PASSWORD_FILE) is required" in result.stderr
    # With the database configured it gets as far as the mapping file.
    database = {"DB_HOST": "127.0.0.1", "DB_PASSWORD": "a-real-password-for-the-test"}
    result = _launch_in_subprocess("bridge", argv, {**direct, **database})
    assert result.returncode == 2 and "mapping file" in result.stderr
    result = _launch_in_subprocess("bridge", argv, {**direct, "DB_MOCK": "true"})
    assert result.returncode == 2 and "INGEST_TRANSPORT=direct stores records in" in result.stderr


def test_the_sink_follows_the_transport(monkeypatch, storage):
    monkeypatch.setitem(INGESTION, "transport", "direct")
    sink = record_sink()
    assert isinstance(sink, DirectSink) and sink.storage is storage
    assert sink_check() == "database_sink"
    monkeypatch.setitem(INGESTION, "transport", "kafka")
    assert sink_check() == "kafka_producer"


def test_ingest_is_refused_and_detect_does_not_consume_with_direct(monkeypatch, capsys):
    monkeypatch.setitem(INGESTION, "transport", "direct")
    assert cli.main(["ingest"]) == 2
    assert "INGEST_TRANSPORT=direct: there are no topics to consume" in capsys.readouterr().err
    seen = []

    async def fake_detect(ingest, trusted_keys):
        seen.append(ingest)
        return 0

    monkeypatch.setattr(cli, "_run_detect", fake_detect)
    monkeypatch.setattr(cli, "detector_trusted_keys", lambda: {})
    assert cli.main(["detect"]) == 0
    assert seen == [False]


def test_the_health_check_asks_kafka_only_where_kafka_is_used():
    assert health_check.kafka_in_use({"transport": "kafka"}, {"topic": None})
    assert not health_check.kafka_in_use({"transport": "direct"}, {"topic": None})
    # Alerts may still go to a Kafka topic at a site whose records do not.
    assert health_check.kafka_in_use({"transport": "direct"}, {"topic": "cps_alerts"})


def test_the_generator_stores_its_rounds_directly(monkeypatch, storage):
    monkeypatch.setitem(INGESTION, "transport", "direct")
    monkeypatch.setitem(DATABASE, "mock", False)
    monkeypatch.setattr(generate_test_data, "direct_sink", lambda: DirectSink(storage, TOPICS))
    assert generate_test_data.main(["--rounds", "3", "--interval", "0.01", "--sources", "2"]) == 0
    assert [len(_rows(storage, layer)) for layer in TOPICS] == [6, 6, 6]


# PostgreSQL


@pytest.fixture
def pg():
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    from test_postgres_storage import _database

    from protego_cps.storage.postgres import PostgresStorage

    store = PostgresStorage(_database())
    store.migrate()

    def truncate(cur):
        cur.execute(
            "TRUNCATE cps_data.sensor_data, cps_data.network_data, cps_data.application_data"
        )

    store._run(truncate)
    yield store
    store._run(truncate)
    store.close()


def _coordinates(store):
    def read(cur):
        cur.execute(
            "SELECT kafka_topic, kafka_partition, kafka_offset, kafka_timestamp "
            "FROM cps_data.sensor_data ORDER BY id"
        )
        return cur.fetchall()

    return store._run(read)


@pytest.mark.integration
def test_postgres_stores_a_redelivered_record_once(pg):
    stamp = _now_ms()
    items = [("sensor_data", _sensor(1), stamp), ("sensor_data", _sensor(2), stamp)]
    asyncio.run(_send(DirectSink(pg, TOPICS), items))
    asyncio.run(_send(DirectSink(pg, TOPICS), [*items, ("sensor_data", _sensor(3), stamp)]))
    assert sorted(pg.fetch_records("sensor")["sensor_1"]) == [1.0, 2.0, 3.0]
    assert metrics.RECORDS_DUPLICATE.value(layer="sensor") == 2
    rows = _coordinates(pg)
    assert {(topic, partition, when) for topic, partition, _, when in rows} == {
        ("sensor_data", DIRECT_PARTITION, stamp)
    }
    assert len({offset for _, _, offset, _ in rows}) == 3


@pytest.mark.integration
def test_a_database_that_is_away_at_start_is_said_in_one_line(pg, monkeypatch, caplog, capsys):
    from test_postgres_storage import _database

    from protego_cps.bridge import cli as bridge_cli
    from protego_cps.storage import set_storage

    monkeypatch.setitem(INGESTION, "transport", "direct")
    for name, value in {**_database(), "port": 1}.items():
        monkeypatch.setitem(DATABASE, name, value)
    set_storage(None)
    with caplog.at_level(logging.ERROR):
        status = asyncio.run(bridge_cli._run("MQTT", lambda producer: pytest.fail("not reached")))
        generated = generate_test_data.main(["--rounds", "1"])
    assert (status, generated) == (1, 1)
    # The generator configures logging itself, so its line is on stderr.
    err = capsys.readouterr().err
    lines = [r.getMessage() for r in caplog.records if r.name == "protego_cps.bridge.cli"]
    lines += [line for line in err.splitlines() if "generate_test_data" in line]
    assert len(lines) == 2 and "Traceback" not in err
    assert lines[0].startswith(
        "MQTT bridge could not start: cannot use the database 'cps_data' at 127.0.0.1:1 as "
    )
    for line in lines:
        assert "OperationalError" in line and os.environ["TEST_DB_PASSWORD"] not in line


class CountingSink(DirectSink):
    """A sink the broker tests can wait on as they do on a fake producer."""

    @property
    def sent(self):
        return range(len(self.storage.fetch_records("sensor")))


@pytest.mark.integration
def test_mqtt_to_postgres_without_kafka(tmp_path, pg):
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        tls={"ca_file": "test-ca.pem"},
        username="bridge",
        password_file="set below",
    )

    async def run():
        sink = CountingSink(pg, TOPICS, max_bytes=65536)
        await sink.start()
        try:
            return await _bridge_messages(mapping, [_reading(i) for i in range(5)], 5, sink)
        finally:
            await sink.stop()

    subscribed, _, _ = asyncio.run(run())
    assert subscribed
    rows = pg.fetch_records("sensor")
    assert sorted(rows["sensor_1"]) == [0.0, 1.0, 2.0, 3.0, 4.0]
    assert set(rows["source_id"]) == {"pump-1"}


@pytest.mark.integration
def test_mqtt_messages_not_stored_are_delivered_again_and_stored_once(tmp_path, pg):
    """The broker redelivers what was not acknowledged; what was stored is not stored twice."""
    client_id = f"bridge-direct-{time.monotonic_ns()}"
    mapping = _real_mapping(
        tmp_path,
        "TEST_MQTT_TLS_PORT",
        client_id=client_id,
        tls={"ca_file": "test-ca.pem"},
        username="bridge",
        password_file="set below",
    )

    class StoredButNotAcknowledged(CountingSink):
        # The record reaches the database and the bridge dies before the ack.
        async def send(self, topic, value=None, key=None, timestamp_ms=None):
            await (await super().send(topic, value, key, timestamp_ms))
            raise ConnectionError("bridge stopped before acknowledging")

    async def run(sink_class, publish):
        sink = sink_class(pg, TOPICS, max_bytes=65536)
        await sink.start()
        try:
            return await _bridge_messages(mapping, publish, 1, sink, timeout=10.0)
        finally:
            await sink.stop()

    subscribed, _, _ = asyncio.run(run(StoredButNotAcknowledged, [_reading(42)]))
    assert subscribed and len(pg.fetch_records("sensor")) == 1

    # Same client id: the broker delivers the message again, and it is a duplicate.
    class CountingDuplicates(DirectSink):
        @property
        def sent(self):
            return range(int(metrics.RECORDS_DUPLICATE.value(layer="sensor")))

    subscribed, _, _ = asyncio.run(run(CountingDuplicates, []))
    assert subscribed
    assert metrics.RECORDS_DUPLICATE.value(layer="sensor") == 1
    assert list(pg.fetch_records("sensor")["sensor_1"]) == [42.0]
