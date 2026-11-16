import asyncio
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

import pytest
from aiokafka.errors import KafkaConnectionError

from protego_cps import kafka_client, metrics
from protego_cps.ingestion import (
    consumer,
    ingest_application_data,
    ingest_network_data,
    ingest_sensor_data,
)
from protego_cps.storage import create_storage
from protego_cps.storage.mock_database import MockStorage

T0 = datetime(2026, 1, 1, 12, 0, 0)

# MockStorage


def test_mock_storage_insert_and_fetch():
    store = MockStorage()
    store.insert_records(
        "sensor",
        [
            {"timestamp": T0, "sensor_1": 1, "sensor_2": 2, "sensor_3": 3},
            {"timestamp": T0 + timedelta(minutes=1), "sensor_1": 4, "sensor_2": 5, "sensor_3": 6},
        ],
    )
    df = store.fetch_records("sensor")
    assert list(df.columns) == ["id", "timestamp", "source_id", "sensor_1", "sensor_2", "sensor_3"]
    assert df["id"].tolist() == [1, 2]
    assert df["source_id"].tolist() == ["unknown", "unknown"]
    assert df["sensor_3"].tolist() == [3.0, 6.0]
    assert store.count("sensor") == 2


def test_mock_storage_filters():
    store = MockStorage()
    store.insert_records(
        "application",
        [{"timestamp": T0 + timedelta(minutes=m), "log_1": m, "log_2": m} for m in range(5)],
    )
    since, until = T0 + timedelta(minutes=1), T0 + timedelta(minutes=3)
    assert store.fetch_records("application", since=since, until=until)["log_1"].tolist() == [1, 2]
    assert store.fetch_records("application", after_id=3)["id"].tolist() == [4, 5]
    assert store.fetch_records("application", limit=2)["id"].tolist() == [1, 2]


def test_mock_storage_empty_frame_has_columns():
    df = MockStorage().fetch_records("network")
    assert df.empty
    assert list(df.columns) == [
        "id",
        "timestamp",
        "source_id",
        "traffic_1",
        "traffic_2",
        "traffic_3",
    ]


def test_mock_storage_is_bounded():
    store = MockStorage(max_rows=3)
    store.insert_records("application", [{"log_1": i, "log_2": i} for i in range(10)])
    df = store.fetch_records("application")
    assert df["log_1"].tolist() == [7.0, 8.0, 9.0]
    # Ids keep increasing so detection watermarks stay valid after eviction.
    assert df["id"].tolist() == [8, 9, 10]


def test_mock_storage_defaults_timestamp():
    store = MockStorage()
    store.insert_records("application", [{"log_1": 1, "log_2": 2}])
    assert isinstance(store.fetch_records("application")["timestamp"][0], datetime)


def test_mock_storage_anomalies():
    store = MockStorage()
    store.insert_anomalies([{"layer": "sensor", "details": {"score": -0.2}}])
    assert store.anomalies[0]["anomaly_layer"] == "sensor"
    assert store.anomalies[0]["anomaly_details"] == {"score": -0.2}


def test_mock_storage_keeps_source_id():
    store = MockStorage()
    store.insert_records("application", [{"log_1": 1, "log_2": 2, "source_id": "hmi-1"}])
    assert store.fetch_records("application")["source_id"].tolist() == ["hmi-1"]


def test_mock_storage_delete_before():
    store = MockStorage()
    store.insert_records(
        "application",
        [{"timestamp": T0 + timedelta(days=d), "log_1": d, "log_2": d} for d in range(5)],
    )
    store.insert_anomalies([{"layer": "application", "details": {}}])
    deleted = store.delete_before(T0 + timedelta(days=3))
    assert deleted == 3
    assert store.fetch_records("application")["log_1"].tolist() == [3.0, 4.0]
    # The anomaly was stored "now", after the cutoff.
    assert len(store.anomalies) == 1


def test_storage_rejects_unknown_layer():
    with pytest.raises(ValueError, match="Unknown layer"):
        MockStorage().fetch_records("physical")


def test_create_storage_selects_backend():
    store = create_storage({"mock": True}, {"mock_max_rows": 7})
    assert isinstance(store, MockStorage)
    assert store.max_rows == 7


# Ingestion


class FakeMessage:
    def __init__(self, value, offset=0, timestamp=None):
        self.value = value
        self.topic = "t"
        self.partition = 0
        self.offset = offset
        self.timestamp = timestamp


class FakeConsumer:
    """Stands in for AIOKafkaConsumer; delivers pending batches, then cancels."""

    instances = []
    pending = []
    fail_start = None

    def __init__(self, topic):
        self.topic = topic
        self.batches = [list(b) for b in FakeConsumer.pending]
        self.started = False
        self.stopped = False
        self.commits = 0
        self.max_records = None
        self.next_offset = 0
        self.base_ms = int(time.time() * 1000) - 60_000
        FakeConsumer.instances.append(self)

    async def start(self):
        if FakeConsumer.fail_start:
            raise FakeConsumer.fail_start
        self.started = True

    async def stop(self):
        self.stopped = True

    async def commit(self):
        self.commits += 1

    async def getmany(self, timeout_ms, max_records):
        self.max_records = max_records
        if not self.batches:
            # Nothing left: end the test run the way shutdown would.
            raise asyncio.CancelledError
        raw = self.batches.pop(0)
        if not raw:
            return {}
        # Offsets increase across batches, as in a Kafka partition, and a
        # message's timestamp is part of the log, so it is derived from the offset.
        first = self.next_offset
        self.next_offset += len(raw)
        return {
            "tp": [
                FakeMessage(v, first + i, timestamp=self.base_ms + first + i)
                for i, v in enumerate(raw)
            ]
        }


@pytest.fixture
def fake_consumer(monkeypatch):
    FakeConsumer.instances = []
    FakeConsumer.pending = []
    FakeConsumer.fail_start = None
    monkeypatch.setattr(kafka_client, "create_consumer", FakeConsumer)
    yield FakeConsumer


def run_until_drained(coro):
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(coro)


def encode(payload):
    return json.dumps(payload).encode("utf-8")


SENSOR = {"sensor_1": 1.0, "sensor_2": 2.0, "sensor_3": 3.0}

LAYERS = [
    (ingest_sensor_data.ingest_sensor_data, "sensor_data", "sensor", SENSOR),
    (
        ingest_network_data.ingest_network_data,
        "network_data",
        "network",
        {"traffic_1": 1.0, "traffic_2": 2.0, "traffic_3": 3.0},
    ),
    (
        ingest_application_data.ingest_application_data,
        "app_data",
        "application",
        {"log_1": 1.0, "log_2": 2.0},
    ),
]


@pytest.mark.parametrize(("ingest", "topic", "layer", "payload"), LAYERS)
def test_ingestion_stores_valid_messages(fake_consumer, storage, ingest, topic, layer, payload):
    fake_consumer.pending = [[encode(payload), encode({**payload, "extra": "ignored"})]]
    run_until_drained(ingest())

    instance = fake_consumer.instances[-1]
    assert instance.topic == topic
    assert instance.started and instance.stopped
    assert instance.commits == 1
    df = storage.fetch_records(layer)
    assert len(df) == 2
    for key, value in payload.items():
        assert df[key].tolist() == [value, value]
    assert "extra" not in df.columns


def test_redelivered_messages_are_stored_once(fake_consumer, storage, monkeypatch):
    # The second batch repeats the first at the same offsets, as when the
    # consumer restarts before committing.
    fake_consumer.pending = [[encode(SENSOR)] * 3, [encode(SENSOR)] * 3, [encode(SENSOR)]]
    original = FakeConsumer.getmany

    async def redeliver(self, timeout_ms, max_records):
        if len(self.batches) == 2:
            self.next_offset = 0
        return await original(self, timeout_ms, max_records)

    monkeypatch.setattr(fake_consumer, "getmany", redeliver)
    run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert storage.count("sensor") == 4
    assert metrics.RECORDS_STORED.value(layer="sensor") == 4
    assert metrics.RECORDS_DUPLICATE.value(layer="sensor") == 3
    stored = storage._rows["sensor"]
    assert [r["position"][2] for r in stored] == [0, 1, 2, 3]


def test_topic_recreated_with_restarted_offsets_is_not_a_duplicate(storage):
    records = [
        {
            **SENSOR,
            "kafka_topic": "t",
            "kafka_partition": 0,
            "kafka_offset": 0,
            "kafka_timestamp": ts,
        }
        for ts in (1_000, 1_000, 5_000)
    ]
    # The same message twice, then offset 0 again with a new timestamp.
    assert storage.insert_records("sensor", records) == 2
    # Records without Kafka coordinates (demo, tests) are always stored.
    assert storage.insert_records("sensor", [SENSOR, SENSOR]) == 2


def test_ingestion_batches_and_commits_after_each_batch(fake_consumer, storage):
    fake_consumer.pending = [[encode(SENSOR)] * 3, [], [encode(SENSOR)] * 2]
    run_until_drained(ingest_sensor_data.ingest_sensor_data())
    instance = fake_consumer.instances[-1]
    # Empty polls do not commit.
    assert instance.commits == 2
    assert instance.max_records == consumer.INGESTION["batch_size"]
    assert storage.count("sensor") == 5


def test_offsets_not_committed_when_storage_fails(fake_consumer):
    class FailingStorage(MockStorage):
        def insert_records(self, layer, records):
            raise RuntimeError("database down")

    fake_consumer.pending = [[encode(SENSOR)]]
    with pytest.raises(RuntimeError, match="database down"):
        asyncio.run(consumer.consume_layer("sensor", storage=FailingStorage()))
    instance = fake_consumer.instances[-1]
    assert instance.commits == 0
    assert instance.stopped


def test_ingestion_survives_malformed_messages(fake_consumer, storage):
    fake_consumer.pending = [
        [
            b"not json",
            b"\xff\xfe",
            None,
            encode([1, 2]),
            encode({"sensor_1": 1.0}),
            encode(SENSOR),
        ]
    ]
    run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert storage.count("sensor") == 1
    assert (
        sum(
            metrics.MESSAGES_REJECTED.value(layer="sensor", reason=reason)
            for reason in (
                "invalid_json",
                "invalid_encoding",
                "empty",
                "not_an_object",
                "missing_field",
            )
        )
        == 5
    )
    assert metrics.MESSAGES_CONSUMED.value(layer="sensor") == 6
    assert metrics.RECORDS_STORED.value(layer="sensor") == 1
    # Rejected messages are committed too, so they are not redelivered.
    assert fake_consumer.instances[-1].commits == 1


def test_batch_of_only_rejected_messages_is_committed(fake_consumer, storage):
    fake_consumer.pending = [[b"bad", b"worse"]]
    run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert storage.count("sensor") == 0
    assert fake_consumer.instances[-1].commits == 1


def test_rejected_message_payload_not_logged(fake_consumer, caplog):
    secret = {"sensor_1": "SECRET-PAYLOAD-VALUE", "sensor_2": 1, "sensor_3": 1}
    fake_consumer.pending = [[encode(secret)]]
    with caplog.at_level("DEBUG"):
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert "SECRET-PAYLOAD-VALUE" not in caplog.text
    assert "non_numeric_value" in caplog.text
    assert "offset=0" in caplog.text


def test_rejections_are_logged_once_per_batch_and_reason(fake_consumer, storage, caplog):
    # A producer sending many bad messages must not write a log line for each (#97).
    batch = [b"bad"] * 500 + [encode({"sensor_1": 1.0})] * 300 + [encode(SENSOR)]
    fake_consumer.pending = [batch, [b"bad"] * 3]
    with caplog.at_level("DEBUG", logger="protego_cps.ingestion.consumer"):
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    warnings = [
        r.getMessage()
        for r in caplog.records
        if r.levelname == "WARNING" and "Rejected" in r.getMessage()
    ]
    # One line per reason in the first batch, one for the second.
    assert warnings == [
        "Rejected 500 sensor message(s): invalid_json (first: topic=t partition=0 offset=0)",
        "Rejected 300 sensor message(s): missing_field (first: topic=t partition=0 offset=500)",
        "Rejected 3 sensor message(s): invalid_json (first: topic=t partition=0 offset=801)",
    ]
    # Each message is still logged at DEBUG, and counted.
    per_message = [
        r for r in caplog.records if r.levelname == "DEBUG" and "Rejected" in r.getMessage()
    ]
    assert len(per_message) == 803
    assert metrics.MESSAGES_REJECTED.value(layer="sensor", reason="invalid_json") == 503
    assert metrics.MESSAGES_REJECTED.value(layer="sensor", reason="missing_field") == 300
    assert storage.count("sensor") == 1


def test_a_batch_without_rejections_logs_none(fake_consumer, storage, caplog):
    fake_consumer.pending = [[encode(SENSOR)] * 5]
    with caplog.at_level("DEBUG", logger="protego_cps.ingestion.consumer"):
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert "Rejected" not in caplog.text
    assert storage.count("sensor") == 5


def test_consumer_stopped_when_start_fails(fake_consumer):
    fake_consumer.fail_start = KafkaConnectionError("unreachable")
    with pytest.raises(KafkaConnectionError):
        asyncio.run(ingest_sensor_data.ingest_sensor_data())
    assert fake_consumer.instances[-1].stopped
    assert metrics.CONSUMER_UP.value(layer="sensor") == 0


def test_consumer_up_metric_while_running(fake_consumer):
    seen = []

    class WatchingConsumer(FakeConsumer):
        async def getmany(self, timeout_ms, max_records):
            seen.append(metrics.CONSUMER_UP.value(layer="sensor"))
            return await super().getmany(timeout_ms, max_records)

    kafka_client.create_consumer = WatchingConsumer
    try:
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    finally:
        kafka_client.create_consumer = FakeConsumer
    assert seen == [1]
    assert metrics.CONSUMER_UP.value(layer="sensor") == 0


def test_consume_layer_rejects_unknown_layer():
    with pytest.raises(ValueError, match="Unknown layer"):
        asyncio.run(consumer.consume_layer("physical"))


def test_consume_layer_accepts_custom_storage(fake_consumer, storage):
    other = MockStorage()
    fake_consumer.pending = [[encode(SENSOR)]]
    run_until_drained(consumer.consume_layer("sensor", storage=other))
    assert other.count("sensor") == 1
    assert storage.count("sensor") == 0


# Event time

NOW = datetime(2026, 6, 1, 12, 0, 0)


def _ms(dt):
    return int((dt - datetime(1970, 1, 1)).total_seconds() * 1000)


def test_event_time_uses_kafka_timestamp():
    stamp = NOW - timedelta(hours=1)
    assert consumer.event_time(FakeMessage(b"", timestamp=_ms(stamp)), now=NOW) == stamp


def test_event_time_accepts_small_future_skew():
    stamp = NOW + timedelta(minutes=4)
    assert consumer.event_time(FakeMessage(b"", timestamp=_ms(stamp)), now=NOW) == stamp


@pytest.mark.parametrize("timestamp", [None, -1, 0, "123", _ms(NOW + timedelta(hours=1)), 10**20])
def test_event_time_falls_back_to_ingest_time(timestamp):
    assert consumer.event_time(FakeMessage(b"", timestamp=timestamp), now=NOW) == NOW


DAY = timedelta(days=1)


@pytest.mark.parametrize(
    ("stamp", "expected"),
    [
        (NOW - DAY, (NOW - DAY, None)),
        (NOW - DAY - timedelta(milliseconds=1), (NOW, "past")),
        (NOW - timedelta(days=30), (NOW, "past")),
        (NOW + consumer.MAX_FUTURE_SKEW, (NOW + consumer.MAX_FUTURE_SKEW, None)),
        (NOW + consumer.MAX_FUTURE_SKEW + timedelta(milliseconds=1), (NOW, "future")),
    ],
)
def test_event_time_bounds(stamp, expected):
    assert consumer.bound_event_time(stamp, NOW, DAY) == expected


def test_event_time_past_bound_is_optional():
    stamp = NOW - timedelta(days=3650)
    assert consumer.bound_event_time(stamp, NOW, None) == (stamp, None)
    assert consumer.event_time(FakeMessage(b"", timestamp=_ms(stamp)), now=NOW) == stamp
    message = FakeMessage(b"", timestamp=_ms(stamp))
    assert consumer.event_time(message, now=NOW, max_past_skew=DAY) == NOW


def test_max_past_skew_setting(monkeypatch):
    monkeypatch.setitem(consumer.INGESTION, "max_past_skew_seconds", 3600)
    assert consumer.max_past_skew() == timedelta(hours=1)
    monkeypatch.setitem(consumer.INGESTION, "max_past_skew_seconds", 0)
    assert consumer.max_past_skew() is None


def test_handled_messages_count_replaced_and_late_event_times():
    payload = encode(SENSOR)
    replaced = Counter()
    window = timedelta(seconds=consumer.CORRELATION["window_seconds"])
    stamps = {
        "on_time": NOW - timedelta(seconds=1),
        "late": NOW - 2 * window,
        "past": NOW - 2 * DAY,
        "future": NOW + timedelta(hours=1),
    }
    stored = {
        name: consumer.handle_message(
            "sensor", FakeMessage(payload, timestamp=_ms(stamp)), 65536, DAY, replaced, now=NOW
        )["timestamp"]
        for name, stamp in stamps.items()
    }
    assert stored == {
        "on_time": stamps["on_time"],
        "late": stamps["late"],
        "past": NOW,
        "future": NOW,
    }
    assert replaced == {"past": 1, "future": 1}
    assert metrics.EVENT_TIMES_REPLACED.value(layer="sensor", reason="past") == 1
    assert metrics.EVENT_TIMES_REPLACED.value(layer="sensor", reason="future") == 1
    # Replaced records are not also counted as late.
    assert metrics.RECORDS_LATE.value(layer="sensor") == 1


def test_records_stamped_too_far_back_are_stored_at_ingest_time(
    fake_consumer, storage, monkeypatch, caplog
):
    old = datetime(2020, 1, 1)

    class StampedConsumer(FakeConsumer):
        async def getmany(self, timeout_ms, max_records):
            batches = await super().getmany(timeout_ms, max_records)
            for messages in batches.values():
                for m in messages:
                    m.timestamp = _ms(old)
            return batches

    monkeypatch.setattr(kafka_client, "create_consumer", StampedConsumer)
    fake_consumer.pending = [[encode(SENSOR)] * 3]
    before = datetime.now(UTC).replace(tzinfo=None)
    with caplog.at_level("WARNING"):
        run_until_drained(ingest_sensor_data.ingest_sensor_data())
    stamps = storage.fetch_records("sensor")["timestamp"].tolist()
    assert len(stamps) == 3 and all(s >= before for s in stamps)
    # Where it came from keeps the producer's timestamp.
    assert {r["position"][3] for r in storage._rows["sensor"]} == {_ms(old)}
    assert metrics.EVENT_TIMES_REPLACED.value(layer="sensor", reason="past") == 3
    warnings = [r for r in caplog.records if "ingest time" in r.getMessage()]
    assert len(warnings) == 1
    assert "3 sensor records" in warnings[0].getMessage()


def test_stored_records_carry_event_time(fake_consumer, storage, monkeypatch):
    stamp = datetime.now(UTC).replace(tzinfo=None, microsecond=0) - timedelta(hours=1)

    class StampedConsumer(FakeConsumer):
        async def getmany(self, timeout_ms, max_records):
            batches = await super().getmany(timeout_ms, max_records)
            for messages in batches.values():
                for m in messages:
                    m.timestamp = _ms(stamp)
            return batches

    monkeypatch.setattr(kafka_client, "create_consumer", StampedConsumer)
    fake_consumer.pending = [[encode(SENSOR)]]
    run_until_drained(ingest_sensor_data.ingest_sensor_data())
    assert storage.fetch_records("sensor")["timestamp"].tolist() == [stamp]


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
        assert values == SENSOR | {"source_id": "unknown"}


@pytest.mark.parametrize(
    "source_id",
    [5, None, "", "has space", "x" * 129, "semi;colon", "\u00e9", ["plc"]],
)
def test_parse_message_rejects_invalid_source_id(source_id):
    raw = encode(SENSOR | {"source_id": source_id})
    with pytest.raises(consumer.MessageRejected, match="invalid_source_id"):
        consumer.parse_message("sensor", raw, 10_000)


@pytest.mark.parametrize("source_id", ["plc-7", "host.example.org", "svc:api_v2", "x" * 128])
def test_parse_message_accepts_source_id(source_id):
    values = consumer.parse_message("sensor", encode(SENSOR | {"source_id": source_id}), 10_000)
    assert values["source_id"] == source_id


def test_parse_message_accepts_integers_and_converts_to_float():
    values = consumer.parse_message(
        "sensor", b'{"sensor_1": 1, "sensor_2": -2.5, "sensor_3": 0}', 1000
    )
    assert values == {"sensor_1": 1.0, "sensor_2": -2.5, "sensor_3": 0.0, "source_id": "unknown"}
    assert all(type(values[k]) is float for k in ("sensor_1", "sensor_2", "sensor_3"))


def test_parse_message_size_limit_is_inclusive():
    raw = encode(SENSOR)
    assert consumer.parse_message("sensor", raw, len(raw)) == SENSOR | {"source_id": "unknown"}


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
    # Offsets are committed by the ingestion loop after each stored batch.
    assert created._enable_auto_commit is False


def test_producer_serializes_json():
    async def build():
        return kafka_client.create_producer()

    producer = asyncio.run(build())
    assert producer._value_serializer({"a": 1.5}) == b'{"a": 1.5}'
