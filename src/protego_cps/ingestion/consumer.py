"""
Kafka ingestion shared by the sensor, network and application layers.

Messages come from outside the trust boundary, so each one is decoded and
validated on its own. A message that fails validation is counted, logged
without its payload, and skipped; it never stops the consumer.

Delivery is at least once: messages are consumed in batches, each batch's
valid records are written to storage, and only then are the batch's offsets
committed. If storage fails the offsets are not committed and the batch is
consumed again after a restart.
"""

import asyncio
import json
import logging
import math
import re
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from protego_cps import metrics
from protego_cps.config.settings import (
    CLASS_FEATURES,
    CORRELATION,
    DEVICE_CLASSES,
    FEATURES,
    INGESTION,
    KAFKA,
    SOURCE_TOPICS,
)
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import model_features
from protego_cps.layers import (
    DEFAULT_SOURCE_ID,
    FIELDS,
    SOURCE_ID_MAX_LENGTH,
    SOURCE_ID_PATTERN,
    check_layer,
)
from protego_cps.source_topics import SourceBinding

logger = logging.getLogger(__name__)

# Kept for callers that validated against the old name.
LAYER_FIELDS = FIELDS

# Producers set message timestamps, so they are untrusted. Timestamps further
# in the future than this are replaced with the ingest time, and so are those
# older than INGEST_MAX_PAST_SKEW_SECONDS (see bound_event_time).
MAX_FUTURE_SKEW = timedelta(minutes=5)

_SOURCE_ID = re.compile(SOURCE_ID_PATTERN)

# Which topics may carry which sources (SOURCE_TOPICS_FILE).
BINDING = SourceBinding(SOURCE_TOPICS)
# Sources of device classes with their own fields must carry those (DEVICE_CLASSES_FILE).
# Every class takes part, so a source gets the class training and detection give it.
CLASSIFIER = DeviceClassifier(DEVICE_CLASSES if CLASS_FEATURES else None)


def required_fields(layer: str, source_id: str) -> tuple[str, ...]:
    """The fields a source's messages must carry in a layer: its class's own, or the layer's."""
    device_class = CLASSIFIER.classify(source_id) if CLASSIFIER else None
    return model_features(FEATURES, CLASS_FEATURES, layer, device_class).fields


class MessageRejected(ValueError):
    """A message failed decoding or validation. The message is the reason code."""


def _reject_constant(name):
    # json.loads accepts NaN and Infinity by default; they are not valid readings.
    raise MessageRejected("non_finite_value")


def parse_message(
    layer: str, raw: bytes | None, max_bytes: int, fields: tuple[str, ...] | None = None
) -> dict[str, float | str]:
    """
    Decode and validate one Kafka message value.
    :param layer: "sensor", "network" or "application".
    :param raw: Raw message value (bytes or None).
    :param max_bytes: Largest accepted message size.
    :param fields: The required fields; defaults to the configured ones for the
        message's source_id (see required_fields).
    :return: Dict of the layer's fields as floats plus "source_id" (the
        message's source_id, or DEFAULT_SOURCE_ID when absent).
    :raises MessageRejected: With a short reason code if the message is invalid.
    """
    if raw is None:
        raise MessageRejected("empty")
    if len(raw) > max_bytes:
        raise MessageRejected("too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise MessageRejected("invalid_encoding") from None
    try:
        payload = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError):
        raise MessageRejected("invalid_json") from None
    if not isinstance(payload, dict):
        raise MessageRejected("not_an_object")

    source_id = payload.get("source_id", DEFAULT_SOURCE_ID)
    if (
        not isinstance(source_id, str)
        or len(source_id) > SOURCE_ID_MAX_LENGTH
        or not _SOURCE_ID.fullmatch(source_id)
    ):
        raise MessageRejected("invalid_source_id")

    values: dict[str, float | str] = {}
    for name in required_fields(layer, source_id) if fields is None else fields:
        if name not in payload:
            raise MessageRejected("missing_field")
        value = payload[name]
        # bool is a subclass of int but is not a measurement.
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise MessageRejected("non_numeric_value")
        value = float(value)
        if not math.isfinite(value):
            raise MessageRejected("non_finite_value")
        values[name] = value
    values["source_id"] = source_id
    return values


def bound_event_time(
    stamp: datetime, now: datetime, max_past_skew: timedelta | None
) -> tuple[datetime, str | None]:
    """
    Bound a producer-set event time by the ingest time.

    A record stamped far in the past would be correlated in windows long
    closed, joining old incidents instead of raising a current one, and could
    be pruned at once; one stamped in the future would hold its window open.
    Replacing the time keeps the record and its detection, at the ingest time.
    :param max_past_skew: How far before now a stamp is trusted; None for no limit.
    :return: (event time, reason): reason is "future" or "past" when the stamp
        was replaced with now, otherwise None.
    """
    if stamp > now + MAX_FUTURE_SKEW:
        return now, "future"
    if max_past_skew is not None and stamp < now - max_past_skew:
        return now, "past"
    return stamp, None


def _event_time(
    message: Any, now: datetime, max_past_skew: timedelta | None
) -> tuple[datetime, str | None]:
    timestamp_ms = getattr(message, "timestamp", None)
    if not isinstance(timestamp_ms, int) or timestamp_ms <= 0:
        return now, None
    try:
        stamp = datetime.fromtimestamp(timestamp_ms / 1000, UTC).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return now, None
    return bound_event_time(stamp, now, max_past_skew)


def event_time(
    message: Any, now: datetime | None = None, max_past_skew: timedelta | None = None
) -> datetime:
    """
    Return the message's event time as a naive UTC datetime.

    Uses the Kafka message timestamp when present and within the bounds of
    bound_event_time; otherwise the ingest time.
    """
    now = now or datetime.now(UTC).replace(tzinfo=None)
    return _event_time(message, now, max_past_skew)[0]


def max_past_skew() -> timedelta | None:
    """INGEST_MAX_PAST_SKEW_SECONDS as a timedelta; None when 0 (no limit)."""
    seconds = INGESTION["max_past_skew_seconds"]
    return timedelta(seconds=seconds) if seconds else None


def handle_message(
    layer: str,
    message: Any,
    max_bytes: int,
    max_past_skew: timedelta | None = None,
    replaced: Counter | None = None,
    now: datetime | None = None,
    rejected: dict[str, list] | None = None,
) -> dict[str, Any] | None:
    """
    Validate one consumed message.
    :param max_past_skew: See bound_event_time.
    :param replaced: Counts event times replaced with the ingest time, by reason.
    :param rejected: Collects rejections by reason, as [count, (topic, partition,
        offset) of the first], for one summary line per batch (see consume_layer).
    :return: Record dict (fields plus "timestamp") to store, or None if rejected.
    """
    try:
        values = parse_message(layer, message.value, max_bytes)
        topic = getattr(message, "topic", None)
        if not BINDING.allows(layer, topic, str(values["source_id"])):
            raise MessageRejected("source_not_allowed")
    except MessageRejected as e:
        reason = str(e)
        metrics.MESSAGES_REJECTED.inc(layer=layer, reason=reason)
        where = (
            getattr(message, "topic", None),
            getattr(message, "partition", None),
            getattr(message, "offset", None),
        )
        # Per message at DEBUG only: any producer allowed on a topic can send
        # bad messages, and a line each would let it flood the logs. The
        # content is never logged; it is untrusted and may be large.
        logger.debug(
            "Rejected %s message (topic=%s partition=%s offset=%s): %s", layer, *where, reason
        )
        if rejected is not None:
            rejected.setdefault(reason, [0, where])[0] += 1
        return None
    now = now or datetime.now(UTC).replace(tzinfo=None)
    stamp, bound = _event_time(message, now, max_past_skew)
    if bound is not None:
        metrics.EVENT_TIMES_REPLACED.inc(layer=layer, reason=bound)
        if replaced is not None:
            replaced[bound] += 1
    elif stamp < now - timedelta(seconds=CORRELATION["window_seconds"]):
        # Kept, but arriving after its window would normally have closed: a
        # producer holding records back, or with a clock running behind.
        metrics.RECORDS_LATE.inc(layer=layer)
    record: dict[str, Any] = dict(values)
    record["timestamp"] = stamp
    # Where the message came from, so a redelivered message is stored once.
    timestamp = getattr(message, "timestamp", None)
    record["kafka_topic"] = getattr(message, "topic", None)
    record["kafka_partition"] = getattr(message, "partition", None)
    record["kafka_offset"] = getattr(message, "offset", None)
    record["kafka_timestamp"] = timestamp if isinstance(timestamp, int) else -1
    return record


async def store_batch(
    layer: str,
    messages: Sequence[Any],
    storage: Any,
    max_bytes: int,
    past_skew: timedelta | None,
) -> int:
    """
    Validate a batch of messages and store its valid records.

    The one path into storage for records from outside: the Kafka consumers
    use it, and so does the sink that stores records without Kafka
    (protego_cps.ingestion.direct).
    :return: Number of records stored; redelivered ones already stored are not counted.
    :raises Exception: If storage fails; nothing of the batch is acknowledged then.
    """
    records = []
    replaced: Counter = Counter()
    rejected: dict[str, list] = {}
    for message in messages:
        record = handle_message(layer, message, max_bytes, past_skew, replaced, rejected=rejected)
        if record is not None:
            records.append(record)
    metrics.MESSAGES_CONSUMED.inc(len(messages), layer=layer)
    # One line per batch and reason, with the first message as an
    # example to look up; protego_messages_rejected_total counts them all.
    for reason, (count, (topic, partition, offset)) in sorted(rejected.items()):
        logger.warning(
            "Rejected %d %s message(s): %s (first: topic=%s partition=%s offset=%s)",
            count,
            layer,
            reason,
            topic,
            partition,
            offset,
        )
    if replaced:
        # One line per batch: a producer with a wrong clock sends many.
        logger.warning(
            "Stored %d %s records at the ingest time instead of their event time "
            "(%d too far in the past, %d in the future). Check the producers' clocks",
            sum(replaced.values()),
            layer,
            replaced["past"],
            replaced["future"],
        )
    if not records:
        return 0
    # Storage calls block, so they run off the event loop.
    stored = await asyncio.to_thread(storage.insert_records, layer, records)
    metrics.RECORDS_STORED.inc(stored, layer=layer)
    if stored < len(records):
        duplicates = len(records) - stored
        metrics.RECORDS_DUPLICATE.inc(duplicates, layer=layer)
        logger.info("Skipped %d redelivered %s messages already stored", duplicates, layer)
    metrics.LAST_BATCH_STORED.set(time.time(), layer=layer)
    return stored


async def consume_layer(layer, consumer_factory=None, storage=None):
    """
    Consume one layer's topic, or its bound topics (SOURCE_TOPICS_FILE), until
    cancelled, storing valid records.
    :param layer: "sensor", "network" or "application".
    :param consumer_factory: Callable(topic or list of topics) returning a consumer; defaults to
        protego_cps.kafka_client.create_consumer.
    :param storage: Storage backend; defaults to protego_cps.storage.get_storage().
    """
    check_layer(layer)
    if consumer_factory is None:
        from protego_cps.kafka_client import create_consumer

        consumer_factory = create_consumer
    if storage is None:
        from protego_cps.storage import get_storage

        storage = get_storage()
    max_bytes = KAFKA["max_message_bytes"]
    batch_size = INGESTION["batch_size"]
    timeout_ms = int(INGESTION["flush_seconds"] * 1000)
    past_skew = max_past_skew()

    topics = BINDING.topics(layer, KAFKA["topics"][layer])
    if not BINDING.bound(layer):
        logger.info(
            "%s: any producer allowed to write %s may send records for any source_id; "
            "bind sources to topics with SOURCE_TOPICS_FILE",
            layer,
            topics[0],
        )
    consumer = consumer_factory(topics[0] if len(topics) == 1 else topics)
    try:
        await consumer.start()
        metrics.CONSUMER_UP.set(1, layer=layer)
        logger.info("Starting %s data ingestion", layer)
        while True:
            batches = await consumer.getmany(timeout_ms=timeout_ms, max_records=batch_size)
            if not batches:
                continue
            messages = [message for batch in batches.values() for message in batch]
            await store_batch(layer, messages, storage, max_bytes, past_skew)
            # Commit only after the batch is stored (at-least-once delivery).
            await consumer.commit()
    except Exception as e:
        logger.error("Error in %s data ingestion: %s", layer, e)
        raise
    finally:
        metrics.CONSUMER_UP.set(0, layer=layer)
        await consumer.stop()
