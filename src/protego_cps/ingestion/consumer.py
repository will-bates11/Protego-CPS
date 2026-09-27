"""
Kafka ingestion shared by the sensor, network and application layers.

Messages come from outside the trust boundary, so each one is decoded and
validated on its own. A message that fails validation is counted, logged
without its payload, and skipped; it never stops the consumer.
"""

import json
import logging
import math
from collections import Counter

from protego_cps.config.settings import KAFKA
from protego_cps.storage.mock_database import mock_db

logger = logging.getLogger(__name__)

# Required numeric fields per layer. Extra fields are ignored.
LAYER_FIELDS = {
    "sensor": ("sensor_1", "sensor_2", "sensor_3"),
    "network": ("traffic_1", "traffic_2", "traffic_3"),
    "application": ("log_1", "log_2"),
}

# Rejected message counts keyed by (layer, reason), for monitoring.
rejected_messages = Counter()


class MessageRejected(ValueError):
    """A message failed decoding or validation. The message is the reason code."""


def _reject_constant(name):
    # json.loads accepts NaN and Infinity by default; they are not valid readings.
    raise MessageRejected("non_finite_value")


def parse_message(layer, raw, max_bytes):
    """
    Decode and validate one Kafka message value.
    :param layer: "sensor", "network" or "application".
    :param raw: Raw message value (bytes or None).
    :param max_bytes: Largest accepted message size.
    :return: Dict of the layer's fields as floats.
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

    values = {}
    for name in LAYER_FIELDS[layer]:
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
    return values


def _store_for(layer):
    return {
        "sensor": mock_db.insert_sensor_data,
        "network": mock_db.insert_network_data,
        "application": mock_db.insert_application_data,
    }[layer]


def handle_message(layer, message, store, max_bytes):
    """
    Validate and store one consumed message.
    :return: True if stored, False if rejected.
    """
    try:
        values = parse_message(layer, message.value, max_bytes)
    except MessageRejected as e:
        reason = str(e)
        rejected_messages[(layer, reason)] += 1
        logger.warning(
            "Rejected %s message (topic=%s partition=%s offset=%s): %s",
            layer,
            getattr(message, "topic", None),
            getattr(message, "partition", None),
            getattr(message, "offset", None),
            reason,
        )
        return False
    store(values)
    return True


async def consume_layer(layer, consumer_factory=None, store=None):
    """
    Consume one layer's topic until cancelled, storing valid messages.
    :param layer: "sensor", "network" or "application".
    :param consumer_factory: Callable(topic) returning a consumer; defaults to
        protego_cps.kafka_client.create_consumer.
    :param store: Callable receiving each validated record; defaults to the mock store.
    """
    if layer not in LAYER_FIELDS:
        raise ValueError(f"Unknown layer: {layer}")
    if consumer_factory is None:
        from protego_cps.kafka_client import create_consumer

        consumer_factory = create_consumer
    store = store or _store_for(layer)
    max_bytes = KAFKA["max_message_bytes"]

    consumer = consumer_factory(KAFKA["topics"][layer])
    try:
        await consumer.start()
        logger.info("Starting %s data ingestion", layer)
        async for message in consumer:
            handle_message(layer, message, store, max_bytes)
    except Exception as e:
        logger.error("Error in %s data ingestion: %s", layer, e)
        raise
    finally:
        await consumer.stop()
