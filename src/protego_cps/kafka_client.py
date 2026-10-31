"""
Kafka client construction shared by the consumers and the test data producer.
"""

import json
from collections.abc import Sequence
from typing import Any

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from aiokafka.helpers import create_ssl_context

from protego_cps.config.settings import KAFKA


def connection_options(kafka: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Build the connection and security arguments common to consumers and producers.
    :param kafka: Kafka settings dict; defaults to the process configuration.
    :return: Keyword arguments for AIOKafkaConsumer/AIOKafkaProducer.
    """
    kafka = KAFKA if kafka is None else kafka
    options = {
        "bootstrap_servers": list(kafka["bootstrap_servers"]),
        "security_protocol": kafka["security_protocol"],
    }
    if kafka["security_protocol"] in ("SSL", "SASL_SSL"):
        # With no CA file the system trust store is used; certificate and
        # hostname verification stay enabled either way.
        options["ssl_context"] = create_ssl_context(
            cafile=kafka["ssl_cafile"],
            certfile=kafka["ssl_certfile"],
            keyfile=kafka["ssl_keyfile"],
        )
    if kafka["sasl_mechanism"]:
        options["sasl_mechanism"] = kafka["sasl_mechanism"]
        options["sasl_plain_username"] = kafka["sasl_username"]
        options["sasl_plain_password"] = kafka["sasl_password"]
    return options


def create_consumer(
    topic: str | Sequence[str], kafka: dict[str, Any] | None = None
) -> AIOKafkaConsumer:
    """
    Create a consumer for a topic, or several, in the configured consumer group.

    Auto-commit is disabled: the ingestion loop commits offsets itself after
    each batch has been stored, so a crash never skips unstored records.
    """
    kafka = KAFKA if kafka is None else kafka
    topics = [topic] if isinstance(topic, str) else list(topic)
    return AIOKafkaConsumer(
        *topics,
        group_id=kafka["group_id"],
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        **connection_options(kafka),
    )


def create_producer(kafka: dict[str, Any] | None = None) -> AIOKafkaProducer:
    """Create a producer that serializes values as JSON."""
    return AIOKafkaProducer(
        value_serializer=lambda value: json.dumps(value).encode("utf-8"),
        **connection_options(kafka),
    )
