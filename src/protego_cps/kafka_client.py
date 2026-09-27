"""
Kafka client construction shared by the consumers and the test data producer.
"""

import json

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from aiokafka.helpers import create_ssl_context

from protego_cps.config.settings import KAFKA


def connection_options(kafka=None):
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


def create_consumer(topic, kafka=None):
    """
    Create a consumer for one topic in the configured consumer group.

    Offsets are committed automatically for messages the application has
    already handled. Handlers store each record synchronously before the
    next message is requested, so a committed offset never covers a record
    that has not been stored.
    """
    kafka = KAFKA if kafka is None else kafka
    return AIOKafkaConsumer(
        topic,
        group_id=kafka["group_id"],
        auto_offset_reset="earliest",
        enable_auto_commit=True,
        **connection_options(kafka),
    )


def create_producer(kafka=None):
    """Create a producer that serializes values as JSON."""
    return AIOKafkaProducer(
        value_serializer=lambda value: json.dumps(value).encode("utf-8"),
        **connection_options(kafka),
    )
