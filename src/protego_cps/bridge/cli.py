"""
`protego-cps-bridge KIND --mapping FILE` (issue #45; MQTT in #112, Modbus in #114).

Exit status: 0 when stopped by SIGTERM or SIGINT, 1 when producing to Kafka
(or, with INGEST_TRANSPORT=direct, storing in the database) fails or the
bridge cannot start, 2 for a configuration error (the environment, the mapping
file, or the bridge's extra not installed).
"""

import asyncio
import logging
import signal
import sys
from collections.abc import Iterable

from protego_cps.bridge import modbus_mapping
from protego_cps.bridge.mqtt_mapping import MappingError, load_mapping
from protego_cps.cli.arguments import parse_bridge
from protego_cps.config.settings import (
    CLASS_FEATURES,
    FEATURES,
    INGESTION,
    KAFKA,
    LOGGING,
    STATUS,
)
from protego_cps.ingestion.direct import SinkFailed, direct_needs_database
from protego_cps.kafka_log import FirstMissingTopic
from protego_cps.logging_setup import configure_logging
from protego_cps.status_server import start_status_server

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG = 2


def fields_by_layer(features=None, class_features=None) -> dict[str, set[str]]:
    """The field names records may carry per layer: the layer's, and device classes' own."""
    features = FEATURES if features is None else features
    class_features = CLASS_FEATURES if class_features is None else class_features
    fields = {layer: set(definition.fields) for layer, definition in features.items()}
    for layers in class_features.values():
        for layer, definition in layers.items():
            fields.setdefault(layer, set()).update(definition.fields)
    return fields


def record_sink():
    """
    Where a bridge sends its records: a Kafka producer, or with
    INGEST_TRANSPORT=direct a sink with the same interface that stores them
    through ingestion's checks (protego_cps.ingestion.direct).
    """
    if INGESTION["transport"] == "direct":
        from protego_cps.ingestion.direct import direct_sink

        return direct_sink()
    from protego_cps.kafka_client import create_producer

    return create_producer()


def _topics(entries) -> set[str]:
    """The Kafka topics a mapping's entries can produce to: the layers', and entries' own."""
    return {*KAFKA["topics"].values(), *(e.kafka_topic for e in entries if e.kafka_topic)}


async def _run(name: str, make, topics: Iterable[str] = ()) -> int:
    """
    Run a bridge until it is stopped or fails.
    :param make: Given the producer, returns (the bridge, its status class).
    :param topics: The Kafka topics it can produce to (see FirstMissingTopic).
    """
    try:
        producer = record_sink()
    except SinkFailed as e:
        # The database cannot be reached at start: one line, and exit 1 for
        # the supervisor to restart, as when it is lost while running.
        logger.error("%s bridge could not start: %s", name, e)
        return EXIT_FAILURE
    bridge, status_class = make(producer)
    missing_topics = FirstMissingTopic(topics)
    started = False
    status = status_class(bridge, lambda: started)
    server = start_status_server(status, STATUS["bind"], STATUS["port"]) if STATUS["port"] else None
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        if task is None:
            break
        try:
            loop.add_signal_handler(sig, task.cancel)
        except NotImplementedError:
            break
    missing_topics.install()
    try:
        await producer.start()
        started = True
        await bridge.run()
    except asyncio.CancelledError:
        logger.info("%s bridge stopped", name)
        return EXIT_OK
    except Exception as e:
        logger.error("%s bridge failed: %s: %s", name, type(e).__name__, e)
        return EXIT_FAILURE
    finally:
        started = False
        try:
            await producer.stop()
        finally:
            missing_topics.remove()
        if server is not None:
            server.shutdown()
            server.server_close()
    return EXIT_OK


async def _run_mqtt(mapping) -> int:
    from protego_cps.bridge.mqtt import BridgeStatus, MqttBridge

    def make(producer):
        bridge = MqttBridge(mapping, producer, KAFKA["topics"], KAFKA["max_message_bytes"])
        return bridge, BridgeStatus

    return await _run("MQTT", make, _topics(mapping.subscriptions))


async def _run_modbus(mapping) -> int:
    from protego_cps.bridge.modbus import ModbusBridge, ModbusStatus

    def make(producer):
        bridge = ModbusBridge(mapping, producer, KAFKA["topics"], KAFKA["max_message_bytes"])
        return bridge, ModbusStatus

    return await _run("Modbus", make, _topics(mapping.devices))


def _modbus(args) -> int:
    try:
        mapping = modbus_mapping.load_mapping(args.mapping, fields_by_layer())
    except modbus_mapping.MappingError as e:
        print(f"Configuration error: mapping file {args.mapping}: {e}", file=sys.stderr)
        return EXIT_CONFIG
    logger.info(
        "Modbus bridge: %s mode, %d device entr%s",
        mapping.mode,
        len(mapping.devices),
        "y" if len(mapping.devices) == 1 else "ies",
    )
    try:
        return asyncio.run(_run_modbus(mapping))
    except KeyboardInterrupt:
        return EXIT_OK


def main(argv=None) -> int:
    args = parse_bridge(argv)
    configure_logging(LOGGING["log_level"], LOGGING["log_file"])
    problem = direct_needs_database()
    if problem:
        print(f"Configuration error: {problem}", file=sys.stderr)
        return EXIT_CONFIG
    if args.kind == "modbus":
        return _modbus(args)
    try:
        import paho.mqtt.client  # noqa: F401
    except ImportError:
        print(
            "Configuration error: the MQTT bridge needs its extra: pip install '.[mqtt]' "
            "in the Protego CPS repository",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    try:
        mapping = load_mapping(args.mapping, fields_by_layer())
    except MappingError as e:
        print(f"Configuration error: mapping file {args.mapping}: {e}", file=sys.stderr)
        return EXIT_CONFIG
    logger.info(
        "MQTT bridge: %d subscription(s) on %s:%d",
        len(mapping.subscriptions),
        mapping.broker.host,
        mapping.broker.port,
    )
    try:
        return asyncio.run(_run_mqtt(mapping))
    except KeyboardInterrupt:
        return EXIT_OK
