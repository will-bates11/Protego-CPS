"""
Send synthetic layer data to the Kafka topics, optionally with labelled anomalies.
"""

import argparse
import asyncio
import logging
import sys
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np
from aiokafka.errors import KafkaError

from protego_cps import synthetic
from protego_cps.config.settings import CLASS_FEATURES, DEVICE_CLASSES, FEATURES, KAFKA, LOGGING
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import LayerFeatures, model_features
from protego_cps.kafka_client import create_producer
from protego_cps.layers import DEFAULT_SOURCE_ID, FIELDS, LAYERS
from protego_cps.logging_setup import configure_logging

logger = logging.getLogger(__name__)


def source_ids(sources: int) -> list[str | None]:
    """The sources a run sends as: "device-1" to "device-N", or none (no source_id)."""
    return [f"device-{i}" for i in range(1, sources + 1)] or [None]


def unsendable_fields(
    sources: Sequence[str | None],
    features: Mapping[str, LayerFeatures],
    class_features: Mapping[str, Mapping[str, LayerFeatures]],
    device_classes: Mapping[str, Sequence[str]],
) -> list[str]:
    """
    The fields ingestion requires of the generated sources that the generator
    does not send: a source of a device class with its own fields must carry
    those (DEVICE_CLASSES_FILE), the others the layer's (FEATURES_FILE). Looked
    up as ingestion does, so a run either passes validation or does not start.
    :return: One description per layer and class, empty when every message passes.
    """
    classifier = DeviceClassifier(device_classes if class_features else None)
    missing: dict[tuple[str, str | None], set[str]] = {}
    for source in sources:
        device_class = classifier.classify(source or DEFAULT_SOURCE_ID) if classifier else None
        for layer in LAYERS:
            required = model_features(features, class_features, layer, device_class).fields
            absent = set(required) - set(FIELDS[layer])
            if absent:
                missing.setdefault((layer, device_class), set()).update(absent)
    return [
        f"{layer} ({f'device class {cls}' if cls else 'FEATURES_FILE'}): {', '.join(sorted(f))}"
        for (layer, cls), f in missing.items()
    ]


def build_round(rng, anomaly_rate, source_id=None):
    """
    Build one message per layer, optionally tagged with a source_id.

    With probability anomaly_rate the round contains an anomaly: half of the
    time a coordinated attack across all layers, otherwise a single-layer
    scenario in a random layer. Each message carries a "scenario" field
    ("normal" or the scenario name) for manual verification; the consumer
    ignores it.
    :return: Mapping of layer to message payload.
    """
    affected = {}
    if rng.random() < anomaly_rate:
        if rng.random() < 0.5:
            affected = {layer: synthetic.COORDINATED for layer in LAYERS}
        else:
            layer = LAYERS[rng.integers(0, len(LAYERS))]
            options = synthetic.SCENARIOS[layer]
            affected = {layer: options[rng.integers(0, len(options))]}

    messages: dict[str, dict[str, Any]] = {}
    for layer in LAYERS:
        payload: dict[str, Any]
        if layer in affected:
            payload = dict(synthetic.anomalous_record(layer, affected[layer], rng))
            payload["scenario"] = affected[layer]
        else:
            payload = dict(synthetic.normal_record(layer, rng))
            payload["scenario"] = "normal"
        messages[layer] = {k: float(v) if k != "scenario" else v for k, v in payload.items()}
        if source_id is not None:
            messages[layer]["source_id"] = source_id
    return messages


async def send_test_data(interval=1.0, anomaly_rate=0.0, seed=None, rounds=None, sources=0):
    """
    Send rounds of messages until cancelled (or for `rounds` rounds).
    :param interval: Seconds between rounds.
    :param anomaly_rate: Probability that a round contains an anomaly (per source).
    :param sources: 0 to send no source_id; otherwise each round sends every
        layer for each of the sources "device-1" to "device-N".
    """
    rng = np.random.default_rng(seed)
    producer = create_producer()
    try:
        await producer.start()
        logger.info(
            "Sending test data to Kafka topics (interval=%ss, anomaly_rate=%s)",
            interval,
            anomaly_rate,
        )
        sent = 0
        while rounds is None or sent < rounds:
            for source_id in source_ids(sources):
                for layer, payload in build_round(rng, anomaly_rate, source_id).items():
                    await producer.send(KAFKA["topics"][layer], payload)
                    if payload["scenario"] != "normal":
                        logger.info(
                            "Injected %s anomaly into %s (source %s)",
                            payload["scenario"],
                            layer,
                            source_id or "unknown",
                        )
            sent += 1
            await asyncio.sleep(interval)
        await producer.flush()
    finally:
        await producer.stop()


def _rate(value):
    rate = float(value)
    if not 0.0 <= rate <= 1.0:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return rate


def _positive(value):
    number = float(value)
    if not number > 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def _non_negative_int(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps-generate", description="Send synthetic data to the Kafka topics."
    )
    parser.add_argument("--interval", type=_positive, default=1.0, help="seconds between rounds")
    parser.add_argument(
        "--anomaly-rate",
        type=_rate,
        default=0.0,
        help="probability that a round contains an anomaly (default 0)",
    )
    parser.add_argument("--seed", type=int, default=None, help="random seed")
    parser.add_argument("--rounds", type=int, default=None, help="stop after this many rounds")
    parser.add_argument(
        "--sources",
        type=_non_negative_int,
        default=0,
        help="number of simulated devices, each tagged with a source_id (default 0: none)",
    )
    return parser.parse_args(argv)


def main(argv=None):
    """Console entry point. Sends test data until interrupted."""
    args = parse_args(argv)
    try:
        configure_logging(LOGGING["log_level"], None)
    except ValueError as e:
        print(f"Logging configuration error: {e}", file=sys.stderr)
        return 1
    missing = unsendable_fields(source_ids(args.sources), FEATURES, CLASS_FEATURES, DEVICE_CLASSES)
    if missing:
        print(
            "Configuration error: the generator sends the built-in fields, and ingestion "
            "would reject its messages for lack of these: " + "; ".join(missing),
            file=sys.stderr,
        )
        return 2
    try:
        asyncio.run(
            send_test_data(args.interval, args.anomaly_rate, args.seed, args.rounds, args.sources)
        )
    except KeyboardInterrupt:
        logger.info("Stopping test data generation")
    except KafkaError as e:
        logger.error("Kafka error: %s", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
