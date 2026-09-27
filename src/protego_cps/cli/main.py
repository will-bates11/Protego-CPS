"""
protego-cps command line: detect, train, demo and evaluate.
"""

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta

import numpy as np

from protego_cps import synthetic
from protego_cps.config.settings import (
    CORRELATION,
    DATABASE,
    DETECTION,
    LOGGING,
    MODEL_DIR,
    MODEL_SIGNING_KEY,
    SERVICE,
)
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.evaluation import evaluate
from protego_cps.detection.service import DetectionService
from protego_cps.ingestion.consumer import consume_layer
from protego_cps.layers import LAYERS
from protego_cps.logging_setup import configure_logging
from protego_cps.storage import get_storage

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG = 2


class TrainingDataError(Exception):
    """Not enough stored records to train a layer."""


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


# train


def train_models(storage, now=None):
    """
    Train every layer on the records stored in the last TRAIN_WINDOW_HOURS.

    All layers are checked before any model is written, so a failed run never
    leaves a mix of old and new models.
    :return: Mapping of layer to the saved bundle.
    :raises TrainingDataError: If a layer has fewer than TRAIN_MIN_RECORDS records.
    """
    now = now or _utcnow()
    since = now - timedelta(hours=SERVICE["train_window_hours"])
    frames = {
        layer: storage.fetch_records(
            layer, since=since, until=now, limit=SERVICE["train_max_records"]
        )
        for layer in LAYERS
    }
    short = [
        f"{layer} has {len(frame)}"
        for layer, frame in frames.items()
        if len(frame) < SERVICE["train_min_records"]
    ]
    if short:
        raise TrainingDataError(
            f"Not enough records since {since.isoformat()} to train "
            f"(need {SERVICE['train_min_records']}): {'; '.join(short)}"
        )
    for layer, frame in frames.items():
        if len(frame) >= SERVICE["train_max_records"]:
            logger.warning(
                "%s: training on the first %d records of the window (TRAIN_MAX_RECORDS)",
                layer,
                len(frame),
            )
    os.makedirs(MODEL_DIR, exist_ok=True)
    return {
        layer: train_layer(
            layer,
            frame,
            DETECTION,
            model_path=model_path(MODEL_DIR, layer),
            signing_key=MODEL_SIGNING_KEY,
        )
        for layer, frame in frames.items()
    }


def cmd_train(args):
    try:
        bundles = train_models(get_storage())
    except TrainingDataError as e:
        logger.error("%s", e)
        return EXIT_FAILURE
    for layer, bundle in bundles.items():
        logger.info(
            "Trained %s model on %d records (%s to %s)",
            layer,
            bundle["train_rows"],
            bundle["train_start"],
            bundle["train_end"],
        )
    return EXIT_OK


# detect


def _service(storage):
    return DetectionService(
        storage,
        MODEL_DIR,
        MODEL_SIGNING_KEY,
        CORRELATION,
        max_records=SERVICE["detect_max_records"],
    )


async def detect_forever(storage, ingest=True, service=None):
    """Run ingestion (optional) and periodic detection until cancelled or a task fails."""
    service = service or _service(storage)
    interval = SERVICE["detect_interval_seconds"]

    async def detection_loop():
        while True:
            _, more = await asyncio.to_thread(service.run_cycle)
            if not more:
                await asyncio.sleep(interval)

    async with asyncio.TaskGroup() as group:
        if ingest:
            for layer in LAYERS:
                group.create_task(consume_layer(layer, storage=storage))
        group.create_task(detection_loop())


async def _run_detect(ingest):
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, task.cancel)
    logger.info("Starting detection service (ingest=%s)", ingest)
    try:
        await detect_forever(get_storage(), ingest=ingest)
    except asyncio.CancelledError:
        logger.info("Detection service stopped")
        return EXIT_OK
    except ExceptionGroup as group:
        # A failed consumer or detection cycle stops the service so that the
        # supervisor (for example the container runtime) restarts it.
        for error in group.exceptions:
            logger.error("Detection service failed: %s: %s", type(error).__name__, error)
        return EXIT_FAILURE
    return EXIT_OK


def cmd_detect(args):
    return asyncio.run(_run_detect(ingest=not args.no_ingest))


# demo


def run_demo(seed=0, windows=120, now=None):
    """
    Seed the in-memory store with synthetic history, train, inject a labelled
    timeline with anomalies, and run detection over it.
    :return: Summary dict.
    """
    storage = get_storage()
    rng = np.random.default_rng(seed)
    window_seconds = CORRELATION["window_seconds"]
    now = (now or _utcnow()).replace(second=0, microsecond=0)
    timeline_start = now - timedelta(seconds=windows * window_seconds)
    history_start = timeline_start - timedelta(hours=1)

    history = 2000
    for layer in LAYERS:
        records = synthetic.normal_records(layer, history, rng)
        for i, record in enumerate(records):
            record["timestamp"] = history_start + timedelta(seconds=i * 3600 / history)
        storage.insert_records(layer, records)
    train_models(storage, now=timeline_start)

    records, incidents = synthetic.labelled_timeline(
        windows, 5, window_seconds, 0.05, 0.05, rng, timeline_start
    )
    for layer in LAYERS:
        storage.insert_records(layer, records[layer])

    service = _service(storage)
    findings = service.run_until_caught_up(flush=True)

    coordinated = {
        i["window_start"].isoformat() for i in incidents if i["kind"] == synthetic.COORDINATED
    }
    flagged = {f["window_start"] for f in findings if f["correlated"]}
    return {
        "injected": dict(Counter(i["kind"] for i in incidents)),
        "findings_by_severity": dict(Counter(f["severity"] for f in findings)),
        "coordinated_injected": len(coordinated),
        "coordinated_detected": len(coordinated & flagged),
        "correlated_findings": len(flagged),
    }


def cmd_demo(args):
    if not DATABASE["mock"]:
        logger.error("The demo writes synthetic data and only runs with DB_MOCK=true")
        return EXIT_CONFIG
    summary = run_demo(seed=args.seed)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return EXIT_OK


# evaluate


def cmd_evaluate(args):
    report = evaluate(DETECTION, CORRELATION, seed=args.seed, windows=args.windows)
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


# entry point

COMMANDS = {
    "detect": cmd_detect,
    "train": cmd_train,
    "demo": cmd_demo,
    "evaluate": cmd_evaluate,
}
NEEDS_SIGNING_KEY = {"detect", "train", "demo"}


def _positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps", description="Cross-layer anomaly detection for CPS environments."
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    detect = commands.add_parser(
        "detect", help="run ingestion and continuous detection until stopped"
    )
    detect.add_argument(
        "--no-ingest",
        action="store_true",
        help="only detect on stored records; another process consumes Kafka",
    )
    commands.add_parser("train", help="train all layer models on recent stored records")
    demo = commands.add_parser(
        "demo", help="self-contained demonstration on synthetic data (DB_MOCK=true)"
    )
    demo.add_argument("--seed", type=int, default=0)
    evaluate_parser = commands.add_parser(
        "evaluate", help="measure detection quality on synthetic labelled data"
    )
    evaluate_parser.add_argument("--seed", type=int, default=0)
    evaluate_parser.add_argument("--windows", type=_positive_int, default=500)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        configure_logging(LOGGING["log_level"], LOGGING["log_file"])
    except (OSError, ValueError) as e:
        print(f"Logging configuration error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    if args.command in NEEDS_SIGNING_KEY and not MODEL_SIGNING_KEY:
        print(
            "Configuration error: MODEL_SIGNING_KEY (or MODEL_SIGNING_KEY_FILE) is required",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    return COMMANDS[args.command](args)


def run():
    """Console entry point."""
    return main()


if __name__ == "__main__":
    sys.exit(main())
