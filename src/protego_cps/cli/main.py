"""
Runs the detection pipeline: ingest, preprocess, train, detect, correlate.
"""

import asyncio
import logging
import os
import random
import sys

import numpy as np

from protego_cps.config.settings import (
    DATABASE,
    DETECTION,
    LOGGING,
    MODEL_DIR,
    MODEL_SIGNING_KEY,
)
from protego_cps.detection.anomaly_detection import load_layer_model, model_path, train_layer
from protego_cps.detection.correlation import correlate_anomalies
from protego_cps.ingestion.ingest_application_data import ingest_application_data
from protego_cps.ingestion.ingest_network_data import ingest_network_data
from protego_cps.ingestion.ingest_sensor_data import ingest_sensor_data
from protego_cps.layers import LAYERS
from protego_cps.logging_setup import configure_logging
from protego_cps.processing.features import score_records
from protego_cps.storage import get_storage

logger = logging.getLogger(__name__)


async def main():
    try:
        logger.info("Starting CPS Detection Pipeline...")

        # Insert dummy data for testing if mock and empty
        if DATABASE["mock"]:
            storage = get_storage()
            if storage.count("sensor") == 0:
                logger.info("Inserting dummy data for testing...")
                storage.insert_records(
                    "sensor",
                    [
                        {f"sensor_{i}": 50 + random.uniform(-10, 10) for i in (1, 2, 3)}
                        for _ in range(100)
                    ],
                )
                storage.insert_records(
                    "network",
                    [
                        {f"traffic_{i}": 500 + random.uniform(-100, 100) for i in (1, 2, 3)}
                        for _ in range(100)
                    ],
                )
                storage.insert_records(
                    "application",
                    [{f"log_{i}": 5 + random.uniform(-2, 2) for i in (1, 2)} for _ in range(100)],
                )

        # Start ingestion tasks
        sensor_task = asyncio.create_task(ingest_sensor_data())
        network_task = asyncio.create_task(ingest_network_data())
        app_task = asyncio.create_task(ingest_application_data())

        # Wait for some data to be ingested
        await asyncio.sleep(5)

        # Train one pipeline per layer on the stored records, then score them
        storage = get_storage()
        results = {}
        for layer in LAYERS:
            records = storage.fetch_records(layer)
            path = model_path(MODEL_DIR, layer)
            train_layer(layer, records, DETECTION, model_path=path, signing_key=MODEL_SIGNING_KEY)
            bundle = load_layer_model(layer, path, signing_key=MODEL_SIGNING_KEY)
            results[layer] = score_records(bundle["pipeline"], records)

        # Correlate anomalies
        logger.info("Correlating anomalies across layers...")
        correlated_anomalies = correlate_anomalies(
            *(np.where(results[layer]["is_anomaly"], -1, 1) for layer in LAYERS)
        )
        logger.info("Correlated Anomalies Detected: %d", sum(correlated_anomalies))

        # Cancel ingestion tasks
        sensor_task.cancel()
        network_task.cancel()
        app_task.cancel()

        logger.info("CPS Detection Pipeline Completed Successfully!")

    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    except Exception as e:
        logger.error(f"Error in CPS Detection Pipeline: {e}")
        raise


def run():
    """Console entry point."""
    try:
        configure_logging(LOGGING["log_level"], LOGGING["log_file"])
    except (OSError, ValueError) as e:
        print(f"Logging configuration error: {e}", file=sys.stderr)
        return 1
    if not MODEL_SIGNING_KEY:
        print(
            "Configuration error: MODEL_SIGNING_KEY (or MODEL_SIGNING_KEY_FILE) is required",
            file=sys.stderr,
        )
        return 2
    os.makedirs(MODEL_DIR, exist_ok=True)
    asyncio.run(main())
    return 0


if __name__ == "__main__":
    sys.exit(run())
