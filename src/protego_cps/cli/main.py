"""
Runs the detection pipeline: ingest, preprocess, train, detect, correlate.
"""

import asyncio
import logging
import os
import random
import sys

from protego_cps.config.settings import DATABASE, LOGGING, MODEL_DIR, MODEL_SIGNING_KEY
from protego_cps.detection.anomaly_detection import (
    detect_anomalies,
    load_model,
    train_isolation_forest,
)
from protego_cps.detection.correlation import correlate_anomalies
from protego_cps.ingestion.ingest_application_data import ingest_application_data
from protego_cps.ingestion.ingest_network_data import ingest_network_data
from protego_cps.ingestion.ingest_sensor_data import ingest_sensor_data
from protego_cps.logging_setup import configure_logging
from protego_cps.processing.feature_extraction import extract_features
from protego_cps.processing.preprocessing import preprocess_data
from protego_cps.storage.mock_database import mock_db

logger = logging.getLogger(__name__)


async def main():
    try:
        logger.info("Starting CPS Detection Pipeline...")

        # Insert dummy data for testing if mock and empty
        if DATABASE["mock"]:
            if len(mock_db.get_sensor_data()) == 0:
                logger.info("Inserting dummy data for testing...")
                for _ in range(100):
                    mock_db.insert_sensor_data(
                        {
                            "sensor_1": 50 + random.uniform(-10, 10),
                            "sensor_2": 50 + random.uniform(-10, 10),
                            "sensor_3": 50 + random.uniform(-10, 10),
                        }
                    )
                    mock_db.insert_network_data(
                        {
                            "traffic_1": 500 + random.uniform(-100, 100),
                            "traffic_2": 500 + random.uniform(-100, 100),
                            "traffic_3": 500 + random.uniform(-100, 100),
                        }
                    )
                    mock_db.insert_application_data(
                        {"log_1": 5 + random.uniform(-2, 2), "log_2": 5 + random.uniform(-2, 2)}
                    )

        # Start ingestion tasks
        sensor_task = asyncio.create_task(ingest_sensor_data())
        network_task = asyncio.create_task(ingest_network_data())
        app_task = asyncio.create_task(ingest_application_data())

        # Wait for some data to be ingested
        await asyncio.sleep(5)

        # Preprocess data
        logger.info("Preprocessing data...")
        sensor_data = preprocess_data("sensor_data")
        network_data = preprocess_data("network_data")
        app_data = preprocess_data("application_data")

        # Extract features
        logger.info("Extracting features...")
        X_sensor, _ = extract_features(sensor_data, "sensor")
        X_network, _ = extract_features(network_data, "network")
        X_app, _ = extract_features(app_data, "application")

        # Train models
        logger.info("Training models...")
        models_dir = MODEL_DIR
        train_isolation_forest(
            X_sensor,
            model_path=os.path.join(models_dir, "sensor_model.pkl"),
            signing_key=MODEL_SIGNING_KEY,
        )
        train_isolation_forest(
            X_network,
            model_path=os.path.join(models_dir, "network_model.pkl"),
            signing_key=MODEL_SIGNING_KEY,
        )
        train_isolation_forest(
            X_app,
            model_path=os.path.join(models_dir, "app_model.pkl"),
            signing_key=MODEL_SIGNING_KEY,
        )

        # Load models and detect anomalies
        logger.info("Detecting anomalies...")
        sensor_model = load_model(
            os.path.join(models_dir, "sensor_model.pkl"), signing_key=MODEL_SIGNING_KEY
        )
        network_model = load_model(
            os.path.join(models_dir, "network_model.pkl"), signing_key=MODEL_SIGNING_KEY
        )
        app_model = load_model(
            os.path.join(models_dir, "app_model.pkl"), signing_key=MODEL_SIGNING_KEY
        )

        sensor_anomalies = detect_anomalies(sensor_model, X_sensor)
        network_anomalies = detect_anomalies(network_model, X_network)
        app_anomalies = detect_anomalies(app_model, X_app)

        # Correlate anomalies
        logger.info("Correlating anomalies across layers...")
        correlated_anomalies = correlate_anomalies(
            sensor_anomalies, network_anomalies, app_anomalies
        )
        logger.info(f"Correlated Anomalies Detected: {sum(correlated_anomalies)}")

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
