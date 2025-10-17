import os
import sys
import asyncio
import logging
import random

# Add the project root to the Python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from config.settings import LOGGING, DATABASE
from ingestion.ingest_sensor_data import ingest_sensor_data
from ingestion.ingest_network_data import ingest_network_data
from ingestion.ingest_application_data import ingest_application_data
from processing.preprocessing import preprocess_data
from processing.feature_extraction import extract_features
from detection.anomaly_detection import train_isolation_forest, detect_anomalies, load_model
from detection.correlation import correlate_anomalies
from storage.mock_database import mock_db

# Configure logging
logging.basicConfig(filename=LOGGING['log_file'], level=LOGGING['log_level'])
logger = logging.getLogger(__name__)

def ensure_setup():
    """Ensure required directories and dependencies."""
    required_dirs = ['logs', 'models']
    for d in required_dirs:
        os.makedirs(d, exist_ok=True)
    try:
        import pandas, sklearn, aiokafka  # Quick check
    except ImportError as e:
        print(f"Missing dependency: {e}. Run 'pip install -r requirements.txt'")
        sys.exit(1)

async def main():
    try:
        logger.info("Starting CPS Detection Pipeline...")

        # Insert dummy data for testing if mock and empty
        if DATABASE['mock']:
            if len(mock_db.get_sensor_data()) == 0:
                logger.info("Inserting dummy data for testing...")
                for i in range(100):
                    mock_db.insert_sensor_data({'sensor_1': 50 + random.uniform(-10, 10), 'sensor_2': 50 + random.uniform(-10, 10), 'sensor_3': 50 + random.uniform(-10, 10)})
                    mock_db.insert_network_data({'traffic_1': 500 + random.uniform(-100, 100), 'traffic_2': 500 + random.uniform(-100, 100), 'traffic_3': 500 + random.uniform(-100, 100)})
                    mock_db.insert_application_data({'log_1': 5 + random.uniform(-2, 2), 'log_2': 5 + random.uniform(-2, 2)})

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
        models_dir = os.path.join(project_root, 'models')
        train_isolation_forest(X_sensor, model_path=os.path.join(models_dir, "sensor_model.pkl"))
        train_isolation_forest(X_network, model_path=os.path.join(models_dir, "network_model.pkl"))
        train_isolation_forest(X_app, model_path=os.path.join(models_dir, "app_model.pkl"))

        # Load models and detect anomalies
        logger.info("Detecting anomalies...")
        models_dir = os.path.join(project_root, 'models')
        sensor_model = load_model(os.path.join(models_dir, "sensor_model.pkl"))
        network_model = load_model(os.path.join(models_dir, "network_model.pkl"))
        app_model = load_model(os.path.join(models_dir, "app_model.pkl"))

        sensor_anomalies = detect_anomalies(sensor_model, X_sensor)
        network_anomalies = detect_anomalies(network_model, X_network)
        app_anomalies = detect_anomalies(app_model, X_app)

        # Correlate anomalies
        logger.info("Correlating anomalies across layers...")
        correlated_anomalies = correlate_anomalies(sensor_anomalies, network_anomalies, app_anomalies)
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

if __name__ == "__main__":
    ensure_setup()
    asyncio.run(main())