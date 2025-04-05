# Protego CPS

This project implements a real-time, cross-layer threat detection framework for CPS environments, including sensor data, network traffic, and application logs.

## Features

- Data ingestion using Kafka
- Data preprocessing and feature extraction
- Anomaly detection with machine learning
- Correlation of anomalies across layers
- Modular design for scalability and extensibility

## Architecture

1. **Data Ingestion**: Pulls real-time data from Kafka topics
2. **Data Preprocessing**: Cleans, normalizes, and prepares data
3. **Feature Extraction**: Tailors features for each layer (sensor, network, application)
4. **Anomaly Detection**: Uses Isolation Forest for detecting anomalies
5. **Correlation**: Combines anomalies from all layers to identify coordinated attacks

## Setup Instructions

### 1. Clone the Repository
```bash
git clone https://github.com/will-bates11/Protego-CPS
cd cross-layer-detection
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Set Up Database
Run the SQL script to create the database schema:
```bash
psql -U postgres -f storage/database_setup.sql
```

### 4. Start Kafka
Ensure Kafka is running and configured with the required topics:
- sensor_data
- network_data
- app_data

### 5. Run the Pipeline
Execute the main script:
```bash
python scripts/main.py
```

## Directory Structure
```
config/
    settings.py           # Centralized configuration
detection/
    anomaly_detection.py  # ML models for anomaly detection
    correlation.py        # Correlation mechanism
ingestion/
    ingest_sensor_data.py # Kafka to DB ingestion for sensors
    ingest_network_data.py
    ingest_application_data.py
logs/
    cps_detection.log     # Log file for monitoring
processing/
    preprocessing.py      # Data cleaning and normalization
    feature_extraction.py # Feature engineering
scripts/
    main.py              # Orchestration of the entire pipeline
storage/
    database_setup.sql   # SQL script for database schema
```

## Dependencies
- pandas
- numpy
- scikit-learn
- kafka-python
- psycopg2
- joblib

## Future Enhancements
- Add support for edge device anomaly detection
- Explore advanced correlation mechanisms (e.g., Bayesian models)
- Optimize for large-scale deployments
