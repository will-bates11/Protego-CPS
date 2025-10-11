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

## Quick Start

### Development Setup (Mock Mode)

For quick testing without external dependencies:

```bash
# 1. Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run health check
python scripts/health_check.py

# 4. Run the pipeline (uses mock database by default)
python scripts/main.py
```

### Production Deployment

For production deployment with Docker, Kafka, and PostgreSQL:

```bash
# 1. Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# 2. Configure environment
cp .env.example .env
# Edit .env with your settings

# 3. Start with Docker Compose
docker-compose up -d

# 4. Check logs
docker-compose logs -f protego-cps
```

**See [DEPLOYMENT.md](DEPLOYMENT.md) for comprehensive production deployment instructions.**

## Directory Structure
```
.github/
    workflows/           # CI/CD pipeline configurations
config/
    settings.py         # Centralized configuration with environment variable support
detection/
    anomaly_detection.py # ML models for anomaly detection
    correlation.py      # Correlation mechanism
ingestion/
    ingest_sensor_data.py # Kafka to DB ingestion for sensors
    ingest_network_data.py
    ingest_application_data.py
logs/
    cps_detection.log   # Log file for monitoring
models/
    *.pkl               # Trained ML models
processing/
    preprocessing.py    # Data cleaning and normalization
    feature_extraction.py # Feature engineering
scripts/
    main.py            # Orchestration of the entire pipeline
    health_check.py    # Health check for monitoring
    generate_test_data.py # Test data generator
storage/
    database_setup.sql # SQL script for database schema
    mock_database.py   # Mock database for testing
Dockerfile             # Container image definition
docker-compose.yml     # Multi-service orchestration
DEPLOYMENT.md          # Production deployment guide
```

## Dependencies
- pandas>=1.5.3
- numpy>=1.24.0
- scikit-learn>=1.3.0
- aiokafka>=0.8.0
- psycopg2-binary>=2.9.0
- joblib>=1.3.0

See `requirements.txt` for the complete list.

## Production Features

- ✅ Environment variable configuration
- ✅ Docker and Docker Compose support
- ✅ Health check endpoint
- ✅ CI/CD pipeline with GitHub Actions
- ✅ Mock database mode for testing
- ✅ Comprehensive error handling
- ✅ Production deployment guide

## Testing

```bash
# Validate setup before running
python scripts/validate_setup.py

# Run health check
python scripts/health_check.py

# Generate test data (requires Kafka)
python scripts/generate_test_data.py
```

## Configuration

The application supports configuration via environment variables. Copy `.env.example` to `.env` and customize:

- `DB_MOCK=True` - Use mock database (no PostgreSQL required)
- `DB_MOCK=False` - Use PostgreSQL database
- See [DEPLOYMENT.md](DEPLOYMENT.md) for all configuration options

## Future Enhancements
- Add support for edge device anomaly detection
- Explore advanced correlation mechanisms (e.g., Bayesian models)
- Add REST API for real-time queries
- Implement distributed tracing
- Add Prometheus metrics endpoint
