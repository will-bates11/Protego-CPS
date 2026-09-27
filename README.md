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

# 2. Install the package (Python 3.11 or newer)
python -m venv .venv
source .venv/bin/activate
pip install .

# 3. Use the in-memory mock database (no PostgreSQL required) and
#    generate a key for signing trained models
export DB_MOCK=true
export MODEL_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

# 4. Run health check, then the pipeline
protego-cps-health
protego-cps
```

### Production Deployment

For production deployment with Docker, Kafka, and PostgreSQL:

```bash
# 1. Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# 2. Configure environment (DB_PASSWORD and MODEL_SIGNING_KEY are required)
cp .env.example .env
# Edit .env with your settings

# 3. Start with Docker Compose (add --profile testdata for synthetic data)
docker compose up -d

# 4. Check logs
docker compose logs -f protego-cps
```

The pipeline currently runs one training and detection pass and then exits; continuous detection is tracked in issue #6.

**See [DEPLOYMENT.md](DEPLOYMENT.md) for comprehensive production deployment instructions.**

## Directory Structure
```
.github/workflows/        # CI pipeline
src/protego_cps/
    config/settings.py    # Configuration from environment variables
    ingestion/            # Kafka consumers for sensor, network and application data
    processing/           # Preprocessing and feature extraction
    detection/            # Anomaly detection models and cross-layer correlation
    storage/              # Mock database used when DB_MOCK=true
    cli/                  # Command-line entry points
    logging_setup.py      # Logging configuration used by the entry points
sql/database_setup.sql    # PostgreSQL schema
scripts/                  # Windows helper scripts for Kafka and PostgreSQL
tests/                    # Test suite
Dockerfile                # Container image definition
docker-compose.yml        # Multi-service orchestration
DEPLOYMENT.md             # Deployment guide
```

## Commands

Installing the package provides these commands:

| Command | Purpose |
|---------|---------|
| `protego-cps` | Run the detection pipeline |
| `protego-cps-health` | Check database, directories and Kafka client availability |
| `protego-cps-validate` | Validate configuration and create runtime directories |
| `protego-cps-generate` | Send synthetic data to the Kafka topics (requires Kafka); `--anomaly-rate 0.01` injects labelled anomalies, `--interval`, `--seed` and `--rounds` control pacing |

Each command can also be run as a module, for example `python -m protego_cps.cli.main`.

## Dependencies

Runtime and development dependencies are declared in `pyproject.toml`. Python 3.11 or newer is required.

## Production Features

- ✅ Environment variable configuration
- ✅ Docker and Docker Compose support
- ✅ Health check command (Kafka connectivity is not checked yet, see #18)
- ✅ CI/CD pipeline with GitHub Actions
- ✅ Mock database mode for testing
- ✅ Comprehensive error handling
- ✅ Production deployment guide

## Development and Testing

```bash
pip install -e ".[dev]"

# Run the full local validation gate (format, lint, tests, dependency audit)
make check

# Integration tests against a throwaway PostgreSQL container (needs Docker)
make integration

# Everything CI runs, including integration tests and the Docker image checks
make ci

# Or run the steps individually
ruff format --check .
ruff check .
pytest
pip-audit
```

Runtime checks:

```bash
protego-cps-validate
protego-cps-health
protego-cps-generate   # requires Kafka
```

## Message Format

Each Kafka message value must be a UTF-8 JSON object with numeric fields for its layer. Extra fields are ignored.

| Topic (default) | Required fields |
|-----------------|-----------------|
| `sensor_data` | `sensor_1`, `sensor_2`, `sensor_3` |
| `network_data` | `traffic_1`, `traffic_2`, `traffic_3` |
| `app_data` | `log_1`, `log_2` |

Messages that are too large (`KAFKA_MAX_MESSAGE_BYTES`), not valid UTF-8 JSON objects, missing a field, or carrying a non-numeric, boolean, NaN or infinite value are rejected. A rejected message is logged with its topic, partition, offset and reason (never its content) and skipped; the consumer keeps running.

## Configuration

The application supports configuration via environment variables. Copy `.env.example` to `.env` and customize:

- `DB_MOCK=true` - Use the in-memory mock database (development and tests only)
- `DB_MOCK=false` (default) - Use PostgreSQL; `DB_PASSWORD` or `DB_PASSWORD_FILE` is then required
- `MODEL_SIGNING_KEY` - Required to train or load models; see "Model integrity" in [DEPLOYMENT.md](DEPLOYMENT.md)
- `MODEL_DIR` - Directory for trained models (default `models`, relative to the working directory)
- `LOG_FILE` - Log file path (default `logs/cps_detection.log`); set it to an empty value to log to stderr only. Logs are always written to stderr.
- See [DEPLOYMENT.md](DEPLOYMENT.md) for all configuration options

## Future Enhancements
- Add support for edge device anomaly detection
- Explore advanced correlation mechanisms (e.g., Bayesian models)
- Add REST API for real-time queries
- Implement distributed tracing
- Add Prometheus metrics endpoint
