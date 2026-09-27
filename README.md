# Protego CPS

This project implements a real-time, cross-layer threat detection framework for CPS environments, including sensor data, network traffic, and application logs.

## Features

- Data ingestion using Kafka
- Data preprocessing and feature extraction
- Anomaly detection with machine learning
- Correlation of anomalies across layers
- Modular design for scalability and extensibility

## Architecture

1. **Ingestion**: one Kafka consumer per layer validates each message and stores records in batches (PostgreSQL, or memory with `DB_MOCK=true`).
2. **Training** (`protego-cps train`): fits one scikit-learn pipeline per layer (feature derivation, imputation, robust scaling, Isolation Forest or One-Class SVM) on recent records and saves it as a signed model.
3. **Detection** (`protego-cps detect`): continuously scores newly stored records with the current models.
4. **Correlation**: groups anomalies into time windows and reports findings by how many layers are involved; findings are stored in `cps_data.anomalies`.
5. **Evaluation** (`protego-cps evaluate`): measures detection quality on synthetic labelled attack scenarios.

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

# 4. Run the self-contained demo: seeds synthetic history, trains,
#    injects labelled attacks, detects and prints a summary
protego-cps demo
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

Then train once enough data has been ingested: `docker compose --profile train run --rm trainer`. The detection service picks up the models automatically.

**See [DEPLOYMENT.md](DEPLOYMENT.md) for comprehensive production deployment instructions.**

## Directory Structure
```
.github/workflows/        # CI pipeline
src/protego_cps/
    config/settings.py    # Configuration from environment variables
    ingestion/            # Kafka consumers for sensor, network and application data
    processing/           # Preprocessing and feature extraction
    detection/            # Anomaly detection models and cross-layer correlation
    storage/              # PostgreSQL and in-memory storage, schema migrations
    cli/                  # Command-line entry points
    logging_setup.py      # Logging configuration used by the entry points
scripts/                  # Windows setup scripts and development TLS certificates
tests/                    # Test suite
Dockerfile                # Container image definition
docker-compose.yml        # Multi-service orchestration
DEPLOYMENT.md             # Deployment guide
```

## Commands

Installing the package provides these commands:

| Command | Purpose |
|---------|---------|
| `protego-cps detect` | Ingest from Kafka and detect continuously until stopped |
| `protego-cps train` | Train all layer models on recently stored records |
| `protego-cps migrate` | Apply pending database schema migrations |
| `protego-cps prune --days N` | Delete records and findings older than N days |
| `protego-cps demo` | Self-contained demonstration on synthetic data (`DB_MOCK=true`) |
| `protego-cps evaluate` | Measure detection quality on synthetic labelled data and print a JSON report |
| `protego-cps-health` | Check database, Kafka connectivity and directories; `--service` checks the running detection service's readiness |
| `protego-cps-validate` | Validate configuration and create runtime directories |
| `protego-cps-generate` | Send synthetic data to the Kafka topics (requires Kafka); `--anomaly-rate 0.01` injects labelled anomalies, `--sources N` simulates N devices with `source_id`s; `--interval`, `--seed` and `--rounds` control pacing |

Each command can also be run as a module, for example `python -m protego_cps.cli.main detect`.

## Dependencies

Runtime and development dependencies are declared in `pyproject.toml`. Python 3.11 or newer is required. `requirements.txt` is generated from it (`make lock`) and pins every runtime and build dependency with hashes for the container image; `make lock-check` fails when the two drift apart.

## Production Features

- ✅ Environment variable configuration
- ✅ Docker and Docker Compose support
- ✅ Health, readiness and Prometheus metrics endpoints for the detection service
- ✅ Findings stored in PostgreSQL and optionally published as Kafka alerts
- ✅ CI/CD pipeline with GitHub Actions
- ✅ Mock database mode for testing
- ✅ Comprehensive error handling
- ✅ Production deployment guide

## Development and Testing

```bash
pip install -e ".[dev]"

# Run the full local validation gate (format, lint, type check, tests, dependency audit)
make check

# Integration tests against a throwaway PostgreSQL container (needs Docker)
make integration

# Everything CI runs, including integration tests and the Docker image checks
make ci

# After changing dependencies in pyproject.toml, regenerate the hash-pinned
# lock used by the image (needs Docker); `make lock-upgrade` moves every pin
# to the newest allowed version
make lock

# Or run the steps individually
ruff format --check .
ruff check .
mypy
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

Each Kafka message value must be a UTF-8 JSON object with numeric fields for its layer, and may name the device, host or service that produced it. Other fields are ignored.

| Topic (default) | Required fields |
|-----------------|-----------------|
| `sensor_data` | `sensor_1`, `sensor_2`, `sensor_3` |
| `network_data` | `traffic_1`, `traffic_2`, `traffic_3` |
| `app_data` | `log_1`, `log_2` |

Optional in every topic: `source_id`, a string of 1 to 128 characters from `A-Z a-z 0-9 . _ : -`. Records without it belong to the source `unknown`. Anomalies are correlated across layers per source, so give the same `source_id` to the sensor, network and application messages that describe one asset.

Example: `{"source_id": "plc-7", "sensor_1": 49.8, "sensor_2": 50.3, "sensor_3": 50.1}`

The Kafka message timestamp is used as the record's event time.

Messages that are too large (`KAFKA_MAX_MESSAGE_BYTES`), not valid UTF-8 JSON objects, missing a field, carrying a non-numeric, boolean, NaN or infinite value, or an invalid `source_id` are rejected. A rejected message is logged with its topic, partition, offset and reason (never its content) and skipped; the consumer keeps running.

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
