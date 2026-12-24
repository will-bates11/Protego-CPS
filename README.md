# Protego CPS

Protego CPS detects anomalies across the layers of a cyber-physical system (sensor readings, network traffic and application logs) and correlates them per device, so that an attack visible in several layers at once stands out from the isolated false alarms of any single detector. Records arrive through Kafka, are stored in PostgreSQL and are scored continuously. A finding is reported once its correlation window has closed, which with the defaults is at most about two and a half minutes after the event.

Measured detection on public datasets, with false alarm rates and what is missed, is in [docs/RESULTS.md](docs/RESULTS.md).

## Features

- Validated, at-least-once Kafka ingestion (plaintext, TLS or SASL) with batched PostgreSQL storage and versioned schema migrations
- Bridges from OT sources, as separate processes: an MQTT bridge (`protego-cps-bridge mqtt`, with its own optional dependencies; whole records per message, or one reading per message combined into records) and a Modbus/TCP bridge (`protego-cps-bridge modbus`) that reads register values passively from a Zeek log on a monitoring port, or by read-only polling with recorded approval (OPC UA is planned; until then through an OPC UA to MQTT gateway)
- One unsupervised model per layer with a threshold calibrated on held-out training data: by default each record is judged by its most deviant feature; optionally each tag is judged by what the other tags, now and a few records earlier, imply (relations); optionally with separate models per device class
- Model files signed with Ed25519 and loaded without pickle, verified before loading and reloaded automatically when retrained, with signed provenance (training data digest, code and library versions) that `protego-cps verify-model` checks
- Per-source cross-layer correlation that reports findings with a severity, grouped into incidents, stored in PostgreSQL and optionally delivered, at least once, to a Kafka alert topic, to a SIEM as CEF over syslog, and to threat-intelligence platforms as STIX 2.1 (TAXII or files)
- Several detection instances can share the work, each detecting the sources of the shards it holds leases on, and taking over a failed instance's sources within the lease time
- Health, readiness and Prometheus metrics endpoints
- Synthetic labelled attack scenarios for a demonstration and a repeatable quality evaluation, and an evaluation harness for public CPS datasets

## Architecture

1. **Ingestion**: one Kafka consumer per layer validates each message and stores records in batches (PostgreSQL, or memory with `DB_MOCK=true`). Bridges (`protego-cps-bridge`) produce those messages from OT sources: MQTT and Modbus/TCP so far. A single site can run without Kafka: with `INGEST_TRANSPORT=direct` the bridges store their records themselves, through the same checks (see "Without Kafka" in [DEPLOYMENT.md](DEPLOYMENT.md)).
2. **Training** (`protego-cps train`): fits one scikit-learn pipeline per layer (feature derivation, imputation, optional relations between tags, robust scaling, detector) on recent records and saves it as a signed model.
3. **Detection** (`protego-cps detect`): continuously scores newly stored records with the current models. The sources are divided into 16 shards; each running instance detects the shards it holds leases on, and the instances divide them between themselves as they start and stop.
4. **Correlation**: groups each source's anomalies into time windows (fixed by default, or sliding). A layer counts in a window when it has more anomalies than its false positive rate explains, or one very strong anomaly; findings are graded by how many layers count and stored in `cps_data.anomalies`. A source's findings close together in time form one incident, which is alerted on when it opens and when it escalates, rather than once per window; alerts are optionally published to Kafka, sent to a SIEM over syslog (CEF), or exported as STIX 2.1 incidents.
5. **Evaluation** (`protego-cps evaluate`): measures detection quality on synthetic labelled attack scenarios, on public CPS datasets (HAI, BATADAL, SKAB, Tennessee Eastman, InTaSet, SWaT, WADI), and under attacks on the detector and the pipeline themselves (`--adversarial`: poisoned training, replay, manipulated timestamps, spoofed sources, spread or weak attacks, a silenced layer, duplicated and reordered messages, extreme readings, floods of invented sources).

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

# 3. Use the in-memory mock database (no PostgreSQL required)
export DB_MOCK=true

# 4. Run the self-contained demo: seeds synthetic history, trains,
#    injects labelled attacks, detects and prints a summary. It signs its
#    models with a temporary key in a temporary directory.
protego-cps demo
```

### Production Deployment

For production deployment with Docker, Kafka, and PostgreSQL:

```bash
# 1. Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# 2. Configure environment (DB_PASSWORD is required; the model signing key
#    pair is created on first start)
cp .env.example .env
# Edit .env with your settings

# 3. Start with Docker Compose (add --profile testdata for synthetic data, with
#    GENERATOR_ANOMALY_RATE=0 until the first training; see DEPLOYMENT.md)
docker compose up -d

# 4. Check logs
docker compose logs -f protego-cps
```

Then train once enough data has been ingested: `docker compose --profile train run --rm trainer`. The detection service picks up the models automatically. `docker compose --profile view run --rm view findings` shows what it finds (read-only; see "Viewing findings and incidents" in [DEPLOYMENT.md](DEPLOYMENT.md), with the queries and an alert topic consumer).

For a first run on synthetic data, from a clone to a first finding, follow [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md). **See [DEPLOYMENT.md](DEPLOYMENT.md) for comprehensive production deployment instructions**, [docs/DETECTION.md](docs/DETECTION.md) for the models and checks, and [docs/EVALUATION.md](docs/EVALUATION.md) for how detection is measured.

## Directory Structure
```
.github/                  # CI and image scan workflows, Dependabot configuration
src/protego_cps/
    config/               # Configuration from environment variables
    ingestion/            # Kafka consumers and message validation
    bridge/               # Bridges from OT sources to the Kafka topics (MQTT, Modbus)
    processing/           # Feature derivation, detectors and relations between tags
    detection/            # Models, correlation, the detection service, alerts
    evaluation/           # `protego-cps evaluate` only; no service imports it
        datasets/         # Loaders for public CPS datasets (no dataset content)
    storage/              # PostgreSQL and in-memory storage, SQL migrations, database roles
    cli/                  # Command-line entry points
    layers.py             # Layer names and fields
    feature_config.py     # FEATURES_FILE parsing and validation
    device_classes.py     # DEVICE_CLASSES_FILE parsing and source matching
    source_topics.py      # SOURCE_TOPICS_FILE: which topics may carry which sources
    findings.py           # Finding identity and merging of revisions
    incidents.py          # Grouping findings into incidents
    model_format.py       # skops model files and the allowed types
    model_signing.py      # Ed25519 manifest signing and verification
    provenance.py         # Which data, code and configuration produced a model
    kafka_client.py       # Kafka consumer and producer construction (TLS, SASL)
    kafka_log.py          # Log levels of the Kafka client's missing-topic messages
    metrics.py            # Prometheus metrics
    status_server.py      # /healthz, /readyz and /metrics
    synthetic.py          # Synthetic data and attack scenarios
    logging_setup.py      # Logging configuration
scripts/                  # Windows setup scripts, development TLS certificates, compose role check, evaluation inputs
monitoring/               # Prometheus configuration for the monitoring override
security/                 # Accepted image scan findings, each with a reason and an expiry date
examples/                 # Bridge mapping examples; invariant files for the evaluation (experimental)
tests/                    # Test suite
Dockerfile                # Container image
Dockerfile.dev            # Development image for `make check-container`
docker-compose.yml        # Kafka, PostgreSQL and the application
docker-compose.tls.yml    # Override enabling Kafka TLS and SCRAM authentication
docker-compose.direct.yml # Override for a single site without Kafka
docker-compose.monitoring.yml # Override adding Prometheus
docker-compose.bridge*.yml # Overrides adding the MQTT bridge, also with TLS, monitoring or without Kafka
requirements.txt          # Hash-pinned lock used by the image (generated)
requirements-mqtt.txt     # The same with the MQTT bridge's extra, for the bridge image (generated)
Makefile                  # Local validation gate
DEPLOYMENT.md             # Deployment and operations guide
docs/GETTING_STARTED.md   # From a clone to a first finding
docs/DETECTION.md         # Models, features, device classes, correlation, model signing
docs/EVALUATION.md        # How detection is measured: public datasets, own records, adversarial
docs/RESULTS.md           # Detection results on public datasets
docs/stix/                # Schemas of the STIX extensions in exported incidents
docs/zeek/                # Zeek script that writes the log the Modbus bridge reads
CONTRIBUTING.md           # Development workflow
SECURITY.md               # Reporting vulnerabilities, supported versions, security notes
CHANGELOG.md              # Notable changes per release
```

## Commands

Installing the package from its repository, as in "Quick Start", provides the commands below. It is not on PyPI: a package offered there under this name is not this project.

| Command | Purpose |
|---------|---------|
| `protego-cps detect` | Ingest from Kafka and detect continuously until stopped; `--no-ingest` detects only |
| `protego-cps ingest` | Ingest from Kafka without detecting, for running ingestion separately; `--layer` selects layers |
| `protego-cps train` | Train all layer models on recently stored records; `--reproduce MANIFEST` trains a model again from its recorded data and reports whether it is identical |
| `protego-cps verify-model PATH` | Check a model's signature and whether its training records are unchanged (see "Model provenance" in [docs/DETECTION.md](docs/DETECTION.md)) |
| `protego-cps migrate` | Apply pending database schema migrations |
| `protego-cps roles` | Apply the least-privilege database roles and create or update each service's login role (`--login`); `--print` prints the SQL |
| `protego-cps prune --days N` | Delete records and findings older than N days (default `RETENTION_DAYS`) |
| `protego-cps findings` | Show the latest findings, read-only, as a table or in the alert format (`--json`); `--limit`, `--since`, `--min-severity`, `--source` and `--kind` filter them |
| `protego-cps incidents` | Show the latest incidents, read-only; same filters but `--kind` |
| `protego-cps demo` | Self-contained demonstration on synthetic data (`DB_MOCK=true`) |
| `protego-cps evaluate` | Measure detection quality on synthetic labelled data, or on a public dataset, and print a JSON report; `--device-classes` compares shared and per-class models, `--windowing` compares tumbling and sliding windows, `--history` compares per-record and history features, `--adversarial` runs scenarios in which an attacker targets the detector or the pipeline (`--scenario` selects them), `--dataset hai\|batadal\|skab\|tep\|intaset\|swat\|wadi` evaluates on a public CPS dataset (`--config` runs only some of its configurations), `--injected` evaluates the configured models on a site's own attack-free records with labelled changes |
| `protego-cps keygen --out DIR` | Create an Ed25519 key pair for signing models; `--trust FILE` also adds the public key to a trusted keys file |
| `protego-cps-health` | Check database, Kafka connectivity and directories; `--service` checks the running detection or ingestion service's readiness |
| `protego-cps-validate` | Validate configuration, create runtime directories, check the model keys, and report whether `train` and `detect` would start |
| `protego-cps-bridge mqtt --mapping FILE` | Subscribe to an MQTT broker and produce its readings as records to the Kafka topics; needs `pip install '.[mqtt]'` (see "Bridges from OT sources" in [DEPLOYMENT.md](DEPLOYMENT.md)) |
| `protego-cps-bridge modbus --mapping FILE` | Read Modbus/TCP register values, passively from a Zeek log or by read-only polling, and produce them as records to the Kafka topics (see "Bridges from OT sources" in [DEPLOYMENT.md](DEPLOYMENT.md)) |
| `protego-cps-generate` | Send synthetic data to the Kafka topics (requires Kafka); `--anomaly-rate 0.01` injects labelled anomalies, `--sources N` simulates N devices with `source_id`s; `--interval`, `--seed` and `--rounds` control pacing |

Each command can also be run as a module, for example `python -m protego_cps.cli.main detect`.

## Dependencies

Runtime and development dependencies are declared in `pyproject.toml`. Python 3.11 or newer is required. `requirements.txt`, and `requirements-mqtt.txt` for the MQTT bridge's image, are generated from it (`make lock`) and pin every runtime and build dependency with hashes; `make lock-check` fails when they drift apart.

## Development and Testing

```bash
pip install -e ".[dev]"

# Run the full local validation gate (format, lint, type check, tests, dependency audit).
# The tests include the PostgreSQL and MQTT tests, against throwaway containers (needs Docker)
make check

# Everything CI runs, including the Docker image checks.
# CI mirrors this target; run it locally before pushing
make ci

# The same with the Python checks in a Linux container. Use this on Windows,
# where the tests do not all run directly (see CONTRIBUTING.md)
make ci-container

# After make docker: scan the image's packages for known vulnerabilities
# (Syft and Grype; downloads Grype's database from grype.anchore.io)
make image-scan

# After changing dependencies in pyproject.toml, regenerate the hash-pinned
# locks used by the images (needs Docker); `make lock-upgrade` moves every pin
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

Each Kafka message value must be a UTF-8 JSON object with numeric fields for its layer, and may name the device, host or service that produced it. Other fields are ignored. The required fields below are the built-in ones; `FEATURES_FILE` can define others per layer (see "Measurement fields and features" in [docs/DETECTION.md](docs/DETECTION.md)), and `DEVICE_CLASSES_FILE` others for the sources of a device class (see "Classes with their own fields" there).

| Topic (default) | Required fields (built-in) |
|-----------------|-----------------|
| `sensor_data` | `sensor_1`, `sensor_2`, `sensor_3` |
| `network_data` | `traffic_1`, `traffic_2`, `traffic_3` |
| `app_data` | `log_1`, `log_2` |

Optional in every topic: `source_id`, a string of 1 to 128 characters from `A-Z a-z 0-9 . _ : -`. Records without it belong to the source `unknown`. Anomalies are correlated across layers per source, so give the same `source_id` to the sensor, network and application messages that describe one asset.

Example: `{"source_id": "plc-7", "sensor_1": 49.8, "sensor_2": 50.3, "sensor_3": 50.1}`

The Kafka message timestamp is used as the record's event time.

Messages that are too large (`KAFKA_MAX_MESSAGE_BYTES`), not valid UTF-8 JSON objects, missing a field, carrying a non-numeric, boolean, NaN or infinite value, or an invalid `source_id` are rejected. A rejected message is logged with its topic, partition, offset and reason (never its content) and skipped; the consumer keeps running.

## Configuration

The application is configured through environment variables. With docker compose, copy `.env.example` to `.env` and edit it; compose reads it. Otherwise export the variables (the application does not read `.env` itself):

- `DB_MOCK=true` - Use the in-memory mock database (development and tests only)
- `DB_MOCK=false` (default) - Use PostgreSQL; `DB_PASSWORD` or `DB_PASSWORD_FILE` is then required
- `MODEL_SIGNING_KEY_FILE` - The trainer's Ed25519 private key, created with `protego-cps keygen`; required by `train`
- `MODEL_TRUSTED_KEYS_FILE` - The public keys models must be signed with; required by `detect`, which refuses to hold a private key. See "Model integrity" in [docs/DETECTION.md](docs/DETECTION.md)
- `MODEL_DIR` - Directory for trained models (default `models`, relative to the working directory)
- `DEVICE_CLASSES_FILE` - Optional JSON file that gives groups of devices their own models, and optionally their own fields; see "Device classes" in [docs/DETECTION.md](docs/DETECTION.md)
- `FEATURES_FILE` - Optional JSON file defining each layer's fields and history features; see "Measurement fields and features" in [docs/DETECTION.md](docs/DETECTION.md)
- `LOG_FILE` - Log file path (default `logs/cps_detection.log`); set it to an empty value to log to stderr only. Logs are always written to stderr.
- See [DEPLOYMENT.md](DEPLOYMENT.md) for all configuration options

## Status and Known Limitations

Implemented: everything described above, in [DEPLOYMENT.md](DEPLOYMENT.md) and in [docs/DETECTION.md](docs/DETECTION.md), covered by the test suite (on Python 3.11 to 3.15, including the tests against PostgreSQL 18).

Experimental:

- The Windows batch and PowerShell scripts in `scripts/`. The steps of "Windows without Docker" in [DEPLOYMENT.md](DEPLOYMENT.md) were followed by hand on one Windows 11 machine (Windows PowerShell 5.1, Python 3.15, Java 17), from the installation to a first finding. No automated check runs them.
- Running the services directly on Windows ("Windows without Docker" in [DEPLOYMENT.md](DEPLOYMENT.md)). They are developed for Linux and the validation gate tests them on it only. On Windows, files that hold secrets are not protected by their mode, and Ctrl+C is the only clean stop. Docker Desktop or WSL is the recommended way.
- Declared invariants (`protego-cps evaluate --dataset NAME --invariants FILE`): read by the evaluation only, in a format that may change (see "Declared invariants (experimental)" in [docs/EVALUATION.md](docs/EVALUATION.md)).

Known limitations:

- **Features are chosen by hand**: each layer uses its configured fields, the built-in derived values (built-in fields only) and any history features listed in `FEATURES_FILE`. Without history features, slow drifts and frozen sensors that keep each record plausible are not detected (see `protego-cps evaluate --history`). The test data generator and demo only produce the built-in fields.
- **Device classes are configured by hand**: without `DEVICE_CLASSES_FILE`, all devices share one model per layer, and a device can behave like another kind of device without being noticed. Classes are assigned by `source_id` pattern; they are not learned from the data.
- **Window boundaries**: with the default fixed (tumbling) windows, an attack that straddles a window boundary is split across two windows and reported as two findings, the later one linked to the earlier and correlated. `CORRELATION_MODE=sliding` reports it as one, up to 45 seconds later with the default settings (see "Tumbling and sliding windows" in [docs/DETECTION.md](docs/DETECTION.md)).
- **Persistence over single readings**: with the default detector settings a finding needs a deviation that lasts several readings in a window, or one reading twice as extreme as anything in held-out training data. A brief, moderate deviation in one reading is not reported.
- **Relations between tags**: by default each feature is judged on its own. `"relations": "linear"` in `FEATURES_FILE` judges each tag by what the others imply, now and (with `lag` features) a few records earlier (see "Relations between tags" in [docs/DETECTION.md](docs/DETECTION.md)). The relations are linear and fixed at training; a reading outside the training regime excuses the part of each tag's error that it can explain, which keeps relation models from failing when the plant moves to a regime training did not cover, at the cost of some detection where an attack moves a tag out of its range.
- **Detection instances**: at most 16 instances share the work (one per shard), and each shard has a fixed cost per cycle beyond its records' (see "Availability and Scaling" in [DEPLOYMENT.md](DEPLOYMENT.md)). Upgrading from a single detection service needs it stopped first; new instances refuse to start while it still runs.
- **Training assumes normal data**: training on a period that contains an attack teaches the model that the attack is normal. A few attack records are enough: on the synthetic plant, 10 among 2,000 training records hid every later instance of the attack. Retraining is guarded: the model in service screens the new training records, and a model whose threshold jumps is refused (see "Training" in [DEPLOYMENT.md](DEPLOYMENT.md)); the first training is not, so train it on data known to be clean. It reports what stands out in its window instead (sources the new model flags far more often than the rest, long gaps, frozen fields), as warnings and in the model's signed provenance, and optional physical limits per field keep impossible readings out of every training and flag them at detection.
- **Attacks on the pipeline**: `protego-cps evaluate --adversarial` measures them (see "Adversarial evaluation" in [docs/EVALUATION.md](docs/EVALUATION.md)). Late, duplicated and reordered records are handled, an attack whose layers fall in different windows up to `CORRELATION_LOOKBACK_WINDOWS` (default 2) apart is correlated (#81), and `source_id` can be bound to the producers allowed to send it, with `SOURCE_TOPICS_FILE` and Kafka ACLs (#83). A source that stops sending in a layer is reported (#84), and so is a layer whose records stop arriving altogether, with an alert when they come back (#98). So is a reading that repeats one of its source's earlier readings, from its last 600 or, sampled, its last day, also when altered below the readings' resolution (#82, #87), as is a copied stretch of records, of a source whose readings repeat by nature or moved by a few resolution steps (#88). Event times more than `INGEST_MAX_PAST_SKEW_SECONDS` (default one day) before ingestion are replaced with the ingest time (#85). A flood of invented source ids is limited to `DETECT_MAX_NEW_SOURCES` (default 1000) newly judged sources per window and shard, and reported as one `source_flood` finding per shard (#127).
- **Real plant data**: on public datasets (tables in [docs/RESULTS.md](docs/RESULTS.md); method and every setting under "Evaluation on public datasets" in [docs/EVALUATION.md](docs/EVALUATION.md)), one model with relations and lag features over all of HAI's tags detects 74%, 57%, 48% and 76% of the attacks in HAI 21.03, 22.04, 23.05 and 20.07 at no more than 1.2 false alarm episodes a day (per-stage models: 90%, 57%, 31% and 82% at 0.72 to 2.4 a day), and, on held-out data, every Tennessee Eastman fault except the three known to be nearly invisible, with no false alarm in 44 days. Many attacks are still missed, and by eTaPR, the metric of HAI's benchmark, the models flag too few readings within most attacks. These are testbeds and a simulation; no model trained on one operating setup can judge another (SKAB), so train on data that covers how the plant runs; `protego_records_outside_training_total` counts the records outside the training range of their model, and the service warns about a source that keeps running outside it. For fields whose training does cover their operation, an optional range alert per field makes a reading outside the training range an alert of its own (see "Range alerts" in [docs/DETECTION.md](docs/DETECTION.md)): with one on every tag, 48 instead of 37 of HAI 21.03's 50 attacks are found. A frozen reading stays within every range; an optional stuck-value check (`STUCK_VALUE_FACTOR`, see "Stuck values" there) flags a field that holds one value for longer than it ever did in training, and needs several days of training to stay quiet. An optional cross-check (`cross_check`, see "Cross-check" there) judges each field by the others alone: it finds 199 instead of 161 of the 250 attacks in the five HAI sets, with 45 false alarm episodes instead of 12, and does not suit slow processes. Stages with different tags share one deployment as device classes with their own fields (see "Device classes" in [docs/DETECTION.md](docs/DETECTION.md)).
- **Choosing a configuration**: which feature definition detects best differs from plant to plant, and a site has no labelled attacks to tell by. `protego-cps evaluate --injected` changes single fields of the site's own attack-free records in labelled ways and reports what the configured models find (see "Evaluation on a site's own records" in [docs/EVALUATION.md](docs/EVALUATION.md)); it ranks definitions on comparable events and does not predict how many real attacks would be found.

## Planned

Nothing is planned beyond the open issues on GitHub.

## Contributing and Security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

Protego CPS is released under the [MIT License](LICENSE).
