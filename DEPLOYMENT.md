# Production Deployment Guide

This guide provides instructions for deploying Protego CPS in a production environment.

## Prerequisites

- Docker with the Compose plugin (`docker compose`), OR
- Python 3.11+ with pip
- PostgreSQL (if not using Docker); the tests and the compose stack use PostgreSQL 18, and older versions are not tested
- Apache Kafka 3.x or 4.x (if not using Docker)

## Deployment Options

### Option 1: Docker Compose

```bash
# Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# Create .env; DB_PASSWORD is required
cp .env.example .env
# Edit .env

# Start Kafka, PostgreSQL, ingestion and the detection service. On first start
# the keygen service creates the model signing key pair and prints its key_id,
# and db-init creates the schema, the database roles and each service's login.
docker compose up -d

# Optionally start the synthetic data generator with normal data only, to
# collect the first training window (the first training has no model to
# screen its records with, so what it holds becomes normal; see "Training")
GENERATOR_ANOMALY_RATE=0 docker compose --profile testdata up -d

# Once enough normal data is stored (TRAIN_MIN_RECORDS per layer), train the
# models, and check the warnings it logs about the training window
docker compose --profile train run --rm trainer

# Then let the generator send anomalies too (1% of rounds by default)
docker compose --profile testdata up -d

# See what detection found: the latest findings and incidents, read-only
# (more in "Viewing findings and incidents"), and the alerts as they are published
docker compose exec -T -e PGOPTIONS='-c default_transaction_read_only=on' postgres \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
SELECT anomaly_details->>'window_start' AS window_start,
       coalesce(anomaly_details->>'source_id', '(feed)') AS source,
       anomaly_details->>'severity' AS severity, anomaly_layer AS layers
FROM cps_data.anomalies ORDER BY id DESC LIMIT 20;
SELECT left(incident_id, 12) AS incident, source_id, severity, findings, last_window_end
FROM cps_data.incidents ORDER BY last_window_end DESC LIMIT 20;
SQL
docker compose exec kafka /opt/kafka/bin/kafka-console-consumer.sh \
  --bootstrap-server localhost:9092 --topic cps_alerts --from-beginning \
  --formatter-property print.key=true

# Optionally delete data older than RETENTION_DAYS (set it in .env), hourly
docker compose --profile retention up -d

# Check service health and logs
docker compose ps
docker compose logs -f protego-cps

# Check what each service's database login may do
scripts/check-compose-roles.sh
```

This starts:
- Kafka 4 as a single-node KRaft broker (no ZooKeeper)
- PostgreSQL 18; the application creates and upgrades the schema through its migrations
- A one-shot `db-init` service, which on every start applies pending migrations and the database roles as the database owner, and creates or updates each service's login role (see "Database roles")
- A one-shot `keygen` service, which creates the Ed25519 model signing key pair if it does not exist yet (see "Model integrity")
- Ingestion (`protego-cps ingest`) as `protego_ingester`
- The detection service (`protego-cps detect --no-ingest`) as `protego_detector`, which waits for models
- The test data generator, only with `--profile testdata`
- The trainer (`protego-cps train`) as `protego_trainer`, only when run with `--profile train`
- The pruner (`protego-cps prune`, hourly) as `protego_pruner`, only with `--profile retention`
- The viewer (`protego-cps findings` and `protego-cps incidents`, one-off) as `protego_viewer`, only with `--profile view` (see "Viewing findings and incidents")

Notes:
- Compose refuses to start if `DB_PASSWORD` is missing from `.env`. `DB_USER` and `DB_PASSWORD` are the database owner's (a superuser in the postgres image) and only `db-init` uses them. Every other service connects as its own login role, with a random password that `db-init` writes into a volume only that service mounts (`db_password_ingest`, `db_password_detect`, `db_password_train`, `db_password_prune`, read-only in the service). To give a service a new password, remove its container, `db-init` and its volume, then start the stack again; `db-init` writes and sets a new one (for the detection service: `docker compose rm -sf protego-cps db-init && docker volume rm protego-cps_db_password_detect && docker compose up -d`).
- Only `db-init` applies migrations; the services run with `DB_AUTO_MIGRATE=false`. After an upgrade that adds migrations, `docker compose up -d` runs `db-init` first, then starts the services.
- `scripts/check-compose-roles.sh` connects from each service's container with its own login, compares its privileges on every `cps_data` table with the expected ones, and checks what it may and may not do (for example, the detection service cannot add records or create tables, and the trainer cannot write findings). It exits 1 on any difference, including a privilege granted by hand; `db-init` removes such grants at the next start.
- The private signing key lives in the `signing_key` volume, mounted only by `keygen` and the trainer; the detection service mounts only the public keys (`trusted_keys` volume, read-only) and refuses to start if given a private key. Back up the `signing_key` volume, or keep the key elsewhere and mount it into the trainer instead.
- Images are pinned by version and digest. Services wait for Kafka and PostgreSQL health checks before starting.
- Kafka (`9094`) and PostgreSQL (`5432`) are published on `127.0.0.1` only, for local tools. By default Kafka uses plaintext without authentication inside the compose network; use the TLS override below before running this stack anywhere but a single trusted host.
- Application logs go to stderr (`docker compose logs`); trained models are kept in the `models` volume, which only the trainer can write (the detection service mounts it read-only).
- Retrain periodically (for example from a scheduler) with the same `run --rm trainer` command; the detection service loads the new models on its next cycle.

#### Kafka with TLS and SCRAM authentication

`docker-compose.tls.yml` switches the broker's client listeners to SASL_SSL with SCRAM-SHA-512 and configures the application containers to match:

```bash
# Generate a development CA, broker keystore and passwords into ./certs (git-ignored)
scripts/gen-dev-certs.sh

docker compose --env-file .env --env-file certs/tls.env \
  -f docker-compose.yml -f docker-compose.tls.yml up -d
```

Every later compose command needs the same files: `ps`, `logs`, `exec`, `run --rm trainer` and `down` without them use the plain stack, so they report the wrong services or start containers without the TLS settings, which then cannot reach the broker. Rather than repeating the flags, set them once for the shell (`:` separates the compose files, `,` the environment files):

```bash
export COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml
export COMPOSE_ENV_FILES=.env,certs/tls.env

docker compose up -d
docker compose --profile train run --rm trainer
docker compose logs -f protego-cps
docker compose down
```

- Clients verify the broker certificate against `certs/ca.pem` and authenticate as user `protego`. Wrong CA, wrong password and plaintext connections are refused.
- A one-shot `kafka-init` service creates or updates the SCRAM user on every start. It shares the broker's network namespace, so it can use a plaintext listener bound to `127.0.0.1:9095` inside the broker container. That listener is not reachable from other containers or the host.
- Host tools can connect to `localhost:9094` with SASL_SSL, the same CA and the same credentials.
- The generated material is for development. In production, use certificates from your PKI and supply passwords through a secrets store (`KAFKA_SASL_PASSWORD_FILE`).

What holds state, in named volumes that `docker compose down` keeps and `docker compose down -v` deletes:

| Volume | Holds |
|---|---|
| `postgres18_data` | Records, findings, incidents, checkpoints, the alert outbox |
| `kafka_data` | The broker's topics and messages (records not yet stored by ingestion, and the alert topic), consumer offsets and the cluster id |
| `models`, `trusted_keys`, `signing_key` | The signed models and the keys they are signed and verified with |
| `db_password_*` | Each service's database login password |
| `stix_bundles` | STIX bundles, when `ALERT_STIX_DIR` is set |
| `prometheus_data` | Prometheus' samples, with the monitoring override |

Kafka keeps messages for its default retention of 7 days, so `kafka_data` does not grow without bound. Before this volume existed the broker's data was in the container itself and was lost whenever the container was removed (`docker compose down`, an image update, `--force-recreate`); an upgrade needs no step, the volume starts empty as the broker did then.

PostgreSQL data lives in the `postgres18_data` volume; the name carries the major version so a volume from another major is never mounted by accident. A `postgres_data` volume left from an earlier version of this stack (PostgreSQL 15) is no longer used and can be removed with `docker volume rm protego-cps_postgres_data`.

#### Container hardening

The image runs as a non-root user (uid 10001). The compose stack also runs every application container (`ingest`, `protego-cps`, `trainer`, `pruner`, `view`, `db-init`, `keygen`, `test-data-generator`) with:

- a read-only root filesystem (`read_only: true`), with an in-memory `/tmp` of 64 MB. What they write goes to named volumes: models (trainer only; read-only in detection), keys, the database login passwords, STIX bundles. Logs go to stderr (`LOG_FILE=""`); with a log file, mount a volume at `/app/logs`;
- no Linux capabilities (`cap_drop: [ALL]`): no service binds a port below 1024 or changes user;
- `no-new-privileges`, so a setuid binary cannot raise privileges;
- at most 256 processes and threads (`deploy.resources.limits.pids`), beside the memory limits.

The third-party images get what they support: Kafka and the TLS override's `kafka-init` run without capabilities and with `no-new-privileges`, but with a writable root filesystem, since the image writes its configuration there; PostgreSQL runs with `no-new-privileges` and its default capabilities, which its entrypoint needs to prepare the data directory and switch user; Prometheus (monitoring override) runs read-only, without capabilities and with `no-new-privileges`.

`scripts/check-compose-roles.sh` checks, from `docker inspect`, that every running application container has the first three, and `make docker` runs the image's smoke checks with them. Checked on a running stack through the quickstart (training, detection, alerts, the view commands, pruning), with two detection replicas and the monitoring override, and with the TLS override: nothing was refused by the filesystem or for a missing capability.

Under another orchestrator, apply the same: a read-only root filesystem with a writable `/tmp`, all capabilities dropped, no privilege escalation, a non-root user, and limits on memory and processes. In Kubernetes terms: `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, an `emptyDir` at `/tmp`, and resource limits.

### Option 2: Manual Deployment

#### 1. Database Setup

```bash
# Create the application user and a database it owns
psql -U postgres -c "CREATE USER cps_user WITH PASSWORD '<database password>';"
createdb -U postgres -O cps_user cps_data

# Create the schema (with the DB_* variables from step 3 exported)
protego-cps migrate
```

`protego-cps detect` and `train` also apply pending migrations at startup unless `DB_AUTO_MIGRATE=false`. See "Schema migrations" below for running with a least-privilege database user.

#### 2. Kafka Setup

```bash
# Format storage and start a single-node KRaft broker (Kafka 4.x)
KAFKA_CLUSTER_ID="$(bin/kafka-storage.sh random-uuid)"
bin/kafka-storage.sh format --standalone -t "$KAFKA_CLUSTER_ID" -c config/server.properties
bin/kafka-server-start.sh config/server.properties

# Create topics
bin/kafka-topics.sh --create --topic sensor_data --bootstrap-server localhost:9092
bin/kafka-topics.sh --create --topic network_data --bootstrap-server localhost:9092
bin/kafka-topics.sh --create --topic app_data --bootstrap-server localhost:9092
```

#### 3. Application Setup

```bash
# Install the application and its dependencies
pip install .

# Create the model signing key pair: the private key stays with the trainer,
# the trusted keys file goes to the detection service
protego-cps keygen --out /etc/protego/signing --trust /etc/protego/trusted_keys.pem

# Set environment variables
export DB_HOST=localhost
export DB_PORT=5432
export DB_USER=cps_user
export DB_PASSWORD='<database password>'
export DB_NAME=cps_data
export KAFKA_BOOTSTRAP_SERVERS=localhost:9092
export LOG_LEVEL=INFO

# Validate configuration and create the log and model directories
protego-cps-validate

# Run health check
protego-cps-health

# Start ingestion and detection (runs until stopped), with the public keys only
MODEL_TRUSTED_KEYS_FILE=/etc/protego/trusted_keys.pem protego-cps detect

# In another shell (ideally as another user), once enough normal data is
# stored, train the models with the private key
MODEL_SIGNING_KEY_FILE=/etc/protego/signing/model_signing_key.pem protego-cps train
```

### Option 3: Windows without Docker

Requires Python 3.11+, Java 17+ on `PATH`, Windows 10 1803 or later (for `tar`), and a PostgreSQL server.

```bat
REM Install the application
python -m venv .venv
.venv\Scripts\activate
pip install .

REM Download Kafka 4.3.1 into .\kafka, verify its SHA-512 checksum and format KRaft storage
powershell -ExecutionPolicy Bypass -File scripts\setup_kafka.ps1

REM Start the broker in a new window and create the topics
scripts\start_kafka.bat

REM Set DB_HOST, DB_USER, DB_PASSWORD and DB_NAME, then create the schema
scripts\setup_database.bat

REM Create the model signing key pair
protego-cps keygen --out keys --trust keys\trusted_keys.pem

REM Start detection (MODEL_TRUSTED_KEYS_FILE) and the test data generator,
REM then train once data has arrived, with the private key
set MODEL_TRUSTED_KEYS_FILE=keys\trusted_keys.pem
scripts\run_project.bat
set MODEL_TRUSTED_KEYS_FILE=
set MODEL_SIGNING_KEY_FILE=keys\model_signing_key.pem
protego-cps train
```

On Windows the private key file's permissions are not checked; restrict it to the training account with the file's security settings.

`setup_kafka.ps1` accepts `-Version`, `-Destination` and `-Mirror`. It refuses to install when the archive does not match Apache's published checksum. On Windows, stop `protego-cps detect` with Ctrl+C. Docker Desktop or WSL with the compose stack remains the simpler option.

## Environment Variables

Configuration is validated at startup. Invalid or missing values stop the process with a one-line error that names the variable (exit status 2); secret values are never printed. A one-shot command (`migrate`, `roles`, `train`, `prune`, `verify-model` and the others that run once) that cannot reach or use the database prints one line, `Database error: cannot use the database '...' at HOST:PORT as 'USER': ...` with the driver's reason, and exits with status 4; the password is never printed. `detect` and `ingest` instead log the failure and exit 1, so that a supervisor restarts them.

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_MOCK` | Use the in-memory mock database instead of PostgreSQL (`true`/`false`, `yes`/`no`, `on`/`off`, `1`/`0`). For development and tests only. | false |
| `DB_HOST` | PostgreSQL host | localhost |
| `DB_PORT` | PostgreSQL port (1-65535) | 5432 |
| `DB_USER` | Database user | cps_user |
| `DB_PASSWORD` | Database password. Required when `DB_MOCK` is false. Placeholder values such as `secure_password` or `changeme` are rejected. | none |
| `DB_PASSWORD_FILE` | Path to a file containing the database password, as an alternative to `DB_PASSWORD` | none |
| `DB_NAME` | Database name | cps_data |
| `DB_AUTO_MIGRATE` | Apply pending schema migrations when `detect` or `train` starts | true |
| `KAFKA_BOOTSTRAP_SERVERS` | Comma-separated `host:port` list | localhost:9092 |
| `KAFKA_TOPIC_SENSOR` | Sensor data topic | sensor_data |
| `KAFKA_TOPIC_NETWORK` | Network data topic | network_data |
| `KAFKA_TOPIC_APP` | Application data topic | app_data |
| `INGEST_BATCH_SIZE` | Maximum messages stored per batch | 500 |
| `INGEST_FLUSH_SECONDS` | Longest wait before storing a partial batch | 1.0 |
| `INGEST_MAX_PAST_SKEW_SECONDS` | How far before ingestion a message's event time is trusted; older ones are replaced with the ingest time (see "Ingestion and storage"). 0 trusts any past time, for replaying historical data | 86400 (one day) |
| `MOCK_MAX_ROWS` | Records kept per layer by the in-memory store; oldest are dropped first | 100000 |
| `KAFKA_GROUP_ID` | Consumer group; committed offsets let a restart resume where it stopped | protego-cps |
| `KAFKA_MAX_MESSAGE_BYTES` | Largest accepted message; larger messages are rejected | 65536 |
| `KAFKA_SECURITY_PROTOCOL` | PLAINTEXT, SSL, SASL_PLAINTEXT or SASL_SSL | PLAINTEXT |
| `KAFKA_SSL_CAFILE` | CA bundle for verifying brokers (system trust store if unset) | none |
| `KAFKA_SSL_CERTFILE` / `KAFKA_SSL_KEYFILE` | Client certificate and key for mutual TLS; set both or neither | none |
| `KAFKA_SASL_MECHANISM` | PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512; required for SASL protocols. PLAIN is only accepted with SASL_SSL. | none |
| `KAFKA_SASL_USERNAME` | SASL user name | none |
| `KAFKA_SASL_PASSWORD` / `KAFKA_SASL_PASSWORD_FILE` | SASL password, directly or from a file | none |
| `LOG_FILE` | Log file path; empty disables file logging (logs always go to stderr) | logs/cps_detection.log |
| `LOG_LEVEL` | DEBUG, INFO, WARNING, ERROR or CRITICAL | INFO |
| `MODEL_DIR` | Directory for trained models | models |
| `FEATURES_FILE` | JSON file defining each layer's measurement fields and history features; see "Measurement fields and features". Unset: the built-in fields and features. | none |
| `SOURCE_TOPICS_FILE` | JSON file binding each layer's sources to the topics allowed to carry them; records of other sources are rejected. See "Binding sources to producers". Unset: each layer is consumed from its `KAFKA_TOPIC_*` topic with any source allowed. | none |
| `DEVICE_CLASSES_FILE` | JSON file assigning sources to device classes that get their own models, and optionally their own fields; see "Device classes". Unset: one shared model per layer. | none |
| `DETECTOR` | `deviation`, `isolation_forest` or `one_class_svm`; see "Detection models" | deviation |
| `DETECTOR_CONTAMINATION` | Target share of normal records flagged (0.000001-0.5; 0.00003 is recommended with relations and lag features). Deviation: set on held-out training records. Isolation Forest: share of training records treated as anomalous, or `auto` | 0.0003 for deviation, 0.01 otherwise |
| `DETECTOR_N_ESTIMATORS` | Isolation Forest: number of trees | 200 |
| `DETECTOR_NU` | One-Class SVM: upper bound on the share of training records treated as outliers | 0.01 |
| `DETECTOR_STRONG_QUANTILE` | Training score quantile at or below which a single record counts as a strong anomaly in correlation | 0.0002 |
| `DETECTOR_RANDOM_STATE` | Seed for reproducible training | 42 |
| `CORRELATION_WINDOW_SECONDS` | Length of the time windows used to correlate anomalies across layers | 60 |
| `CORRELATION_MODE` | `tumbling` (fixed windows) or `sliding` (a window starts every quarter window); see "Cross-layer correlation" | tumbling |
| `CORRELATION_ALPHA` | Significance level for a layer's anomaly count in a window (1e-12 to 0.5), or `auto` to use the layer's measured false positive rate | 1e-9 for deviation, auto otherwise |
| `CORRELATION_MIN_LAYERS` | Anomalous layers needed in one window to mark it correlated (1-3) | 2 |
| `CORRELATION_LOOKBACK_WINDOWS` | Layers significant in a source's findings up to this many windows before or after a finding count towards its correlation and severity (0-100; 0 turns it off); see "Across windows" | 2 |
| `DETECT_INTERVAL_SECONDS` | Seconds between detection cycles | 30 |
| `DETECT_MAX_RECORDS` | Records scored per layer per cycle | 10000 |
| `DETECT_MAX_NEW_SOURCES` | Source ids never seen before that are judged per correlation window, over all layers (0-100000; 0 judges every source). Records of further new ones are counted, not judged, and reported as one `source_flood` finding; see "Floods of new source ids" | 1000 |
| `MODEL_VERIFY_INTERVAL_SECONDS` | How often the detection service hashes the files of the models in use again, to notice one changed in place (0-86400; 0 checks only when a file's size or modification time changes); see "Model integrity" | 300 |
| `DETECT_BACKLOG_MAX_SECONDS` | While catching up on stored records, how long windows may wait for their records to be scored before they close by the clock again; 0 always closes by the clock | 600 |
| `DETECT_LEASE_SECONDS` | How long a detection instance's leases on its shards last without renewal (3-3600); it renews them every third of that. A dead instance's sources are taken over within this time (see "Several detection instances") | 30 |
| `TRAIN_WINDOW_HOURS` | How far back `protego-cps train` reads records | 24 |
| `TRAIN_MIN_RECORDS` | Minimum records per layer to train | 50 |
| `TRAIN_MAX_RECORDS` | Maximum records per layer to train on | 200000 |
| `TRAIN_MAX_THRESHOLD_RISE` | How many times further from normal a retrained deviation model's threshold may lie than the model's in service before `protego-cps train` refuses it (see "Training"; `--accept-threshold-change` overrides it once) | 10 |
| `TRAINING_RANGE_WARN_SHARE` | Share of a source's records outside the model's training range, over `TRAINING_RANGE_WARN_MINUTES`, at which the detection service warns about the source (0.01-1); see "Outside the training range" | 0.5 |
| `TRAINING_RANGE_WARN_MINUTES` | The period of a source's event time that share is measured over (1-10080) | 60 |
| `REPLAY_LOOKBACK_RECORDS` | How many of a source's previous records `protego-cps train` learns from, and the detection service compares a record with, to flag replayed readings (0-10000; 0 turns it off for models trained with it); see "Replayed readings" | 600 |
| `REPLAY_LONG_HOURS` | Hours of each source's records, one in 16 kept, that a record is also compared with to flag older replays (0-168; 0 compares the last `REPLAY_LOOKBACK_RECORDS` only); learned by `protego-cps train` with the model. See "Replayed readings" | 24 |
| `REPLAY_TOLERANCE_STEPS` | Resolution steps within which a run of records matching an earlier run of its source counts as a replayed copy (0-1000; 0 matches exactly only); learned by `protego-cps train` with the model. See "Replayed readings" | 4 |
| `STUCK_VALUE_FACTOR` | How many times its longest unchanged run in training a field's reading must hold for the detection service to flag it as stuck (1-1000), or 0 to leave the check off. `protego-cps train` learns the runs with every model, so turning it on needs no retraining. See "Stuck values" | 0 |
| `SILENCE_WINDOWS` | Correlation windows a source must send nothing in a layer, while records keep arriving from other sources or its other layers, to be reported silent (0-1000; 0 turns it off); see "Sources that go silent" | 2 |
| `FEED_LOSS_WINDOWS` | Correlation windows without any new record of a layer, after it has had some, before the feed of the whole layer is reported lost (0-10000; 0 turns it off); see "Whole layers that stop" | 3 |
| `RETENTION_DAYS` | Delete records and findings older than this many days (hourly, from the detection service); 0 keeps everything | 0 |
| `STATUS_BIND` | Address for the status endpoints, or `facing:NAME`: the local address the host would use to reach NAME, which is its address on the network it shares with NAME (see "Monitoring") | 127.0.0.1 |
| `STATUS_PORT` | Port for the status endpoints; 0 disables them | 8000 |
| `ALERT_TOPIC` | Kafka topic for alerts; empty disables publishing | none (compose: cps_alerts) |
| `ALERT_MIN_SEVERITY` | Lowest severity published: low, medium or high | medium |
| `ALERT_MAX_AGE_HOURS` | Alerts still undelivered this long after their finding (or revision) was stored are dropped instead of sent late; 0 keeps trying forever | 24 |
| `ALERT_INCIDENT_GAP_WINDOWS` | Quiet correlation windows allowed between findings of one incident, which is alerted on once (see "Incidents"); 0 to 1000, or `off` to alert on every finding | 1 |
| `ALERT_SYSLOG_URL` | Syslog receiver for alerts (see "Syslog and CEF"): `tls://host:port` (default port 6514) or, for labs only, `udp://host:port` (514). Plain TCP is not offered. Empty disables it | none |
| `ALERT_SYSLOG_FORMAT` | `cef`, or `json` to send the alert JSON as the message | cef |
| `ALERT_SYSLOG_HOSTNAME` | HOSTNAME in each message and CEF `dvchost` | the host name; `protego-cps` with compose, whose containers' host names change on every recreate |
| `ALERT_SYSLOG_FACILITY` | `user`, `daemon`, `auth`, `authpriv` or `local0` to `local7` | local4 |
| `ALERT_SYSLOG_CAFILE` | CA certificates (PEM) the receiver's certificate is verified against | the system CAs |
| `ALERT_SYSLOG_CERTFILE`, `ALERT_SYSLOG_KEYFILE` | Client certificate and unencrypted key (PEM) for receivers that require one | none |
| `ALERT_TAXII_URL` | `https://` URL of a TAXII 2.1 collection to post incidents to as STIX 2.1 (see "STIX 2.1"); no credentials in the URL | none |
| `ALERT_TAXII_TOKEN` | Bearer token for the collection (or `ALERT_TAXII_TOKEN_FILE`) | none |
| `ALERT_TAXII_USER`, `ALERT_TAXII_PASSWORD` | Basic authentication for the collection, instead of a token (or `ALERT_TAXII_PASSWORD_FILE`) | none |
| `ALERT_TAXII_CAFILE` | CA certificates (PEM) the collection's certificate is verified against | the system CAs |
| `ALERT_STIX_DIR` | Write each incident version as a STIX bundle file here instead, for transfer to air-gapped systems; not with `ALERT_TAXII_URL` | none |
| `ALERT_STIX_IDENTITY` | Name of the STIX `identity` that creates the incidents | Protego CPS on the host name |
| `MODEL_SIGNING_KEY_FILE` | Trainer only: PKCS#8 PEM Ed25519 private key that `train` signs models with (create it with `protego-cps keygen`). Must not be accessible to other users (POSIX). `detect` refuses to start when it is set. | none |
| `MODEL_SIGNING_KEY_PASSPHRASE_FILE` | Trainer only: file holding the passphrase of an encrypted `MODEL_SIGNING_KEY_FILE` | none |
| `MODEL_TRUSTED_KEYS_FILE` | Detection only: one or more PEM Ed25519 public keys that models must be signed with. Required by `detect`; re-read when it changes. | none |
| `PROTEGO_BUILD_COMMIT` | The git commit the code was built from, recorded in the provenance of the models it trains (see "Model provenance"). The image sets it from the `PROTEGO_BUILD_COMMIT` build argument, which `make docker` passes; 7 to 40 hex digits | none |

## Running detection

`protego-cps detect` runs until it receives SIGTERM or SIGINT, then shuts down cleanly (exit status 0). It runs one Kafka consumer per layer and, every `DETECT_INTERVAL_SECONDS`, a detection cycle:

1. Load any model whose manifest changed. A model that fails verification is not used; a previously verified model for that layer stays in use. If `MODEL_TRUSTED_KEYS_FILE` changed, models signed by a key no longer in it stop being used at once, and every model is verified again.
2. Score the records stored since the previous cycle (at most `DETECT_MAX_RECORDS` per layer per cycle; cycles repeat immediately while there is a backlog). Records a model was trained on are never scored. While a layer is catching up (its last fetch was full), windows close only up to the latest event time scored in every layer still behind, instead of by the clock, so a window is never judged on part of its records; processing a backlog in small batches gives the same findings as in one. This relies on records being stored in roughly event-time order, as ingestion from Kafka does: records stored after newer ones but stamped earlier than what has already been scored (for example, a replay of older data into a database that already holds later records) arrive for windows that have closed, and are correlated as late records with revisions. If catching up lasts longer than `DETECT_BACKLOG_MAX_SECONDS` (a sustained overload, or a flood of backdated records holding one layer back), windows close by the clock again and a warning is logged, so findings are delayed by at most that long.
3. Correlate anomalies and store findings in `cps_data.anomalies`. A window is only reported once it has closed (window end plus one window of grace), so a window spanning two cycles is still correlated. Findings are also logged: correlated ones at WARNING, single-layer ones at INFO.

Until all three models exist the service keeps ingesting and logs that it is waiting for `protego-cps train`. If a consumer or a detection cycle fails, the service exits with status 1 so the supervisor restarts it.

The service saves its progress in `cps_data.detection_checkpoint`, one row per shard of the sources (see "Several detection instances"), in the same transaction as each cycle's findings: the last scored record id per layer, the start of the last evaluated window, (with sliding windows) findings still held back, and silence tracking (see "Sources that go silent"). After a restart or crash it resumes from there. Records are not scored twice, and findings and alerts are not repeated. Windows that were still open are rebuilt by scoring their records again, so an attack spanning the restart is still reported once with all its layers. A crash between scoring and storing loses nothing, because the checkpoint only advances with the findings. Alerts are delivered from the stored findings (see "Alerts"), so a crash at any point delays them rather than losing them. If `CORRELATION_WINDOW_SECONDS` or `CORRELATION_MODE` changed across the restart, held findings are reported at once and windows around the change may be evaluated with partial data. History features continue too: each source's latest records before the open windows are loaded from the database (at most 10,000 sources, as during normal operation), and the open windows' records extend them as they are scored again, so the features after a restart equal those of an uninterrupted run. The service logs how many sources and records it restored and how long it took; the query walks the `(source_id, timestamp)` index and took about 20 ms for 50 sources in a 200,000-record table.

What a first start judges: on a database without a checkpoint, each shard starts after its models' training records, so everything stored since training is judged, however many cycles that takes (see `DETECT_BACKLOG_MAX_SECONDS`). A shard that has no checkpoint while other shards have one, as when an instance first claims it later or its row was deleted, starts there too; findings stored meanwhile by other shards do not move its start.

Upgrading from a version without checkpoints: if findings are stored but there is no checkpoint for any shard, the first shard to start begins after the latest stored finding's window and treats records already stored as scored, instead of reporting everything since training again, and logs a warning. It keeps that starting point in its checkpoint, and every shard that starts later begins at the same place. Records that were stored but not yet scored when the old version stopped are skipped; to avoid that, stop ingestion before the detection service when upgrading.

### Several detection instances

Several `protego-cps detect --no-ingest` instances can share one database, for availability (a failed instance's sources are taken over) and for load (each detects part of the sources). Start and stop them at any time; no configuration names the instances. With the compose stack, `docker compose up -d --scale protego-cps=3`.

- **Shards.** Correlation needs every layer of a source in one place, so the sources are divided into 16 shards by a hash of their `source_id` (the first byte of its SHA-256, modulo 16; `cps_data.source_shard` computes it in PostgreSQL, and an index per record table lets an instance read only its shards' records). Each shard has its own checkpoint (`shard-0` to `shard-15` in `cps_data.detection_checkpoint`), and an instance runs one detection per shard it holds. The number of shards is fixed, which bounds the instances that can share the work at 16; more instances stand by and take over shards when others stop.
- **Leases.** An instance holds a shard while it holds the shard's lease in `cps_data.detection_leases`. Every third of `DETECT_LEASE_SECONDS` (default 30) a background thread renews its leases, records in `cps_data.detection_instances` that it runs, and claims shards whose leases expired or were released, up to its fair share: 16 divided by the instances running, rounded up. An instance holding more than its share, because another started, releases the excess after its current cycle. One that stops (SIGTERM) releases its shards at once. One that dies or hangs stops renewing: its leases expire after `DETECT_LEASE_SECONDS` and the others claim its shards within a further third of that. Lease times come from the database's clock, so the hosts' clocks do not matter.
- **Handover loses and repeats nothing.** The instance that claims a shard resumes from its checkpoint, as after a restart: it scores again the records of windows that were still open, restores history features and the replay check from stored records, and continues silence tracking, held findings and finding links from the checkpoint. Findings for a window evaluated again merge into the stored finding (see "Finding identity and revisions"), so they are neither duplicated nor alerted twice. Three instances that start one after another, rebalance and lose one of them store the same findings as one service on the same records (`tests/test_sharded_detection.py`, in memory and on PostgreSQL).
- **Fencing.** Every claim raises the shard's `fencing` value. An instance stores a shard's findings and checkpoint only while the lease still carries the value it claimed with, checked and locked in the same transaction. An instance that paused past its lease (a long garbage collection, a frozen virtual machine, a network partition) therefore cannot write over the instance that took its shard over: its write is refused, it logs that the shard is detected by another instance now, drops the shard and counts `protego_detection_leases_lost_total`.
- **Work that is not per source** runs on the instance holding shard 0: the whole-layer feed watch (see "Whole layers that stop"), which follows every shard's records; the alert exporters (see "Alerts"), so each alert is delivered once, not by every instance; and pruning with `RETENTION_DAYS`. While shard 0 changes hands, two instances may deliver the same alert; delivery stays at least once, and consumers deduplicate as described there.
- **New source ids** are limited per shard: each shard admits `DETECT_MAX_NEW_SOURCES` per window and reports its own `source_flood` finding (see "Floods of new source ids"), so a flood spread over all 16 shards is 16 findings and up to 16 times the setting in new sources per window.
- **Silence** of a source is judged against the records of every shard, not only its own: a source alone in its shard that stops sending in every layer is still reported while other sources send.
- **Log lines** written while an instance works on a shard end with the shard, for example `HIGH finding in window 2026-11-24T04:28:00: layers=sensor,network; opened incident 7a7b2c8da9cf [shard 4]`, which is what to look up in `cps_data.detection_leases` and the shard's row in `cps_data.detection_checkpoint`. The messages themselves are unchanged, so rules that match them keep matching. When an instance begins to detect shards (at start, or when it takes some over) it logs one line for all of them, `Detecting 16 more shard(s): 0, 1, ...; 16 resumed from a checkpoint: shard 4 (1 source layer(s) silent, 12 records of open windows scored again)`, naming only the shards with silent sources or records scored again; each shard's own lines about resuming are at DEBUG. The first readings outside a model's training range are noted once per instance and layer, not once per shard.
- **Metrics** are per instance. Sum `protego_sources_silent` and `protego_sources_outside_training` over the instances, and take the maximum of `protego_feed_lost`, `protego_source_flood`, `protego_detection_backlog` and `protego_detection_lag_seconds`. `protego_unowned_shards`, reported by every instance, counts the shards no instance has held for two lease periods: alert when it is above 0, since their sources are not being detected.

A single instance holds all 16 shards. Each shard's detection has a fixed cost per cycle beyond the work on its records; see "Availability and Scaling" for the measured cost.

Upgrading from a version with one detection service: stop it before starting the new version, since the old version knows nothing of leases. A new instance checks: on the first sharded start (no shard has a checkpoint yet), it watches the single service's checkpoint for two `DETECT_INTERVAL_SECONDS` plus 5 seconds, and if it is saved again meanwhile, logs that an earlier version is still running and exits with status 1, so its supervisor retries until the old service is stopped. A single service that is waiting for models saves nothing and is not noticed. Migration 0008 adds the shard function, the lease tables and an index per record table; the indexes are built with `CREATE INDEX CONCURRENTLY`, so ingestion keeps storing records while they are built (minutes on hundreds of millions of rows). Each shard starts from the single service's checkpoint with the state of its own sources, so nothing is reported again.

### Running ingestion separately

`protego-cps ingest` consumes Kafka and stores records without detecting, until SIGTERM or SIGINT (exit status 0). `--layer sensor|network|application`, repeatable, limits it to some layers; the default is all three. It needs no model keys, applies migrations like the other commands when `DB_AUTO_MIGRATE` is on, and exits with status 1 when a consumer fails so that the supervisor restarts it. Pair it with one or more `protego-cps detect --no-ingest` (see "Several detection instances").

```bash
# Detection only
protego-cps detect --no-ingest
# Two ingestion processes for the sensor topic (give it at least 2 partitions)
# and one for the other layers; each needs its own STATUS_PORT on a shared host
STATUS_PORT=8001 protego-cps ingest --layer sensor
STATUS_PORT=8002 protego-cps ingest --layer sensor
STATUS_PORT=8003 protego-cps ingest --layer network --layer application
```

`python -m protego_cps.ingestion.ingest_sensor_data` (and `ingest_network_data`, `ingest_application_data`) is equivalent to `protego-cps ingest --layer <layer>`.

### Training

`protego-cps train` trains every layer on the records stored in the last `TRAIN_WINDOW_HOURS` and fails without writing anything if any layer has fewer than `TRAIN_MIN_RECORDS`. Train on a period believed to be free of attacks: the threshold assumes the training data is normal.

With few training records, `DETECTOR_CONTAMINATION` has no effect. The deviation detector sets its threshold at that quantile of the last fifth of each source's training records; with fewer held-out records than about one over the setting (3,300 at the default 0.0003, which is some 17,000 training records per model, and ten times as many at 0.00003), the quantile is the most extreme held-out record or close to it, whatever the setting. On Tennessee Eastman's 500 training samples, and on other training sets of 500 to 3,600 samples (#115), 0.0003 and 0.00003 gave the same results, so the 0.00003 rows for Tennessee Eastman under "Evaluation on public datasets" say nothing about the setting. Such a model flags only what is more extreme than all of its held-out data, and more training data changes more than the threshold does: trained on 20 fault-free runs instead of one of the Tennessee Eastman data of Rieth et al., `dynamics` flagged 0.07% of normal readings instead of 1.7%, and its eTaPR F1 rose from 0.78 to 0.88, with no false alarm episode either way.

A model's threshold is set by the most extreme of its held-out training records, so a few attack records late in the training window set it above that attack: on the synthetic plant, 10 among 2,000 training records were enough (see "Adversarial evaluation"). How far a record deviates cannot tell an attack from the plant's own rare extremes (on BATADAL, a pump switching in attack-free data deviates 104 times as far as most records), but the model in service can, since it was trained on earlier data. When a model is in service, retraining is therefore guarded (#80):

- The model in service scores the new training records first, and those it rates as strong anomalies (at least twice as extreme as anything in its own held-out training data) are left out. The run logs a warning with their number, and the new model's provenance records their ids (`screened`), so `verify-model` and `train --reproduce` still check the same records.
- A new deviation model whose threshold lies more than `TRAIN_MAX_THRESHOLD_RISE` times further from normal than the one in service is refused: nothing is written, the models in service stay, and the command exits 1. On the synthetic plant, with 0.5% or more of the training records being the attack, the threshold rose 14 to 34 times (10 times at 0.1%); with clean data, at most 1.2 times. Between the two halves of each public dataset's attack-free training data, in either order, the recommended whole-plant relation model with lag features (`plant_dynamics`) moved by at most 5.1 times, but 6 of the 82 models compared moved by more than 10 times: per-stage models with a tag that barely varied in one half and not in the other, by up to 76 million times (HAI's stage P1 with relations and no lags). Retraining such a model can be refused although nothing is wrong: check the training window, then rerun with `--accept-threshold-change`.
- A new deviation model that could never flag a record is refused, whatever the options and on the first training too: when a held-out training record scores as far out as any value can (scores are bounded at 1e9), the threshold lies beyond every possible score, and the model would look healthy while detecting nothing (#116). Nothing is written and the command exits 1, naming the layer; check the training window and the feature definition for a field that takes extreme values. Every fit, `protego-cps evaluate` included, logs a warning in that case.
- After the plant deliberately changes how it runs (new setpoints, a new mode), the new operation looks anomalous to the old model too: retrain with `protego-cps train --no-screen`, and with `--accept-threshold-change` if the threshold check refuses, once the change is confirmed. The per-source training-range warning ("Outside the training range") is the usual sign that this is due.

Neither of the first two guards protects the first training, when no model is in service, nor a model in service that the trainer's key cannot verify (after a key rotation; the run logs it): train first on a period known to be free of attacks. Whatever the first training window holds becomes normal for that model and, through screening, for every later one, so an attacker active during commissioning, a faulty sensor or a test run left in the data is learned silently.

Nothing in the records alone tells such a window apart from normal operation, so the first training is not refused. Instead it reports what stands out (#105), as a warning naming the sources and fields, and in the model's signed provenance as `first_training` (absent from retrained models):

- `flagged_sources`: sources whose training records the new model itself flags at least 5 times as often as the other sources' records, with at least 5 flagged: unusual data concentrated in one source;
- `gaps`: a source's longest pause between records, when it is at least 60 times its median interval, with where it starts: part of the window is missing;
- `flat_lines`: a field of a source that holds one value for at least a quarter of the source's records and at least 100 records, while it takes other values elsewhere in the window, as a frozen or replaced sensor does; a field that never moves (a setpoint) is not reported.

Each list holds at most 10 entries, the most striking first, beside the full `count`, and the report also gives the number of records and sources and `flagged_share`, the share of all training records the new model flags. A finding is not proof of a problem: a source that legitimately runs differently from the others, or a planned stop, is reported too. Check each one, and retrain on another window if it was an attack, fault or test. The report needs no setting.

Physical limits per field (see "Physical limits") guard every training, the first included, independently of the data: records with impossible readings are left out.

### Finding identity and revisions

Each stored finding has `anomaly_layer` set to its significant layers (for example `sensor,network`; empty for a finding that only reports a silence) and `anomaly_details` holding the finding as JSON (window, severity, correlated flag, and per-layer counts, lowest scores and record ids).

A finding is identified by its source, window and correlation mode: `finding_id` is the SHA-256 of `protego-cps.finding.v1|source_id|window_start|window_end|mode` (hex), stored in a unique column. Evaluating the same window again, after a lost checkpoint, a replay or records that arrived late, therefore never stores a second finding. New evidence is merged into the stored one instead:

- the layers become the union of both, as do the silent layers (see "Sources that go silent") and the linked layers and findings (see "Across windows"), and severity, layer count and the correlated flag are recomputed;
- per layer, the stronger evidence is kept (a strong anomaly first, then the lower tail probability), and the anomalous record ids of both are listed, up to 100;
- `revision` increases and `revised_at` is set only when the content changes; identical evidence changes nothing.

The id leaves out the layers and the model versions on purpose: a late anomaly in another layer, or a retrained model, revises the finding rather than creating a second one. A late network anomaly in a window that already has a sensor finding turns that finding into a correlated, medium-severity finding at revision 2.

### Incidents

An anomaly that lasts many windows produces a finding per window. So that an operator is alerted once rather than once per window, each source's findings are grouped into incidents as they are stored (`cps_data.incidents`, and `incident_id` on each finding):

- a finding joins an incident of the same source when its window starts no more than `ALERT_INCIDENT_GAP_WINDOWS` windows after the incident's last window ends (or ends no more than that before its first window starts). With the default of 1, findings in consecutive windows, or with one quiet window between them, are one incident; with 0, only adjacent or overlapping windows are;
- otherwise the finding opens a new incident. Its id is the SHA-256 of `protego-cps.incident.v1|<finding_id of the opening finding>` (hex), so storing the same findings again, after a restart or a replay, gives the same incidents;
- an incident's severity is the highest of its findings', and it is correlated once any of its findings is.

Only a finding that opens an incident, or that raises the incident's severity or makes it correlated, is alerted on, whether it does so when it is stored or in a later revision. The other findings are stored in full, with `alert_revision` empty, and are not alerted on. Incidents are stored in the same transaction as the findings and the checkpoint, so a restart in the middle of an incident continues it without a second alert.

Late findings, from records that arrive late or from catching up on a backlog, join the incident they reach in time, which may then start earlier or end later. A late finding that falls between two incidents joins the earlier one; incidents are never merged, since both may already have been alerted on. An incident has no explicit end: it is over once no finding has joined it for the gap. Findings stored before this version belong to no incident and keep alerting per finding, so an incident running across the upgrade may alert once more. `ALERT_INCIDENT_GAP_WINDOWS=off` restores alerting on every finding.

The false alarm episodes reported by `protego-cps evaluate --dataset` are incidents with the default gap, grouped by the same code (`protego_cps.incidents`), so they are the alerts an operator would receive.

## Monitoring

`protego-cps detect` and `protego-cps ingest` serve status endpoints on `STATUS_BIND:STATUS_PORT` (default `127.0.0.1:8000`; `STATUS_PORT=0` disables them). They have no authentication and expose no record content. Keep them on loopback, or bind to a private interface reachable only by your monitoring system.

| Endpoint | Meaning |
|----------|---------|
| `/healthz` | Detection: 200 while the detection loop has completed a cycle within the last `max(3 x DETECT_INTERVAL_SECONDS, 60s)`; otherwise 503. Ingestion: 200 while the process runs (it exits when a consumer fails) |
| `/readyz` | 200 when live, every layer has a verified model (detection only) and every consumer the process runs is up; otherwise 503 with a JSON list of the failing checks. While the records of a layer have stopped arriving (see "Whole layers that stop"), a ready detection service still answers 200, with `status` `degraded` and the layers in `feed_lost`. It is `degraded` too, with the layers in `models_altered`, while a model file in use no longer matches its manifest on disk (see "Model integrity"). Detection is ready only while its leases were renewed within `DETECT_LEASE_SECONDS` (check `leases`); `shards` gives how many shards it detects (`owned`) and how many no instance has held for two lease periods (`unowned`) |
| `/metrics` | Prometheus text format |

### Prometheus with docker compose

In the compose stack the status endpoints listen on loopback inside each container, so nothing outside the container can reach them. `docker-compose.monitoring.yml` adds a Prometheus that scrapes the ingestion and detection services (`monitoring/prometheus.yml`, every 30 seconds, jobs `protego-ingest` and `protego-detect`):

```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
# or set COMPOSE_FILE=docker-compose.yml:docker-compose.monitoring.yml in .env,
# so that every compose command uses both files (add docker-compose.tls.yml too
# with TLS; see "Kafka with TLS and SCRAM authentication")
```

- Both services also join `monitoring`, an internal network that only Prometheus shares, and bind their status endpoints to their own address on it (`STATUS_BIND=facing:ingest-status` and `facing:protego-cps-status`, their aliases on that network). The network has no route out and no address for the Docker host (`com.docker.network.bridge.gateway_mode_ipv4=isolated`).
- The endpoints have no authentication, so this keeps them reachable from Prometheus only: not from Kafka, PostgreSQL, the trainer or any other container on the default network, and not from the host. That was checked against a running stack on Docker Engine 29.9. On an engine without that network option, processes on the Docker host could reach the endpoints through the network's address; check yours with `curl -m 3 http://<monitoring address of ingest>:8000/metrics` from the host, which must fail. No host port is published for them in any case.
- Prometheus's own interface (`http://127.0.0.1:9090`) has no authentication either, so it is published on loopback only, through a separate network. To reach it from elsewhere, use an SSH tunnel or a reverse proxy with authentication rather than publishing it more widely. Metrics are kept for `PROMETHEUS_RETENTION` (default `15d`) in the `prometheus_data` volume.
- Prometheus is pinned by digest, like the other images; when updating it, take a release at least two weeks old.
- The container health checks are unchanged: `protego-cps-health --service` connects to the address the endpoints are bound to.
- Several detection instances (`docker compose up -d --scale protego-cps=3`, see "Several detection instances") are all scraped: the replicas share the alias `protego-cps-status`, each binds its own address on the monitoring network, and Prometheus looks the alias up every 30 seconds and scrapes every address behind it. The `instance` label is that address, which changes when a container is recreated, so aggregate over the job instead of naming instances: `sum(protego_detection_shards_owned{job="protego-detect"})` is 16 when every shard is detected, and the sums and maxima listed under "Several detection instances" work the same way. Checked on a running stack with three replicas: three targets up, 16 shards between them, and the endpoints still unreachable from the host and from the other containers.

To scrape from an existing Prometheus elsewhere instead, the endpoints have to leave the host: bind them to a private interface reachable only by that Prometheus, never to a public one.

`protego-cps-health --service` checks `/readyz` and is the image's `HEALTHCHECK`, so a detection container reports unhealthy until models are trained, and an ingestion container until its consumers are up. Without `--service`, `protego-cps-health` checks database connectivity, a Kafka metadata request (skip with `--skip-kafka`) and the runtime directories, and reports mock mode explicitly.

Metrics (all prefixed `protego_`):

| Metric | Labels | Use |
|--------|--------|-----|
| `messages_consumed_total`, `records_stored_total` | layer | Ingestion throughput |
| `records_duplicate_total` | layer | Redelivered messages already stored |
| `event_times_replaced_total` | layer, reason | Records stored at the ingest time because their event time was more than `INGEST_MAX_PAST_SKEW_SECONDS` before it (`past`) or five minutes after it (`future`): check the producers' clocks |
| `records_repeated_total` | layer | Records repeating earlier records of their source, singly or as a run (see "Replayed readings"): investigate the sources the warning names |
| `records_beyond_limits_total` | layer | Records with a reading beyond its field's configured physical limits (see "Physical limits"): a fault or an attack at the sources the warning names |
| `records_outside_range_total` | layer | Records with a reading outside the training range of a field with a range alert (see "Range alerts"): an attack or a fault at the sources the warning names, or operation the training did not cover |
| `records_stuck_total` | layer | Records with a field that has held its value for longer than it ever did in training (see "Stuck values"; only with `STUCK_VALUE_FACTOR` set): a frozen sensor or signal at the sources the warning names, or a field that holds still for longer than training showed |
| `records_disagreeing_total` | layer | Records in which two paired fields disagree by more than they ever did in training (see "Paired fields"; only with a `pair_check` in the feature definition): one of the two readings changed or misreported at the sources the warning names, or a pair that relates differently than training showed |
| `records_late_total` | layer | Records kept with an event time more than one correlation window before ingestion |
| `messages_rejected_total` | layer, reason | Malformed or hostile input |
| `last_batch_stored_timestamp_seconds` | layer | Stalled ingestion: alert when old |
| `consumer_up` | layer | Consumer state |
| `model_loaded` | layer, key_id | Shared model in use, and the key that signed it |
| `model_trained_timestamp_seconds` | layer | Shared model age |
| `class_model_loaded` | layer, device_class, key_id | Device class models in use |
| `model_rejected_total` | layer, reason | Model files (shared or class) failing verification, or whose key was removed: investigate immediately. Reasons: `untrusted_key`, `bad_signature` (also any changed manifest field), `model_hash` (changed model bytes), `renamed`, `unsupported_manifest` (also the manifests of versions before 0.1.0), `missing_manifest`, `unreadable_manifest`, `size_limit`, `metadata_mismatch` (signed layer, class, format or features differ from the configuration), `untrusted_type` (the model file holds a type outside the allowed list), `unreadable_model`, `bundle_mismatch` (the pipeline differs from its signed metadata), `missing_model`, `revoked` |
| `model_file_altered` | layer | Model files in use that no longer match their signed manifest on disk (see "Model integrity"): alert on it; the next restart would leave the layer without a model |
| `records_scored_total`, `record_anomalies_total` | layer | Per-record anomaly rate |
| `sources_outside_training` | layer | Sources warned about for running outside their model's training range now (see "Outside the training range") |
| `records_outside_training_total` | layer | Records with a reading outside the range of their model's training data, for every model (see "Outside the training range"); retrain on data that covers the new operation when its share keeps rising |
| `relation_outside_records_total` | layer | Records with readings outside a relation model's training regime, judged by values instead (see "Outside the training regime") |
| `relation_rounded_records_total` | layer | Records that relation models saw reported with fewer decimals than in training (see "Relations between tags"); retrain when it keeps rising |
| `findings_total` | severity, correlated | New findings stored |
| `sources_silent` | layer | Sources sending nothing in the layer now while records keep arriving from elsewhere (see "Sources that go silent") |
| `source_silences_total` | layer | Times a source was found silent in the layer |
| `feed_lost` | layer | 1 while no record of the layer has arrived for `FEED_LOSS_WINDOWS` windows (see "Whole layers that stop"): alert on it |
| `feed_losses_total` | layer | Times the records of a layer stopped arriving altogether |
| `source_flood` | | 1 while records of new source ids beyond `DETECT_MAX_NEW_SOURCES` are not judged (see "Floods of new source ids"): alert on it |
| `source_floods_total` | | Times more new source ids appeared within a window than `DETECT_MAX_NEW_SOURCES` allows |
| `source_flood_records_total` | layer | Records not judged because their source id was new and the window's allowance was used up |
| `records_scoring_failed_total` | layer | Stored records skipped because scoring them raised an error (see "Records that cannot be scored"): alert on any increase |
| `finding_revisions_total` | escalated | Findings revised by later evidence; `escalated="true"` when severity rose |
| `incidents_total` | event | New findings that `opened` an incident or `joined` one (see "Incidents"); the ratio shows how much grouping saves |
| `detection_cycles_total`, `last_detection_cycle_timestamp_seconds` | | Detection loop progress |
| `detection_backlog`, `detection_lag_seconds` | layer; none | 1 while a layer is catching up; how far window closing is held behind the clock. Alert when the lag keeps growing |
| `detection_shards_owned`, `detection_instances` | | Shards this instance detects; detection instances running, as it last saw (see "Several detection instances") |
| `unowned_shards` | | Shards no instance has held for longer than two lease periods: their sources are not detected. Alert when above 0 |
| `detection_leases_lost_total`, `detection_lease_failures_total`, `detection_last_lease_renewal_timestamp_seconds` | | Shards lost to another instance because this one renewed too late; failed renewals (database errors); last renewal |
| `alerts_published_total`, `alert_errors_total` | | Alerts delivered to Kafka; failed attempts (retried) |
| `alerts_delivered_total`, `alert_delivery_errors_total` | exporter | Alerts delivered per destination (`kafka`, `syslog`, `stix`); failed attempts (retried) |
| `alerts_pending`, `alert_oldest_pending_seconds` | exporter | Alerts not yet delivered and the age of the oldest: alert when it keeps rising |
| `alerts_expired_total`, `alerts_failed_total` | exporter | Alerts dropped after `ALERT_MAX_AGE_HOURS`, or rejected as invalid by the destination |

## Alerts

With `ALERT_TOPIC` set (the compose stack uses `cps_alerts`), findings of at least `ALERT_MIN_SEVERITY` are published to that Kafka topic after they are stored. Messages are keyed by `source_id`, so one source's alerts stay in order (feed events by `feed:` and their layer), and carry a `finding_id` header. A finding is published when it opens an incident or raises the incident's severity or makes it correlated (see "Incidents"), either when it is stored or, with a higher `revision`, when later evidence does so; other findings and revisions update the database only. Consumers should deduplicate on `(finding_id, revision)` and group alerts by `incident_id`. The first alert of an incident can be an escalation (`alert_reason` `escalated`), or have a revision above 1, when what came before was below `ALERT_MIN_SEVERITY`. With `ALERT_INCIDENT_GAP_WINDOWS=off`, every finding is published when it is first stored, and again when later evidence raises its severity or makes it correlated.

Delivery is at least once. Alerts are sent from the stored findings, not from memory: each finding records the revision worth alerting on (`alert_revision`) and when it was stored, and `cps_data.alert_deliveries` records, per exporter, the revision last delivered. A publisher task, woken after each detection cycle that stores findings and at least every 5 seconds, sends every pending alert oldest first and records the delivery only after the broker acknowledges it. So:

- a crash between storing a finding and publishing it, a broker outage, or a restart delays alerts; they are sent, in order, once the broker is reachable;
- an alert acknowledged just before a crash, but not yet recorded, is sent once more with the same `finding_id` and `revision`, which consumers drop;
- delivery problems never stop detection. Broker errors, timeouts and authorization failures are retried with backoff from 1 to 60 seconds and counted in `protego_alert_errors_total`. Only an alert the broker rejects as invalid (for example too large) is marked failed and skipped, so it cannot block the rest, and is counted in `protego_alerts_failed_total`;
- alerts still pending `ALERT_MAX_AGE_HOURS` after their finding was stored are dropped (`protego_alerts_expired_total`) rather than sent late after a long outage. Set it to 0 to keep trying forever.

The topic must exist or the broker must create topics on first use, as the compose stack's does. On such a broker the first alert finds no topic yet: the Kafka client's line about it is logged once at INFO (`Topic cps_alerts does not exist yet; ...`), the broker creates the topic and the alert is delivered. On a broker that does not create topics, every attempt fails with `UnknownTopicOrPartitionError` after the request timeout and is retried as above, the client logs `ERROR aiokafka.cluster: Topic cps_alerts not found in cluster metadata` many times a second while an attempt lasts, and no alert leaves until the topic is created; detection goes on meanwhile (#147).

Alert on `protego_alert_oldest_pending_seconds` rising (a stuck exporter) and on `protego_alerts_pending` growing. The database stays the record of truth: every finding is in `cps_data.anomalies` whether or not its alert was delivered. Upgrading marks findings stored by earlier versions as delivered (`status` `migrated`), since those versions published them directly. Setting `ALERT_TOPIC` later, or lowering `ALERT_MIN_SEVERITY`, sends the findings that become eligible and are younger than `ALERT_MAX_AGE_HOURS`.

Alert format (`schema` is `protego-cps.alert.v1`; fields may be added within v1, and any change to existing fields gets a new schema name):

```json
{
  "schema": "protego-cps.alert.v1",
  "kind": "anomaly",
  "finding_id": "5c1f0e...",
  "revision": 1,
  "detected_at": "2026-01-01T12:02:00",
  "source_id": "plc-7",
  "device_class": "boiler",
  "severity": "high",
  "correlated": true,
  "window_start": "2026-01-01T12:00:00",
  "window_end": "2026-01-01T12:01:00",
  "layers": ["sensor", "network", "application"],
  "silent_layers": [],
  "linked_layers": [],
  "linked_findings": [],
  "per_layer": {"sensor": {"count": 1, "records": 5, "min_score": -0.08, "p_value": 0.01, "strong": false, "repeated": 0, "beyond_limits": 0, "outside_range": 0, "stuck": 0, "disagreeing": 0, "record_ids": [1042]}},
  "model_versions": {"sensor": "2026-01-01T00:00:05"},
  "model_runs": {"sensor": "3f6c1e..."},
  "incident_id": "9a40d2...",
  "alert_reason": "opened",
  "feed_id": null
}
```

`kind` is `anomaly` for findings about a source (and for findings stored before kinds existed), or `feed_lost` or `feed_restored` for the loss and recovery of a whole layer's feed (see "Whole layers that stop"). A feed event has `source_id`, `device_class` and `incident_id` null, its layer in `layers`, the time without records as its window, empty `per_layer`, `alert_reason` equal to its kind, and `feed_id`: the `finding_id` of the loss, which its recovery shares (null for anomalies). A loss is `high`, its recovery `low`; both are alerted on each, outside incidents, and delivered by every exporter whatever `ALERT_MIN_SEVERITY` is, so a recovery always follows its loss.

`kind` is `source_flood` when more source ids never seen before appeared within a window than `DETECT_MAX_NEW_SOURCES` allows (see "Floods of new source ids"). Such a finding is `high`, has `source_id`, `device_class`, `incident_id` and `feed_id` null, the layers with records that were not judged in `layers`, the time from the first such record to the latest as its window, empty `per_layer`, `alert_reason` `source_flood`, and `flood`: `records` and `records_by_layer` (not judged so far), `sources` (their distinct source ids; a lower bound when `sources_exact` is false), `sample_sources` (up to 10 of them) and `max_new_sources`. It is alerted on once, outside incidents, when the flood is noticed, with the counts so far; the stored finding keeps counting, as later revisions that are not alerted on, until the flood ends. `flood` is null for the other kinds. It is keyed `flood` on the alert topic.

`kind` is `scoring_failed` when stored records could not be scored because scoring them raised an error (see "Records that cannot be scored"). Such a finding is `high`, has `source_id`, `device_class`, `incident_id` and `feed_id` null, the layer in `layers`, the event times of the first and last such record as its window, empty `per_layer`, `alert_reason` `scoring_failed`, and `unscored`: `records` (how many were skipped), `sources` (how many sources sent them), `sample_sources` and `record_ids` (up to 10 of each) and `errors` (the types of the errors, never their text). There is one per layer and detection cycle with such records, alerted on once, outside incidents. `unscored` is null for the other kinds. It is keyed `scoring:<layer>` on the alert topic.

`incident_id` is the finding's incident, and `alert_reason` is `opened` when the finding opened it or `escalated` when it raised the incident's severity or made it correlated; both are null with `ALERT_INCIDENT_GAP_WINDOWS=off` and for findings stored before incidents existed. `silent_layers` lists the layers the source sent nothing in during the window while records kept arriving from other sources or its other layers (see "Sources that go silent"); it is empty otherwise, and missing in findings stored before it existed. `linked_layers` lists the layers significant in the source's findings in nearby windows that count towards this one's correlation and severity, and `linked_findings` their `finding_id`s (see "Across windows"); both are empty otherwise. `device_class` is the source's class from `DEVICE_CLASSES_FILE`, or null when the source has none. `model_versions` gives, per layer, when the model that scored the source's records was trained: its class model if one was in use, otherwise the shared model. `model_runs` gives, per layer, that model's training run (see "Model provenance"), or null for a model trained before runs were recorded.

Times are UTC. All findings, including those below `ALERT_MIN_SEVERITY` and those not alerted on, are stored in `cps_data.anomalies` with the same fields in `anomaly_details`; incidents are in `cps_data.incidents`.

The same alerts can also go to a SIEM over syslog and to a threat-intelligence platform as STIX 2.1, below. Each destination is a further exporter over the same stored alerts, with its own delivery records (`exporter` `syslog` or `stix`): each gets the at-least-once delivery, ordering, backoff, `ALERT_MAX_AGE_HOURS` expiry and per-exporter metrics described above, and a slow or unreachable destination never holds back another, or detection. `ALERT_MIN_SEVERITY` applies to all of them, and each exports only alertable findings: those that open or escalate an incident, and feed events.

### Viewing findings and incidents

`protego-cps findings` and `protego-cps incidents` show the latest findings and incidents, newest first, without changing anything. In the compose stack they run in the `view` service, as `protego_viewer`, which can read findings and incidents and nothing else:

```bash
docker compose --profile view run --rm view findings
docker compose --profile view run --rm view findings --min-severity medium --since 24h
docker compose --profile view run --rm view findings --source plc-7 --json
docker compose --profile view run --rm view incidents --limit 50
```

- `--limit N`: at most N, newest first (1 to 1000, default 20).
- `--since AGE_OR_TIME`: only those whose window (for incidents, the last window) ends after an age such as `30m`, `24h` or `7d`, or after an ISO 8601 time (UTC unless it has an offset).
- `--min-severity low|medium|high`, `--source SOURCE_ID`, and for findings `--kind anomaly|feed_lost|feed_restored|source_flood|scoring_failed`. Filters combine.
- `--json`: one JSON object per line. A finding is printed in the alert format (`protego-cps.alert.v1`, see "Alerts"), whatever was alerted; an incident with `incident_id`, `source_id`, `severity`, `correlated`, `findings` (its number of findings), `first_window_start` and `last_window_end`. Without it, a table; control characters in stored text are shown as `?`, so a crafted source id cannot drive the terminal.

The queries run in read-only transactions, so the commands cannot write even as a role that could. Outside compose, give them a login in `protego_view` (see "Database roles"). They exit 0, also when nothing matches, 2 on invalid arguments or configuration, and 4 when the database cannot be reached.

Findings and incidents are in PostgreSQL (`cps_data.anomalies`, one row per finding with the alert fields in `anomaly_details`, and `cps_data.incidents`), and alerts go to the alert topic and any configured exporter. In the compose stack, run these queries inside the PostgreSQL container, in a read-only session, so a mistyped statement cannot change anything (the container's superuser is the database owner):

```bash
docker compose exec -T -e PGOPTIONS='-c default_transaction_read_only=on' postgres \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' < findings.sql
```

The latest findings (`findings.sql`), feed events included:

```sql
SELECT anomaly_details->>'window_start' AS window_start,
       coalesce(anomaly_details->>'source_id', '(feed)') AS source,
       anomaly_details->>'kind' AS kind,
       anomaly_details->>'severity' AS severity,
       anomaly_details->>'correlated' AS correlated,
       anomaly_layer AS layers,
       revision,
       left(incident_id, 12) AS incident
FROM cps_data.anomalies
ORDER BY id DESC
LIMIT 20;
```

The latest incidents:

```sql
SELECT left(incident_id, 12) AS incident, source_id, severity, correlated,
       findings, first_window_start, last_window_end
FROM cps_data.incidents
ORDER BY last_window_end DESC
LIMIT 20;
```

`SELECT jsonb_pretty(anomaly_details) FROM cps_data.anomalies WHERE finding_id = '...'` shows one finding in full: the fields of the alert format below, including the per-layer counts and the ids of its anomalous records. Outside compose, connect as a role that can read findings (`protego_detect`'s members can; see "Database roles") and keep the session read-only the same way.

The alerts published to the alert topic (`ALERT_TOPIC`, `cps_alerts` in compose), from the first one on, keyed by source; it waits for new ones until stopped with Ctrl-C:

```bash
docker compose exec kafka /opt/kafka/bin/kafka-console-consumer.sh \
  --bootstrap-server localhost:9092 --topic cps_alerts --from-beginning \
  --formatter-property print.key=true
```

Only findings of at least `ALERT_MIN_SEVERITY` that open or escalate an incident are published (see "Alerts"), so the topic holds fewer entries than the table. With `docker-compose.tls.yml`, the broker's plaintext listener is `127.0.0.1:9095` inside its container; use `--bootstrap-server 127.0.0.1:9095` there.

### Syslog and CEF

With `ALERT_SYSLOG_URL` set, each alert is one RFC 5424 message: `APP-NAME` `protego-cps`, `MSGID` `finding`, `HOSTNAME` from `ALERT_SYSLOG_HOSTNAME`, facility `ALERT_SYSLOG_FACILITY`, severity 2 (critical) for high findings, 4 (warning) for medium and 5 (notice) for low, and no structured data (that would need an IANA private enterprise number). The message is a CEF event, or with `ALERT_SYSLOG_FORMAT=json` the alert JSON above.

- **TLS** (`tls://`, RFC 5425): TLS 1.2 or later, the receiver's certificate verified against `ALERT_SYSLOG_CAFILE` and its name against the URL's host, with a client certificate when `ALERT_SYSLOG_CERTFILE` is set, and octet-counting framing. Certificates are verified strictly (Python 3.13 and later, including the image): a private CA's certificates need the usual key identifier extensions, as certificates issued by standard CA tools have; the same applies to the TAXII collection. Syslog over TLS has no acknowledgement, so an alert counts as delivered once the connection is still healthy after it was written: the connection is checked before the next batch is sent and at least every 5 seconds. If the receiver reset or closed it by then, the alerts written since the last check are sent again on a new connection, so a SIEM may see an alert twice; deduplicate on `externalId` and `cn1`.
- **UDP** (`udp://`, RFC 5426): only when set explicitly, for labs. An alert counts as delivered when sent, so a lost datagram is lost, and anyone on the path can read or forge messages. The service warns at startup. Messages over 8 KB are not sent over UDP (counted as failed).

CEF is the contract with SIEM content:

`CEF:0|Protego|Protego CPS|<version>|<signatureId>|<name>|<severity>|<extensions>`

| CEF | Value |
|-----|-------|
| signatureId | `protego-cps:` and the finding's layers in fixed order joined with `+`, for example `protego-cps:sensor+network`; for feed events `protego-cps:feed_lost` or `protego-cps:feed_restored`; for a source flood `protego-cps:source_flood`; for records that could not be scored `protego-cps:scoring_failed`. The 11 possible values are stable, so rules can key on them |
| name | `Correlated CPS anomaly (sensor, network)` or `CPS anomaly (sensor)`; for feed events `CPS data feed lost (sensor)` or `CPS data feed restored (sensor)`; for a source flood `CPS source flood (sensor, network)`, with the layers whose records were not judged; for records that could not be scored `CPS records not scored (sensor)` |
| severity | low 3, medium 6, high 9 |
| rt | when this revision was detected (a later revision's own time), ms since the epoch |
| start, end | the window (for feed events, the time without records), ms since the epoch |
| externalId | `finding_id` |
| cat | `correlated`, `single-layer`, `feed` for feed events, `flood` for a source flood, or `scoring` for records that could not be scored |
| cn1 / cn1Label | revision / `revision` |
| cs1 / cs1Label | `source_id` (empty for feed events) / `sourceId` |
| cs2 / cs2Label | layers, comma-separated / `layers` |
| cs3 / cs3Label | device class, or empty / `deviceClass` |
| cs4 / cs4Label | correlation mode / `correlationMode` |
| cs5 / cs5Label | `incident_id` / `incidentId`: group a source's alerts as one episode on it |
| cs6 / cs6Label | `alert_reason` / `alertReason` (`opened` or `escalated`, or for feed events their kind) |
| dvchost | the Protego host (`ALERT_SYSLOG_HOSTNAME`) |
| msg | one line: severity, source, layers and window; for feed events, since when no records have arrived |

`source_id` is not put in `shost` or `src`: it names a device or service, not necessarily a host or address, and SIEMs treat those fields as network identifiers. Escaping follows the CEF specification: header values escape `\` and `|` (and carry no line breaks), extension values escape `\`, `=`, and CR and LF as `\r` and `\n`; every value is cut to 1023 characters. This is applied to every field, whatever it holds.

Most SIEMs parse CEF over syslog without configuration: point a TLS syslog input (for example rsyslog `imtcp` with `StreamDriver.Mode="1"`, syslog-ng `network(transport("tls"))`, or the SIEM's own collector) at port 6514 with a server certificate the detection service trusts, and set `ALERT_SYSLOG_URL` and `ALERT_SYSLOG_CAFILE`.

### STIX 2.1

With `ALERT_TAXII_URL` or `ALERT_STIX_DIR` set, incidents are exported as STIX 2.1 for threat-intelligence platforms such as OpenCTI and MISP. One Protego incident is one STIX `incident` object. Each alertable finding of the incident publishes it again: the same id, a later `modified`, and the findings so far, which is how STIX versions an object. A platform that keeps the latest version sees the whole episode; findings that join an incident without escalating it are not exported. A finding stored without an incident (before incidents existed, or with `ALERT_INCIDENT_GAP_WINDOWS=off`) is exported as an incident of its own, keyed by its `finding_id`.

A loss of a layer's feed (see "Whole layers that stop") is a STIX `incident` of its own, published when the loss is noticed and again, as a later version with the same id, when records come back. Its property extension is a second one, [docs/stix/feed-extension-v1.json](docs/stix/feed-extension-v1.json), with its own `extension-definition` in the bundle: `feed_id`, `layer`, `state` (`lost` or `restored`), `since` (the last records before the loss), `lost_detected_at` and, once restored, `restored_at`.

Records that could not be scored (see "Records that cannot be scored") are an `incident` of their own too, one per layer and detection cycle, published once. Its property extension is a fourth one, [docs/stix/scoring-failure-extension-v1.json](docs/stix/scoring-failure-extension-v1.json): `failure_id` (the `finding_id`), `layers`, `first_record`, `last_record`, `records`, `sources`, `sample_sources`, `record_ids` and `errors`.

A flood of new source ids (see "Floods of new source ids") is likewise an `incident` of its own, published once, when the flood is noticed. Its property extension is a third one, [docs/stix/source-flood-extension-v1.json](docs/stix/source-flood-extension-v1.json): `flood_id` (the `finding_id`), `layers`, `since`, `until`, `max_new_sources`, and the `records` and `sources` not judged so far, with `sources_exact` and `sample_sources`.

Each bundle holds the `identity` of the Protego project and the `extension-definition` of the incident's property extension, both fixed; the `identity` of this instance (`ALERT_STIX_IDENTITY`), which creates the incidents; and the `incident`, with `name`, `description` and the extension. The extension's JSON schema is [docs/stix/incident-extension-v1.json](docs/stix/incident-extension-v1.json): `incident_id`, `source_id`, `device_class` (when there is one), `severity` and `correlated` (the highest of the alerted findings), `first_window_start`, `last_window_end`, and `findings`, one entry per alerted finding with its `finding_id`, `revision`, `alert_reason`, window, layers, severity and `correlated`. There are no `grouping`, `sighting` or `indicator` objects: a sighting must refer to an indicator or malware, which Protego does not have.

Ids are derived from the incident (UUIDv5 under the project's namespace), so re-deliveries, replays and restarts never create new objects. STIX says object ids SHOULD be UUIDv4; that is the one recommendation not followed, on purpose. The tests run every generated bundle through the OASIS `stix2-validator` in strict mode, with only that check disabled.

- **TAXII**: the objects are posted to `<ALERT_TAXII_URL>objects/` with the TAXII 2.1 media type, with a bearer token or basic authentication, over TLS verified against `ALERT_TAXII_CAFILE`. A 2xx response is delivery. A 400, 413, 415 or 422, or a status reporting failed objects, is a rejection: the alert is counted as failed and not sent again. Anything else (an outage, a timeout, 401, 403, 5xx) is retried. Redirects are not followed, so credentials never go to another address. The standard `HTTPS_PROXY` and `NO_PROXY` variables apply.
- **Directory**: each incident version is written to `ALERT_STIX_DIR` as `<incident id>--<modified>.json`, readable by the service's user only (the directory is created with mode 0700), written to a temporary file, fsynced and renamed, so a reader never sees half a file. Writing the same version again gives the same file. Move the files to the other network and import them there as STIX 2.1 bundles.

On the platform, create a TAXII 2.1 collection that accepts writes, with a dedicated account allowed to write to that collection only, and set `ALERT_TAXII_URL` to the collection's URL (`https://<server>/<api root>/collections/<id>/`) and `ALERT_TAXII_TOKEN_FILE` (or `ALERT_TAXII_USER` and `ALERT_TAXII_PASSWORD_FILE`) to that account's credentials. Platforms that only read from TAXII servers, rather than accept posts, need the directory output and their file import instead. The exporter was tested against a minimal TAXII 2.1 endpoint, not against a particular platform.

With compose, the URLs, formats, `ALERT_SYSLOG_HOSTNAME` and `ALERT_STIX_DIR` are passed through from `.env`. The detection service mounts the `stix_bundles` volume at `/app/stix`, owned by the service's user (uid 10001), so `ALERT_STIX_DIR=/app/stix` in `.env` is all the directory output needs; `docker compose cp protego-cps:/app/stix ./stix` copies the files out. To write them to a host directory instead, mount it at `/app/stix` in an override, owned by uid 10001 (`sudo install -d -o 10001 -g 10001 -m 700 ./stix`), since a host directory keeps its own owner. Certificates and the token are files, mounted into the detection service (uid 10001 must be able to read them), for example in a `docker-compose.override.yml`:

```yaml
services:
  protego-cps:
    environment:
      ALERT_SYSLOG_CAFILE: /run/secrets/siem-ca.pem
      ALERT_TAXII_TOKEN_FILE: /run/secrets/taxii-token
    volumes:
      - ./siem-ca.pem:/run/secrets/siem-ca.pem:ro
      - ./taxii-token:/run/secrets/taxii-token:ro
```

## Schema migrations

The database schema is defined by numbered SQL migrations shipped with the application (`src/protego_cps/storage/migrations/`). `protego-cps migrate` applies any that are missing and records them in `cps_data.schema_migrations`. One process at a time applies migrations, holding a PostgreSQL advisory lock for the whole run while the others wait for it, so services starting at the same time apply each migration exactly once. Each migration runs in its own transaction, except one whose first line is `-- protego: no-transaction` (0008), which runs statement by statement so that it can build indexes concurrently, without blocking writes; each of its statements can run again if the migration stops part way, and an index left invalid by a failed build is built again. Databases created by the earlier `database_setup.sql` script are adopted: the baseline migration only creates what is missing.

By default `protego-cps detect` and `train` run the migrations at startup, which needs a user allowed to change the schema. For least privilege, use the database roles below, set `DB_AUTO_MIGRATE=false` for the services, and run `protego-cps migrate` as the migrator during deployments.

### Database roles

`roles.sql` (shipped in the package; `protego-cps roles --print` prints it) creates one group role per service and grants each only what it uses, so a compromised service cannot change what the others rely on:

| Role | Used by | Privileges on `cps_data` |
|------|---------|--------------------------|
| `protego_migrate` | `protego-cps migrate` | Owns the schema and its tables |
| `protego_ingest` | `protego-cps ingest` | `INSERT` on the record tables, and `SELECT` on their `id` column only |
| `protego_detect` | `protego-cps detect --no-ingest` | `SELECT` on the record tables; `SELECT, INSERT, UPDATE` on `anomalies`, `incidents`, `detection_checkpoint` and `alert_deliveries`; `SELECT, UPDATE` on `detection_leases` and `SELECT, INSERT, UPDATE, DELETE` on `detection_instances` (see "Several detection instances") |
| `protego_train` | `protego-cps train` | `SELECT` on the record tables |
| `protego_prune` | `protego-cps prune` | `SELECT, DELETE` on the record tables, `anomalies` and `incidents` (deliveries follow their findings, and incidents are deleted with their last finding) |
| `protego_view` | `protego-cps findings`, `protego-cps incidents` | `SELECT` on `anomalies` and `incidents` only: not the records, the checkpoint or alert deliveries |

The detection role cannot write records, the trainer cannot write findings, ingestion cannot read records or touch findings, and the viewer can only read findings and incidents. `tests/test_database_roles.py` checks the exact privileges of each role and that each service's operations succeed or are refused accordingly.

`protego-cps roles` applies `roles.sql` through the configured connection, and with `--login NAME=SERVICE:PASSWORD_FILE` creates or updates the login role each service connects as. It needs the database owner or a superuser, and it is idempotent, so run it after `protego-cps migrate` and again after every upgrade that adds migrations. The compose stack does this in `db-init`; for a manual deployment:

```bash
# As the database owner (DB_USER/DB_PASSWORD of a superuser or CREATEROLE role)
protego-cps migrate
protego-cps roles --create-passwords \
  --login protego_migrator=migrate:/etc/protego/db/migrator \
  --login protego_ingester=ingest:/etc/protego/db/ingester \
  --login protego_detector=detect:/etc/protego/db/detector \
  --login protego_trainer=train:/etc/protego/db/trainer \
  --login protego_pruner=prune:/etc/protego/db/pruner \
  --login protego_viewer=view:/etc/protego/db/viewer

# Then each service with its own login, for example
DB_USER=protego_detector DB_PASSWORD_FILE=/etc/protego/db/detector DB_AUTO_MIGRATE=false \
  protego-cps detect --no-ingest
```

- Each login gets its password from its file (`--create-passwords` writes a random one, mode 0600, to each missing file and never overwrites one), loses any superuser or other elevated attribute, and ends up a member of exactly its service's group role: memberships granted by hand are revoked. Passwords are hashed with SCRAM-SHA-256 on the client, so the server, and its statement log, only ever see the hash. Running it again with a changed file rotates that password.
- A `migrate` login acts as `protego_migrate` (`SET role`), so tables added by later migrations belong to the group role too. Until `roles` runs again after such a migration, the services are refused access to new tables and fail loudly.
- The detection service with `protego_detect` cannot delete: run it with `RETENTION_DAYS=0` and schedule `protego-cps prune` as the pruner (the compose stack's `pruner`). Granting `protego_prune` to the detector as well keeps in-service retention, at the cost of a detector that can delete records.
- With the detect role, run ingestion separately (`detect --no-ingest` plus `protego-cps ingest`), since one process cannot hold both roles.

#### Upgrading a compose stack that used the owner everywhere

Stacks from before `db-init` connected every service as `DB_USER`. Upgrading keeps the data and needs no SQL:

```bash
git pull origin main
docker compose up -d --build
scripts/check-compose-roles.sh
```

`db-init` applies pending migrations, then `roles.sql`, which makes `protego_migrate` the owner of the schema and its tables, creates the service logins, and writes their passwords. The old detection container is replaced by `ingest` and `protego-cps` (`detect --no-ingest`); committed Kafka offsets and the detection checkpoint carry over, so ingestion and detection resume where they stopped. If `RETENTION_DAYS` was set, start the pruner with `--profile retention`, since the detection service no longer deletes. The check script reports the schema owner and record counts, to compare with the counts before the upgrade.

## Retention

`protego-cps prune --days N` deletes records and findings older than N days. With `RETENTION_DAYS` set, the detection service does the same once an hour. By default data is kept forever.

## Ingestion and storage

Each layer's consumer reads messages in batches of up to `INGEST_BATCH_SIZE`, stores the batch's valid records in one database transaction, and then commits the batch's Kafka offsets. Kafka delivery is at least once: if storage fails or the service stops before the commit, the batch is consumed again. Each record stores where it came from (topic, partition, offset and the message's Kafka timestamp) under a unique index, so a redelivered message is not stored twice (`protego_records_duplicate_total` counts them) and duplicates cannot inflate the record counts that correlation tests against. The timestamp keeps records apart when a topic is deleted and recreated and its offsets start again. Records written without Kafka coordinates (the demo, tests) are not deduplicated. Records stored before migration 0005 have no coordinates either, so if the consumer group is rewound to messages consumed before the upgrade, those are stored again.

Each record's measurements are stored as a JSON object in the `measurements` column (migration 0003 copied existing rows into it; the older fixed columns are no longer written). Reading a configured field that a record lacks, or that is not a number, gives a missing value, which models impute.

Ingestion accepts any finite number. No reading is taken to be larger than 1e30 in magnitude, far beyond any physical quantity or 64-bit counter: models score a reading beyond it as 1e30, so the record is anomalous and its source gets a finding, and `protego-cps train` leaves such records out with a warning naming their sources (verifying a model selects the same records). Before #126 a reading of magnitude 1e155 or more overflowed a feature and stopped the detection service, and every instance that took its sources over, until the record was deleted. Physical limits per field (see "Physical limits") are the tighter, per-plant bound.

Records keep the Kafka message timestamp as their event time. Timestamps are set by producers, a wrong clock or an attacker can set any value, so a timestamp more than five minutes after ingestion, or more than `INGEST_MAX_PAST_SKEW_SECONDS` (default one day) before it, is replaced with the ingest time. The record is kept and detected, at the time it arrived: a record stamped a month back would otherwise be correlated in a window a month ago, joining whatever incident was open then instead of raising a current one, and could be pruned by `RETENTION_DAYS` at once. The stored Kafka timestamp keeps the producer's value. `protego_event_times_replaced_total{layer, reason}` counts the replaced times (`past` or `future`), and each batch with any logs one warning with the counts. `protego_records_late_total{layer}` counts the records kept with an event time more than one correlation window before ingestion, which arrive after their window would normally have closed and are correlated as revisions: a share that keeps rising points to a producer holding records back or with a clock running behind. Records held back for less than the limit keep their event time, so an outage of a gateway that buffers its data does not move it, as long as it reconnects within the limit.

To replay historical data through Kafka, for example to backfill a new deployment, run the ingestion that reads it with `INGEST_MAX_PAST_SKEW_SECONDS=0`, and set it back once the replay is done. Detection then sees the records as late, older ones, as described for catching up in "Running detection".

With `DB_MOCK=true` records live in memory in the current process only and are lost on exit.

### Binding sources to producers

A record's `source_id` comes from its message, and Kafka does not tell a consumer which producer sent a message. Without more, any producer allowed to write a topic can write records for any source: dilute a source's windows with normal records so that a sustained moderate attack is lost among them, or attribute its own records to another source.

What Kafka does enforce is which authenticated principal may write which topic. So give each producer, or each gateway, its own principal (SASL or TLS client certificates) and its own topics, and name in `SOURCE_TOPICS_FILE`, per layer, the topics ingestion consumes and the `source_id`s each may carry:

```json
{
  "sensor": {
    "sensors_gw1": ["pump-*", "boiler-1"],
    "sensors_gw2": ["plc-*"]
  },
  "network": {"network_gw1": ["pump-*", "boiler-1", "plc-*"]}
}
```

Patterns are exact `source_id`s or shell-style globs, as in `DEVICE_CLASSES_FILE`. Ingestion then consumes a bound layer from its listed topics instead of its `KAFKA_TOPIC_*` topic, and rejects a record whose `source_id` no pattern of its topic matches (`protego_messages_rejected_total{reason="source_not_allowed"}`, and a warning per batch, as for any rejection; see "Troubleshooting"). A source may be allowed on several topics, for one that moves between gateways; a topic belongs to one layer. A layer the file does not name is consumed as before, with any source allowed, and ingestion says so at INFO when it starts. The file is limited to 1,000 topics and 10,000 patterns; an invalid file stops the service at startup with the reason.

The ACLs then decide who may write each topic. With Kafka's own tool, for a gateway `gw1` writing `sensors_gw1` and ingestion's principal `protego` (`BROKER` being an authenticated listener's address, and `admin.properties` an administrator's client settings):

```bash
kafka-acls.sh --bootstrap-server "$BROKER" --command-config admin.properties \
  --add --allow-principal User:gw1 --operation Write --operation Describe --topic sensors_gw1
kafka-acls.sh --bootstrap-server "$BROKER" --command-config admin.properties \
  --add --allow-principal User:protego --operation Read --operation Describe \
  --topic sensors_gw1 --group protego-cps
```

and no other principal with Write on `sensors_gw1` (do not grant Write on all topics with a wildcard). The compose deployment runs Kafka without authentication, so there any client can write any topic: use the TLS and SCRAM setup ("Kafka with TLS and SCRAM authentication") with ACLs for a real deployment.

Limits: a producer can still write records for every source allowed on its own topics, so a compromised gateway can impersonate every device behind it; `protego-cps-generate`, the synthetic data generator, writes the `KAFKA_TOPIC_*` topics only. In the adversarial evaluation, the spoofer's records written from a topic not allowed to carry the attacked source are rejected, so diluting it no longer hides the sustained attack (see "Adversarial evaluation").

## Bridges from OT sources

Records enter only through the layers' Kafka topics. A bridge reads an OT source and produces its readings there, as the JSON messages ingestion validates: `protego-cps-bridge <kind> --mapping FILE`. Each bridge is its own process, so OT protocol libraries and OT network access stay out of the detection and ingestion services, and a bridge can run close to the OT network (for example in a DMZ) with only Kafka access onwards. The MQTT bridge (#112) and the Modbus bridge (#114) exist. There is no OPC UA bridge yet (#113); see "OPC UA" below for the way in until there is.

A bridge needs the Kafka settings (`KAFKA_*`, the same TLS and SASL options as the other services), `FEATURES_FILE` and `DEVICE_CLASSES_FILE` when they are used (to know the layers' field names), `STATUS_BIND`/`STATUS_PORT` and `LOG_*`; it never connects to the database and needs none of its settings. The MQTT bridge's dependencies are an optional extra, not in the detection image (the Modbus bridge has none): `pip install 'protego-cps[mqtt]'`, or the bridge image built from the same Dockerfile with the MQTT lock, `docker build --build-arg REQUIREMENTS=requirements-mqtt.txt -t protego-cps-bridge .`. Run it with `DB_MOCK=true` in its environment so that `protego-cps-health --service` (the image's health check) needs no database settings either.

Exit status: 0 when stopped by SIGTERM or SIGINT, 1 when producing to Kafka fails or the bridge cannot start (for its supervisor to restart it), 2 for a configuration error, reported in one line: the environment, the mapping file, or the extra not installed.

### MQTT

`protego-cps-bridge mqtt --mapping mqtt.json` subscribes to the topic filters of the mapping and never publishes. MQTT 3.1.1 and 5. Each MQTT message is a JSON object holding one record of one source, as below, or one reading of one tag (see "One reading per message"):

```json
{
  "broker": {
    "host": "broker.plant.example", "port": 8883, "protocol": "5",
    "client_id": "protego-bridge-1",
    "tls": {"ca_file": "/etc/protego/mqtt/ca.pem",
            "cert_file": "/etc/protego/mqtt/bridge.pem", "key_file": "/etc/protego/mqtt/bridge.key"},
    "username": "protego-bridge", "password_file": "/etc/protego/mqtt/password"
  },
  "subscriptions": [
    {"topic": "plant/+/process", "qos": 1, "layer": "sensor",
     "source_id": {"topic_level": 1},
     "fields": {"sensor_1": "temp", "sensor_2": "pressure", "sensor_3": "flow.value"},
     "timestamp": {"path": "ts", "format": "iso8601"}}
  ]
}
```

| Key | Meaning |
|-----|---------|
| `broker.host`, `broker.port` | The broker; port 8883 by default (1883 with `insecure_plaintext`) |
| `broker.protocol` | `"5"` (default) or `"3.1.1"` |
| `broker.client_id` | Required and fixed: the broker keeps the bridge's session, and the messages not yet acknowledged, across restarts under it |
| `broker.tls.ca_file` | Required: the broker's certificate is verified against it, and its host name checked; TLS 1.2 or newer |
| `broker.tls.cert_file`, `key_file` | A client certificate, for brokers that authenticate by certificate |
| `broker.username`, `password_file` | User name and password authentication; the password is read from the file, never written in the mapping |
| `broker.insecure_plaintext` | `true` connects without TLS (instead of `tls`): readings and the password cross the network in clear text and the broker is not authenticated. Logged as a warning at every start; for labs only |
| `broker.keepalive_seconds`, `session_expiry_seconds` | 60 and 3600 by default; the session expiry (MQTT 5) is how long the broker keeps undelivered messages while the bridge is down |
| `subscriptions[].topic` | An MQTT topic filter (`+` and `#` allowed); a message is mapped by the first filter matching its topic |
| `subscriptions[].qos` | 1 (default) or 0. With 1, delivery is at least once (below); with 0, messages sent while the bridge is down are lost |
| `subscriptions[].layer` | `sensor`, `network` or `application` |
| `subscriptions[].source_id` | `{"value": "plc-1"}` (fixed), `{"topic_level": 1}` (a level of the topic, from 0, within the filter and before any `#`), or `{"path": "device.id"}` (in the payload) |
| `subscriptions[].readings` | Instead of `fields`, for one reading per message; see "One reading per message" |
| `subscriptions[].fields` | Field name to a dotted path in the payload (a part that is a whole number indexes a list). The names must be fields of the layer (`FEATURES_FILE`, or a device class's own fields); the value must be a number, or a string holding one |
| `subscriptions[].timestamp` | `{"path": ..., "format": "iso8601" \| "epoch_s" \| "epoch_ms"}`; ISO 8601 times without an offset are UTC. Without it the receive time is the event time. Ingestion's bounds on event times still apply |
| `subscriptions[].kafka_topic` | The Kafka topic to produce to, instead of the layer's `KAFKA_TOPIC_*`; for example a topic `SOURCE_TOPICS_FILE` binds the sources to (see "Binding sources to producers") |
| `max_payload_bytes` | Largest message accepted, 65536 by default |

Each record is checked exactly as ingestion will check it, so a record ingestion would reject (a missing field of the layer, an invalid `source_id`) is never produced. It goes to the layer's topic keyed by its `source_id`, with its event time as the Kafka timestamp. A message that cannot become a record (not JSON, a missing or non-numeric field, an invalid timestamp, an unmapped topic, too large) is dropped and counted in `protego_bridge_messages_total{bridge="mqtt", outcome=<reason>}`, and logged as one warning per batch and reason with the first topic, never the payload.

#### One reading per message

Some plants publish each tag on its own topic, one reading per message (`plant/pump-1/temp` with the payload `23.5`). Ingestion needs every field of a layer in one record, so a subscription with `readings` instead of `fields` has the bridge combine a source's readings:

```json
{"topic": "plant/+/+", "layer": "sensor",
 "source_id": {"topic_level": 1},
 "readings": {"topic_level": 2,
              "fields": {"sensor_1": "temp", "sensor_2": "pressure", "sensor_3": "flow"},
              "window_seconds": 2}}
```

| Key | Meaning |
|-----|---------|
| `readings.topic_level` | The level of the topic that names the tag (from 0, within the filter and before any `#`, not the level `source_id` is read from) |
| `readings.fields` | Field name to tag: the value of that topic level for the field. Map every field of the layer; a record lacking one is rejected as ingestion would reject it |
| `readings.value` | A dotted path to the number when the payload is a JSON object, for example `"value"` for `{"value": 23.5, "ts": 1763380740000}`. Without it the payload is the number itself, as JSON or plain text (`23.5`, `"23.5"`) |
| `readings.window_seconds` | How far apart the readings of one record may be: 2 by default, 0.1 to 60 |

`source_id` is fixed or a topic level; `{"path": ...}` and `timestamp` read the JSON object and so need `readings.value`. An example is in `examples/mqtt-bridge/mapping-readings.json`.

**Only complete sets become records.** The bridge holds the readings of a source until it has one of every mapped field with event times no further apart than the window, and sends them as one record whose event time is the latest of them. A reading is used in one record only and a value is never repeated. The bridge deliberately does not send "the latest value of every tag every N seconds": a tag that stopped publishing would then go on appearing in records with its last value, which hides a silenced sensor from the silence check and a frozen one from the stuck-value and replay checks. With complete sets, a source whose tag stops publishing gets no records at all, and "Sources that go silent" reports it.

A held reading is dropped when a newer reading of the same field arrives before its set is complete, when it is older than the newest reading of its set by more than the window, or when it has waited longer than the window. Dropped readings are counted in `protego_bridge_messages_total{bridge="mqtt", outcome="incomplete_set"}` and logged at most once a minute with their number and one source, as are messages for tags the mapping does not name (`unmapped_tag`), which a wildcard filter usually delivers too. A steady `incomplete_set` rate says the layout does not fit: see the limits.

Limits, which follow from that rule:

- **The tags of a source must publish together and about equally often**, as a device does that publishes all its tags every cycle. Set the window above the spread within one cycle and below the cycle time.
- **Report by exception is not supported.** A tag that publishes only when its value changes leaves most sets incomplete, so its source gets few records or none. Have the device or gateway publish periodically, or publish whole records.
- If one tag publishes more often than the others, its extra readings are dropped and the slowest tag sets the record rate.
- Without a timestamp in the payload the receive time is the event time, so readings delivered together after a reconnection look simultaneous and may be combined although they were measured at different times. Use `readings.value` with `timestamp` where the publisher sends one.
- Each reading is acknowledged to the broker once the bridge holds it, since the broker would otherwise stop delivering the rest of its set. Readings of sets still incomplete when the bridge stops are therefore lost: at most a window's worth, and never a completed record, which is acknowledged only after Kafka accepted it.
- At most 10,000 sources per bridge may have an incomplete set at one time; readings of further sources are dropped as `too_many_sources`.

Sparkplug B payloads are not supported (#151).

Delivery is at least once with QoS 1: a message is acknowledged to the broker only after Kafka has accepted its record (or it was dropped), in the order the messages arrived. While the bridge is down the broker keeps its session and the unacknowledged messages; when it comes back they are delivered again, provided the broker queues for offline sessions (see below). A bridge stopped between Kafka accepting a record and the acknowledgement therefore produces that record twice, with two Kafka positions; ingestion stores both. When Kafka is slow the bridge stops reading from the broker, which holds the messages, instead of buffering without bound; when producing fails the bridge exits with status 1.

What the broker must do for that: keep the bridge's session while it is away and queue the QoS 1 messages published meanwhile. The bridge cannot tell whether it does, since a broker that keeps the session but drops the messages still reports the session as resumed. Check it once per broker configuration:

1. Note `protego_bridge_messages_total{bridge="mqtt", outcome="produced"}`, then stop the bridge.
2. Publish a few QoS 1 messages to a subscribed topic.
3. Start the bridge. It logs `Connected to MQTT broker ... (session resumed)`, and once `/readyz` is ready the counter of the new process must show the messages published in step 2 (it starts from 0); if it stays at 0, the broker dropped them.

Known so far:

- Eclipse Mosquitto 2.0.22 with `per_listener_settings true` keeps the session and drops every message published while the client is away, with MQTT 5 and 3.1.1, and reports nothing (#131). With authentication set once for all listeners (no `per_listener_settings`), it queues them; that is the configuration the tests run against, with a password listener and a client-certificate listener.
- How much is kept is the broker's setting: on Mosquitto `max_queued_messages` (1,000 per client by default) and `max_queued_bytes`; messages beyond that are dropped. For how long is the session expiry: `session_expiry_seconds` with MQTT 5, and the broker's own setting with 3.1.1 (`persistent_client_expiration` on Mosquitto, never by default).
- A broker restarted without persistence (`persistence false` on Mosquitto) loses its sessions and what was queued for them.

When the bridge reconnects without restarting, it logs how long it was away, and a warning if the broker did not keep its session, in which case the messages published meanwhile were not delivered. A bridge that restarts cannot know how long it was down; compare with the silence of its sources (see "Sources that go silent") and with `protego_bridge_last_produced_timestamp_seconds`.

Status endpoints (`STATUS_PORT`): `/readyz` is ready while the bridge is connected to the broker (`mqtt_connected`), the broker has accepted every subscription of that connection (`mqtt_subscribed`) and its Kafka producer is started (`kafka_producer`). A broker that refuses a subscription, for example because its access rules do not let the bridge's user read the topic filter, still accepts the connection and then delivers nothing: the bridge logs an error naming the refused topic filters and the reason the broker gave, and stays not ready until a later connection is accepted in full. Metrics: `protego_bridge_messages_total{bridge, outcome}` (`produced` for records, `combined` for single readings that went into one, or the reason a message was dropped), `protego_bridge_connected{bridge}`, `protego_bridge_connect_failures_total{bridge, reason}` and `protego_bridge_last_produced_timestamp_seconds{bridge}`; alert when the last one gets old.

When the bridge is not connected, its log says why:

| Message | Meaning |
|---|---|
| `Cannot connect to MQTT broker host:port: the broker's certificate was not accepted: <OpenSSL's reason>; retrying` | TLS verification failed (reason `certificate`): for example `Hostname mismatch, certificate is not valid for 'host'.` when `broker.host` is not a name in the certificate, `self-signed certificate in certificate chain` or `unable to get local issuer certificate` when `tls.ca_file` is not the CA that issued it, `certificate has expired` |
| `... TLS handshake failed: <reason>; retrying` | Another TLS failure (`tls`): no common protocol version, a client certificate the broker refused, a port that does not speak TLS |
| `... connection refused; retrying`, `... the host name does not resolve: ...`, `... connection timed out` | Nothing listens there, a wrong name, or no route (`refused`, `name_resolution`, `timeout`; other socket errors are `network`) |
| `MQTT broker refused the connection: Not authorized` (ERROR) | The broker answered and refused the user name, password or client id |
| `Disconnected from MQTT broker (<reason>); reconnecting` | An established connection was lost |

A failed attempt is retried with a growing delay, up to a minute. It is logged on the first failure, when the reason changes, and every five minutes while it lasts, and counted every time. A bridge that is stopping logs `Disconnected from MQTT broker (stopping)` at INFO.

On the broker, give the bridge's user subscribe rights to its topic filters only (no publish rights), and on Kafka, write rights to its topics only (see "Binding sources to producers").

#### In the compose stack

`docker-compose.bridge.yml` adds the bridge to the compose stack as the service `mqtt-bridge`. It is opt-in, like the monitoring override; without the file the stack is unchanged.

```bash
# A directory with mapping.json and what it names (the broker's CA, a password
# file, a client certificate), readable by uid 10001. Start from the example:
mkdir bridge && cp examples/mqtt-bridge/mapping.json bridge/
# Edit bridge/mapping.json; paths in it are inside the container, under /app/bridge
echo 'MQTT_BRIDGE_CONFIG_DIR=./bridge' >> .env

docker compose -f docker-compose.yml -f docker-compose.bridge.yml up -d
docker compose -f docker-compose.yml -f docker-compose.bridge.yml logs -f mqtt-bridge
```

- `MQTT_BRIDGE_CONFIG_DIR` is an absolute path, or one starting with `./`; it is mounted read-only at `/app/bridge`, and the bridge reads `/app/bridge/mapping.json`.
- The service is built from the same Dockerfile with `REQUIREMENTS=requirements-mqtt.txt`, runs with the hardening of the other application services (see "Container hardening"), has a memory limit of 512 MB, the image's health check (`protego-cps-health --service`, healthy while it is connected to the broker and to Kafka) and `restart: unless-stopped`, which is what brings it back after it exits because Kafka failed. It has no database credentials; `scripts/check-compose-roles.sh` checks, on a running stack, the bridge's hardening and that its container holds no database setting and none of the key volumes.
- It produces to the layers' topics of the stack (`KAFKA_TOPIC_*`). To bind its sources to a topic of its own (see "Binding sources to producers"), give the subscriptions a `kafka_topic` and list that topic in the `SOURCE_TOPICS_FILE` of the ingestion service; a bridge is exactly the kind of producer that is for.
- With `docker-compose.tls.yml`, add `docker-compose.bridge.tls.yml` after the two: it gives the bridge the Kafka client settings of the other services.
- With `docker-compose.monitoring.yml`, add `docker-compose.bridge.monitoring.yml`: the bridge's status endpoint moves to the monitoring network, and Prometheus scrapes it as the job `protego-bridge` (`protego_bridge_*`).

All together, with `COMPOSE_FILE` in `.env` so that every compose command uses the same files:

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml:docker-compose.monitoring.yml:docker-compose.bridge.yml:docker-compose.bridge.tls.yml:docker-compose.bridge.monitoring.yml
COMPOSE_ENV_FILES=.env,certs/tls.env
```

Checked on a running stack against an Eclipse Mosquitto broker with TLS and a password: without the other overrides, five published messages were stored as records of five sources and the bridge was healthy; with the TLS and monitoring overrides together, the records were stored over SASL_SSL and Prometheus scraped the bridge.

Not supported yet: one reading per message (a topic per tag, which needs combining several messages into one record) and Sparkplug B payloads (#117).

### OPC UA

There is no OPC UA bridge yet (#113). The client library it would use, `asyncua`, is LGPL-3.0 and its current release (2.1.0) does not declare support for the Python versions this project runs on; the bridge waits for a release that does. Until then an OPC UA server's values reach the system through a gateway that subscribes to the server and publishes to MQTT, with the MQTT bridge reading the broker:

- Have the gateway publish a whole record of a device per message where it can (the `fields` form), with the server's source timestamp in the payload and mapped as `timestamp`, so that event times are the server's and not the bridge's receive times.
- If it can only publish a topic per node, have it publish every node of a device on each cycle and use "One reading per message". A gateway that publishes on data change only does not fit (see the limits there).
- The gateway holds the OPC UA session: its security mode (use Sign or SignAndEncrypt with Basic256Sha256 or newer, never None), its certificate trust list and its credentials are the gateway's configuration, and this project checks none of them. The link the bridge does check is MQTT over TLS to the broker.

### Modbus

`protego-cps-bridge modbus --mapping modbus.json` turns Modbus/TCP register values into records. It has two modes, and the first is the one to use wherever a monitoring port exists:

- **Passive** (`"mode": "passive"`): Zeek listens on a SPAN or TAP port and logs the values of the read responses that the plant's own masters already cause; the bridge follows that log. Nothing is sent to the control network, and the bridge needs no access to it: only the log file.
- **Polling** (`"mode": "polling"`): the bridge reads the devices itself. For sites without a monitoring port; see "Polling" below for its limits.

The bridge needs no extra and is in the default image. In a container, mount the mapping (and in passive mode Zeek's log directory) read-only:

```bash
docker run -d --name modbus-bridge --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e DB_MOCK=true -e LOG_FILE= -e KAFKA_BOOTSTRAP_SERVERS=kafka.example:9092 -e STATUS_PORT=8080 \
  -v /opt/protego/modbus.json:/app/bridge/mapping.json:ro \
  -v /opt/zeek/logs:/zeek/logs:ro \
  protego-cps protego-cps-bridge modbus --mapping /app/bridge/mapping.json
```

There is no compose override for it: where it runs depends on where Zeek runs, usually a monitoring host outside the compose stack.

```json
{
  "mode": "passive",
  "zeek_log": "/zeek/logs/current/protego_modbus.log",
  "devices": [
    {"server": "10.20.0.11", "port": 502, "unit": 1,
     "source_id": "pump-1", "layer": "sensor", "table": "holding",
     "fields": {
       "sensor_1": {"address": 100, "type": "float32"},
       "sensor_2": {"address": 102, "type": "uint16", "scale": 0.1},
       "sensor_3": {"address": 103, "type": "int16", "scale": 0.01, "offset": -5}
     }}
  ]
}
```

Each entry of `devices` makes the records of one source and layer from one table of one Modbus server (`server`, `port`, default 502) and unit (`unit`, default 1):

| `table` | Function code read | Field types |
|---|---|---|
| `holding` | 3 | `int16`, `uint16`, `int32`, `uint32`, `float32`, `int64`, `uint64`, `float64` |
| `input` | 4 | the same |
| `coil` | 1 | `bit` (0 or 1) |
| `discrete` | 2 | `bit` |

- `unit` is the unit id the requests carry: 1 for most devices, often 255 or 0 for a device addressed directly over TCP, and the slave address behind a serial gateway. In passive mode it must be the one the plant's master uses.
- `address` is the protocol's address, from 0: the holding register a vendor's documentation calls 40001 is address 0, and 40101 is address 100.
- A value of two or four registers takes `word_order`: `"big"` (the default, most significant register first) or `"little"`. `byte_order` (`"big"` by default) is the order of the two bytes within each register. Devices differ; check a known value.
- The value is multiplied by `scale` (default 1) and `offset` (default 0) is added. A register holding NaN or infinity, or a result that is not a finite number, drops the reading (`non_finite_value`).
- `kafka_topic` sends the entry's records to that topic instead of the layer's (see "Binding sources to producers").
- A source has one entry per layer. An entry's fields must be every field of the layer (ingestion rejects a record with a field missing) and must lie within 125 registers, or 2,000 coils, which is the most one Modbus read returns.

**One record comes from one read.** The bridge never puts values read at different times into one record, and never repeats a register that was not read again: repeating the last value would hide a frozen or silenced device from the stuck-value, replay and silence checks. The cost is the limit above. In passive mode it also means the plant's master must read an entry's registers in one request: a read that holds only part of an entry's block makes no record (and is not an error, since most traffic on the wire is someone else's). If the master reads a device's values in several requests, map each request's block as its own source, or use polling. Combining reads into one record is the same question as one reading per MQTT message (#117) and is not built.

A reading that cannot become a record is counted in `protego_bridge_messages_total{bridge="modbus", outcome}` and logged without its contents. Status endpoints: `/readyz` is ready while the bridge is reading its source (`zeek_log`: the log file is open; or `modbus_servers`: every polled server answered its last read) and its Kafka producer is started. `protego_bridge_connected{bridge="modbus"}`, `protego_bridge_connect_failures_total{bridge="modbus", reason}` and `protego_bridge_last_produced_timestamp_seconds{bridge="modbus"}` are as for the MQTT bridge; alert when the last one gets old, which in passive mode is also what shows that Zeek stopped or the master stopped reading.

Modbus/TCP has no authentication and no encryption. Whoever can put packets on the monitored network, or answer in place of a device, decides what the bridge reads; the bridge validates the form of every value and trusts none of them, but it cannot tell a forged reading from a real one. That is the protocol's property, and the reason the readings go through detection.

#### Passive: Zeek on a monitoring port

`docs/zeek/protego-modbus.zeek` is a Zeek script that writes one JSON line per Modbus read response (function codes 1 to 4) to `protego_modbus.log`, with the start address taken from the request it answers, since a response does not repeat it. Writes and other function codes are not logged, nor is a response whose request Zeek did not see. Tested with Zeek 9.0.1.

```bash
# On the monitoring host, on the interface that receives the mirrored traffic:
zeek -i eth1 docs/zeek/protego-modbus.zeek
# or, in a managed installation, in local.zeek:
#   @load /opt/protego/protego-modbus.zeek
#   redef ProtegoModbus::extra_ports += { 1502/tcp };   # Modbus on other ports than 502
```

```json
{"ts":1795630910.82502,"uid":"CO92aGNXSqFgJJrqj","server":"10.20.0.11","server_port":502,"unit":1,"func":3,"address":100,"quantity":4,"values":[16804,0,235,65535]}
```

- `zeek_log` is the absolute path of that file as the bridge sees it. With ZeekControl that is `<logdir>/current/protego_modbus.log`; mount the directory read-only into the bridge's container. `server` in the mapping is the device's IP address as it appears on the monitored network.
- The bridge starts at the end of the file and follows it, through Zeek's log rotation (the file renamed and a new one started) and truncation; a file that appears after the bridge started is read from its beginning. Readings logged while the bridge was not running are not read: there is no replay after a restart.
- Zeek writes its log with a short delay: with Zeek 9.0.1 on a live interface, a record was produced about 0.7 s after the response was on the wire.
- The event time of a record is the time Zeek saw the response.
- While the file cannot be opened the bridge is not ready, says why once (`Cannot open the Zeek log ...: No such file or directory; retrying`), and keeps trying. Zeek creates the file with the first read response it sees, so a bridge started before any Modbus traffic waits there.
- The bridge opens no connection to any device in this mode; a test replaces the function that opens connections with one that fails and runs the mode on a log recorded by Zeek.

#### Polling

Polling sends requests to control devices, which a monitoring system should not do without the agreement of whoever answers for the plant. The bridge's limits:

- **Reads only.** One function in the bridge builds requests, and it refuses every function code but 1 to 4 (read coils, discrete inputs, holding registers, input registers). There is no code path that writes a coil or register or runs a diagnostic function; the tests ask it for every other function code and check every request a test server receives.
- **Approval on record.** The bridge refuses to start unless the mapping has `polling_approved_by`, naming who approved polling these devices. It logs that name at WARNING at every start.
- **Rate.** Each entry is read once per `interval_seconds` (default 5, at least 1), and a server is sent one request at a time, on one connection: the next request goes out after the answer to the last. A server that does not answer, or cannot be reached, is not asked more often than one that does; attempts back off to a minute.
- **Answers are checked.** An answer must be the answer to the request (transaction, unit, function, length); otherwise, or after `timeout_seconds` (default 3) without one, the connection is closed and opened again, so a late answer is never taken for the next one's. A Modbus exception (the device refuses the block) is counted as `modbus_exception_<code>` and the other entries are still read.

```json
{
  "mode": "polling",
  "polling_approved_by": "J. Smith, operations manager, change 2026-114",
  "interval_seconds": 5,
  "devices": [ ... as above; "server" may be a host name ... ]
}
```

Poll a historian, a data concentrator or a gateway that mirrors the registers rather than the controllers themselves, where one exists: some older controllers serve few connections and slow their scan under extra requests. Entries for the same `server` and `port` share one connection; write a server the same way in every entry. Modbus over TLS (port 802) and serial lines are not supported.

## Detection models

Each layer has one shared model file (`<layer>_model.skops`), plus optional per-class model files (see "Device classes"), each holding a fitted scikit-learn pipeline in skops format:

1. Feature derivation by name from the layer's feature definition (see "Measurement fields and features"), for example the mean and spread of the three sensor readings.
2. Median imputation of missing values.
3. With `"relations": "linear"` in the feature definition, each field replaced by how far it is from what the other fields imply (see "Relations between tags").
4. Robust scaling, fitted on the training data. A constant column scales to zero rather than producing NaN.
5. With relations and `lag` features, each scaled error divided by its training reach (see "With earlier values (dynamics)").
6. The detector (`DETECTOR`).

Detectors:

- **`deviation` (default)** scores a record by its most deviant feature: after robust scaling each feature is its distance from the training median in interquartile ranges, and the score is the largest of these. A record is anomalous when that distance exceeds what `DETECTOR_CONTAMINATION` (default 0.0003) of the held-out training records reach. One tag far outside its normal range is enough however many other tags behave normally, which is what most process attacks look like, and it says which feature it was. A strong anomaly (significant on its own in correlation) deviates twice as far as the most deviant held-out record.
- **`isolation_forest`** scores the whole feature vector at once. It finds unusual combinations but dilutes a deviation in one tag among many, and flags operating points not seen in training. It was the default before; set `DETECTOR=isolation_forest` (contamination and `CORRELATION_ALPHA` then default to 0.01 and `auto`) to keep its behaviour.
- **`one_class_svm`** is kept for comparison; it is slow on large training sets.

Calibration holds out the last 20% of each source's training records in time, not a random 20%: the model is judged on data that comes after what it was fitted on, as production data does, so drift during the training period shows up in the measured false positive rate. The deviation detector is fitted on the first 80% only and its threshold set on the last 20%; the other detectors are fitted on all records and calibrated with a second model fitted on the first 80%. With fewer than 250 training records in total no records are held out, and the model is calibrated on the records it was fitted on. A threshold of 0.0003 rests on the most extreme few held-out records unless training holds tens of thousands of records per source; with less data the share of flagged records is less certain.

Use one feature definition per group of tags that belong together. With relations, a group can be a whole plant whose stages are coupled: on HAI, one relation model with lag features over all four stages' tags detected more attacks than one per stage, at about half the false alarms (see "What this shows" under "Evaluation on public datasets"), because a tag is often best predicted from another stage's. Its cost grows with the square of the number of tags and their earlier values, and a definition holds at most 128 fields. For plant tags, relations with lag features (see "With earlier values (dynamics)") and `DETECTOR_CONTAMINATION=0.00003` were the most dependable across the public datasets, including held-out ones: they detected the most, or nearly the most, at one to three false alarm episodes a day, and did not fail where values alone worked. Keep their default check of the training regime (see "Outside the training regime"). Judging each tag by its own range alone (no `relations`) is simpler but detected far fewer attacks on HAI 22.04 and 23.05 and flagged 9% of normal Tennessee Eastman readings. Whatever the model, check the share of records it flags on recent normal data from the plant before relying on it. One deviation model over every tag of a plant with history features can fail: on HAI 21.03, 22.04 and 23.05 it detected at most 9% of attacks, because one tag that varies more in the held-out period than before sets the threshold for all. Stages with different tags can each be a device class with its own fields within one deployment (see "Classes with their own fields").

The whole pipeline is fitted at training time and saved together, so detection transforms new records exactly as training did. Without history features a record's score depends only on that record; with them, also on its source's earlier records. The signed manifest next to it records the layer, device class (none for shared models), feature definition and names, detector settings, calibration, the range of each field in training (see "Outside the training range"), the sources whose replayed readings are flagged (see "Replayed readings"), and the id and time range of the training records. Loading a model for the wrong layer, or one trained with a different feature definition, is refused with a message listing both feature sets and asking to retrain.

### Outside the training range

A model knows only the operation its training data covered. Each model records the range of each of its fields in training, computed as relation models compute their regime (each field between its 0.05th and 99.95th percentiles, widened by a tenth of that span each side), and the detection service counts the records with any reading outside it in `protego_records_outside_training_total{layer}`. The first such records after a model is loaded are logged once, at INFO. Missing readings never count.

This is a signal for the operator, not a change in judgement: a values-only model still judges such records by how far they are from the training median, and a relation model judges them by their values instead of by relations (see "Outside the training regime"). A record outside the range may be an attack or a new way of running the plant; the count says that the model is judging operation it has not seen. A small share outside is common, since training rarely covers every state a plant passes through: on the public datasets, 15% of Tennessee Eastman's and 18% of BATADAL's normal test readings, where the recommended models work, against 1.3% on HAI 21.03 and 92% on SKAB, where no model trained on that session can judge the experiments.

Changing how values-only models judge these records was evaluated and not adopted (#75), on `per_record`, `history` and `per_stage` across SKAB, Tennessee Eastman, BATADAL and HAI 20.07 to 23.05 (figures measured before rolling features were made exact in #109, which changed `history` and `per_stage` on HAI):

- Raising a record's threshold by how far its most outside reading lies beyond the range lost attacks wherever it removed false alarms. At one times the distance, in spans of the range, it cut SKAB's false alarm episodes from 58 to 12 but detected 12 of 34 anomalies instead of 34 (73% by chance), and it detected 23 of HAI 21.03's 50 attacks instead of 33 with `per_record`, with the same false alarms. At ten times, and when such records are never flagged, detection fell further: `per_stage` detected 24 instead of 44 on HAI 21.03 either way, and 17 (ten times) or 14 (never flagged) instead of 21 faults on Tennessee Eastman.
- Marking findings whose anomalous records are all outside the range would not tell operators which to trust: the mark was as common on attacks as on false alarms. With `per_stage` on HAI, 15 of 82 false alarm episodes would carry it, and so would every finding of 24 of the 89 attacks detected. On SKAB every false alarm and every detected anomaly would.

An attack that drives a tag outside its normal range is what values-only models detect, so the judgement stays as it is, and the count and warning below are how operation outside the range is reported.

So the service warns about a source only when the move lasts: once at least `TRAINING_RANGE_WARN_SHARE` (default 0.5) of the source's records over the last `TRAINING_RANGE_WARN_MINUTES` (default 60) of its event time were outside the range, its records cover that whole period, and there are at least 30 of them. The warning names the layer, the source, the share and the fields most often outside, once; the source is logged as back within the range (INFO) when its share falls below half the threshold, and is warned about again if it moves again. `protego_sources_outside_training{layer}` counts the sources warned about now. A source sending fewer than 30 records per period is never warned about. Loading a new model for a layer starts its sources afresh.

A warned source may be an attack that drives readings out of range, or the plant running a new way; the warning says to retrain only if it is the latter. On the public datasets, replaying the attack-free test data with the defaults (`normal_sources_warned_outside_training` in `protego-cps evaluate --dataset`, each process stage being one source over time): the SKAB testbed is warned about, as it runs outside its training range almost throughout; so is one of HAI 21.03's four stages, P1, which ran entirely outside its range for about an hour (`p1_pcv02z`, the valve position that also leaves the range on HAI 20.07), while the other three never exceed 15% in any hour; Tennessee Eastman and BATADAL are never warned about, but only because they record every three minutes and every hour, too rarely to reach 30 records in an hour. Watch the share of records outside the range (`protego_records_outside_training_total` divided by `protego_records_scored_total`) as well: when it rises and stays up, retrain on data that covers the new operation.

Relation models check their own regime on the records their relations were fitted on (the first 80% of training in time, for the deviation detector), including the earlier values of lag features, so they can judge more records by their values than this count suggests: on HAI 21.03's stage P2, 13% of normal readings against 0.4% outside the training range. This is deliberate (#73). Computing the regime on all training records and on the fields only brings P2 down to 0.4%, and with `dynamics` detected more attacks on HAI 20.07 (66% against 53%), HAI 21.03 (94% against 84%) and BATADAL (5 of 7 against 4), the same on HAI 22.04 and Tennessee Eastman; but it halved detection on HAI 23.05 (21% against 42%), with more false alarm episodes there and on HAI 20.07. On HAI 23.05 under 1% of normal readings are judged by their values either way: the check on earlier values pays off during attacks, when it is what sends attacked records to be judged by their values.

Models trained before the range was recorded keep working and report nothing outside it; the service logs once that retraining enables the count. `protego-cps evaluate --dataset` reports the share of normal test readings outside the training range as `normal_outside_training`.

#### What training has to cover

A model that has not seen a way of running the plant cannot judge it, and no configuration or transformation that was tried changes that. This was measured on public data from plants that run in several ways (#115, #118; "Further datasets" under "Evaluation on public datasets" says what these measurements are and are not):

- **A mode absent from training is flagged as a whole.** On six operating modes of the Tennessee Eastman process (the multi-mode data of Liu, Li and He, IEEE Transactions on Industrial Informatics 20(4), 2024), every configuration trained on one mode flagged essentially all normal readings of every other mode, in all 30 pairs, with 100% of them outside the training range. Training on five modes and testing the sixth failed too: `dynamics` flagged 87% of the held-out mode's normal readings, and the other configurations 20% to 100%.
- **Training over all the modes works, with one model.** One `dynamics` model trained on all six modes detected 129 of 168 disturbances with 5 false alarm episodes in 216 normal hours, against 133 and 12 for six models each trained on its own mode. Models per mode, or something choosing among them, would add little. Values-only models lose more from pooled training (`per_record`: 55 of 168 against 131), since one range has to hold every mode.
- **Normalising per regime and a moving baseline are not remedies.** Standardising readings within regimes found by k-means was worse in every setting. Subtracting each tag's mean over the previous readings made an unseen Tennessee Eastman mode usable, but that data has no transitions. On a real flow rig stepping through about 20 air and water flow settings in four hours (PRONTO, Cranfield University; Stief et al., Journal of Process Control 79, 2019), `dynamics` raised a finding in 51% of one-minute windows, in 27% with a 10-minute baseline and in 55% with a 30-minute one, and the baseline spoiled the one case that worked without it (1.7% of normal readings flagged became 37%).
- **Another day at the same set points is enough; another season, or other set points, is not.** On that rig, trained on one day's normal periods together with a healthy recording from nine months later, and tested on a day four days earlier at the same two flow settings, `relations` and `dynamics` detected all 3 seeded faults with no false alarm and flagged 1 to 2% of normal readings. Trained on the later recording alone, every normal reading was outside the training range and every configuration flagged everything. The reverse direction failed as well: the other day's normal periods lacked one flow setting and the transitions of the day tested.
- **Training on a sweep of set points can blind a model.** Trained on the four-hour sweep, every configuration detected none of the 7 faults and raised no alarm. Part of the cause is where the threshold is set: on the last fifth of the training records in time, which here were flow settings the model had not been fitted on, so their novelty set the threshold (#123) Holding out every fifth stretch of the training period instead of the last fifth was measured on the repository's datasets and not adopted: on HAI 20.07 to 23.05 the whole-plant model then detected 15, 29, 14 and 6 attacks where it detects 25, 40, 23 and 27 (per-stage `dynamics` 29, 36, 25 and 12 against 28, 42, 27 and 14), with fewer false alarms; BATADAL lost detections in three of four configurations, and Tennessee Eastman and SKAB hardly changed. The last fifth stays: it is what comes closest to the data a model sees next. A training window that ends in settings its earlier part never visited is a matter of training coverage, as above.

So train on a period that contains every way the plant is run on purpose (each mode, product or set point, and the transitions between them), recent enough that slow drift has not moved the readings. Nothing in a training window shows what it lacks; the count and the warning above are how that comes to light, and when the plant is running as intended the answer is to retrain on a window that includes the new operation.

### Replayed readings

An attacker who reports an earlier normal record of a source, copied, instead of what is happening, is invisible to every model in that layer: the copy looks normal. Readings of most sources carry measurement noise, so once anything has changed they never repeat exactly; a source with few, quantised or discrete readings (valve states, setpoints) repeats them as a matter of course.

Readings are compared at the resolution the source shows in training: each field rounded to the finest decimal step of its non-zero training readings (0 lies on every grid, so it says nothing about the resolution; a field that is always 0 gets the finest step), so a copy altered by less than half a step, below what the source can report, still matches. Models trained before this rule (#106) learned the step from all readings, so a field often exactly 0 got the finest step and was compared exactly; they keep that step, and `train --reproduce` learns their check again by the rule they were trained with. Retrain to apply the current rule. A record repeats an earlier one of its source when the rounded readings are equal, the event times differ (a record delivered twice keeps its time; a replay does not), and the record just before it was different (a reading that holds steady is not a replay). The earlier records it is compared with are all of the source's last `REPLAY_LOOKBACK_RECORDS` (default 600), and those of the last `REPLAY_LONG_HOURS` (default 24) hours, of which one in 16 is kept, chosen by its content so that a replayed copy is chosen exactly when its original was: a replay of n records from further back is caught with probability 1 - (15/16)^n, about one in two for 10 records, 99.8% for 100.

`protego-cps train` learns, per model, which sources to judge: those with at least 100 training records of which none repeats an earlier one by that rule, comparing with every record of the horizons. The judged sources (at most 10,000), each field's resolution and the horizons are signed with the model. The detection service then flags a repeated record of a judged source that lies within the model's training range: a replayed record is a copy of normal operation, and operation the model never saw is reported as outside the training range instead. A repeated record is a strong anomaly in its layer, so it makes the layer significant in its window; the finding's per-layer `repeated` counts such records. `protego_records_repeated_total{layer}` counts them, and each detection cycle with any logs one warning naming the sources.

Measured on the public datasets (each process stage a source, judged on its training data, the test data compared after it): the stages with continuous readings were judged and none of HAI 20.07 to 23.05's normal test readings, nor Tennessee Eastman's or SKAB's, was flagged; HAI's stage P3 and two of HAI 23.05's three extra stages (two or three tags each), and BATADAL's valve stage, repeat in training and are not judged. BATADAL's pump stage (15 tags, hourly) flagged 6 normal readings in 174 days, all within its last 600 records. Two of the datasets repeat themselves: HAI 21.03's second test file holds 12 hours of the training data, and some of SKAB's experiments share readings, in both cases at the same timestamps; requiring different event times keeps them from being flagged.

Limits:

- A replay of records older than `REPLAY_LONG_HOURS` is not flagged; nor is a short replay from beyond the last 600 records, unless one of its records was kept (one in 16); nor is a source that is not judged, including one first seen after training (retrain to judge it). Copies altered by more than half the source's resolution, and replays of sources that repeat by nature, are caught only as runs (below).
- Each judged source keeps 16 bytes for each of its last 600 records (9.6 KB) and for each record kept from the last day, one in 16 (at one record a second, 5,400 records and 86 KB; at most 50,000 per source), for at most 10,000 sources per layer: at one record a second and the bound, about 1 GB per layer. Lower `REPLAY_LONG_HOURS`, or set it to 0, where that is too much. After a restart the memory is loaded again from the stored records of the horizon, at most 1,000,000 records per layer.
- A model trained before this check, or with `REPLAY_LOOKBACK_RECORDS=0`, judges no source; one trained when only exact copies of the last 600 records were compared (before #87) keeps that behaviour until retrained.
- A producer that sends a record again as a new message with a new timestamp, after other records of its source, makes it a repeat. With its original timestamp it is not, and Kafka's own redelivery is stored once (see "Ingestion and storage").

#### Runs: repetitive sources and altered copies

Two replays escape the rule above: one of a source whose readings repeat by nature (it is not judged), and one whose copies are altered by a step of the resolution or more (no reading repeats). Both copy a stretch of the source's records in order, so they are caught as a run: consecutive records each matching the record a fixed number of records earlier (1 to `REPLAY_LOOKBACK_RECORDS`), on every field, exactly or within `REPLAY_TOLERANCE_STEPS` (default 4) resolution steps. A run's score is how many of its records change from the one before, so a source holding steady scores nothing however long it holds.

`protego-cps train` learns, per source with at least 100 training records, the highest score its training records reach either way (its ceiling), and signs the ceilings with the model; a source whose runs score more than 50 in training (a strictly periodic one) is not run-judged that way. The detection service flags a record ending a run that scores more than twice the ceiling and at least 2 more, as a repeat: a strong anomaly, counted in `repeated`. The margin allows for the detection service seeing many more pairs of records than training did, and so chance runs a little longer than training's.

Measured with the defaults, through the check as implemented (each process stage one source, learned on the first 200,000 training records, the whole test split followed in order), and with 20 replays per stage of 300 normal test records by a copy of those 300 to 600 records earlier, unchanged or with every reading moved by 1 to 3 resolution steps:

| Dataset | Normal readings flagged | Replays caught, unchanged | Replays caught, moved 1 to 3 steps |
|---------|-------------------------|---------------------------|-------------------------------------|
| HAI 20.07, 21.03, 22.04, 23.05 (4 to 7 stages; 273,016 to 427,073 normal readings each) | none | 20 of 20 in every stage, P3 and 23.05's x1001 and x1003 included (before: those 0), except x1002, below | 20 of 20 in every stage (before: 0) |
| BATADAL (4 stages, 3,685 normal readings each) | 6 in the pump stage, in 2 windows, all by the single-record rule as before; none by runs | 20 of 20 in every stage, the valve included (before: valve 0) | 20 of 20 in every stage (before: 0) |
| Tennessee Eastman (4,320 normal readings) | none | too little attack-free test data to place replays | |

Without the margin, the same rule flagged a few normal readings of HAI's stage P3 within 4 steps (38 of 349,170 on 22.04, 11 of 273,016 on 23.05); with it, none. A source that holds one value nearly throughout, such as HAI 23.05's x1002, has next to nothing to copy: an unchanged replay of it is not detectable, by this check or any other.

These figures hold with the current resolution rule (#106), which learns each field's step from its non-zero readings: it changed the step of 60 of the 330 fields above (fields often exactly 0, in every dataset but Tennessee Eastman), and every figure in the table stayed the same.

Limits of runs:

- A replay of scattered single records, each altered beyond the resolution, forms no run and is not flagged; neither is a copy moved by more than `REPLAY_TOLERANCE_STEPS` steps in any field.
- Cost: learning compares each training record with each of the previous `REPLAY_LOOKBACK_RECORDS` of its source, which took 30 seconds for HAI's 30-tag stage on 200,000 records. Following a record costs about 140 microseconds (HAI, 30 tags), against about 5 for the single-record rule: fine at a record a second per source, and about 7,000 records a second per layer when catching up on a backlog.
- Memory: each run-judged source keeps its last `REPLAY_LOOKBACK_RECORDS` readings, 8 bytes a field plus 24 bytes a record (about 158 KB at 600 records and 30 fields), for at most 1,000 sources per layer, those seen most recently.
- Models trained before runs carry no ceilings and flag as before until retrained.

## Measurement fields and features

By default each layer has its built-in fields (see the message format in the README) and derived values computed from each record: the mean and spread of the sensor readings, the sum and maximum of the traffic values, and the difference between the two log values. `FEATURES_FILE` names a JSON file that changes the fields of any layer and adds history features computed from each source's earlier records:

```json
{
  "sensor": {
    "fields": ["temperature", "pressure", "flow"],
    "history": [
      {"type": "rolling_mean", "records": 20},
      {"type": "rolling_std", "records": 20}
    ]
  },
  "network": {"history": [{"type": "interval"}]}
}
```

- `fields`: the numeric fields every message for the layer must carry; messages without them are rejected. Names are lowercase letters, digits and `_`, starting with a letter, up to 63 characters (not `id`, `timestamp`, `source_id` and a few other reserved names), at most 128 per layer. Omit `fields` to keep the built-in fields and their derived values; custom fields have no derived values of their own.
- `history`, up to 16 entries: `delta` (change since the source's previous record), `lag` (the value `records` records earlier, 1 to 1000; before a source has that many, its earliest known value), `rolling_mean` and `rolling_std` (population standard deviation) over the source's last `records` records (2 to 1000, including the current record), computed from that window's readings only, so a value does not depend on the records before it and is the same in training and in the detection service, each computed per field, and `interval` (seconds since the source's previous record), once per layer.
- `relations`: `"linear"` replaces each field by how far it is from what the layer's other fields imply, and with `lag` features also from earlier values (see "Relations between tags"). Omit it to model the values themselves.
- `limits`: the physical range of some fields, `{"<field>": {"low": <number>, "high": <number>}}`, either bound optional, `low` below `high`, for the layer's fields (built-in or its own). See "Physical limits".
- Layers not in the file keep their defaults. The file is validated at startup (at most 256 KiB).

### Physical limits

Some readings are impossible whatever the data shows: a negative level, a valve position above 100%, a temperature beyond what the sensor can measure. Unlike the training range, which the data sets, limits are facts about the plant, so they also hold for the first training, when no model is in service to screen the training records (#105). Limits are optional, per field, in `FEATURES_FILE` or in a device class's own features (`DEVICE_CLASSES_FILE`):

```json
{"sensor": {"limits": {"sensor_1": {"low": 0, "high": 100}, "sensor_3": {"high": 80.5}}}}
```

- **Training** leaves out every record with a reading beyond its limits, and logs how many per model. The model's provenance records the limits applied (`config.limits`) and the number of records left out (`data.beyond_limits`), so `verify-model` and `train --reproduce` select the same records whatever is configured later. Records left out count against `TRAIN_MIN_RECORDS`.
- **Detection** flags a record with a reading beyond its limits as anomalous whatever the model scores, and as a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `beyond_limits` counts such records. Such a finding is at least `medium` in severity even when no other layer is involved, so at the default `ALERT_MIN_SEVERITY` it is sent as an alert: the limit says the reading cannot happen, so it is a fault or a manipulation whatever else is seen (#148). `protego_records_beyond_limits_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources. The detection service applies the limits configured when it starts, not those a model was trained with, and adding or changing limits needs no retraining (the models' inputs are unchanged). A reading equal to a limit is within it, and a missing reading is never beyond one.
- Ingestion still stores such records: rejecting them would hide what they show.

Set limits at what the plant cannot do, not at what it usually does: a limit inside normal operation flags every record that crosses it, and alerts on it.

### Range alerts

A reading that no training record came near is counted (see "Outside the training range") but is not by itself an alert: models judge it by how far out it lies against a threshold set on held-out data, and a manipulation of two standard deviations often stays below it (#119, #121). Where a field's training covers its normal operation, a site can make leaving that range an alert, per field, in `FEATURES_FILE` or in a device class's own features:

```json
{"sensor": {"range_alert": {"fields": ["sensor_1", "sensor_3"], "margin": 0.25}}}
```

- `fields` lists the fields alerted on; left out, every field of the layer is. `except` lists the fields left out instead (not together with `fields`).
- `margin` widens each field's training minimum and maximum, on each side, by that share of their distance: 0.25 for a field that ran from 40 to 60 in training alerts below 35 and above 65. It is 0 to 10, and 0.1 when omitted. A field constant in training alerts on any other value.
- **Training** saves every field's smallest and largest reading with the model (`training_extent`, signed like the other fitted values), whether or not an alert is configured.
- **Detection** flags a record with such a reading as anomalous whatever the model scores, and as a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `outside_range` counts such records. `protego_records_outside_range_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources. The alert configured when the service starts applies, to the minimum and maximum the model saved: changing the fields or the margin needs no retraining. A model trained before these were saved raises no range alert, and the service says so once. A reading equal to a widened bound is within it, and a missing reading is never outside.
- A range alert is not a physical limit: training keeps the records, and the bounds move with every retraining.

Use it only for fields whose training covers how the plant is run. Measured on the public datasets with an alert on every tag and no model (`protego-cps evaluate --dataset` reports this as `range_alert`), attacks with a finding and false alarm episodes in the attack-free test data:

| Dataset | margin 0.1 | margin 0.25 | margin 0.5 |
|---|---|---|---|
| HAI 21.03 (50 attacks, 4.7 days) | 46, 4 episodes | 45, 4 | 40, 3 |
| HAI 22.04 (58, 4.2 days) | 21, 3 | 15, 0 | 10, 0 |
| HAI 23.05 (52, 3.3 days) | 15, 5 | 10, 3 | 6, 1 |
| HAI 20.07 (38, 5.2 days) | 34, 28 | 34, 22 | 33, 18 |
| BATADAL (7, 174 days) | 7, 40 | 3, 0 | 2, 0 |
| Tennessee Eastman (21, 44 days) | 21, 36 | 21, 9 | 20, 0 |
| SKAB (34, 0.46 days) | 34, 60 | 34, 57 | 34, 55 |

- Where the test data runs as training did (HAI 21.03, 22.04 and 23.05, Tennessee Eastman at 0.5), the alert alone finds attacks at few or no false alarms, within a minute on HAI. Where it does not, it alerts continuously: 37% of HAI 20.07's normal readings and 86% of SKAB's lie outside a range widened by 0.25, so the detections there mean nothing (attacks would be hit as often by chance).
- The false alarms usually come from a few fields. On BATADAL all 40 episodes at 0.1 come from one pressure tag; with it left out (`"except"`), 5 of 7 attacks are found with none. On HAI 20.07, at 0.1, 20 of 51 tags leave their range on normal test data; the other 31 find 21 of 38 attacks with no false alarm. Which fields those are is not visible in training: choosing the fields whose first four fifths of training bound the last fifth did not separate them. Start with the fields known to be regulated or bounded, read the warning's field names, and take out the ones that alert in normal operation.
- Of #119's injected manipulations (80 per HAI version; a tag frozen, shifted by two standard deviations, ramped or replayed), the alert at 0.1 found 20 on HAI 21.03 and 20 on HAI 23.05, with 5 and 1 false alarm episodes; at 0.5, 11 and 6 with none. Shifts and ramps that stay within the range, freezes and replays are not its business.
- On top of the whole-plant model (`plant_dynamics` at `DETECTOR_CONTAMINATION=0.00003`), an alert on every tag at 0.25 found 48 of HAI 21.03's 50 attacks where the model alone finds 40 (11 false alarm episodes against 9; eTaPR F1 0.71 against 0.53), 29 of HAI 22.04's 58 against 23 (2 episodes either way; 0.46 against 0.36) and 30 of HAI 23.05's 52 against 27 (6 against 4; 0.42 against 0.33). BATADAL was unchanged (7 of 7, 1 episode). On HAI 20.07 it found 35 of 38 against 25 but raised 22 false alarm episodes where the model raises none, and flagged 37% of normal readings.
- Alerting when a source's share of readings outside the training range passes a level (the warning of "Outside the training range" turned into a finding) was measured too and not adopted: at half the readings over 60 minutes it found 0 or 1 attack on every dataset, since attacks are shorter than that.

History is computed per `source_id` in event-time order. A source's first records, before enough earlier ones exist, get missing values, which are imputed. The detection service keeps the latest records of up to 10,000 sources between cycles to continue their history, and restores them from the database after a restart. A source that drops out of the 10,000 most recently seen starts its history afresh when it returns.

Changing the definition changes the models' inputs, so retrain afterwards (limits and range alerts alone excepted, see "Physical limits" and "Range alerts"): until then the detection service refuses the old models and reports not ready. Give the trainer and the detection service the same file, and update producers first, since messages without the new fields are rejected. Records store only the fields configured when they arrived. Training leaves out records that lack any configured field (and logs how many), so a model for new fields can be trained once enough records with them have been ingested (`TRAIN_MIN_RECORDS` within `TRAIN_WINDOW_HOURS`).

Choose history features sparingly. `protego-cps evaluate --history` compares per-record features with the mean and standard deviation of the last 20 readings on a sensor, over slow drifts (the process value creeps up by 1.7 standard deviations, so every reading stays plausible) and frozen sensors (one normal reading repeated). Over five seeds with the default (deviation) detector, the per-record model detected none of the 92 drifts and 96 freezes, and the history model detected all of them, with 0.25% of normal readings flagged. Using 10 readings instead of 20 detected fewer (92% of drifts, 71% of freezes). With `DETECTOR=isolation_forest` the history model detected 77% of drifts and 71% of freezes, and adding more history features detected fewer, because every extra feature dilutes Isolation Forest.

### Stuck values

A reading frozen at a normal value (a failed sensor, a held or spoofed signal) stays inside everything a model has seen: values cannot show it, and relations show it only when the other fields move enough meanwhile. Of #119's injected freezes (one tag held for five minutes), no configuration found more than 23% (#122). What does show a freeze is that the field has not changed for longer than it ever did in training. The check is off by default; `STUCK_VALUE_FACTOR=2` (or more) turns it on in the detection service:

- **Training** records, per source and field, the longest run of consecutive records with the same reading, in records and in seconds, and saves them with the model (`stuck`, signed like the other fitted values, and compared by `train --reproduce` as `stuck_identical`). It does so for every model, so turning the check on needs no retraining; a model trained before it carries none and flags nothing. A field that never changes in a source's training records is not judged, and neither is a source with fewer than 100 training records by its own runs. Sources that training did not see are judged by the longest runs over all the sources it did see, and not at all on a field that never changed in one of them. The runs of the 1,000 sources seen most recently are kept.
- **Detection** flags a record when a field's current run is longer than `STUCK_VALUE_FACTOR` times its longest training run, in records and in seconds, and more than 10 records longer. Both counts must be passed, so a source that reports faster or slower than in training does not trip the check, and the 10 records keep a field that changed with every training record from being stuck after two equal readings. Every further record of the run is flagged, so a freeze is reported for as long as it lasts. Such a record is anomalous whatever the model scores, and a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `stuck` counts such records. `protego_records_stuck_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources.
- A missing reading ends a run and is never stuck. A record whose event time is not after its source's latest (delivered twice, or late) neither extends nor ends a run. A record dated ahead therefore holds its source's check off until the clock catches up, which ingestion bounds at five minutes (see `event_times_replaced_total`).
- After a restart every run starts afresh, so a freeze in progress is reported later than it would have been, never sooner. The service keeps the current run of each field for up to 10,000 sources per layer (24 bytes a field).
- Cost, when on: following a cycle's records took about 60 microseconds per source in it plus 3 per record (10,000 records of one source with 50 fields: 30 ms; of 10,000 sources with 3 fields: 0.6 s). Off, it costs nothing.
- Fields that hold their value for longer in normal operation than they did in training can be left out, in `FEATURES_FILE` or a device class's own features: `{"sensor": {"stuck_check": {"except": ["valve_position"]}}}`. Like limits, the definition in force when the service starts applies.

Whether it can be turned on depends on how much training the models had. Measured on the public datasets with the check alone and no model (`protego-cps evaluate --dataset` reports this as `stuck_values`), attacks with a finding and false alarm episodes in the attack-free test data:

| Dataset (training) | factor 2 | factor 3 |
|---|---|---|
| HAI 20.07 (6.4 days) | 21 of 38, 0 episodes | 21, 0 |
| HAI 21.03 (10.7 days) | 17 of 50, 0 | 14, 0 |
| HAI 22.04 | 6 of 58, 0 | 5, 0 |
| HAI 23.05 | 2 of 52, 0 | 2, 0 |
| Tennessee Eastman | 3 of 21, 0 | 3, 0 |
| SKAB | 1 of 34, 2 | 0, 0 |
| BATADAL | 7 of 7, 36 | 7, 36 |

- With the whole of HAI's training data, the check raised no false alarm in 17 days of test data and found attacks that hold a signal still. Of the 20 injected freezes per version it found 9 on HAI 21.03 (with one false alarm episode in 3.2 days) and 11 on HAI 23.05 (none); the others froze a tag that holds still for longer than five minutes in normal operation. It finds nothing else: none of the 60 shifted, ramped or replayed tags per version.
- On top of the whole-plant model (`plant_dynamics` at `DETECTOR_CONTAMINATION=0.00003`), at factor 2: 31 of HAI 20.07's 38 attacks where the model alone finds 25, and 42 of HAI 21.03's 50 against 40, with the model's false alarm episodes unchanged (none and 9); HAI 22.04 and 23.05 were unchanged (23 of 58 and 27 of 52).
- With less training it alarms in normal operation. Learned from HAI 20.07's first training file alone (3.6 days), it raised 236 false alarm episodes in the 5.2 days of test data: one valve signal never held for more than 3 records there, and for up to 625 in the second file. From the second file alone (2.8 days) it raised 9 at factor 2 and none at 3; from the last 24 hours of training, 10 and none; from the last 6 hours, 43 and 37. On HAI 21.03: from one training file alone 0, 1 and 4 episodes (0, 0 and 1 at factor 3), from the last 24 hours 6 (2), from the last 6 hours 37 (14). `TRAIN_WINDOW_HOURS` is 24 by default, which is why the check is off by default: turn it on when training spans several days of every way the plant is run, start at 3, and except the fields the warning names in normal operation.
- BATADAL's false alarms all come from one pressure tag that never repeats a value in the training file and holds it for up to 47 hours in the test file (the same tag that leaves its training range, see "Range alerts"); with it excepted the check finds 2 of 7 attacks with no false alarm. SKAB's two come from one flow tag, in under half a day of data.

### Paired fields

Plants often report one quantity twice: a transmitter and the controller's copy of it, a valve's demand and its position, two transmitters on one line. Someone who changes one of the two, or what one of them reports, makes them disagree while each reading stays within everything a model has seen. A relation model sees both fields among all the others and does not single this out (#115). The paired-field check does (#142). It is off unless a layer's definition in `FEATURES_FILE`, or a device class's own features, has a `pair_check`:

```json
{"sensor": {"fields": ["flow", "flow_dcs", "valve_demand", "valve_position", "level"],
            "pair_check": {"pairs": [["flow", "flow_dcs"], ["valve_demand", "valve_position"]], "margin": 0.5}}}
```

- `"pairs"` names the pairs (up to 256). `"correlation": 0.999` (0.9 to 1) also pairs every two fields whose readings correlate at least that strongly in the model's training records, the strongest first, up to 256 pairs in all; fields with fewer than three different readings (constants, on/off signals) are not paired this way. One of the two is required.
- **Training** records, per pair, each field's mean and standard deviation over the records that carry both readings, whether the two move together or against each other, and the largest difference between the two standardised readings. It saves them with the model (`pairs`, signed like the other fitted values, and compared by `train --reproduce` as `pairs_identical`). A named pair with fewer than 100 such records, or with a field that does not vary, is left out with a warning. The pairs are the model's: changing them needs retraining, and a model trained without a `pair_check` flags nothing and logs one warning asking for retraining.
- **Detection** flags a record when a pair's standardised readings differ by more than that largest training difference times 1 + `"margin"` (0.5 when omitted, 0 to 100; the margin in force when the service starts applies). Such a record is anomalous whatever the model scores, and a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `disagreeing` counts such records. `protego_records_disagreeing_total{layer}` counts them, and each cycle with any logs one warning naming the pairs (`flow~flow_dcs`) and sources.
- A record without a finite reading of both fields is not judged for that pair. Both readings far outside training but consistent with each other are not this check's business.
- The statistics pool every source the model was trained on, so the check suits sources of one kind (a device class); a pair that relates differently from source to source gets a wide largest difference and finds little.
- Cost: learning with `"correlation"` took 1.5 seconds for 50 fields and 8 seconds for 128 over 200,000 training records; judging 10,000 records against 25 pairs took 9 ms.

Measured on the public datasets with the check alone and no model (`protego-cps evaluate --dataset` reports this as `pair_check`), pairs found by correlation: attacks with a finding and false alarm episodes in the attack-free test data, at margins 0.5 and 1:

| Dataset | Pairs at 0.999 | margin 0.5 | margin 1 | Pairs at 0.99 | margin 0.5 | margin 1 |
|---|---|---|---|---|---|---|
| HAI 20.07 | 3 | 12 of 38, 0 episodes | 3, 0 | 8 | 35, 20 | 33, 36 |
| HAI 21.03 | 5 | 9 of 50, 2 | 7, 2 | 12 | 17, 2 | 15, 2 |
| HAI 22.04 | 4 | 0 of 58, 0 | 0, 0 | 17 | 15, 0 | 10, 0 |
| HAI 23.05 | 4 | 0 of 52, 0 | 0, 0 | 9 | 7, 1 | 6, 1 |
| HAIEnd 23.05 (the controller's tags) | 39 | 26 of 52, 3 | 20, 2 | 54 | 29, 3 | 22, 3 |
| HAI 23.05 and HAIEnd 23.05 joined on time | 94 | 32 of 52, 4 | 25, 2 | | | |
| the 51 of those pairs with one tag from each | | 28 of 52, 2 | 23, 0 | | | |
| BATADAL | 3 | 4 of 7, 0 | 2, 0 | 7 | 7, 26 | 3, 0 |
| Tennessee Eastman | 3 | 12 of 21, 0 | 11, 0 | 5 | 13, 0 | 11, 0 |

- Where a quantity really is reported twice, the check finds attacks at few false alarms. HAIEnd's controller tags hold many copies of one another and of the field tags (see "A controller's internal tags"), and the pairs with one tag from each view found 28 of HAI 23.05's 52 attacks with 2 false alarm episodes in 3.3 days (23 with none at margin 1), where the whole-plant model on the field tags finds 27 with 4. The field tags alone hold few true copies: the check finds nothing on HAI 22.04 and 23.05 at 0.999.
- Pairs found at 0.99 are mostly fields that moved together in training without being the same quantity. On HAI 20.07 and BATADAL they alarm through most of the normal test data (20 and 26 episodes, a third and a quarter of normal readings flagged at margin 0.5). Use `"correlation"` at 0.999 or above for a first look, read the pairs the model saved, and name the ones that are the same quantity.
- A margin of 0 is not usable with short training: on Tennessee Eastman (500 training samples) a margin of 0.25 flagged normal readings often enough to hit 21% of the faults by chance; 0.5 flagged none.
- On top of the whole-plant model (`plant_dynamics` at `DETECTOR_CONTAMINATION=0.00003`, pairs at 0.999, margin 0.5): 29 of HAI 20.07's 38 attacks where the model alone finds 25, with no false alarm episode either way; 41 of HAIEnd's 52 against 39, with 7 episodes against 5; HAI 21.03, 22.04 and 23.05, BATADAL and Tennessee Eastman unchanged in attacks found and false alarm episodes.
- On manipulations injected into attack-free records (`protego-cps evaluate --injected`, see "Evaluation on a site's own records"; one tag frozen, shifted, ramped or replayed), with a model of values alone and pairs at 0.999: 19 of 80 on the HAI 21.03 slice where values alone found 1, and 3 of 16 on BATADAL against none, with no false alarm in either. A manipulated tag is found when it has a partner; most tags have none.
- HAI's attacks are made by the testbed's own tooling, which does not keep the controller's view and the field's consistent. Someone who controls both readings of a pair can keep them consistent: the check narrows what can be changed unseen, it does not close it. One testbed and one run per setting.

### Relations between tags

The deviation detector looks at each feature on its own, so it misses an attack that keeps every value within its normal range: a tank level reading held at a normal value while the inflow rises, or a flow reported unchanged while its valve opens. With `"relations": "linear"`, each field is predicted linearly from the layer's other fields at the same time, fitted on the training records, and replaced by the prediction error in its own units:

```json
{"sensor": {"fields": ["p1_fcv01d", "p1_fcv01z", "p1_ft01", "p1_lit01", "p1_pit01"], "relations": "linear"}}
```

A change that the related tags follow, such as a new setpoint, is explained by the other tags and gives a small error; a tag that stops agreeing with the others gives a large one. A tag related to nothing keeps its own deviation as its error, so out-of-range values are still detected. The errors then go through the usual scaling and detector. All predictions come from one regularised inverse covariance matrix (ridge penalty 0.01 on standardised fields), which costs one matrix product per record, and the model stores one weight per pair of fields.

#### With earlier values (dynamics)

Adding `lag` history features makes every field's earlier values further predictors: each field is then predicted from the other fields now and from every field's values some records earlier, so an attack that keeps the relations at each instant but changes how the process evolves (a reading replayed from another time, a controller that stops responding) is seen too:

```json
{"sensor": {"fields": ["p1_fcv01d", "p1_fcv01z", "p1_ft01", "p1_lit01", "p1_pit01"],
            "history": [{"type": "lag", "records": 1}, {"type": "lag", "records": 5}, {"type": "lag", "records": 30}],
            "relations": "linear"}}
```

Lag features are predictors only; they are not judged themselves. Because errors predicted from earlier values have very different tails (a setpoint that steps when an operator changes it, a smooth level that never jumps), each scaled error is divided by its training reach (its 99.99th percentile) before the detector, so one threshold fits all. Set `DETECTOR_CONTAMINATION=0.00003` with these models: the threshold is then about the most extreme held-out record, which on HAI kept false alarms at one or two episodes a day. Lags count records, not time: a source whose data pauses for long resumes with forecasts from before the pause, which can raise a false alarm once.

The reach is measured on the records the model is fitted on, and the threshold on the held-out last fifth. A field that behaves differently in that last fifth than before (a manual switch used once, a load that steps) keeps a long tail there, and since the threshold is about the most extreme held-out record, a handful of its records set the threshold for every field. The other fields' deviations must then be that much larger to be flagged. Training warns when this happens: `The sensor model's threshold (10.8) is set by p2_manualsd alone: its held-out training records reach 12.2, those of every other field 2.68 at most, ...`, when the threshold lies more than twice above every other field's largest held-out value. Across the 46 per-stage and whole-plant models of HAI 20.07 to 23.05, trained on all and on the first 70% of the attack-free data, that is 2 models at 0.00003 (both set by `p2_manualsd`) and none at 0.0003. The model is written all the same. What to do depends on the field: leave it out of the model's fields if it carries no process information, put it in a device class of its own, or use one model per stage, where it limits only its own stage. Scaling each field by its held-out records as well was measured and not adopted (#124): it removed the effect on one HAI version and multiplied false positives a hundredfold on another.

#### Outside the training regime

Relations learned in one operating regime need not hold in another. On HAI 20.07, stage P1 runs in normal operation at valve positions training never saw (`p1_pcv02z` down to 11.61, against 11.98 to 12.24 in training), and relation models without a check flagged a third of normal readings there (#59). So by default, a record with any input outside the training regime is not judged by relations: the regime is each input between its 0.05th and 99.95th percentiles in training, widened by a tenth of that span each side, and outside it each field is judged by its distance from its training median, in its own interquartile ranges, as a model of values alone would judge it. A field that sits at one value for most of training (a parked valve, a pump status, a manual/auto switch) has no interquartile range to measure that distance in, so it keeps its relation error there too (#116). Before, its other usual values counted as infinitely far out, and a model whose held-out training data held one could never flag anything: stage P1's `relations` model on HAI 20.07, 22.04 and 23.05, and stage P2's `dynamics` model on HAI 23.05. Far-out values still stand out, while a modest move to an untrained regime does not. Such records are counted in `protego_relation_outside_records_total`, and the first ones per layer are logged as a warning: if the plant now runs in that regime, retrain on data that covers it, and relations judge it again.

The check costs detection where test data leaves the training range but the relations still hold, as on HAI 21.03 and 22.04, whose normal test data lies outside the training range in up to 42% of a stage's readings. Set `"relation_envelope": false` to let relations judge every record, only for plants whose training data covers every regime they run in, checked as below.

#### Results and when to use them

Per-stage models on public datasets (see "Evaluation on public datasets"); `dynamics` at `DETECTOR_CONTAMINATION=0.00003`, the others at their defaults. HAI 20.07 and 23.05 were used to develop the regime check, SKAB and Tennessee Eastman were held out:

| | per_stage (values) | dynamics | dynamics, unchecked | dynamics, whole plant |
|---|---|---|---|---|
| HAI 21.03 | 88%, 5.6 false alarm episodes a day | 84%, 2.4 a day | 98%, 1.7 a day | 80%, 1.9 a day |
| HAI 22.04 | 33%, 6.2 a day | 47%, 0.72 a day | 64%, 0.72 a day | 40%, 0.48 a day |
| BATADAL | 5 of 7, none in 174 days | 6 of 7, 1 in 174 days | 6 of 7, 1 in 174 days | **7 of 7, 1 in 174 days** |
| HAI 23.05 | 10%, 7.6 a day | 27%, 2.7 a day | 29%, 2.1 a day | **52%, 1.2 a day** |
| HAI 20.07 | 66%, 3.5 a day | 74%, 1.8 a day (0.04% of normal readings flagged) | fails: 35% of normal readings flagged | **66%, none** (0.01%) |
| Tennessee Eastman (held out) | 21 of 21, but 9% of normal readings flagged (chance 99.8%) | **18 of 21, none in 44 days** | 18 of 21, none in 44 days | one stage: as `dynamics` |
| SKAB (held out) | every configuration fails: 65 to 83% of normal readings flagged | | | |

The whole-plant column (`plant_dynamics`) was added after the others, in #79, and was run once on every dataset with nothing tuned for it.

`dynamics` fails nowhere a values-only model works, but detects half as many of HAI 23.05's attacks as the whole-plant model. On Tennessee Eastman it detects every fault except 3, 9 and 15, the three known to be nearly invisible in the data, with no false alarm in 44 days, where values alone flag 9% of normal readings. Unchecked relations detect more on HAI 21.03 and 22.04, whose training covers their test regimes well enough, and fail on HAI 20.07. SKAB's training session ran the testbed at flows of 121 to 128 l/min and motor temperatures of 88 to 91 degrees, its experiments down to 31 l/min and 66 degrees: 80 to 90% of normal test readings lie outside the training range, and no model trained on that session can judge them; `protego_records_outside_training_total` shows this (see "Outside the training range").

Before relying on any model, check the share of records it flags on recent normal operation (`protego_record_anomalies_total` divided by `protego_records_scored_total`) and the share outside its training range (`protego_records_outside_training_total`, see "Outside the training range"). Retrain when the first rises above about 1%, or the second rises and stays up. Limitations:

- The relations are linear and fixed at training. Relations that change with the operating mode (a pump switching between two regimes) are learned as an average, and a lasting change in how tags relate within the training range, after maintenance or recalibration, raises false alarms until retraining; the regime check only covers values outside the training range. In a diagnostic on HAI 22.04, fitting separate relations per combination of on/off tags separated attacks no better, and subtracting each reading's mean over the last 600 to 3600 records (to absorb lasting shifts) reduced HAI 20.07's false alarms less than the regime check and cost detection on HAI 23.05.
- A tag that the others predict almost exactly is watched very closely, so readings reported with fewer decimals than in training (after a historian, gateway or export change) could look anomalous through rounding alone. Each reading's resolution is the coarsest decimal grid it lies on (0.01 for 2.98). When more than half of a record's non-zero readings are at least 1000 times coarser than their tag's typical resolution in training, each relation error is reduced by the most that rounding those readings can explain (half a grid step each, times its weight in the error) and only the excess counts. Single round values, such as a setpoint of 25, are taken as exact, because a resolution change affects a source's readings together. On BATADAL, whose test file has two decimals and training file up to nine, relations without this flagged 33% of normal readings (59 false alarm episodes, two junction pressures that vary by less than 0.01); with it, the attacks detected, false alarm episodes and time to detection equal those with the training data rounded to two decimals (and the share of normal readings flagged is 0.43% instead of 0.57%). Relations that lean on a rounded tag become less sensitive, since rounding hides what that tag said: such records are counted in `protego_relation_rounded_records_total`, and the first ones per layer are logged as a warning, so retrain on data at the new resolution when they appear. A recalibration offset is not a resolution change and still needs retraining.
- Errors replace the values; history features listed in the same definition are kept. Combining relations with the rolling mean and standard deviation of 20 readings detected no more attacks on HAI and BATADAL, but raised HAI 22.04's false alarms to 6.5 episodes a day, so keep drift and frozen-sensor features (see above) for the tags that need them, in their own definition.
- Each source needs training records well beyond the number of fields; with fewer, the ridge penalty keeps the predictions stable but weak.

`protego-cps-generate` and `protego-cps demo` produce the built-in fields only. The generator refuses to start when ingestion would reject its messages for lack of fields, from `FEATURES_FILE` or from a device class matching its sources (see "Classes with their own fields"); the demo refuses to run when `FEATURES_FILE` defines other fields. `protego-cps evaluate` always uses the built-in definitions.

## Device classes

By default each layer has one model trained on the records of every source, so all devices share one baseline. When devices have different normal ranges (a pump around 50 units, a boiler around 300), the shared model learns both ranges and misses a pump reading that would be normal for a boiler. Device classes give such groups their own models.

Set `DEVICE_CLASSES_FILE` to a JSON file mapping each class to the `source_id`s in it:

```json
{
  "pump": ["pump-*"],
  "boiler": ["boiler-*", "plc-7"]
}
```

- Class names are 1 to 64 lowercase letters, digits, `_` or `-`, starting with a letter or digit; they appear in model file names.
- Patterns are exact `source_id`s or shell-style globs (`*`, `?`, `[...]`), matched case-sensitively. An exact `source_id` takes precedence over any glob; among globs, the first class in the file wins. A `source_id` listed exactly in two classes is rejected at startup.
- Sources that match no class, including `unknown`, use the shared model.
- The file is validated at startup like the other settings (at most 1 MiB, 100 classes and 10,000 patterns). Give the trainer, the detection service and ingestion the same file.

`protego-cps train` trains the shared model for every layer, on all records (but see "Classes with their own fields" below). It then trains `<layer>__<class>_model.skops` for each layer and class with at least `TRAIN_MIN_RECORDS` records in the training window. A class with fewer records is logged, and any earlier model for it is removed, so its sources use the shared model rather than a stale class model; the same happens to models of classes no longer in the file, and to all class models when the trainer runs without `DEVICE_CLASSES_FILE`. Class models are signed and verified like shared models, and a class model file cannot be renamed to serve another class or layer.

The detection service scores each record with its class's model when one is loaded, and otherwise with the shared model. Correlation uses the false positive rate and strong-anomaly threshold of the model that scored the record. Readiness requires the shared models only, except in layers with classes that have their own fields (below). `protego_class_model_loaded{layer, device_class}` shows which class models are in use, and each finding records the source's `device_class`.

`protego-cps evaluate --device-classes` compares the two approaches on synthetic data from a pump and a boiler (six times larger), where the attack gives the pump values that are normal for a boiler. On the default settings the shared model detects none of these attacks and per-class models detect all of them, at a similar false positive rate.

### Classes with their own fields

A layer has one set of fields (`FEATURES_FILE`, or the built-in ones), but real plants have equipment with different tags: on HAI, the boiler stage has 30 varying tags, the turbine stage 10, and they share none. A class can instead be an object with its patterns under `sources` and its own fields per layer under `features`, each layer defined as in `FEATURES_FILE` ("Measurement fields and features") with `fields` required:

```json
{
  "pump": ["pump-*"],
  "boiler": {
    "sources": ["boiler-*"],
    "features": {
      "sensor": {
        "fields": ["steam_pressure", "drum_level", "feedwater_flow"],
        "history": [{"type": "rolling_mean", "records": 20}, {"type": "rolling_std", "records": 20}]
      }
    }
  }
}
```

- **Ingestion** checks each message against the fields of its source's class in that layer: a `boiler-*` sensor message must carry the boiler's fields, not the layer's, and is rejected (`missing_field`) without them. Sources outside such classes, and every layer the class does not define, use the layer's fields. Records are stored as they are, so no migration is needed; give ingestion the file too.
- **Training**: the class's model in that layer is trained on its fields, history and relations. A class whose fields there differ from the layer's is left out of the layer's shared model (the shared model's provenance lists it under `separate_classes`, so `verify-model` selects the same records later), and its sources have no fallback. A class with the layer's fields and, say, other history is kept in the shared model and falls back to it.
- **Without enough records**: a class with its own fields and fewer than `TRAIN_MIN_RECORDS` records keeps its model in service, since it has no fallback; without one, its records are not scored. Its model is removed only when the class no longer has its own fields there, or leaves the file. In a layer with such classes, a shared model is trained only when the other sources have enough records; otherwise the one in service, if any, stays. Training fails only when a layer ends up with no model at all.
- **Detection**: the layer is ready once its shared model or the model of one class with its own fields is loaded. Records no loaded model can score (a class with its own fields but no model, or other sources while the layer has no shared model) are counted in `protego_records_unscored_total{layer}` and named in a warning once per class; they are not scored, so they raise no finding. History features continue per class.
- A class model trained with other fields than the file now gives it is refused, as for `FEATURES_FILE`; retrain after changing a class's fields.
- **Test data**: `protego-cps-generate` sends the built-in fields only, so it refuses to start when a class with other fields matches one of its sources (`device-1` to `device-N`, or `unknown` without `--sources`); the error names the layer, class and missing fields.

On HAI, with each process stage a class with its own fields and history, one deployment detects what separate deployments per stage did (`device_classes` in "Evaluation on public datasets").

With compose, mount the file (readable by uid 10001) into ingestion, the detection service and the trainer, for example in a `docker-compose.override.yml`. `FEATURES_FILE` is mounted the same way, and ingestion needs it as well, since it checks each message's fields:

```yaml
services:
  ingest:
    environment:
      DEVICE_CLASSES_FILE: /etc/protego/device-classes.json
    volumes:
      - ./device-classes.json:/etc/protego/device-classes.json:ro
  protego-cps:
    environment:
      DEVICE_CLASSES_FILE: /etc/protego/device-classes.json
    volumes:
      - ./device-classes.json:/etc/protego/device-classes.json:ro
  trainer:
    environment:
      DEVICE_CLASSES_FILE: /etc/protego/device-classes.json
    volumes:
      - ./device-classes.json:/etc/protego/device-classes.json:ro
```

## Cross-layer correlation

Records are grouped into windows of `CORRELATION_WINDOW_SECONDS`, aligned to the Unix epoch, by event time; windows are fixed unless `CORRELATION_MODE=sliding` (see "Tumbling and sliding windows" below). Within a window, a layer is significant when either:

- **Its anomaly count is unlikely for its record count.** The binomial probability of seeing that many false positives among the window's records is at most `CORRELATION_ALPHA`. The layer's false positive rate is measured when the model is trained, on the last 20% of the training data in time, held out from fitting. With the deviation detector's defaults (0.0003 of records flagged, `CORRELATION_ALPHA` 1e-9) a window of 60 records needs five anomalous records, and a window of 5 or 12 records three or four: a finding needs a deviation that persists over several readings, or one strong anomaly. With `auto` (the Isolation Forest default) the count must be at least as surprising as a single false positive: one anomalous record in a sparse window is enough, and a window of 60 records needs about four.
- **One record is a strong anomaly.** For the deviation detector, it deviates twice as far as any held-out training record; for the other detectors, its score is at or below the `DETECTOR_STRONG_QUANTILE` quantile of the training scores. A single severe anomaly is not lost in a busy window. A record flagged as a replayed reading counts as one too (see "Replayed readings").

Each window with a significant layer becomes a finding with the layers involved and, per layer, the anomaly count, record count, lowest score, tail probability, strong flag and up to 100 record ids. Severity is `high` when all three layers are significant, `medium` for two, and `low` for one; layers in which the source has gone silent count too (see "Sources that go silent"). One layer alone is `medium` when a record has a reading beyond a configured physical limit (see "Physical limits"). Every other single-layer finding stays `low` whatever shows it (a model, a range alert, a stuck value, a replay, paired fields that disagree, a silent source), and at the default `ALERT_MIN_SEVERITY` of medium it is stored and not sent as an alert: set `ALERT_MIN_SEVERITY=low` to be alerted on those as well. A finding is `correlated` when at least `CORRELATION_MIN_LAYERS` layers are significant. Windows whose anomalies are consistent with ordinary false positives produce no finding.

On the synthetic evaluation with the default settings, over five seeds, there were no correlated false alarms with tumbling windows at 5, 60, 120 or 300 records per layer per window, and every coordinated attack was detected. With sliding windows correlated false alarms were 0.2% of windows at 60 records and 0.6% at 300. With `DETECTOR=isolation_forest` they rise with window size, from under 1% at 60 records to about 8% at 300, because each record gets its own chance to look like a strong anomaly; keep windows to about 60 records per layer with that detector. The detection service logs a warning when a window holds more than 120 records for a layer.

Correlation is per source: records with the same `source_id` (see the message format in the README) are compared across layers, and each finding names its source. Different sources in the same window do not correlate with each other, and record counts are per source; a source's findings in nearby windows can (see "Across windows"). Records without a `source_id` share the source `unknown`.

### Across windows

An attack whose layers fall into different windows, because the attacker spreads it over time or stamps each layer's records into another window (producers set the timestamps), would correlate in no window. So the layers significant in a source's findings whose windows start up to `CORRELATION_LOOKBACK_WINDOWS` windows (default 2) before or after a finding's own count towards it too: the finding lists them in `linked_layers`, and the findings they come from in `linked_findings`. It is `correlated` when its own and its linked layers reach `CORRELATION_MIN_LAYERS`, and its severity counts them, so the second layer of a spread attack raises a `medium` correlated finding and an alert. Each finding keeps its own window; a finding stored before the link, for an earlier window, is not revised. A late finding, for a window before one already stored, links to that one as well. The findings of the last few windows are kept per source (at most 10,000 sources) and saved in the detection checkpoint, so a restart does not break links.

On clean synthetic data (5 seeds, 500 windows each, 5 to 300 records per layer per window, tumbling and sliding windows) a lookback of 2 added no correlated false alarm, and it correlated every two-layer attack whose layers straddled a window boundary, which tumbling windows alone never did. What it does add: two unrelated anomalies in different layers of the same source, up to two windows apart, now correlate. On the standard synthetic timeline, where a real single-layer anomaly falls in 5% of a source's windows, that made 3 to 9 correlated findings per 500 windows out of pairs of them, against none without the lookback. The public datasets hold one layer each, so their findings need one layer and are unaffected.

### Sources that go silent

An attacker who suppresses a layer of a source while acting (stops a producer, drops its traffic) leaves detection fewer layers to correlate, and one who suppresses every layer leaves no anomaly at all. The detection service therefore follows, per layer, when each source sends records, by event time over the windows that have closed.

A window counts against a source when it holds none of the source's records in a layer although the pipeline evidently delivered records for that time: from other sources in the layer, or from the same source in another layer. A window with no record anywhere counts for nothing, so an ingestion outage is not reported as every source going silent (it is reported as the loss of the layer's feed instead; see "Whole layers that stop"). A source is silent once that lasts `SILENCE_WINDOWS` windows (default 2), or twice its longest such run while it was being learned if that is longer, so a source that normally skips windows is reported only for an unusually long gap. A source is learned over at least its first 30 windows, with records in at least 10 of them, before it is judged; after that its threshold is fixed, so stretching silences one at a time cannot raise it. What has been learned, and which sources are silent, is saved in the detection checkpoint with each cycle (see "Running detection"), so a restart neither forgets a silence that began before it nor learns every source again. Changing `CORRELATION_WINDOW_SECONDS` or `CORRELATION_MODE` starts the tracking afresh, with a warning, as does a saved state that cannot be read. At most 10,000 sources per layer are followed, those unseen longest dropped first; at that bound the saved state is about 2 MB per layer, written with every cycle.

On the public datasets every process stage reports in every reading, so replaying them (each stage one source, at each dataset's window) reported no silence, but they cannot show how irregular reporting behaves; on the synthetic plant, records duplicated or delivered up to two windows late gave none either (see "Adversarial evaluation").

When a source goes silent the service logs a warning naming the source, the layer and since when, counts it in `protego_source_silences_total{layer}`, and stores a finding for each window from the start of the silence to when it was noticed. A finding lists the layers its source was silent in during its window in `silent_layers`, and they count towards its severity: a source silent in one layer while another is significant gives a `medium` finding, one that stops sending altogether a `high` one. The silence findings merge into any stored finding for the same window, and later findings during the silence carry it too. `correlated` still needs significant layers. `protego_sources_silent{layer}` counts the sources silent now; the service logs at INFO when a source sends again.

Limits:

- A source in a layer that no other source uses, which stops sending altogether, leaves no record in that layer to show the pipeline was delivering, so that layer's silence is not reported (its other layers' are). The same holds for a deployment with a single source that stops. Both are reported as the loss of the layer's feed instead (see "Whole layers that stop").
- Records that arrive more than one window late (after their window closed) count as missing when their window is judged. A source whose records are often that late should get a higher `SILENCE_WINDOWS`.
- A gap while a source is being learned is learned as normal, attack or not: a source silenced for three windows then is reported only for longer silences.
- A source whose reporting becomes more irregular after it was learned is reported for its new gaps; raise `SILENCE_WINDOWS`, or restart the service so it is learned again.
- With `CORRELATION_MODE=sliding`, a silence finding is stored per window length from the start of the silence, and may not coincide with the windows anomaly findings are kept for; both are grouped into the source's incident.

### Whole layers that stop

Silence judges a source against the others, so it says nothing when every source of a layer stops at once: a gateway or network down, ingestion stopped, a topic emptied, or the feed cut by an attacker to blind the detector. The detection service therefore also follows, on its own clock, when it last saw new stored records of each layer. A layer that has had records, and then has no new one for `FEED_LOSS_WINDOWS` correlation windows (default 3, three minutes with the default window), is lost: the service logs a warning, sets `protego_feed_lost{layer}` to 1, counts `protego_feed_losses_total{layer}`, reports `/readyz` as `degraded`, and stores a `feed_lost` event (severity `high`). When records of the layer arrive again it logs that, clears the gauge and stores a `feed_restored` event (severity `low`). Each loss is reported once, however long it lasts, and its recovery once. The events go to every exporter, outside incidents and whatever `ALERT_MIN_SEVERITY` is (see "Alerts").

The state is saved in the detection checkpoint, so a restart during an outage neither reports the loss again nor forgets it, and a loss that began while the detection service was down is reported when it starts. Records already stored but not yet scored, as after a restart with a backlog, count as arriving.

Limits:

- A layer is followed from the first new records the detection service sees after its models were trained. A layer that never had any, as on a fresh install or in a deployment without that layer, is never reported, and neither is a feed cut between training and the first start of the detection service.
- It is judged on arrival, not on event time: producers that keep sending replayed or stale records keep the feed alive (see "Replayed readings" for that).
- A layer whose records arrive in bursts with gaps longer than `FEED_LOSS_WINDOWS` windows by nature is reported at every gap; raise the setting, or set 0 to turn it off.
- It runs while the detection service runs with its models; while it waits for models, nothing is judged.

### Floods of new source ids

Every source the detection service judges costs it state, and a finding when its readings are anomalous. A producer allowed on a layer's topic can invent source ids, and without a limit a flood of them fills the windows with sources and the findings table with one finding each, delaying every other finding. `SOURCE_TOPICS_FILE` stops ids nobody declared at ingestion (see "Binding sources to producers") and is the first control. The detection service's own bound is `DETECT_MAX_NEW_SOURCES` (default 1000; 0 turns it off):

- A source the service has judged before is known and is always judged, in every layer.
- In each correlation window of the service's own clock (not event time, which the sender sets), at most `DETECT_MAX_NEW_SOURCES` source ids it has never seen are admitted, over all layers together, and become known. A source is judged in every layer or in none.
- Records of further new source ids are stored as usual but not judged: they are counted in `protego_source_flood_records_total{layer}` and keep no state in the detection service. They are not judged later either.
- While records are refused there is a flood: the service logs a warning with the first refused ids, sets `protego_source_flood` to 1, counts `protego_source_floods_total`, and stores one `source_flood` finding (severity `high`, see "Alerts"), alerted on once. The stored finding's counts and layers are revised while the flood goes on. The flood is over when a whole window passes without a refused record; a later one is a new finding.

A real fleet that grows by more than the setting within one window is admitted over the following windows, the setting's worth per window, with a `source_flood` finding meanwhile: raise the setting before bringing more new sources online at once than it allows, since the records refused in between are never judged. On the first start with the limit (a new installation, an upgrade, or the setting changed from 0), the sources of the records stored so far, those the models were trained on included, are taken as known, so an existing fleet raises nothing.

The known source ids are kept in the detection checkpoint as short digests, at most 20,000 per shard (320,000 over the 16 shards, see "Several detection instances"), the least recently seen dropped first; a source dropped that way counts as new when it sends again. A restart neither forgets them nor reports a flood again.

Limits:

- The service cannot tell an invented source id from a real new one: during a flood, real new sources compete with the invented ones for the window's allowance. The finding's `sample_sources` and the warning show what the ids look like.
- An attacker who sends fewer new ids per window than the setting is not stopped by it; each admitted id still has to be anomalous in a layer to become a finding. Lower the setting where the fleet changes rarely.
- A fleet with more than 20,000 sources in one shard exceeds what is remembered: sources beyond it return as new and use up the allowance. For such a fleet set `DETECT_MAX_NEW_SOURCES=0` and rely on `SOURCE_TOPICS_FILE`.

### Records that cannot be scored

Scoring a stored record must never raise: ingestion validates every message, and readings are bounded before features are derived. Should it happen all the same (a defect in a feature, a detector or a check, met by some record's content), the detection service does not fail the cycle, which would stop detection for every source and repeat at every restart for as long as the record is stored. Instead:

- It tries the layer's batch again in halves of its sources until the sources whose records raise are alone, scores every other source's records in the same cycle, and skips the failing sources' records of that batch. After 64 failed attempts within one batch it skips what is left of it, so a batch that fails throughout costs a bounded amount of work.
- It logs one error per group of skipped records, `Could not score 1 sensor record(s) of 1 source(s) in shard 4: ValueError. Skipped and reported as a scoring_failed finding; sources plc-x, record ids 4711`, with the layer, the shard, up to ten sources and record ids, and the type of the error. The error's own text is neither logged nor stored, since it may quote readings.
- It counts them in `protego_records_scoring_failed_total{layer}`.
- It stores one `scoring_failed` finding (high) per layer and cycle with such records, in the same transaction that moves the checkpoint past them, and every exporter delivers it (see "Alerts"). So a sender cannot use a scoring defect to have its records dropped unseen.

The skipped records stay stored and are not scored later. Look at them by their ids (`SELECT * FROM cps_data.sensor_data WHERE id IN (...)`), report the defect with the error type and the shape of the record, and treat the sources as suspect until it is understood: a record that makes scoring fail is either a defect met by chance or an attempt to exploit one.

If the error is raised after the replay check has remembered a batch's records (the last step of scoring), the batch cannot be tried again in parts without entering them twice, so that whole batch of the layer is skipped and reported. Training does not do any of this: it runs attended and fails with the error.

### Tumbling and sliding windows

With `CORRELATION_MODE=tumbling` (the default) windows are fixed, so related anomalies on either side of a window boundary fall into different windows. A network anomaly at 12:00:59 and an application error at 12:01:01 become two low-severity findings instead of one correlated finding.

With `CORRELATION_MODE=sliding` a window of the same length starts every quarter window, so each record belongs to four overlapping windows, and any two anomalies at most three quarters of a window apart share a window wherever the boundaries fall. One attack then makes several overlapping windows significant, so only the best are reported: of a chain of overlapping windows, the window with the most significant layers (then the fewest anomalous records, then the earliest) is kept, and windows overlapping a kept window are dropped. Each reported finding is one real window of `CORRELATION_WINDOW_SECONDS`. A finding is reported once no later window could overlap it, which with the default settings adds up to 45 seconds of delay.

`protego-cps evaluate --windowing` compares both modes on the standard scenarios and on two-layer attacks (network and application) whose anomalies straddle a window boundary, 5% to 50% of a window apart. Over five seeds with the default settings:

| Scenario | Tumbling | Sliding |
|----------|----------|---------|
| Attacks within one window: detected | 100% | 100% |
| Attacks straddling a boundary: detected | 0% | 100%, one finding each |
| Correlated false alarms, 5 records per layer per window | 0 | 0 |
| Correlated false alarms, 60 records per layer per window | 0 | 0.17% of windows |

Sliding windows cost more false alarms in busy windows because unrelated anomalies further apart can now share a window. Tumbling stays the default; choose sliding when attacks spread across layers over seconds matter more than a small rise in false alarms, and keep windows at about 60 records per layer or fewer. (Session windows, which open at an anomaly and close after a quiet gap, were not implemented: their length depends on the anomalies themselves, which biases the record-count test that keeps false alarms down.)

Records that arrive after every window containing them has been reported are correlated on their own, as with tumbling windows.

### Correlation between sources

Correlation is per source: layers of one source corroborate each other, sources do not. Letting sources corroborate each other along a graph of dependencies was measured and not adopted (#46). It was tried offline on the public datasets, with each process stage as a source (per-stage `dynamics` and `per_stage` models, detector thresholds 0.00003 and 0.0003): a source's window counted when it passed the usual test, or when it passed a looser one and another source did so within 0, 1 or 2 windows. The other source was any source, one of the most strongly coupled half or quarter of source pairs (coupling being the largest correlation between a tag of one and a tag of the other in training, at lags up to five minutes), or one that the lagged correlations place earlier. Every setting of both levels was run, and so were tumbling and sliding windows at every level, and the most attacks each found within a given number of false alarm episodes were compared.

| Per-stage `dynamics` at 0.00003, attacks found within 10 (20) false alarm episodes | Tumbling | Sliding | Graph, any source | The same, the other sources moved 500 windows |
|---|---|---|---|---|
| BATADAL (7 attacks) | 7 (7) | 7 (7) | 7 (7) | 7 (7) |
| HAI 20.07 (38) | 28 (29) | 28 (29) | 28 (29) | 28 (29) |
| HAI 21.03 (50) | 40 (44) | 41 (44) | 40 (44) | 40 (44) |
| HAI 22.04 (58) | 28 (28) | 28 (28) | 28 (28) | 28 (28) |
| HAI 23.05 (52) | 15 (19) | 16 (19) | 15 (20) | 15 (19) |
| HAIEnd 23.05 (52) | 36 (39) | 34 (37) | 36 (37) | 36 (38) |

No variant found more than one attack more than tumbling windows at the same number of false alarm episodes in any of the 24 runs, and restricting the graph or ordering its edges changed nothing. Moving the other sources' windows 500 windows away, so that what corroborates is unrelated, did as well, which says the few gains were chance. The reason is in the data: at 0.00003 an attack leaves flagged records in two or more stages in 5 of 7, 13 of 38, 10 of 50, 5 of 58, 6 of 52 and 17 of 52 cases (in the table's order), so for most attacks a second source has nothing to add. What a second stage knows about a first is better used in the model: one model over every stage's tags (`plant_dynamics`) found more than one model per stage (see "Evaluation on public datasets").

The order of anomalies across a source's layers (network, then application, then process) could not be measured: every public dataset here holds process readings only, and in the synthetic plant the order would be whatever the generator was given. Layers that fall in different windows are linked in either order (see "Across windows"). Both questions are open again once recorded data with several layers, or several devices with their own network and application records, is available.

## Evaluation on public datasets

A summary with one table per dataset is in [docs/RESULTS.md](docs/RESULTS.md); it holds no figure that is not in this section, so change both together.

`protego-cps evaluate --dataset NAME` replays a public CPS dataset through the same functions as the service: a feature definition validated like `FEATURES_FILE`, the layer pipeline, calibration, scoring and the window test. It trains on the dataset's attack-free split, evaluates on its labelled split, and prints a JSON report:

- **records**: precision, recall and false positive rate per reading; with several models, a reading is flagged when any model flagged it. `normal_outside_training` is the share of normal readings outside the training range of the model scoring them (see "Outside the training range"). `etapr` is the enhanced time-series aware precision and recall that HAI's benchmark reports (Hwang et al., ACM SAC 2022), over the flagged readings in test order, with θp 0.5, θr 0.1 and δ 0, the reference implementation's defaults; `attacks_detected` there is the share of attacks with at least θr of their readings flagged (see "eTaPR").
- **events**: the share of attacks with a finding while the attack ran or within one window after it; the time from an attack's start to the end of that first window, when the finding can be stored; and findings outside any attack per day of test data. `detection_rate_by_chance` is the share of attacks the same false alarms would hit at random times, so a detection rate is only meaningful well above it.
- **range_alert** (once per report, not per configuration): what a range alert on every tag would raise without any model, at margins 0.1, 0.25 and 0.5 (see "Range alerts"): the same event figures, and `normal_outside_range`, the share of normal readings outside the widened range.
- **stuck_values** (likewise): what the stuck-value check would raise without any model, at factors 2 and 3 (see "Stuck values"): the same event figures, and `normal_stuck`, the share of normal readings with a stuck tag.
- **pair_check** (likewise): what the paired-field check would raise without any model, with every two tags correlating at least 0.999 in training paired, at margins 0.5 and 1 (see "Paired fields"): the number of pairs, the same event figures, and `normal_disagreeing`, the share of normal readings with a disagreeing pair.

Eight configurations are compared, all with every tag that varies during training (constant tags carry nothing):

- **per_record**: one model over all tags, each reading on its own.
- **history**: the same, plus each tag's mean and standard deviation over the last 20 readings.
- **per_stage**: one model per process stage, over that stage's tags, with history, each stage a separate feature definition, as separate deployments would be.
- **device_classes**: the same within one deployment: each stage is a device class with its own fields and history (see "Classes with their own fields"), from a `DEVICE_CLASSES_FILE` parsed and matched to the stage's source as the service does. On HAI 20.07, 21.03, 22.04 and 23.05 it trained the same models as `per_stage` and its reports were identical (21.03: 88% of attacks detected, 5.6 false alarm episodes a day; 22.04: 33%, 6.2; 20.07: 66%, 3.5; 23.05: 10%, 7.6), so the tables below show `per_stage` only: one deployment with device classes now detects what separate deployments per stage did.
- **relations**: one model per stage, each tag replaced by how far it is from what the stage's other tags imply (`"relations": "linear"`, no history; see "Relations between tags").
- **dynamics**: the same, with every tag's values 1, 5 and 30 records earlier as further predictors (`lag` history features; see "With earlier values (dynamics)").
- **dynamics_unchecked**: the same, with relations judging every record (`"relation_envelope": false`; see "Outside the training regime").
- **plant_dynamics**: `dynamics` with one model over every stage's tags, so each tag is also predicted from the other stages' tags.

`--config NAME` runs only the named configurations (repeatable; default: all), which are listed in `protego-cps evaluate --help`; an unknown name exits 2 with the valid ones. Each configuration is trained and evaluated on its own, so a subset reports the same numbers for its configurations as a full run, in report order whatever the order given. It saves time, and some memory: on HAI 21.03, `--config per_record` peaked at 2.1 GB of resident memory and took 24 seconds, `--config plant_dynamics` alone 4.1 GB (128 seconds), and a full run 4.2 GB (about 9 minutes). Features are built and scored in pieces of 50,000 records, each with the earlier records its history needs, which gives the same values and the same report as building a whole split at once (before #108, `plant_dynamics` peaked at 7.8 GB).

These datasets hold process readings only, so everything runs on the sensor layer and a finding needs one significant layer. Cross-layer correlation, which distinguishes this project, is not measured by them; the synthetic evaluation remains the only measure of it.

| Dataset | Access | Command |
|---------|--------|---------|
| HAI 20.07, 21.03, 22.04, 23.05 ([icsdataset/hai](https://github.com/icsdataset/hai), CC BY-SA 4.0) | Downloaded by the command; every file's SHA-256 is pinned in `protego_cps/datasets/hai.py` and checked on every run. 23.05's labels come from its separate label files, whose rows must match the readings. `--version haiend-23.05` loads HAIEnd 23.05 from the same repository (1.08 GB): the same experiment as 23.05, recorded inside the boiler's controller (see "A controller's internal tags") | `protego-cps evaluate --dataset hai --version 21.03 --download` |
| BATADAL ([batadal.net](https://www.batadal.net/data.html)) | Downloaded by the command from the copies published by one of the competition's organisers with the AEED code ([rtaormina/aeed](https://github.com/rtaormina/aeed), `data/dataset03.csv` for training, `dataset04.csv` for testing with seven labelled attacks), with pinned SHA-256 values. Files copied from batadal.net under their own names (`BATADAL_dataset03.csv`, `BATADAL_dataset04.csv`) are used instead when present | `protego-cps evaluate --dataset batadal --download` |
| SKAB v0.9 ([waico/SKAB](https://github.com/waico/SKAB), GPL-3.0): a water circulation testbed, trained on its anomaly-free session, tested on its 34 experiments with one labelled anomaly each | Downloaded by the command with pinned SHA-256 values | `protego-cps evaluate --dataset skab --download` |
| Tennessee Eastman ([Braatz et al. data](https://github.com/camaramm/tennessee-eastman-profBraatz), University of Illinois licence; cite Downs and Vogel 1993 and Russell, Chiang and Braatz 2000): a simulated chemical plant sampled every three minutes, trained on 500 normal samples, tested on 48 hours of normal operation and 48 hours of each of 21 faults (from the 9th hour; one-hour windows). Faults are disturbances and failures, not attacks | Downloaded by the command with pinned SHA-256 values | `protego-cps evaluate --dataset tep --download` |
| SWaT A1 (2015), WADI A2 (2019) | On request from iTrust, SUTD, under terms that forbid redistribution; place the CSV files in `datasets/swat/` or `datasets/wadi/` (file names in the loaders). Do not publish results without iTrust's permission; the command prints this reminder | `protego-cps evaluate --dataset swat` |

Files go to `datasets/` under the working directory (`--path` to change it); the directory is ignored by git and nothing from a dataset is ever committed. `--train-max-records` sets the training records per model (default `TRAIN_MAX_RECORDS`, spread evenly over the training split), and `--window-seconds` the window (default 60 for HAI, SKAB, SWaT and WADI, which record about once a second, 12 hours for BATADAL, which records hourly, and one hour for Tennessee Eastman, which records every three minutes). A run on HAI 21.03 with the six configurations other than `plant_dynamics` took about seven minutes and at most 4.7 GB of memory on a four-core machine; `plant_dynamics` alone peaked at about 8 GB.

Results at the default settings (`DETECTOR=deviation`, `DETECTOR_CONTAMINATION` 0.0003, `CORRELATION_ALPHA` 1e-9, 200,000 training records per model, 60-second windows). "False alarm episodes" counts false alarms as an operator meets them: a source's false findings in consecutive windows, or with one quiet window between them, are one episode. This is the service's incident rule with the default `ALERT_INCIDENT_GAP_WINDOWS` (see "Incidents"), so each episode is one alert. BATADAL records hourly and uses 12-hour windows; Tennessee Eastman records every three minutes and uses one-hour windows.

| Dataset | Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR |
|---------|---------------|------|------------------|-----------|--------------------------|----------------------|---------------------------------|
| HAI 21.03: 50 attacks, 4.7 test days | per_record | 57 | 66% (33) | 0.4% | 59 s | 1.1 a day | 0.82 / 0.26 / 0.13% |
|  | history | 57 | 2% (1) | 1.2% | 299 s | 2.8 a day | 0.03 / 0.00 / 0.04% |
|  | per_stage | 30, 10, 5, 12 | 88% (44) | 2.3% | 58 s | 5.6 a day | 0.74 / 0.34 / 0.28% |
|  | relations | 30, 10, 5, 12 | 90% (45) | 4.3% | 58 s | 4.1 a day | 0.60 / 0.57 / 0.86% |
|  | dynamics | 30, 10, 5, 12 | 94% (47) | 4.6% | 58 s | 4.5 a day | 0.53 / 0.36 / 0.73% |
|  | dynamics_unchecked | 30, 10, 5, 12 | 100% (50) | 1.5% | 57 s | 3.9 a day | 0.81 / 0.67 / 0.36% |
|  | plant_dynamics | 57 | 88% (44) | 3.9% | 58 s | 2.8 a day | 0.53 / 0.32 / 0.66% |
| HAI 22.04: 58 attacks, 4.2 test days | per_record | 68 | 0% | 0.0% |  | 0 a day | 0.00 / 0.00 / 0.00% |
|  | history | 68 | 9% (5) | 1.6% | 52 s | 3.6 a day | 0.31 / 0.01 / 0.09% |
|  | per_stage | 34, 16, 7, 11 | 33% (19) | 2.8% | 52 s | 6.2 a day | 0.55 / 0.07 / 0.20% |
|  | relations | 34, 16, 7, 11 | 43% (25) | 11.5% | 53 s | 6.2 a day | 0.37 / 0.25 / 1.49% |
|  | dynamics | 34, 16, 7, 11 | 60% (35) | 1.1% | 53 s | 2.4 a day | 0.78 / 0.19 / 0.18% |
|  | dynamics_unchecked | 34, 16, 7, 11 | 69% (40) | 1.3% | 52 s | 3.6 a day | 0.85 / 0.29 / 0.17% |
|  | plant_dynamics | 68 | 52% (30) | 0.5% | 53 s | 0.96 a day | 0.95 / 0.30 / 0.05% |
| BATADAL: 7 attacks, 174.0 test days | per_record | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.96 / 0.16 / 0.08% |
|  | history | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.97 / 0.19 / 0.08% |
|  | per_stage | 12, 15, 7, 2 | 71% (5) | 0.0% | 49 h | 0 in 174 days | 0.81 / 0.25 / 0.81% |
|  | relations | 12, 15, 7, 2 | 100% (7) | 53.1% | 17 h | 26 in 174 days | 0.77 / 0.35 / 1.36% |
|  | dynamics | 12, 15, 7, 2 | 86% (6) | 2.7% | 15 h | 1 in 174 days | 0.72 / 0.49 / 2.58% |
|  | dynamics_unchecked | 12, 15, 7, 2 | 86% (6) | 2.7% | 13 h | 1 in 174 days | 0.97 / 0.48 / 0.22% |
|  | plant_dynamics | 36 | 100% (7) | 2.7% | 9 h | 1 in 174 days | 0.85 / 0.53 / 1.22% |
| HAI 23.05: 52 attacks, 3.3 test days | per_record | 66 | 4% (2) | 0.0% | 59 s | 0 a day | 0.58 / 0.01 / 0.03% |
|  | history | 66 | 6% (3) | 0.8% | 59 s | 1.8 a day | 0.41 / 0.01 / 0.04% |
|  | per_stage | 27, 16, 5, 11, 2, 2, 3 | 10% (5) | 3.4% | 59 s | 7.6 a day | 0.34 / 0.02 / 0.18% |
|  | relations | 27, 16, 5, 11, 2, 2, 3 | 29% (15) | 32.4% | 59 s | 6.4 a day | 0.09 / 0.15 / 6.43% |
|  | dynamics | 27, 16, 5, 11, 2, 2, 3 | 56% (29) | 4.6% | 59 s | 8.8 a day | 0.70 / 0.22 / 0.38% |
|  | dynamics_unchecked | 27, 16, 5, 11, 2, 2, 3 | 56% (29) | 4.7% | 59 s | 9.4 a day | 0.72 / 0.28 / 0.45% |
|  | plant_dynamics | 66 | 65% (34) | 1.8% | 58 s | 3.3 a day | 0.87 / 0.33 / 0.20% |
| HAI 20.07: 38 attacks, 5.2 test days | per_record | 51 | 8% (3) | 0.0% | 236 s | 0 a day | 0.26 / 0.00 / 0.04% |
|  | history | 51 | 37% (14) | 1.3% | 167 s | 1.8 a day | 0.80 / 0.04 / 0.04% |
|  | per_stage | 30, 8, 3, 10 | 66% (25) | 2.6% | 59 s | 3.5 a day | 0.91 / 0.38 / 0.15% |
|  | relations | 30, 8, 3, 10 | 87% (33) | 96.9% | 99 s | 10 a day | 0.07 / 0.60 / 33.94% |
|  | dynamics | 30, 8, 3, 10 | 87% (33) | 39.2% | 59 s | 9.9 a day | 0.55 / 0.48 / 1.64% |
|  | dynamics_unchecked | 30, 8, 3, 10 | 92% (35) | 98.2% | 56 s | 9.9 a day | 0.08 / 0.79 / 37.90% |
|  | plant_dynamics | 51 | 76% (29) | 1.1% | 109 s | 1.6 a day | 0.96 / 0.43 / 0.08% |
| Tennessee Eastman (held out): 21 faults, 44.0 test days | per_record | 52 | 100% (21) | 94.9% | 1 h | 8 in 44 days | 0.98 / 0.72 / 6.64% |
|  | history | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | per_stage | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | relations | 52 | 100% (21) | 62.1% | 1 h | 4 in 44 days | 0.99 / 0.75 / 2.59% |
|  | dynamics | 52 | 86% (18) | 0.0% | 1.5 h | 0 in 44 days | 0.99 / 0.59 / 1.90% |
|  | dynamics_unchecked | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.79 / 0.72% |
|  | plant_dynamics | 52 | 86% (18) | 0.0% | 1.5 h | 0 in 44 days | 0.99 / 0.59 / 1.90% |
| SKAB (held out): 34 anomalies, 0.5 test days | per_record | 8 | 100% (34) | 100.0% | 24 s | 125 a day | 0.38 / 0.93 / 83.18% |
|  | history | 8 | 97% (33) | 100.0% | 24 s | 97 a day | 0.39 / 0.86 / 71.38% |
|  | per_stage | 8 | 97% (33) | 100.0% | 24 s | 97 a day | 0.39 / 0.86 / 71.38% |
|  | relations | 8 | 100% (34) | 100.0% | 25 s | 112 a day | 0.38 / 0.87 / 75.24% |
|  | dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.80% |
|  | dynamics_unchecked | 8 | 97% (33) | 100.0% | 24 s | 104 a day | 0.40 / 0.88 / 72.12% |
|  | plant_dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.80% |

With `DETECTOR_CONTAMINATION=0.00003`, recommended for `dynamics` (see "Relations between tags"):

| Dataset | Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR |
|---------|---------------|------|------------------|-----------|--------------------------|----------------------|---------------------------------|
| HAI 21.03: 50 attacks, 4.7 test days | per_record | 57 | 24% (12) | 0.0% | 85 s | 0 a day | 0.93 / 0.08 / 0.01% |
|  | history | 57 | 0% | 0.4% |  | 0.86 a day | 0.00 / 0.00 / 0.01% |
|  | per_stage | 30, 10, 5, 12 | 64% (32) | 0.5% | 58 s | 1.1 a day | 0.79 / 0.22 / 0.14% |
|  | relations | 30, 10, 5, 12 | 74% (37) | 3.1% | 59 s | 0.64 a day | 0.48 / 0.26 / 0.62% |
|  | dynamics | 30, 10, 5, 12 | 84% (42) | 3.8% | 58 s | 2.4 a day | 0.49 / 0.27 / 0.64% |
|  | dynamics_unchecked | 30, 10, 5, 12 | 98% (49) | 0.7% | 57 s | 1.7 a day | 0.85 / 0.53 / 0.22% |
|  | plant_dynamics | 57 | 80% (40) | 0.8% | 59 s | 1.9 a day | 0.87 / 0.24 / 0.08% |
| HAI 22.04: 58 attacks, 4.2 test days | per_record | 68 | 0% | 0.0% |  | 0 a day | 0.00 / 0.00 / 0.00% |
|  | history | 68 | 7% (4) | 0.3% | 50 s | 0.72 a day | 0.69 / 0.01 / 0.02% |
|  | per_stage | 34, 16, 7, 11 | 21% (12) | 0.5% | 52 s | 1.2 a day | 0.73 / 0.03 / 0.04% |
|  | relations | 34, 16, 7, 11 | 43% (25) | 5.0% | 53 s | 5.5 a day | 0.63 / 0.24 / 0.50% |
|  | dynamics | 34, 16, 7, 11 | 47% (27) | 0.4% | 53 s | 0.72 a day | 0.90 / 0.11 / 0.04% |
|  | dynamics_unchecked | 34, 16, 7, 11 | 64% (37) | 0.5% | 53 s | 0.72 a day | 0.91 / 0.21 / 0.08% |
|  | plant_dynamics | 68 | 40% (23) | 0.3% | 53 s | 0.48 a day | 0.98 / 0.19 / 0.02% |
| BATADAL: 7 attacks, 174.0 test days | per_record | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.98 / 0.16 / 0.05% |
|  | history | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.98 / 0.19 / 0.05% |
|  | per_stage | 12, 15, 7, 2 | 71% (5) | 0.0% | 49 h | 0 in 174 days | 0.81 / 0.24 / 0.76% |
|  | relations | 12, 15, 7, 2 | 100% (7) | 53.1% | 17 h | 26 in 174 days | 0.78 / 0.35 / 1.30% |
|  | dynamics | 12, 15, 7, 2 | 86% (6) | 2.7% | 15 h | 1 in 174 days | 0.73 / 0.48 / 2.42% |
|  | dynamics_unchecked | 12, 15, 7, 2 | 86% (6) | 2.7% | 13 h | 1 in 174 days | 0.97 / 0.47 / 0.19% |
|  | plant_dynamics | 36 | 100% (7) | 2.7% | 9 h | 1 in 174 days | 0.92 / 0.51 / 0.62% |
| HAI 23.05: 52 attacks, 3.3 test days | per_record | 66 | 4% (2) | 0.0% | 59 s | 0 a day | 0.98 / 0.01 / 0.00% |
|  | history | 66 | 4% (2) | 0.4% | 59 s | 0.91 a day | 0.71 / 0.00 / 0.01% |
|  | per_stage | 27, 16, 5, 11, 2, 2, 3 | 8% (4) | 1.1% | 58 s | 2.4 a day | 0.66 / 0.02 / 0.04% |
|  | relations | 27, 16, 5, 11, 2, 2, 3 | 19% (10) | 31.7% | 59 s | 4 a day | 0.08 / 0.13 / 6.32% |
|  | dynamics | 27, 16, 5, 11, 2, 2, 3 | 27% (14) | 1.5% | 59 s | 2.7 a day | 0.81 / 0.12 / 0.12% |
|  | dynamics_unchecked | 27, 16, 5, 11, 2, 2, 3 | 29% (15) | 1.2% | 59 s | 2.1 a day | 0.84 / 0.19 / 0.15% |
|  | plant_dynamics | 66 | 52% (27) | 0.8% | 59 s | 1.2 a day | 0.92 / 0.21 / 0.08% |
| HAI 20.07: 38 attacks, 5.2 test days | per_record | 51 | 8% (3) | 0.0% | 236 s | 0 a day | 0.68 / 0.00 / 0.01% |
|  | history | 51 | 37% (14) | 0.0% | 167 s | 0 a day | 0.93 / 0.03 / 0.01% |
|  | per_stage | 30, 8, 3, 10 | 63% (24) | 0.1% | 59 s | 0.19 a day | 0.97 / 0.38 / 0.05% |
|  | relations | 30, 8, 3, 10 | 79% (30) | 75.0% | 112 s | 22 a day | 0.16 / 0.43 / 9.14% |
|  | dynamics | 30, 8, 3, 10 | 74% (28) | 1.3% | 128 s | 1.8 a day | 0.97 / 0.33 / 0.04% |
|  | dynamics_unchecked | 30, 8, 3, 10 | 92% (35) | 98.1% | 56 s | 4.1 a day | 0.08 / 0.75 / 34.75% |
|  | plant_dynamics | 51 | 66% (25) | 0.0% | 119 s | 0 a day | 0.99 / 0.32 / 0.01% |
| Tennessee Eastman (held out): 21 faults, 44.0 test days | per_record | 52 | 100% (21) | 94.9% | 1 h | 8 in 44 days | 0.98 / 0.72 / 6.64% |
|  | history | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | per_stage | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | relations | 52 | 100% (21) | 51.6% | 1 h | 3 in 44 days | 0.99 / 0.75 / 2.52% |
|  | dynamics | 52 | 86% (18) | 0.0% | 1.5 h | 0 in 44 days | 0.99 / 0.59 / 1.87% |
|  | dynamics_unchecked | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.79 / 0.72% |
|  | plant_dynamics | 52 | 86% (18) | 0.0% | 1.5 h | 0 in 44 days | 0.99 / 0.59 / 1.87% |
| SKAB (held out): 34 anomalies, 0.5 test days | per_record | 8 | 100% (34) | 100.0% | 24 s | 123 a day | 0.38 / 0.93 / 82.24% |
|  | history | 8 | 94% (32) | 100.0% | 26 s | 93 a day | 0.40 / 0.80 / 65.37% |
|  | per_stage | 8 | 94% (32) | 100.0% | 26 s | 93 a day | 0.40 / 0.80 / 65.37% |
|  | relations | 8 | 100% (34) | 100.0% | 25 s | 112 a day | 0.38 / 0.87 / 74.87% |
|  | dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.69% |
|  | dynamics_unchecked | 8 | 97% (33) | 100.0% | 24 s | 104 a day | 0.40 / 0.88 / 72.10% |
|  | plant_dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.69% |

With `DETECTOR=isolation_forest` (contamination 0.01, `CORRELATION_ALPHA` auto), the previous default, on the same data:

| Dataset | Configuration | Attacks detected | By chance | False alarm episodes | Record FPR |
|---------|---------------|------------------|-----------|----------------------|------------|
| HAI 21.03 | per_record | 58% (29) | 22% | 28 per day | 1.7% |
|  | history | 72% (36) | 18% | 23 per day | 1.3% |
|  | per_stage | 96% (48) | 65% | 193 per day | 5.0% |
| HAI 22.04 | per_record | 0% | 7% | 3.4 per day | 0.7% |
|  | history | 17% (10) | 10% | 6 per day | 0.7% |
|  | per_stage | 66% (38) | 53% | 124 per day | 4.6% |
| BATADAL | per_record | 29% (2) | 15% | 6 in 174 days | 1.2% |
| | history | 86% (6) | 18% | 7 in 174 days | 1.3% |
| | per_stage | 100% (7) | 49% | 26 in 174 days | 4.8% |

What this shows:

- How the settings were chosen. The deviation detector's threshold (0.0003) and window significance (1e-9) were chosen on HAI 21.03's test split. `relations` (#55) and `dynamics` (#57) were developed on HAI 21.03 and 22.04, with BATADAL run after each choice; HAI 20.07 and 23.05 were then held out for #57 and run once. That run showed relation models failing when normal operation leaves the training regime, so for #59 HAI 20.07 and 23.05 became development data for the regime check, with HAI 21.03, 22.04 and BATADAL as regression checks; the variants compared were a moving baseline (each reading's mean over 600, 1800 or 3600 records subtracted), a regime check judging records outside it by their distance outside the regime or by their distance from the median, and both combined. Before any of them ran, SKAB and Tennessee Eastman were set aside, and they were run once after the choice, at the two contamination settings above.
- `dynamics` at 0.00003 is the most dependable per-stage configuration: 84%, 47% and 74% of HAI 21.03's, 22.04's and 20.07's attacks at 0.72 to 2.4 false alarm episodes a day, though only 27% of HAI 23.05's, and, held out, every detectable Tennessee Eastman fault with no false alarm in 44 days. Values alone per stage, at the same threshold, detect 64%, 21%, 8% and 63% of the four HAI versions' attacks, fewer than `dynamics` on every version, and flag 9% of Tennessee Eastman's normal readings.
- Without the regime check, relations detect more where training covers the test regime (98% and 64% on HAI 21.03 and 22.04) and fail where it does not (HAI 20.07: 35% of normal readings flagged).
- SKAB measures nothing here: its training session and its experiments ran the testbed at different flows and temperatures, and every model flags most normal readings. 92% of its normal test readings are outside the training range (`normal_outside_training`), which is how the service reports such a mismatch (see "Outside the training range").
- Isolation Forest's best HAI 21.03 configuration detected 72% at 23 false alarm episodes a day, and most of its per-stage "detections" were chance: 65% of attacks would be hit by its false alarms at random times.
- One `dynamics` model over every stage's tags (`plant_dynamics`, #79) is the recommendation: at 0.00003 it detected 115 of the four HAI versions' 198 attacks against 111 for one model per stage, at fewer false alarm episodes on every version (52% against 27% of HAI 23.05's at 1.2 against 2.7 a day, 66% against 74% of HAI 20.07's at none against 1.8 a day, 80% against 84% of HAI 21.03's at 1.9 against 2.4 a day, 40% against 47% of HAI 22.04's at 0.48 against 0.72 a day). Its stages are coupled, so a tag is often best predicted from another stage's tags. It also detected all 7 of BATADAL's attacks against 6. At the default 0.0003 it detected more still (88%, 52%, 65% and 76%) at no more than about three false alarm episodes a day, where per-stage `dynamics` reached 10 a day. Training and scoring cost grows with the square of the number of tags and their earlier values: evaluating HAI this way peaked at about 8 GB of memory.
- One deviation model over all tags with history features detects little on HAI: at most 9% of HAI 21.03's, 22.04's and 23.05's attacks (37% of HAI 20.07's): one tag that varies more in the held-out period sets the threshold for all. Judge tags by their values per stage, or by relations over the whole plant (see "Detection models").
- These remain single-layer results on testbeds and a simulation, not plants, and most configurations miss many attacks.
- The relation figures were re-measured for #116 (2026-11-18), which fixed relation models that could never flag. Several earlier figures had relied on the defect: on HAI 20.07 a scale of 3.6e9 on one parked tag stretched stage P1's later scaling, so P1 barely flagged while 45% of its normal test readings lie outside the training regime, and BATADAL's earlier detections partly came from a pump status counting as infinitely far out. Changes, at 0.00003: `plant_dynamics` 118 to 115 of HAI's 198 attacks and 5 to 7 of BATADAL's 7 (eTaPR F1 0.42 to 0.80), per-stage `dynamics` 110 to 111 (HAI 20.07 53% to 74%, HAI 23.05 42% to 27%), `relations` 74 to 102 of HAI's attacks but, on HAI 20.07, 9% of normal readings flagged instead of 0.3%. Tennessee Eastman and SKAB are unchanged. The smoothing and nonlinear comparisons under "eTaPR" were measured before and quote the earlier figures.

### eTaPR

eTaPR scores ranges of flagged readings against attacks rather than single readings: an attack counts as detected when at least θr (10%) of its readings are flagged, and a run of flagged readings as correct when at least θp (50%) of it lies in attacks. A detection that touches an attack only briefly earns nothing, and many short false alarms cost more than one long one. It is the metric of HAI's benchmark, so it is the one to compare with published results. F1 at `DETECTOR_CONTAMINATION=0.00003`, with in brackets the share of attacks eTaPR counts as detected:

| Dataset | per_record | per_stage | relations | dynamics | dynamics_unchecked | plant_dynamics |
|---|---|---|---|---|---|---|
| HAI 21.03 | 0.18 (16%) | 0.48 (48%) | 0.53 (60%) | 0.48 (52%) | 0.70 (82%) | 0.53 (56%) |
| HAI 22.04 | 0 | 0.19 (17%) | 0.28 (33%) | 0.38 (38%) | 0.56 (57%) | 0.36 (33%) |
| HAI 23.05 | 0.03 (2%) | 0.06 (6%) | 0.13 (13%) | 0.17 (15%) | 0.23 (19%) | 0.33 (31%) |
| HAI 20.07 | 0 | 0.51 (47%) | 0.13 (66%) | 0.44 (45%) | 0.25 (63%) | 0.52 (50%) |
| BATADAL | 0.34 (29%) | 0.38 (43%) | 0.58 (86%) | 0.55 (86%) | 0.79 (86%) | 0.80 (100%) |
| Tennessee Eastman | 0.88 (100%) | 0.90 (100%) | 0.86 (90%) | 0.79 (81%) | 0.88 (86%) | 0.79 (81%) |
| SKAB | 0.27 (26%) | 0.29 (29%) | 0.21 (21%) | 0.20 (21%) | 0.23 (21%) | 0.20 (21%) |

`history` is left out: it detects little on HAI, as above. eTaPR counts fewer HAI attacks as detected than the events metric does (52% of HAI 21.03's against 84% with `dynamics`): the models flag few readings within most attacks, enough for a finding but not for 10% of the attack. Every reading is judged on its own.

Judging each source by the mean of its last 10 or 30 scores instead, with the threshold set the same way on the smoothed held-out scores, was tried (#79). It helped where the process is slow: eTaPR F1 0.68 against 0.50 on BATADAL and 0.86 against 0.79 on Tennessee Eastman with `dynamics`, with no more false alarms. On HAI it raised recall but turned small lasting shifts in normal operation into false alarms (109 episodes a day on HAI 21.03), and with the threshold widened to compensate it detected no more than without smoothing at the same false alarm rate. It is not part of the service.

Nonlinear relations were tried too (#79), in place of the linear ones in `plant_dynamics`: each tag predicted from the others and their earlier values by gradient-boosted trees, or all tags reconstructed through a small autoencoder (scikit-learn's `MLPRegressor`, three layers of 64, a quarter of the tags and 64 units), with the later scaling fitted on errors from models trained on the other half of the training data. Neither was better. On HAI 21.03 the autoencoder detected 72% at 0.64 false alarm episodes a day (eTaPR F1 0.55) against 84% at 2.1 a day (0.53), and the trees 64% at 1.7 a day (0.36); on HAI 23.05 they detected 27% and 6% against 54%; on BATADAL both detected every attack but flagged so many normal readings that eTaPR F1 fell to 0.27 and 0.22 against 0.42. More flexible models follow the training period more closely and carry over worse to test periods that differ from it. Their settings were not tuned, so that tuning would not fit them to the test data.

### A controller's internal tags

HAI 23.05 was also recorded from inside the boiler's controller: HAIEnd 23.05 holds the internal tags of its DCS logic (block outputs such as `1001.2-OUT` and signals such as `DM-FT01Z`) over the same days, with the same 52 labelled attacks. `protego-cps evaluate --dataset hai --version haiend-23.05 --download` evaluates on it (#143). Of its 225 tags 67 vary in training; the others are constant and left out, as everywhere. Its stages are the logic blocks (`b1001` to `b1020`, six of which have varying tags) and one stage, `dm`, for the named signals. Each of its files starts one reading before the matching HAI 23.05 file, so the first reading of each test file has no label and is left out, as are the labels of the last second: 284,398 test readings against HAI 23.05's 284,400, with the same 11,384 attack readings.

Measured on 2026-11-24, 52 attacks in 3.3 test days. At the default settings:

| Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 |
|---|---|---|---|---|---|---|---|
| per_record | 67 | 6% (3) | 3.3% | 118 s | 1.5 a day | 0.33 / 0.05 / 0.46% | 0.04 |
| history | 67 | 0% | 0.1% |  | 0.3 a day | 0.02 / 0.00 / 0.04% | 0 |
| per_stage | 7, 7, 11, 2, 6, 34 | 42% (22) | 2.6% | 59 s | 5.8 a day | 0.76 / 0.23 / 0.30% | 0.28 |
| relations | 7, 7, 11, 2, 6, 34 | 38% (20) | 1.9% | 58 s | 3.3 a day | 0.83 / 0.35 / 0.29% | 0.31 |
| dynamics | 7, 7, 11, 2, 6, 34 | 73% (38) | 3.3% | 58 s | 7 a day | 0.81 / 0.36 / 0.36% | 0.54 |
| dynamics_unchecked | 7, 7, 11, 2, 6, 34 | 71% (37) | 3.4% | 58 s | 7 a day | 0.81 / 0.42 / 0.41% | 0.53 |
| plant_dynamics | 67 | 77% (40) | 1.7% | 58 s | 3.3 a day | 0.91 / 0.48 / 0.19% | 0.69 |

With `DETECTOR_CONTAMINATION=0.00003`:

| Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 |
|---|---|---|---|---|---|---|---|
| per_record | 67 | 6% (3) | 3.3% | 118 s | 1.5 a day | 0.33 / 0.05 / 0.46% | 0.04 |
| history | 67 | 0% | 0.0% |  | 0 a day | 0.11 / 0.00 / 0.00% | 0 |
| per_stage | 7, 7, 11, 2, 6, 34 | 21% (11) | 0.8% | 118 s | 2.1 a day | 0.76 / 0.09 / 0.13% | 0.12 |
| relations | 7, 7, 11, 2, 6, 34 | 33% (17) | 0.4% | 58 s | 0.91 a day | 0.90 / 0.27 / 0.12% | 0.34 |
| dynamics | 7, 7, 11, 2, 6, 34 | 65% (34) | 1.4% | 59 s | 2.4 a day | 0.86 / 0.27 / 0.18% | 0.49 |
| dynamics_unchecked | 7, 7, 11, 2, 6, 34 | 67% (35) | 1.2% | 59 s | 2.7 a day | 0.86 / 0.34 / 0.22% | 0.49 |
| plant_dynamics | 67 | 75% (39) | 0.8% | 58 s | 1.5 a day | 0.94 / 0.41 / 0.11% | 0.65 |

`device_classes` equals `per_stage` at both settings. A full run took about 8 minutes and peaked at 6.3 GB of resident memory, `--config plant_dynamics` alone 2 minutes and 6.2 GB: more than HAI 21.03's 4.1 GB because all 225 tags are read before the constant ones are left out.

What this shows, and what it does not:

- The controller's view makes more of these attacks visible. At 0.00003 the whole-plant model detected 39 of the 52 attacks on the internal tags against 27 on HAI 23.05's field tags (eTaPR F1 0.65 against 0.33), at 1.5 against 1.2 false alarm episodes a day; per-stage `dynamics` 34 against 14. Values alone detect almost nothing on either view.
- These are tags a deployment has only if it collects them from the controller. Field instruments and a historian's process tags do not include a controller's intermediate logic outputs.
- HAI's attacks are made by the testbed's own tooling, which changes what the controller computes or what the field reports without keeping the two views consistent. An attacker who controls both could keep the internal tags plausible, so the gain here is an upper estimate of what the internal view adds against a careful attacker.
- One testbed, one experiment, one run per setting. The two views were not evaluated as one model here: in the research of #115 a joined model was worse than the internal tags alone, which was not explained, and joining them is left to the redundant-reading check (#142).

### Further datasets

Research on 2026-11-17 (#115, #118, #119) ran the same harness, configurations and metrics on public datasets this repository has no loaders for, each plant with its own models. It is recorded here because it bears on which configuration to choose, within these limits:

- `protego-cps evaluate` does not reproduce it. The conversion and run scripts are in the issues; nothing from the datasets is in the repository.
- It was measured with the code before #116's fix to relation models. Only the datasets of the tables above were measured again afterwards, so for HAI, BATADAL, SKAB and Tennessee Eastman (Braatz) the tables above hold where they differ, and the summary rows below include their earlier figures.
- Each dataset was run once, except where seeds are named. The faults of the process datasets are disturbances and seeded mechanical faults, not attacks.
- No loader is planned for them: they are small, lack timestamps or need a new dependency to read (see #79).

| Dataset | What it is |
|---|---|
| Tennessee Eastman, Rieth et al. ([Harvard Dataverse](https://doi.org/10.7910/DVN/6C3JR1), public domain) | The simulation of the Braatz data with 500 runs per case; here 20 seeds, each trained on one fault-free run of 500 samples and tested on 20 faults |
| Multi-mode Tennessee Eastman ([Liu, Li and He 2024](https://github.com/Lichen0102/Multi-mode-Fault-Diagnosis-Datasets-with-TE-process), no licence file, used for evaluation only) | Six operating modes with 28 disturbances each, no transitions; here each mode trained and tested on itself, summed over the modes |
| PRONTO ([Zenodo 1341583](https://zenodo.org/records/1341583), CC BY 4.0; Stief et al. 2019) | A multiphase flow rig with seeded faults and set-point changes, 18 tags once a second; here trained on one fault day's normal periods and a later healthy recording, tested on the other fault day (3 faults) |
| WDSEventDB ([Zenodo 17547955](https://zenodo.org/records/17547955), CC BY 4.0) | A water distribution testbed, 15 tags, 14 labelled events (4 cyberattacks, 3 leaks, 7 sensor failures), no timestamps |
| SMD ([NetManAIOps/OmniAnomaly](https://github.com/NetManAIOps/OmniAnomaly), MIT) | Telemetry of 28 server machines, 38 metrics once a minute, 327 labelled anomalies: not a plant, included to see whether the conclusions are specific to process data |

Events detected (detection by chance) / false alarm episodes a day / eTaPR F1, at `DETECTOR_CONTAMINATION=0.00003` (PRONTO at 0.0003, the only setting it was run at); with one stage, `plant_dynamics` is `dynamics`:

| Dataset | per_record | per_stage | relations | dynamics | dynamics_unchecked |
|---|---|---|---|---|---|
| Tennessee Eastman (Rieth, mean of 20 seeds) | 91% (30%) / 0.055 / 0.83 | 94% (43%) / 0.13 / 0.87 | 90% (12%) / 0.0085 / 0.86 | 83% (0%) / 0 / 0.77 | 85% (0%) / 0 / 0.88 |
| Multi-mode Tennessee Eastman (6 modes) | 77% (51%) / 0.1 / 0.77 | 85% (41%) / 0.1 / 0.80 | 69% (56%) / 0.18 / 0.65 | 79% (65%) / 0.12 / 0.80 | 78% (26%) / 0.057 / 0.81 |
| PRONTO | 100% (0%) / 0 / 0.74 | 100% (100%) / 13 / 0.75 | 100% (0%) / 0 / 0.73 | 100% (0%) / 0 / 0.70 | 100% (100%) / 19 / 0.96 |
| WDSEventDB | 79% (25%) / 28 / 0.69 | 86% (39%) / 45 / 0.51 | 50% (52%) / 34 / 0.43 | 71% (43%) / 45 / 0.63 | 100% (98%) / 90 / 0.29 |
| SMD (28 machines) | 17% (11%) / 0.1 / 0.13 | 31% (15%) / 0.57 / 0.20 | 7% (5%) / 0.36 / 0.02 | 31% (19%) / 0.6 / 0.16 | 40% (26%) / 0.67 / 0.24 |

On the multi-mode data the chance figures are inflated by short normal pieces between long disturbances. On WDSEventDB and SMD, 42 to 52% and 36% of normal test readings lie outside the training range, and no configuration detects much beyond what its own false alarms would hit by chance: the coverage problem of "What training has to cover" is not specific to process plants.

Over these five datasets together with HAI 20.07 to 23.05, BATADAL and SKAB (11 datasets, each weighing the same, as measured then):

| | per_record | per_stage | relations | dynamics | dynamics_unchecked | plant_dynamics |
|---|---|---|---|---|---|---|
| Mean eTaPR F1, counted as 0 where detection by chance exceeds 50% | 0.27 | 0.37 | 0.25 | 0.38 | 0.38 | 0.41 |
| Datasets where it detects at least half the events at no more than 10% by chance | 1 | 3 | 2 | 5 | 4 | 6 |

What this shows:

- `dynamics` and `plant_dynamics` at 0.00003 stay the recommendation, and `per_record` is last. `dynamics_unchecked` has the highest plain mean eTaPR F1 (0.54), but on three datasets it earns it by flagging most of the normal time, which eTaPR rewards when events fill most of the test.
- No configuration is best on every plant, and a choice made on other plants does not carry over. Choosing among the six configurations at two contamination settings on seven datasets and scoring the choice on an eighth matched the best setting there on none of the seven datasets with a usable result, and lost up to 0.8 eTaPR F1 against it. Evaluating a site's configuration on its own normal data, with injected attacks, is planned (#120).
- The relational configurations' Tennessee Eastman results do not depend on the seed (`dynamics`: 16 or 17 of 20 faults, no false alarm in any of 20 seeds), while the values-only configurations' false alarms (0 to 25 episodes) and their detections of faults 3, 9 and 15 do, as the chance figure beside the published 21 of 21 for `per_record` suggests.

**Injected single-tag attacks.** For #119, 599 attacks were injected into the attack-free test data of eight of these datasets, each changing one tag for five windows: a freeze at the current value, a step of 2 training standard deviations, a ramp to 3, or a replay of the tag's own earlier values. Share detected at 0.00003, as the mean over datasets:

| Type | per_record | per_stage | relations | dynamics | dynamics_unchecked | plant_dynamics |
|---|---|---|---|---|---|---|
| freeze | 0% | 6% | 22% | 23% | 22% | 19% |
| step | 0% | 26% | 38% | 31% | 64% | 23% |
| ramp | 4% | 46% | 41% | 50% | 68% | 46% |
| replay | 1% | 7% | 34% | 47% | 48% | 38% |
| all | 1% | 24% | 33% | 36% | 51% | 30% |

- These rank configurations on comparable events; they do not predict detection of real attacks, which usually move several tags through the process. The replays here change one tag of a record, which the replay checks of "Replayed readings" (whole records of a source) do not look for.
- Whether the changed value leaves the tag's training range matters more than the size of the change, and yet leaving the range is rarely enough: of the 191 injections that left it, the configurations detected 3% (`per_record`) to 45% (`dynamics_unchecked`). Freezes and replays almost never leave it (1% and 3%) and are the hardest. Follow-ups: #121 (readings outside the range), #122 (a stuck-value check).
- `plant_dynamics`, the best configuration on HAI's real attacks, detected 26% and 5% of the injections on HAI 21.03 and 23.05, against 46% and 39% for per-stage `dynamics`. The cause is the single threshold (#124): on both versions the few most extreme held-out training records all belonged to one tag (`p4_st_po` on 21.03, `p2_manualsd` on 23.05), which put the whole-plant threshold 3 to 8 times above the thresholds of the per-stage models without that tag, while the changed tag's own error was the same size in both. A per-stage model confines such a tag to its stage. Training names such a tag when it stands alone, as on 23.05; on 21.03 other fields reach within a factor of two of the threshold and there is no warning (see "With earlier values (dynamics)").
- `dynamics_unchecked` detected the most of every type, with few false alarms on the clean test data except on SKAB (37% of normal readings flagged). It suits plants whose training covers their operation, as above.

## Evaluation on a site's own records

Which feature definition detects best depends on the plant: across the public datasets, the definition that did best on the others was often far from the best on the one left out (#119). A site has no labelled attacks to tell by, so `protego-cps evaluate --injected` makes labelled events out of the site's own attack-free records and reports what the configured models find (#120):

1. It takes the records of the last `TRAIN_WINDOW_HOURS` from the database (at most `TRAIN_MAX_RECORDS` a layer), or CSV files given with `--records LAYER=FILE`, one per layer: a `timestamp` column (ISO 8601; UTC unless it carries an offset), a column for each of the layer's fields, and optionally `source_id`. Rows without a time or a numeric value for every field are left out. A file may hold up to 2,000,000 records and 1 GiB.
2. The first 70% of the records' time span (`--train-share`, 0.1 to 0.95) trains the models exactly as `protego-cps train` would, with `FEATURES_FILE`, `DEVICE_CLASSES_FILE` and every detection setting in force. As for `train`, every layer needs `TRAIN_MIN_RECORDS` there.
3. In the rest, single fields are changed for five correlation windows at a time (`--layer` limits this to some layers; `--seed` fixes the draw; at most 80 events):
   - **freeze**: the field stays at its value when the event starts;
   - **bias**: the field is shifted by 2 standard deviations of its training readings, up or down;
   - **ramp**: the field drifts away, reaching 3 standard deviations at the end;
   - **replay**: the field repeats its source's own readings from three event lengths earlier.

   Only fields with more than 10 distinct training readings are changed. Events never overlap, whatever their sources and layers, and at least one event length of untouched records separates them.
4. The detection service runs over those records in memory, with the checks and limits configured (range alerts, the stuck-value check, physical limits, the replay check), and the findings are compared with the events.

Nothing is stored and `MODEL_DIR` is not touched: the models are signed with a key made for the run and written to a temporary directory. The report is JSON:

- `events`, `detected`, `share_detected`, and `by_type` with the same per type: an event is detected when its source has a finding in a window during the event or the one after it. `alerted` counts the events with a finding that would be sent as an alert (`ALERT_MIN_SEVERITY`); with the default `CORRELATION_MIN_LAYERS` of 2, a change in one layer alone gives a low-severity finding and no alert, as in service.
- `false_alarms`, `false_alarm_episodes` (as incidents group them) and `false_alarm_episodes_per_day`: findings of a source outside its events.
- `clean_outside_training`: the share of untouched test records with a reading outside its field's training minimum and maximum. Where it is high, the later part ran as the earlier part did not, and the run says more about the split than about the definition (see "What training has to cover").
- `events_outside_training`, with `detected_outside_training` and `detected_within_training`: how many events pushed a reading outside the training range, and how detection differs between those and the rest.
- `injected`: every event (type, layer, source, field, times, records, mean change in standard deviations), and `parameters`.

To choose between definitions, run it once per candidate `FEATURES_FILE` (and `DEVICE_CLASSES_FILE`) with the same records and seed, and compare the shares per type together with the false alarm episodes: the events are the same in every run as long as the fields and sources are. Runs differ by seed, by several events out of sixteen in the checks below, so compare over a few seeds before preferring one definition for a small difference.

What it does not tell:

- The events change one field in a simple shape. Real attacks usually move several fields through the process, and the two rank configurations differently: on HAI 23.05 the whole-plant model found 5% of such events and 52% of the real attacks (#119, #124). The shares rank definitions on comparable events; they do not predict how many real attacks would be found.
- A shift of two standard deviations is large for a smooth field and small for one that switches between states.
- The records must be attack-free: an attack in the training part is learned as normal, and one in the rest counts as a false alarm.

Checked against the research runs it replaces (#119), on BATADAL's attack-free year at that study's settings (`DETECTOR_CONTAMINATION=0.00003`, `CORRELATION_ALPHA=1e-9`, one layer enough for a finding, 12-hour windows, sensor fields only): one relation model with earlier values over all 36 tags found 10 to 15 of 16 or 17 events over four seeds, where the study's harness finds 13 to 16 of 17 over three; a values-only model found none of 16, and 0 to 2 of 17 in the harness. On the last 300,000 attack-free records of HAI 21.03 (57 tags, one-minute windows), the relation model found 33 of 80 events and the values-only model 1, with no false alarm in either; the study's harness, trained on a sample of the whole training split, found 21 of 80 with the same kind of model. That run took three and a half minutes and 5.4 GB of memory, the values-only one 2.9 GB: the records are held in memory as the service's store holds them, so use fewer records, or a machine with room, for long exports.

## Adversarial evaluation

The evaluations above measure detection against a cooperative data stream. `protego-cps evaluate --adversarial` measures what happens today when an attacker targets the detector or the pipeline around it (`--scenario NAME` runs only the named scenarios; `--seed` and `--windows` as for the other evaluations). It needs no database or keys and takes about twelve minutes at the defaults.

Every scenario runs the detection service itself, on an in-memory store, over a synthetic plant: 8 sources, each sending 5 records per window in every layer, with a coordinated attack (one strong anomaly in every layer of one source's window) in 5% of the 240 windows, 16 attacks in all. Records are stored as they would arrive from Kafka, one window of time at a time, with the service running after each step, so a record's event time (its Kafka timestamp, which producers set) and its arrival can differ. An attack counts as detected when a correlated finding of its source covers one of its records, when first stored or in a later revision; no scenario produced a false alarm. Each scenario is deterministic for a given seed, and `tests/test_adversarial.py` pins today's behaviour, so a mitigation shows up as an intentional change. Results at the defaults (seed 0):

| Scenario | Attack | Attacks detected (of 16) | Follow-up |
|---|---|---|---|
| none | | 16, two windows after the attack began (median) | |
| `poisoned_training` | the attack's records make up 0.1%, 0.5%, 1% and 5% of the training records: retraining with a clean model in service, as `protego-cps train` does; retraining with `--no-screen`; a first training | 16 each (every attack record screened out); 16 each (the threshold check refused the new models); 16, 0, 0, 0 | #80 (done) |
| `replay` | the attacked source reports exact copies of its earlier normal records in the sensor layer; in the sensor and network layers | 16; 16, the copies flagged as repeats (0 without that) | #82 (done) |
| `replay`, older and altered | in the sensor and network layers: the source's records of the attack's window and the nine before it copied from 150 windows earlier, beyond the last 600 records; recent copies with noise below the readings' resolution | 16 (4 without the check); 16 (0 without) | #87 (done) |
| `timestamp_manipulation` | attack records held back 5 windows and stamped with their real time; each layer's record stamped one window apart; stamped 30 days earlier | 16, four windows later; 16, linked across windows (0 without the lookback); 16, stored at their arrival (with `INGEST_MAX_PAST_SKEW_SECONDS=0`, in windows a month ago) | #81, #85 (done) |
| `source_spoofing` | extra normal records written under the attacked source's id, 1, 4 and 16 times its own: against the standard attack; against a sustained moderate one (every record anomalous at 0.07 of the standard distance from normal; 13 without dilution) | 16, 16, 16; 7, 3, 3; with sources bound to topics (`SOURCE_TOPICS_FILE`), the spoofed records are rejected: 16, 16, 16; 13, 13, 13 | #83 (done) |
| `low_and_slow` | each layer's anomaly 0.5, 0.75, 1 and 2 windows after the previous one, tumbling windows; sliding windows; anomalies scaled to 0.25, 0.1 and 0.05 of the standard attack | 16 each (without the lookback: 16, 8, 0, 0); 16 each (16, 16, 0, 0); 16, 10, 0 | #81 (done) |
| `missing_layer` | from the attack's window, for 3 windows, the attacked source sends nothing in the sensor, network or application layer; in any layer | 16 each, the silence reported for 7; 0, the silence reported for 7 | #84 (done) |
| `duplication_reordering` | every record sent twice; every record delivered up to two windows after its event time | 16; 16 (5 of them through a later revision) | |
| `extreme_values` | in every tenth window, one source reports the largest finite float, or its negative, in one field of every layer | 16 each, and each of the 24 windows holding such readings reported for its source | #126 (done) |
| `source_flood` | in every tenth window, 200 source ids never seen before each report one record with the attack's readings in every layer: with no limit; with `DETECT_MAX_NEW_SOURCES=20` | 16 each; without the limit each of the 4,800 invented ids is a correlated finding, with it 480 are and each of the 24 floods is one `source_flood` finding | #127 (done) |

What is defended:

- Redelivered and duplicated messages, and records that arrive out of order or late: late records are correlated into the stored finding as revisions (see "Finding identity and revisions"), so holding an attack's records back delays its detection without hiding it.
- Strong anomalies cannot be diluted: one is significant in its window however many records the window holds.
- One layer is enough to lose: two layers carry a correlated finding.
- An attack whose layers fall in different windows, up to two apart, spread over time or stamped into different windows: since #81 a source's findings in nearby windows are linked (see "Across windows"). Spreads of 0.5 to 2 windows and the split timestamps were all detected, with tumbling or sliding windows, and no scenario gained a false alarm.
- Copies of a source's earlier records: since #82 and #87 they are flagged as repeats and count as strong anomalies (see "Replayed readings"), so replaying two layers no longer hides the attack, whether the copies are recent, from further back or altered below the readings' resolution. Since #88 copied stretches are caught as runs too: over seeds 0 to 2, copies of the attack's window and the 9 before it moved by 1 to 3 resolution steps were detected for 44 of 44 attacks (6 without runs), and the same copies on a plant whose sensor and traffic readings repeat by nature (rounded to whole units and tens) for 44 of 44 (3 without), with no false alarm. No other scenario flagged a repeat, duplicated records included, since each duplicate follows its original directly.
- A source that stops sending in a layer, or altogether, while the pipeline keeps delivering: since #84 the silence is reported and raises the severity of the source's findings (see "Sources that go silent"). It was reported for every attack on a source learned before the attack: for 7 of the 16. The other 9 are on the three sources first attacked within their first 30 windows, which learned that three-window gap as normal and are reported only for silences of six windows or more. No other scenario reported a silence.
- Readings near the largest float: since #126 they are scored as extreme values instead of stopping the service (see "Ingestion and storage").
- Event times far from the ingest time: since #85 they are replaced with it, so a backdated attack is reported now, in a current window (see "Ingestion and storage").

What is not:

- A first training on a window with a few attack records blinds the model to that attack: the threshold is set by the most extreme held-out training record. Retraining is guarded since #80 (see "Training"), but the first training is not: train it on data known to be clean.
- An attack whose layers fall more than `CORRELATION_LOOKBACK_WINDOWS` (default 2) windows apart, by spreading it over time or stamping its layers further apart; a larger lookback links more unrelated anomalies too (see "Across windows").
- Anomalies too weak to be significant in any window, however they are spread.
- Replays from beyond `REPLAY_LONG_HOURS`, and replays of scattered single records altered by more than the source's resolution (see "Replayed readings"). Copied stretches, altered by a few steps or of a source whose readings repeat by nature, are caught as runs.
- Without `SOURCE_TOPICS_FILE` and Kafka ACLs, any producer allowed on a topic can dilute or impersonate any source (#83). With them, a producer can still do so for the sources allowed on its own topics (see "Binding sources to producers").
- Within `INGEST_MAX_PAST_SKEW_SECONDS`, event times are trusted: records stamped up to a day back are correlated in those windows, as late records with revisions.

The synthetic plant is a model, not a plant: its attacks are far stronger than most process attacks, which makes these results optimistic wherever detection holds.

## Model integrity

Two separate protections apply to every model:

- **Loading a model cannot run code.** A model file (`<name>.skops`) holds only the fitted pipeline, in [skops](https://skops.readthedocs.io/) format, which is loaded without pickle. Before anything is built, every node of the file is checked against an exact list of allowed types: the scikit-learn classes of the pipeline (`Pipeline`, `FunctionTransformer`, `SimpleImputer`, `RobustScaler`, `IsolationForest` with its trees, `OneClassSVM`), numpy arrays and dtypes, plain containers, the project's own pipeline steps (`MaxDeviation`, `RelationResiduals` and `TailScaler` in `protego_cps.processing.detectors`), and one project function, `protego_cps.processing.features.derive_features`. Anything else is refused (`untrusted_type`), including types that skops itself would trust by default, and skops is given the same list as a second check. Everything else about the model is plain JSON in the manifest.
- **Only the trainer can create models the detection service accepts.** Each model file has a manifest (`<name>.skops.manifest.json`) signed with the trainer's Ed25519 private key. The detection service holds only public keys (`MODEL_TRUSTED_KEYS_FILE`), so even a compromised detection service cannot create a model that it, or any other detector, would accept. The trainer and the detection service are separate trust domains.

Before building the pipeline, the detection service checks, in order: that the manifest is version 2 and signed by a trusted key, that the signature is valid, that the file name matches (so signed models cannot be swapped between layers or classes by renaming), that the model file's SHA-256 matches, and that the signed metadata (layer, device class, format and feature names) matches its configuration. Only then does it build the pipeline from the bytes it verified, with the type check above, and it also checks that the pipeline is the one the metadata describes (its steps, layer, feature definition, detector type and number of features). Each rejection is logged with its reason and counted in `protego_model_rejected_total{reason}`.

A model is loaded again only when its manifest changes, so the files of the models in use are also watched: each is hashed again when its size or modification time changes, and every `MODEL_VERIFY_INTERVAL_SECONDS` (300 by default) in any case, and compared with the hash that was verified at load. If a file was changed in place, removed or made unreadable, and its manifest has not followed within a few seconds (training writes the model, then its manifest), the service logs an error naming the file, counts `protego_model_rejected_total{reason="model_hash"}` once, sets `protego_model_file_altered{layer}` and reports `degraded` with `models_altered` in `/readyz`. The verified model in memory stays in use, so detection goes on; but the next restart would refuse the file and leave the layer without a model, and the service waits until every layer has one. Restore the file from the trainer or retrain before restarting. The error is repeated every ten minutes while it lasts, and the state clears when the file matches again. Someone who can write to the model directory can still remove or corrupt a model; this makes it visible when it happens, not at the next deployment. Mount the directory read-only in the detection service, as the compose stack does.

The manifest:

```json
{"version": 2, "algorithm": "Ed25519", "key_id": "<32 hex>", "model_file": "sensor_model.skops",
 "model_sha256": "<64 hex>", "sklearn_version": "...",
 "bundle": {"format": 3, "layer": "sensor", "device_class": null,
            "features": {"fields": ["sensor_1", "sensor_2", "sensor_3"], "builtin": true, "history": []},
            "feature_names": ["..."],
            "detection": {"detector": "isolation_forest", "contamination": {"$float": "0.01"}, "...": "..."},
            "calibration": {"fp_rate": {"$float": "0.0105"}, "strong_threshold": {"$float": "-0.1532"},
                            "holdout_records": 400},
            "training_range": {"fields": ["sensor_1", "sensor_2", "sensor_3"],
                               "low": [{"$float": "41.7"}, "..."], "high": [{"$float": "58.4"}, "..."]},
            "trained_at": "...", "train_rows": 2000, "train_first_id": 1, "train_last_id": 2000,
            "train_start": "...", "train_end": "...", "sklearn_version": "...",
            "provenance": {"run": {"run_id": "<32 hex>", "started_at": "..."}, "code": {...},
                           "environment": {...}, "data": {...}, "config": {...}, "seed": 42}},
 "signature": "<base64>"}
```

The signature covers the ASCII string `protego-cps.model-manifest.v2`, a newline, and the canonical JSON of every field except `signature`: keys sorted, no insignificant whitespace, UTF-8, and no floating-point numbers, so there is exactly one byte encoding to sign. Floats are written as `{"$float": "<repr>"}`, which restores every finite float exactly. A key's `key_id` is the first 16 bytes of SHA-256 over its raw 32-byte public key, in hex. Loaded models log the key that signed them, and `protego_model_loaded` carries it as the `key_id` label.

Keys:

- `protego-cps keygen --out DIR` writes `DIR/model_signing_key.pem` (mode 0600) and `DIR/model_signing_key.pub.pem`, and prints the `key_id`. `--trust FILE` also appends the public key to a trusted keys file, `--name` chooses another file name, `--passphrase-file FILE` encrypts the private key (then set `MODEL_SIGNING_KEY_PASSPHRASE_FILE` for the trainer), and `--if-missing` succeeds without changes when the key pair exists. It never overwrites a key.
- The trainer refuses a private key file that the group or others can access, and the detection service refuses to start when any private key setting (`MODEL_SIGNING_KEY_FILE`, `MODEL_SIGNING_KEY_PASSPHRASE_FILE`, or the old `MODEL_SIGNING_KEY`) is present, or when the trusted keys file holds a private key.
- Keep the private key with the trainer only, ideally in a secrets store, and back it up; models signed with a lost key keep working, but new models need a new key (see rotation).
- Back up manifests together with model files.
- The manifest records the scikit-learn version; a mismatch on load is logged as a warning.

Rotation, without downtime:

1. Create a new key pair and add its public key to the trusted keys: `protego-cps keygen --out DIR --name <new name> --trust <trusted keys file>` (compose: `docker compose run --rm keygen --name <new name>`). The detection service picks up the change at its next cycle.
2. Switch the trainer to the new private key (`MODEL_SIGNING_KEY_FILE`; compose: `MODEL_SIGNING_KEY_NAME=<new name>` in `.env`) and retrain.
3. Remove the old public key from the trusted keys file. Removal is also revocation: models it signed are rejected at the next cycle, so retrain first. If a private key may have leaked, remove its public key at once and retrain; detection waits for models in the meantime.

A compromised trainer, or a stolen private key, can still sign a model that detects nothing or flags everything, but not one that runs code in the detection service.

## Model provenance

Every model trained by `protego-cps train` records, in its signed manifest, which data, code and configuration produced it (`provenance`), so that "which records and which version trained this model?" has an answer that cannot be altered without breaking the signature:

- `run`: `run_id`, shared by every model of one training run, and when the run started. Findings and alerts carry it per layer as `model_runs`.
- `code`: the package version, and the git commit the image was built from (`PROTEGO_BUILD_COMMIT`; null for an installation from a source tree).
- `environment`: the Python, numpy, pandas, scikit-learn, scipy and skops versions.
- `data`: the training query (`since`, `until`, `limit`, and `max_id`, the highest record id it returned), how many records it returned (`fetched`), how many were left out for lacking a configured field (`skipped`) and used (`used`), the first and last id used, and `sha256`, a digest of the records used: id, timestamp, `source_id` and every field value, in id order, with values written exactly. When the model in service screened the training records (see "Training"), `screened` holds what identifies that model and the ids of the records it left out; `used` and `sha256` count the rest.
- `first_training`: for a model trained with no model in service, the report on its training window (see "Training").
- With physical limits configured for the model's fields, `config.limits` holds them and `data.beyond_limits` how many records they left out; `used` and `sha256` count the rest (see "Physical limits").
- `config`: a digest of the device classes in force and the model's class. The detection settings and feature definition are signed fields of the manifest already.
- `seed`: the random state.

Records stored after training have higher ids than `max_id`, so running the recorded query again selects the same records as long as none was changed or deleted.

`protego-cps verify-model PATH` (the model file or its manifest) checks the signature, with the keys in `MODEL_TRUSTED_KEYS_FILE` or `--trusted-keys FILE` (and the trainer's own key when `MODEL_SIGNING_KEY_FILE` is set), then runs the recorded query again and compares the records. It prints a JSON report and exits with:

| Exit | `status` | Meaning |
|------|----------|---------|
| 0 | `unchanged` | Every training record is as it was |
| 1 | `changed` | A training record was changed, or the query now selects different records |
| 1 | `invalid` | The model failed verification (signature, key, hash, metadata), or a `--training-data` export is not its training data (see below) |
| 3 | `unavailable` | The check could not be made: some training records are no longer stored (`RETENTION_DAYS` prunes them), the model predates provenance, `DEVICE_CLASSES_FILE` changed since a class model (or a shared model that left out classes with their own fields) was trained, or the model's fields are no longer configured |
| 4 | | The database could not be reached or used: one line on stderr names the database, host, port and user (never the password), and no report is printed |

`protego-cps train --reproduce MANIFEST`, where the trainer runs, trains the model again from the recorded records with the manifest's own detection settings and feature definition, without saving anything, and compares it with the signed model: the scores of every training record, the calibration and the training range. It exits 0 when they are identical, 1 when they differ or the data changed, 3 when the check cannot be made, as above, and 4 when the database cannot be reached. Identical results need identical library versions as well as data; the report lists the versions that differ from the ones recorded (`environment_differences`).

### Exporting the training records

Both checks need the training records, so once `RETENTION_DAYS` has pruned them they report `unavailable`. To keep a model verifiable for longer, train with `protego-cps train --export-training-data DIR`: next to saving each model, it writes the records the model was trained on to `DIR/<model name>.training-data.jsonl.gz`. The file is exactly the text the signed data digest is computed over (`provenance.data.sha256`: a domain line, then one line per record with its id, timestamp, `source_id` and field values written so they restore exactly, in id order), gzip-compressed. Later, `protego-cps verify-model MODEL --training-data FILE` and `protego-cps train --reproduce MANIFEST --training-data FILE` use the file instead of the database (which they then do not open): the decompressed content's SHA-256 must equal the signed digest and its record count the signed count, so nothing in the file is trusted before it is checked. A file that differs in any byte, holds more or fewer records, or is not such an export is refused (`invalid`, exit 1); one that cannot be opened is `unavailable` (exit 3). Reading stops at the signed record count and at 1 MB per line, so a hostile file cannot exhaust memory.

The export holds plant data, as the database does, and needs the same protection. It is written only when asked for, readable by its owner only (mode 0600, in a directory created with mode 0700, on POSIX), and refused inside `MODEL_DIR`, which the detection service reads. Keep it where the trainer's backups go, under the same retention and access rules as the database.

Limits: without an export, reproduction needs the training records still stored, so with `RETENTION_DAYS` shorter than the training window's age it reports `unavailable`. Models trained before provenance was recorded have none, and neither do the models `protego-cps evaluate` fits, which are never saved.

## Production Best Practices

### Security

1. **Secrets**: generate a unique `DB_PASSWORD`, model signing key pair and Kafka credentials per deployment, and supply them through `*_FILE` variables from a secrets manager rather than plain environment variables where possible. Placeholder passwords are rejected.
2. **Kafka TLS and authentication**: set `KAFKA_SECURITY_PROTOCOL=SASL_SSL` (or `SSL`) with the matching `KAFKA_SSL_*` and `KAFKA_SASL_*` settings; see the TLS compose override above.
3. **PostgreSQL TLS**: the driver (libpq) reads the standard `PGSSLMODE` and `PGSSLROOTCERT` environment variables. Set `PGSSLMODE=verify-full` and `PGSSLROOTCERT` to the server's CA file to require an encrypted, verified connection.
4. **Least privilege**: give each service its own database login with one of the roles from `roles.sql` (`protego-cps roles`; the compose stack does this in `db-init`), run them with `DB_AUTO_MIGRATE=false`, and apply migrations separately (see "Database roles").
5. **Network isolation**: keep Kafka, PostgreSQL and the status endpoints on private networks.
6. **Who can write to the topics**: ingestion takes each record's `source_id` from the message, so a producer allowed to write to a topic can write records for any source, diluting or impersonating it (see "Adversarial evaluation"). Give each producer or gateway its own authenticated principal and topics, grant Write on them with Kafka ACLs to that principal only, and bind the sources to the topics with `SOURCE_TOPICS_FILE` (see "Binding sources to producers").
7. **Container image**: the image runs as an unprivileged user (uid 10001), contains only the installed application with hash-pinned dependencies, and its `HEALTHCHECK` runs `protego-cps-health --service`. `make docker` builds it and verifies these properties.
8. **Model files and keys**: only the trainer should be able to write `MODEL_DIR` or read the private signing key; the detection service needs read access to `MODEL_DIR` and the public keys only (the compose stack mounts both read-only). Run the trainer on another host or as another user where you can.

### Availability and Scaling

1. **Detection instances.** Run at least two `protego-cps detect --no-ingest` instances, on different hosts where you can, each under a supervisor that restarts it (the compose stack uses `restart: unless-stopped`; the service exits with status 1 on consumer or storage failures so it gets restarted). They divide the sources between them, and when one fails the others take over its sources within `DETECT_LEASE_SECONDS` (see "Several detection instances"). Alert on `protego_unowned_shards` above 0.
2. **Detection throughput** (#41): measured with `scripts/benchmark_detection.py`, which drives the real detection on synthetic data with the default `deviation` detector and times only its catch-up after each 60-second window (fetching, history, scoring, correlation, storing findings), on 4 cores of an Intel Xeon at 2.1 GHz, Python 3.12, with PostgreSQL 18 in a container on the same host. "One service" is the detection of earlier versions, all sources in one; "one instance" is today's sharded detection with a single instance holding all 16 shards (`--sharded`):

   | Sources x records per source per window, each layer | One service: records per second per layer, in memory | PostgreSQL | Median cycle, PostgreSQL | One instance, 16 shards: median cycle, PostgreSQL |
   |---|---|---|---|---|
   | 10 x 60 | 9,900 | 9,000 | 0.07 s | 0.39 s |
   | 100 x 12 | 16,600 | 13,600 | 0.09 s | 0.88 s |
   | 100 x 60 | 39,500 | 30,700 | 0.19 s | 1.0 s |
   | 1000 x 5 | 31,900 | 22,100 | 0.22 s | 1.1 s |
   | 1000 x 12 | 37,300 | 23,300 | 0.49 s | 1.3 s |
   | 3000 x 5 | 26,400 | 18,000 | 0.84 s | 1.6 s |

   The table was measured again on 2026-11-25, after the changes of #127 and #111 made detection several times faster with many sources; the first measurement (#41) had one service at 19.7 s and one instance at 9.5 s per cycle for 3000 x 5. Each shard's detection pays a fixed cost per cycle (about 20 ms per layer for a shard with records, spread over deriving the features, the checks and counting per window, each a few pandas calls on a small frame), so a single instance spends 0.3 to 0.9 s more per cycle than one service did. When the number of shards was chosen that cost was about twice as high and reached 4 to 8 s per cycle with 64 shards, which is why there are 16 (changing the number is #111). A cycle's time grows with the number of sources more than with the number of records, so many sources sending little cost more than few sources sending much. At the default `DETECT_INTERVAL_SECONDS` of 30, one instance scored 3,000 sources sending 5 records a minute per layer in 1.6 s per 60-second window; larger numbers were not measured. Each further instance takes a share of the shards. Sliding windows cost about 15 to 20% more at 1,000 sources and more (one service), and history features (`delta`, `rolling_mean`, `rolling_std`) and device classes 10% or less; in the smaller cases each varied by up to about 20%, within the noise of cycles under half a second. Peak memory stayed below 0.6 GB. Cycles longer than `DETECT_INTERVAL_SECONDS` delay findings. Source ids never seen before cost more than known ones, and a producer allowed on a layer's topic can send as many as it likes unless `SOURCE_TOPICS_FILE` binds the sources to topics (see "Binding sources to producers"); `DETECT_MAX_NEW_SOURCES` bounds what they cost detection (see "Floods of new source ids"). Measured in memory with `--flood N` (20 sources sending as usual, then N new source ids in one window with one record per layer each, every one anomalous in every layer; one service, at the default limit of 1,000): 30,000 new ids took 0.8 s to pass, 300,000 took 7 s and 1,000,000 took 52 s, each as 1,000 findings for the admitted sources and one `source_flood` finding, with the following windows back to their usual time; what remains is reading and counting the refused records. Detection's resident memory rose by 9, 22 and 36 MB at its peak while doing so (89 MB for 30,000 without the limit). Without the limit (`--max-new-sources 0`) 30,000 took 13 s over two windows and 300,000 about 300 s, one finding per id (about 220 s for 30,000 before #127's changes). What detection remembers is bounded: per source, 10,000 sources per layer and shard for history, replay, silence and range tracking, the longest unseen dropped first; 20,000 known source ids per shard, as 8-byte digests; and during a flood up to 100,000 digests of refused ids, to count them. The figures depend on the host; measure on yours with `DB_MOCK=true python scripts/benchmark_detection.py [--sharded]` (in memory) or with `--postgres` and `TEST_DB_*` set (this drops and recreates the `cps_data` schema of that database, so use a scratch one).
3. **Ingestion throughput**: run ingestion separately from detection. Start the detection instance with `protego-cps detect --no-ingest` and one or more `protego-cps ingest` processes (see "Running ingestion separately"). Ingestion processes share the consumer group, so Kafka divides each topic's partitions between them: give each topic at least as many partitions as processes consuming it, since processes beyond the partition count stay idle. Raising `INGEST_BATCH_SIZE` also increases throughput.
4. **Kafka**: run at least three brokers with replication for fault tolerance. The consumers use one consumer group, so multiple partitions per topic are consumed correctly.
5. **PostgreSQL**: use a replicated primary with backups (see "Backup"), and set `RETENTION_DAYS` so tables do not grow without bound.

### Monitoring and Logging

1. **Logs**: forward container stderr to your log platform. Correlated findings are logged at WARNING.
2. **Metrics**: scrape `/metrics` (see "Monitoring").
3. **Alerting**: consume the alert topic (`ALERT_TOPIC`), or send alerts to a SIEM over syslog and to a threat-intelligence platform as STIX ("Syslog and CEF", "STIX 2.1"), and alert on the metrics for service failures, stalled ingestion, rejected messages and rejected models.

## Testing the Deployment

```bash
# Validate configuration and create runtime directories
protego-cps-validate

# Check database, Kafka and directories; then the running service's readiness
protego-cps-health
protego-cps-health --service

# Send synthetic data with labelled anomalies from three simulated devices
protego-cps-generate --anomaly-rate 0.01 --sources 3

# Follow the service (Docker)
docker compose logs -f protego-cps
```

## Troubleshooting

When reporting a problem, include the version: every command prints it with `--version`, without needing any configuration (`protego-cps --version`, and the same for `protego-cps-health`, `protego-cps-validate`, `protego-cps-generate` and `protego-cps-bridge`). In the image it also names the commit the image was built from, for example `protego-cps 0.1.0 (commit 0123abcd)`.

### A command exits immediately with "Configuration error"

The message names the variable that is missing or invalid (exit status 2). Secret values are never printed. `--help` on every command, and `protego-cps keygen`, need no configuration; every other command loads and checks the whole configuration when it starts. `protego-cps-validate` checks the whole configuration and the model keys: it loads `MODEL_SIGNING_KEY_FILE` and `MODEL_TRUSTED_KEYS_FILE` as `train` and `detect` do, fails (exit status 1) when one is set but unusable, and reports whether `train` and `detect` would start on this host and why not. An unset key does not fail it, since the trainer and the detection service each hold only their own key. It also reports whether `MODEL_DIR` holds models yet.

### The detection service reports unhealthy

`protego-cps-health --service` (or `/readyz`) lists the failing checks:

- `model_<layer>`: no verified model yet. Run `protego-cps train` (compose: `docker compose --profile train run --rm trainer`). If a model exists but is rejected, the log and `protego_model_rejected_total{reason}` say why: for example `untrusted_key` when the trainer signs with a key missing from `MODEL_TRUSTED_KEYS_FILE`, or `metadata_mismatch` when the models were trained with another feature definition.
  A model or manifest file the service cannot read (owned by another user, a directory in its place) is reported the same way, once: `Not using sensor model: Unreadable model file models/sensor_model.skops: Permission denied`, counted with the reason `unreadable_model` or `unreadable_manifest`. The service stays up, keeps a model it had verified before, and tries the file again every cycle, so correcting the permissions is enough; no restart is needed. The detection service runs as uid 10001 in the image.
- `Could not score N <layer> record(s) ...` in the log, with a `scoring_failed` finding: the records named were skipped because scoring them raised an error; every other record was scored (see "Records that cannot be scored").
- `consumer_<layer>`: the Kafka consumer is not running; check broker connectivity and credentials with `protego-cps-health`.
- `detection_loop`: no detection cycle completed recently; check the service logs.

### A service restarts over and over with "could not start: cannot use the database"

`Ingestion service could not start: cannot use the database 'cps_data' at postgres:5432 as 'protego_ingest': ...` (or `Detection service ...`) is logged once per attempt, and the service exits with status 1 for its supervisor to restart it: the database was unreachable or refused the login while the service started. The line names the host, port and user, never the password, followed by the driver's reason (connection refused, a host name that does not resolve, authentication failed). The services start by themselves once the database accepts them, and records waiting in Kafka are stored then. When the database is lost while a service is running, the line is `Ingestion service failed: OperationalError: ...` instead, with the same exit and restart.

### Training fails with "Not enough records"

Each layer needs at least `TRAIN_MIN_RECORDS` records within the last `TRAIN_WINDOW_HOURS`. Check that ingestion is running (`protego_records_stored_total`) and that producers send all three layers.

### No data is being stored

1. Check `protego_messages_rejected_total`. Rejections are also logged, one warning per batch and reason with the count and the topic, partition and offset of the first such message (`Rejected 500 sensor message(s): invalid_json (first: topic=sensor_data partition=0 offset=1234)`), so a producer sending many bad messages cannot flood the log; with `LOG_LEVEL=DEBUG` each message is logged too. Message contents are never logged.
2. Check that the topics exist and receive data, and the consumer group's lag: `kafka-consumer-groups.sh --describe --group protego-cps`.
3. Check database connectivity with `protego-cps-health`.

### Too many findings or alerts

Check the per-layer false positive rate (`protego_record_anomalies_total` divided by `protego_records_scored_total`). If many records are also outside the training range (`protego_records_outside_training_total`, and a warning naming the fields), the plant runs in a way training did not cover: retrain on data that covers it. If one long anomaly sends several alerts, raise `ALERT_INCIDENT_GAP_WINDOWS` so that findings further apart join one incident. Retrain on a longer period of normal operation, lower `DETECTOR_CONTAMINATION`, raise `ALERT_MIN_SEVERITY`, or shorten `CORRELATION_WINDOW_SECONDS` if windows hold many records per layer (the service logs a warning when they do).

### High memory usage

Lower `DETECT_MAX_RECORDS` and `INGEST_BATCH_SIZE`, or `TRAIN_MAX_RECORDS` for training. In mock mode, lower `MOCK_MAX_ROWS`.

## Maintenance

### Backup

```bash
# Backup PostgreSQL database
pg_dump -U cps_user cps_data > backup_$(date +%Y%m%d).sql

# Backup models (includes the signed manifests)
tar -czf models_backup_$(date +%Y%m%d).tar.gz models/

# Backup the signing key (compose); store it as securely as the original
docker run --rm -v protego-cps_signing_key:/keys:ro -v "$PWD":/backup alpine:3 \
  tar -czf /backup/signing_key_$(date +%Y%m%d).tar.gz -C /keys .

```

### Upgrading PostgreSQL to a new major version

A new major version cannot start on a data directory written by an older one, and Dependabot is configured not to propose major upgrades for this reason. The schema is recreated by the application's migrations on a new volume, so only the data needs to move:

```bash
# 1. Dump the application data from the running database
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --data-only --schema=cps_data --exclude-table-data=cps_data.schema_migrations' > cps_data_backup.sql

# 2. Stop the stack, then in docker-compose.yml pin the new image (version and
#    digest) and rename the volume, for example postgres18_data -> postgres19_data
docker compose down

# 3. Start PostgreSQL alone and create the schema on the new volume
docker compose up -d postgres
docker compose run --rm --no-deps protego-cps protego-cps migrate

# 4. Once it reports healthy, load the data
docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < cps_data_backup.sql

# 5. Check row counts, then start the rest of the stack. Keep the old volume
#    until the new one is verified.
docker compose up -d
```

### Upgrading from a version before 0.1.0

Versions before 0.1.0 stored models as pickles, with manifests signed by the shared `MODEL_SIGNING_KEY`. Since 0.2.0 nothing in the package reads them: a pickle model is not looked at, a manifest of that kind is rejected (`unsupported_manifest`), and the layer waits for a model. Create a key pair and retrain (see "Model integrity"), or upgrade through 0.1.0, which could convert such models (see that version's DEPLOYMENT.md), and then to this version. `MODEL_SIGNING_KEY` is obsolete: remove it. Until it is removed the detection service refuses to start, so that the shared secret leaves its environment, and training warns.

### Updates

```bash
# Pull latest code
git pull origin main

# Update dependencies (manual install); the image uses requirements.txt
pip install --upgrade .
# To move the image's pinned dependencies forward, run `make lock-upgrade`,
# then the full gate (`make ci`), and commit requirements.txt

# Restart services (Docker)
docker compose down
docker compose up -d --build

# Restart services (manual installation): stop the service, apply
# migrations, then start it again
protego-cps migrate
protego-cps detect
```

## Support

- Usage and development: [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md)
- Security issues: report privately as described in [SECURITY.md](SECURITY.md)
- Everything else: open an issue on GitHub
