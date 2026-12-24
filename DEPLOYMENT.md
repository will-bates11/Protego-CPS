# Production Deployment Guide

This guide provides instructions for deploying Protego CPS in a production environment.

Related guides:

- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md): from a clone to a first finding, with only the settings a first run needs.
- [docs/DETECTION.md](docs/DETECTION.md): the models, the feature definition, device classes, correlation, and model signing and provenance.
- [docs/EVALUATION.md](docs/EVALUATION.md): how detection is measured, on public datasets, on a site's own records and under attack; [docs/RESULTS.md](docs/RESULTS.md) is its summary.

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
- A one-shot `keygen` service, which creates the Ed25519 model signing key pair if it does not exist yet (see "Model integrity" in [docs/DETECTION.md](docs/DETECTION.md))
- Ingestion (`protego-cps ingest`) as `protego_ingester`
- The detection service (`protego-cps detect --no-ingest`) as `protego_detector`, which waits for models
- The test data generator, only with `--profile testdata`
- The trainer (`protego-cps train`) as `protego_trainer`, only when run with `--profile train`
- The pruner (`protego-cps prune`, hourly) as `protego_pruner`, only with `--profile retention`
- The viewer (`protego-cps findings` and `protego-cps incidents`, one-off) as `protego_viewer`, only with `--profile view` (see "Viewing findings and incidents")

Notes:
- Compose refuses to start if `DB_PASSWORD` is missing from `.env`. `DB_USER` and `DB_PASSWORD` are the database owner's (a superuser in the postgres image) and only `db-init` uses them. Every other service connects as its own login role, with a random password that `db-init` writes into a volume only that service mounts (`db_password_ingest`, `db_password_detect`, `db_password_train`, `db_password_prune`, `db_password_view`, read-only in the service). To give a service a new password, remove its container, `db-init` and its volume, then start the stack again; `db-init` writes and sets a new one (for the detection service: `docker compose rm -sf protego-cps db-init && docker volume rm protego-cps_db_password_detect && docker compose up -d`).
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

Every later compose command needs the same files: `ps`, `logs`, `exec`, `run --rm trainer` and `down` without them use the plain stack, so they report the wrong services or start containers without the TLS settings, which then cannot reach the broker. Rather than repeating the flags, set them once for the shell (`:` separates the compose files, `;` on Windows; `,` the environment files):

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

Kafka keeps messages for its default retention of 7 days, so `kafka_data` does not grow without bound.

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

`protego-cps detect`, `ingest` and `train` also apply pending migrations at startup unless `DB_AUTO_MIGRATE=false`. See "Schema migrations" below for running with a least-privilege database user.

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

Experimental: the validation gate tests the services on Linux only (see "Status and Known Limitations" in the README).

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
REM then train once data has arrived, with the private key. The first training
REM needs normal data, so the generator injects no anomalies until then
set GENERATOR_ANOMALY_RATE=0
set MODEL_TRUSTED_KEYS_FILE=keys\trusted_keys.pem
scripts\run_project.bat
set MODEL_TRUSTED_KEYS_FILE=
set MODEL_SIGNING_KEY_FILE=keys\model_signing_key.pem
protego-cps train

REM Then stop the generator in its window, and start it again with anomalies
protego-cps-generate --anomaly-rate 0.01 --sources 3
```

`protego-cps findings` lists what was found. A finding appears one to two and a half minutes after its anomaly: a one-minute window is reported at the first detection cycle after it and one more minute have passed.

The broker listens on 127.0.0.1 only and has no authentication. If PostgreSQL listens on IPv4 only, as a container published on 127.0.0.1 does, set `DB_HOST=127.0.0.1`: Windows tries `localhost` over IPv6 first, which adds two seconds to every connection and delays detection by minutes.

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
| `DB_AUTO_MIGRATE` | Apply pending schema migrations when `detect`, `ingest` or `train` starts | true |
| `KAFKA_BOOTSTRAP_SERVERS` | Comma-separated `host:port` list | localhost:9092 |
| `KAFKA_TOPIC_SENSOR` | Sensor data topic | sensor_data |
| `KAFKA_TOPIC_NETWORK` | Network data topic | network_data |
| `KAFKA_TOPIC_APP` | Application data topic | app_data |
| `INGEST_BATCH_SIZE` | Maximum messages stored per batch | 500 |
| `INGEST_TRANSPORT` | How records reach the database: `kafka` (the bridges produce to the topics and `ingest` stores them) or `direct` (the bridges store them themselves; see "Without Kafka") | kafka |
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
| `FEATURES_FILE` | JSON file defining each layer's measurement fields and history features; see "Measurement fields and features" in [docs/DETECTION.md](docs/DETECTION.md). Unset: the built-in fields and features. | none |
| `SOURCE_TOPICS_FILE` | JSON file binding each layer's sources to the topics allowed to carry them; records of other sources are rejected. See "Binding sources to producers". Unset: each layer is consumed from its `KAFKA_TOPIC_*` topic with any source allowed. | none |
| `DEVICE_CLASSES_FILE` | JSON file assigning sources to device classes that get their own models, and optionally their own fields; see "Device classes" in [docs/DETECTION.md](docs/DETECTION.md). Unset: one shared model per layer. | none |
| `DETECTOR` | `deviation`, the only detector; see "Detection models" in [docs/DETECTION.md](docs/DETECTION.md). The removed values `isolation_forest` and `one_class_svm` are refused at start | deviation |
| `DETECTOR_CONTAMINATION` | Target share of normal records flagged (0.000001-0.5; 0.00003 is recommended with relations and lag features), set on held-out training records | 0.0003 |
| `DETECTOR_RANDOM_STATE` | Seed recorded in a model's provenance | 42 |
| `CORRELATION_WINDOW_SECONDS` | Length of the time windows used to correlate anomalies across layers | 60 |
| `CORRELATION_MODE` | `tumbling` (fixed windows) or `sliding` (a window starts every quarter window); see "Cross-layer correlation" in [docs/DETECTION.md](docs/DETECTION.md) | tumbling |
| `CORRELATION_ALPHA` | Significance level for a layer's anomaly count in a window (1e-12 to 0.5), or `auto` to use the layer's measured false positive rate | 1e-9 |
| `CORRELATION_MIN_LAYERS` | Anomalous layers needed in one window to mark it correlated (1-3) | 2 |
| `CORRELATION_LOOKBACK_WINDOWS` | Layers significant in a source's findings up to this many windows before or after a finding count towards its correlation and severity (0-100; 0 turns it off); see "Across windows" in [docs/DETECTION.md](docs/DETECTION.md) | 2 |
| `DETECT_INTERVAL_SECONDS` | Seconds between detection cycles | 30 |
| `DETECT_MAX_RECORDS` | Records scored per layer per cycle | 10000 |
| `DETECT_MAX_NEW_SOURCES` | Source ids never seen before that are judged per correlation window and shard, over all layers (0-100000; 0 judges every source). Records of further new ones are counted, not judged, and reported as one `source_flood` finding; see "Floods of new source ids" in [docs/DETECTION.md](docs/DETECTION.md) | 1000 |
| `MODEL_VERIFY_INTERVAL_SECONDS` | How often the detection service hashes the files of the models in use again, to notice one changed in place (0-86400; 0 checks only when a file's size or modification time changes); see "Model integrity" in [docs/DETECTION.md](docs/DETECTION.md) | 300 |
| `DETECT_BACKLOG_MAX_SECONDS` | While catching up on stored records, how long windows may wait for their records to be scored before they close by the clock again; 0 always closes by the clock | 600 |
| `DETECT_LEASE_SECONDS` | How long a detection instance's leases on its shards last without renewal (3-3600); it renews them every third of that. A dead instance's sources are taken over within this time (see "Several detection instances") | 30 |
| `TRAIN_WINDOW_HOURS` | How far back `protego-cps train` reads records | 24 |
| `TRAIN_MIN_RECORDS` | Minimum records per layer to train | 50 |
| `TRAIN_MAX_RECORDS` | Maximum records per layer to train on | 200000 |
| `TRAIN_MAX_THRESHOLD_RISE` | How many times further from normal a retrained deviation model's threshold may lie than the model's in service before `protego-cps train` refuses it (see "Training"; `--accept-threshold-change` overrides it once) | 10 |
| `TRAINING_RANGE_WARN_SHARE` | Share of a source's records outside the model's training range, over `TRAINING_RANGE_WARN_MINUTES`, at which the detection service warns about the source (0.01-1); see "Outside the training range" in [docs/DETECTION.md](docs/DETECTION.md) | 0.5 |
| `TRAINING_RANGE_WARN_MINUTES` | The period of a source's event time that share is measured over (1-10080) | 60 |
| `REPLAY_LOOKBACK_RECORDS` | How many of a source's previous records `protego-cps train` learns from, and the detection service compares a record with, to flag replayed readings (0-10000; 0 turns it off for models trained with it); see "Replayed readings" in [docs/DETECTION.md](docs/DETECTION.md) | 600 |
| `REPLAY_LONG_HOURS` | Hours of each source's records, one in 16 kept, that a record is also compared with to flag older replays (0-168; 0 compares the last `REPLAY_LOOKBACK_RECORDS` only); learned by `protego-cps train` with the model. See "Replayed readings" in [docs/DETECTION.md](docs/DETECTION.md) | 24 |
| `REPLAY_TOLERANCE_STEPS` | Resolution steps within which a run of records matching an earlier run of its source counts as a replayed copy (0-1000; 0 matches exactly only); learned by `protego-cps train` with the model. See "Replayed readings" in [docs/DETECTION.md](docs/DETECTION.md) | 4 |
| `STUCK_VALUE_FACTOR` | How many times its longest unchanged run in training a field's reading must hold for the detection service to flag it as stuck (1-1000), or 0 to leave the check off. `protego-cps train` learns the runs with every model, so turning it on needs no retraining. See "Stuck values" in [docs/DETECTION.md](docs/DETECTION.md) | 0 |
| `SILENCE_WINDOWS` | Correlation windows a source must send nothing in a layer, while records keep arriving from other sources or its other layers, to be reported silent (0-1000; 0 turns it off); see "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md) | 2 |
| `FEED_LOSS_WINDOWS` | Correlation windows without any new record of a layer, after it has had some, before the feed of the whole layer is reported lost (0-10000; 0 turns it off); see "Whole layers that stop" in [docs/DETECTION.md](docs/DETECTION.md) | 3 |
| `RETENTION_DAYS` | Delete records and findings older than this many days (hourly, from the detection service; with compose, from the `pruner` service, `--profile retention`); 0 keeps everything | 0 |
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
| `PROTEGO_BUILD_COMMIT` | The git commit the code was built from, recorded in the provenance of the models it trains (see "Model provenance" in [docs/DETECTION.md](docs/DETECTION.md)). The image sets it from the `PROTEGO_BUILD_COMMIT` build argument, which `make docker` passes; 7 to 40 hex digits | none |

## Running detection

`protego-cps detect` runs until it receives SIGTERM or SIGINT, then shuts down cleanly (exit status 0). It runs one Kafka consumer per layer and, every `DETECT_INTERVAL_SECONDS`, a detection cycle:

1. Load any model whose manifest changed. A model that fails verification is not used; a previously verified model for that layer stays in use. If `MODEL_TRUSTED_KEYS_FILE` changed, models signed by a key no longer in it stop being used at once, and every model is verified again.
2. Score the records stored since the previous cycle (at most `DETECT_MAX_RECORDS` per layer per cycle; cycles repeat immediately while there is a backlog). Records a model was trained on are never scored. While a layer is catching up (its last fetch was full), windows close only up to the latest event time scored in every layer still behind, instead of by the clock, so a window is never judged on part of its records; processing a backlog in small batches gives the same findings as in one. This relies on records being stored in roughly event-time order, as ingestion from Kafka does: records stored after newer ones but stamped earlier than what has already been scored (for example, a replay of older data into a database that already holds later records) arrive for windows that have closed, and are correlated as late records with revisions. If catching up lasts longer than `DETECT_BACKLOG_MAX_SECONDS` (a sustained overload, or a flood of backdated records holding one layer back), windows close by the clock again and a warning is logged, so findings are delayed by at most that long.
3. Correlate anomalies and store findings in `cps_data.anomalies`. A window is only reported once it has closed (window end plus one window of grace), so a window spanning two cycles is still correlated. Findings are also logged: correlated ones at WARNING, single-layer ones at INFO.

Until all three models exist the service keeps ingesting and logs that it is waiting for `protego-cps train`. If a consumer or a detection cycle fails, the service exits with status 1 so the supervisor restarts it.

The service saves its progress in `cps_data.detection_checkpoint`, one row per shard of the sources (see "Several detection instances"), in the same transaction as each cycle's findings: the last scored record id per layer, the start of the last evaluated window, (with sliding windows) findings still held back, and silence tracking (see "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md)). After a restart or crash it resumes from there. Records are not scored twice, and findings and alerts are not repeated. Windows that were still open are rebuilt by scoring their records again, so an attack spanning the restart is still reported once with all its layers. A crash between scoring and storing loses nothing, because the checkpoint only advances with the findings. Alerts are delivered from the stored findings (see "Alerts"), so a crash at any point delays them rather than losing them. If `CORRELATION_WINDOW_SECONDS` or `CORRELATION_MODE` changed across the restart, held findings are reported at once and windows around the change may be evaluated with partial data. History features continue too: each source's latest records before the open windows are loaded from the database (at most 10,000 sources, as during normal operation), and the open windows' records extend them as they are scored again, so the features after a restart equal those of an uninterrupted run. The service logs how many sources and records it restored and how long it took; the query walks the `(source_id, timestamp)` index and took about 20 ms for 50 sources in a 200,000-record table.

What a first start judges: on a database without a checkpoint, each shard starts after its models' training records, so everything stored since training is judged, however many cycles that takes (see `DETECT_BACKLOG_MAX_SECONDS`). A shard that has no checkpoint while other shards have one, as when an instance first claims it later or its row was deleted, starts there too; findings stored meanwhile by other shards do not move its start.

Upgrading from a version without checkpoints: if findings are stored but there is no checkpoint for any shard, the first shard to start begins after the latest stored finding's window and treats records already stored as scored, instead of reporting everything since training again, and logs a warning. It keeps that starting point in its checkpoint, and every shard that starts later begins at the same place. Records that were stored but not yet scored when the old version stopped are skipped; to avoid that, stop ingestion before the detection service when upgrading.

### Several detection instances

Several `protego-cps detect --no-ingest` instances can share one database, for availability (a failed instance's sources are taken over) and for load (each detects part of the sources). Start and stop them at any time; no configuration names the instances. With the compose stack, `docker compose up -d --scale protego-cps=3`.

- **Shards.** Correlation needs every layer of a source in one place, so the sources are divided into 16 shards by a hash of their `source_id` (the first byte of its SHA-256, modulo 16; `cps_data.source_shard` computes it in PostgreSQL, and an index per record table lets an instance read only its shards' records). Each shard has its own checkpoint (`shard-0` to `shard-15` in `cps_data.detection_checkpoint`), and an instance runs one detection per shard it holds. The number of shards is fixed, which bounds the instances that can share the work at 16; more instances stand by and take over shards when others stop.
- **Leases.** An instance holds a shard while it holds the shard's lease in `cps_data.detection_leases`. Every third of `DETECT_LEASE_SECONDS` (default 30) a background thread renews its leases, records in `cps_data.detection_instances` that it runs, and claims shards whose leases expired or were released, up to its fair share: 16 divided by the instances running, rounded up. An instance holding more than its share, because another started, releases the excess after its current cycle. One that stops (SIGTERM) releases its shards at once. One that dies or hangs stops renewing: its leases expire after `DETECT_LEASE_SECONDS` and the others claim its shards within a further third of that. Lease times come from the database's clock, so the hosts' clocks do not matter.
- **Handover loses and repeats nothing.** The instance that claims a shard resumes from its checkpoint, as after a restart: it scores again the records of windows that were still open, restores history features, the replay check and the cross-check from stored records, and continues silence tracking, held findings and finding links from the checkpoint. Findings for a window evaluated again merge into the stored finding (see "Finding identity and revisions"), so they are neither duplicated nor alerted twice. Three instances that start one after another, rebalance and lose one of them store the same findings as one service on the same records (`tests/test_sharded_detection.py`, in memory and on PostgreSQL).
- **Fencing.** Every claim raises the shard's `fencing` value. An instance stores a shard's findings and checkpoint only while the lease still carries the value it claimed with, checked and locked in the same transaction. An instance that paused past its lease (a long garbage collection, a frozen virtual machine, a network partition) therefore cannot write over the instance that took its shard over: its write is refused, it logs that the shard is detected by another instance now, drops the shard and counts `protego_detection_leases_lost_total`.
- **Work that is not per source** runs on the instance holding shard 0: the whole-layer feed watch (see "Whole layers that stop" in [docs/DETECTION.md](docs/DETECTION.md)), which follows every shard's records; the alert exporters (see "Alerts"), so each alert is delivered once, not by every instance; and pruning with `RETENTION_DAYS`. While shard 0 changes hands, two instances may deliver the same alert; delivery stays at least once, and consumers deduplicate as described there.
- **New source ids** are limited per shard: each shard admits `DETECT_MAX_NEW_SOURCES` per window and reports its own `source_flood` finding (see "Floods of new source ids" in [docs/DETECTION.md](docs/DETECTION.md)), so a flood spread over all 16 shards is 16 findings and up to 16 times the setting in new sources per window.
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

With few training records, `DETECTOR_CONTAMINATION` has no effect. The deviation detector sets its threshold at that quantile of the last fifth of each source's training records; with fewer held-out records than about one over the setting (3,300 at the default 0.0003, which is some 17,000 training records per model, and ten times as many at 0.00003), the quantile is the most extreme held-out record or close to it, whatever the setting. On Tennessee Eastman's 500 training samples, and on other training sets of 500 to 3,600 samples (#115), 0.0003 and 0.00003 gave the same results, so the 0.00003 rows for Tennessee Eastman under "Evaluation on public datasets" in [docs/EVALUATION.md](docs/EVALUATION.md) say nothing about the setting. Such a model flags only what is more extreme than all of its held-out data, and more training data changes more than the threshold does: trained on 20 fault-free runs instead of one of the Tennessee Eastman data of Rieth et al., `dynamics` flagged 0.07% of normal readings instead of 1.7%, and its eTaPR F1 rose from 0.78 to 0.88, with no false alarm episode either way.

A model's threshold is set by the most extreme of its held-out training records, so a few attack records late in the training window set it above that attack: on the synthetic plant, 10 among 2,000 training records were enough (see "Adversarial evaluation" in [docs/EVALUATION.md](docs/EVALUATION.md)). How far a record deviates cannot tell an attack from the plant's own rare extremes (on BATADAL, a pump switching in attack-free data deviates 104 times as far as most records), but the model in service can, since it was trained on earlier data. When a model is in service, retraining is therefore guarded (#80):

- The model in service scores the new training records first, and those it rates as strong anomalies (at least twice as extreme as anything in its own held-out training data) are left out. The run logs a warning with their number, and the new model's provenance records their ids (`screened`), so `verify-model` and `train --reproduce` still check the same records.
- A new deviation model whose threshold lies more than `TRAIN_MAX_THRESHOLD_RISE` times further from normal than the one in service is refused: nothing is written, the models in service stay, and the command exits 1. On the synthetic plant, with 0.5% or more of the training records being the attack, the threshold rose 14 to 34 times (10 times at 0.1%); with clean data, at most 1.2 times. Between the two halves of each public dataset's attack-free training data, in either order, the recommended whole-plant relation model with lag features (`plant_dynamics`) moved by at most 5.1 times, but 6 of the 82 models compared moved by more than 10 times: per-stage models with a tag that barely varied in one half and not in the other, by up to 76 million times (HAI's stage P1 with relations and no lags). Retraining such a model can be refused although nothing is wrong: check the training window, then rerun with `--accept-threshold-change`.
- A new deviation model that could never flag a record is refused, whatever the options and on the first training too: when a held-out training record scores as far out as any value can (scores are bounded at 1e9), the threshold lies beyond every possible score, and the model would look healthy while detecting nothing (#116). Nothing is written and the command exits 1, naming the layer; check the training window and the feature definition for a field that takes extreme values. Every fit, `protego-cps evaluate` included, logs a warning in that case.
- After the plant deliberately changes how it runs (new setpoints, a new mode), the new operation looks anomalous to the old model too: retrain with `protego-cps train --no-screen`, and with `--accept-threshold-change` if the threshold check refuses, once the change is confirmed. The per-source training-range warning ("Outside the training range" in [docs/DETECTION.md](docs/DETECTION.md)) is the usual sign that this is due.

Neither of the first two guards protects the first training, when no model is in service, nor a model in service that the trainer's key cannot verify (after a key rotation; the run logs it): train first on a period known to be free of attacks. Whatever the first training window holds becomes normal for that model and, through screening, for every later one, so an attacker active during commissioning, a faulty sensor or a test run left in the data is learned silently.

Nothing in the records alone tells such a window apart from normal operation, so the first training is not refused. Instead it reports what stands out (#105), as a warning naming the sources and fields, and in the model's signed provenance as `first_training` (absent from retrained models):

- `flagged_sources`: sources whose training records the new model itself flags at least 5 times as often as the other sources' records, with at least 5 flagged: unusual data concentrated in one source;
- `gaps`: a source's longest pause between records, when it is at least 60 times its median interval, with where it starts: part of the window is missing;
- `flat_lines`: a field of a source that holds one value for at least a quarter of the source's records and at least 100 records, while it takes other values elsewhere in the window, as a frozen or replaced sensor does; a field that never moves (a setpoint) is not reported.

Each list holds at most 10 entries, the most striking first, beside the full `count`, and the report also gives the number of records and sources and `flagged_share`, the share of all training records the new model flags. A finding is not proof of a problem: a source that legitimately runs differently from the others, or a planned stop, is reported too. Check each one, and retrain on another window if it was an attack, fault or test. The report needs no setting.

Physical limits per field (see "Physical limits" in [docs/DETECTION.md](docs/DETECTION.md)) guard every training, the first included, independently of the data: records with impossible readings are left out.

### Finding identity and revisions

Each stored finding has `anomaly_layer` set to its significant layers (for example `sensor,network`; empty for a finding that only reports a silence) and `anomaly_details` holding the finding as JSON (window, severity, correlated flag, and per-layer counts, lowest scores and record ids).

A finding is identified by its source, window and correlation mode: `finding_id` is the SHA-256 of `protego-cps.finding.v1|source_id|window_start|window_end|mode` (hex), stored in a unique column. Evaluating the same window again, after a lost checkpoint, a replay or records that arrived late, therefore never stores a second finding. New evidence is merged into the stored one instead:

- the layers become the union of both, as do the silent layers (see "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md)) and the linked layers and findings (see "Across windows" in [docs/DETECTION.md](docs/DETECTION.md)), and severity, layer count and the correlated flag are recomputed;
- per layer, the stronger evidence is kept (a strong anomaly first, then the lower tail probability), and the anomalous record ids of both are listed, up to 100;
- `revision` increases and `revised_at` is set only when the content changes; identical evidence changes nothing.

The id leaves out the layers and the model versions on purpose: a late anomaly in another layer, or a retrained model, revises the finding rather than creating a second one. A late network anomaly in a window that already has a sensor finding turns that finding into a correlated, medium-severity finding at revision 2.

### Incidents

An anomaly that lasts many windows produces a finding per window. So that an operator is alerted once rather than once per window, each source's findings are grouped into incidents as they are stored (`cps_data.incidents`, and `incident_id` on each finding):

- a finding joins an incident of the same source when its window starts no more than `ALERT_INCIDENT_GAP_WINDOWS` windows after the incident's last window ends (or ends no more than that before its first window starts). With the default of 1, findings in consecutive windows, or with one quiet window between them, are one incident; with 0, only adjacent or overlapping windows are;
- otherwise the finding opens a new incident. Its id is the SHA-256 of `protego-cps.incident.v1|<finding_id of the opening finding>` (hex), so storing the same findings again, after a restart or a replay, gives the same incidents;
- an incident's severity is the highest of its findings', and it is correlated once any of its findings is.

Only a finding that opens an incident, or that raises the incident's severity or makes it correlated, is alerted on, whether it does so when it is stored or in a later revision. The other findings are stored in full, with `alert_revision` empty, and are not alerted on. Incidents are stored in the same transaction as the findings and the checkpoint, so a restart in the middle of an incident continues it without a second alert.

Late findings, from records that arrive late or from catching up on a backlog, join the incident they reach in time, which may then start earlier or end later. A late finding that falls between two incidents joins the earlier one; incidents are never merged, since both may already have been alerted on. An incident has no explicit end: it is over once no finding has joined it for the gap. Findings stored before incidents existed belong to no incident and keep alerting per finding, so an incident running across the upgrade may alert once more. `ALERT_INCIDENT_GAP_WINDOWS=off` restores alerting on every finding.

The false alarm episodes reported by `protego-cps evaluate --dataset` are incidents with the default gap, grouped by the same code (`protego_cps.incidents`), so they are the alerts an operator would receive.

## Monitoring

`protego-cps detect` and `protego-cps ingest` serve status endpoints on `STATUS_BIND:STATUS_PORT` (default `127.0.0.1:8000`; `STATUS_PORT=0` disables them). They have no authentication and expose no record content. Keep them on loopback, or bind to a private interface reachable only by your monitoring system.

| Endpoint | Meaning |
|----------|---------|
| `/healthz` | Detection: 200 while the detection loop has completed a cycle within the last `max(3 x DETECT_INTERVAL_SECONDS, 60s)`; otherwise 503. Ingestion: 200 while the process runs (it exits when a consumer fails) |
| `/readyz` | 200 when live, every layer has the verified model it needs (detection only; see `layer_ready` below) and every consumer the process runs is up; otherwise 503 with a JSON list of the failing checks. While the records of a layer have stopped arriving (see "Whole layers that stop" in [docs/DETECTION.md](docs/DETECTION.md)), a ready detection service still answers 200, with `status` `degraded` and the layers in `feed_lost`. It is `degraded` too, with the layers in `models_altered`, while a model file in use no longer matches its manifest on disk (see "Model integrity" in [docs/DETECTION.md](docs/DETECTION.md)). Detection is ready only while its leases were renewed within `DETECT_LEASE_SECONDS` (check `leases`); `shards` gives how many shards it detects (`owned`) and how many no instance has held for two lease periods (`unowned`) |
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
| `records_repeated_total` | layer | Records repeating earlier records of their source, singly or as a run (see "Replayed readings" in [docs/DETECTION.md](docs/DETECTION.md)): investigate the sources the warning names |
| `records_beyond_limits_total` | layer | Records with a reading beyond its field's configured physical limits (see "Physical limits" in [docs/DETECTION.md](docs/DETECTION.md)): a fault or an attack at the sources the warning names |
| `records_outside_range_total` | layer | Records with a reading outside the training range of a field with a range alert (see "Range alerts" in [docs/DETECTION.md](docs/DETECTION.md)): an attack or a fault at the sources the warning names, or operation the training did not cover |
| `records_stuck_total` | layer | Records with a field that has held its value for longer than it ever did in training (see "Stuck values" in [docs/DETECTION.md](docs/DETECTION.md); only with `STUCK_VALUE_FACTOR` set): a frozen sensor or signal at the sources the warning names, or a field that holds still for longer than training showed |
| `records_disagreeing_total` | layer | Records in which two paired fields disagree by more than they ever did in training (see "Paired fields" in [docs/DETECTION.md](docs/DETECTION.md); only with a `pair_check` in the feature definition): one of the two readings changed or misreported at the sources the warning names, or a pair that relates differently than training showed |
| `records_unexplained_total` | layer | Records with a reading that the other fields do not explain (see "Cross-check" in [docs/DETECTION.md](docs/DETECTION.md); only with a `cross_check` in the feature definition): one field changed or misreported at the sources the warning names, or a way of running that training did not cover |
| `records_late_total` | layer | Records kept with an event time more than one correlation window before ingestion |
| `messages_rejected_total` | layer, reason | Malformed or hostile input |
| `last_batch_stored_timestamp_seconds` | layer | Stalled ingestion: alert when old |
| `consumer_up` | layer | Consumer state |
| `model_loaded` | layer, key_id | Shared model in use, and the key that signed it |
| `layer_ready` | layer | 1 while the layer has the model it needs to be ready: its shared model or, where device classes have their own fields, one of theirs. `/readyz` reports it as `model_<layer>` |
| `model_trained_timestamp_seconds` | layer | Shared model age |
| `class_model_loaded` | layer, device_class, key_id | Device class models in use |
| `model_rejected_total` | layer, reason | Model files (shared or class) failing verification, or whose key was removed: investigate immediately. Reasons: `untrusted_key`, `bad_signature` (also any changed manifest field), `model_hash` (changed model bytes), `renamed`, `unsupported_manifest` (also the manifests of versions before 0.1.0), `missing_manifest`, `unreadable_manifest`, `size_limit`, `metadata_mismatch` (signed layer, class, format or features differ from the configuration), `untrusted_type` (the model file holds a type outside the allowed list), `unreadable_model`, `bundle_mismatch` (the pipeline differs from its signed metadata), `missing_model`, `revoked` |
| `model_file_altered` | layer | Model files in use that no longer match their signed manifest on disk (see "Model integrity" in [docs/DETECTION.md](docs/DETECTION.md)): alert on it; the next restart would leave the layer without a model |
| `records_scored_total`, `record_anomalies_total` | layer | Per-record anomaly rate |
| `sources_outside_training` | layer | Sources warned about for running outside their model's training range now (see "Outside the training range" in [docs/DETECTION.md](docs/DETECTION.md)) |
| `records_unscored_total` | layer | Records no loaded model can score: their device class has its own fields and no model, or the layer has no shared model |
| `records_outside_training_total` | layer | Records with a reading outside the range of their model's training data, for every model (see "Outside the training range" in [docs/DETECTION.md](docs/DETECTION.md)); retrain on data that covers the new operation when its share keeps rising |
| `relation_outside_records_total` | layer | Records with readings outside a relation model's training regime, whose relation errors were reduced by what those readings can explain (see "Outside the training regime" in [docs/DETECTION.md](docs/DETECTION.md)) |
| `relation_rounded_records_total` | layer | Records that relation models saw reported with fewer decimals than in training (see "Relations between tags" in [docs/DETECTION.md](docs/DETECTION.md)); retrain when it keeps rising |
| `findings_total` | severity, correlated | New findings stored |
| `sources_silent` | layer | Sources sending nothing in the layer now while records keep arriving from elsewhere (see "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md)) |
| `source_silences_total` | layer | Times a source was found silent in the layer |
| `feed_lost` | layer | 1 while no record of the layer has arrived for `FEED_LOSS_WINDOWS` windows (see "Whole layers that stop" in [docs/DETECTION.md](docs/DETECTION.md)): alert on it |
| `feed_losses_total` | layer | Times the records of a layer stopped arriving altogether |
| `source_flood` | | 1 while records of new source ids beyond `DETECT_MAX_NEW_SOURCES` are not judged (see "Floods of new source ids" in [docs/DETECTION.md](docs/DETECTION.md)): alert on it |
| `source_floods_total` | | Times more new source ids appeared within a window than `DETECT_MAX_NEW_SOURCES` allows |
| `source_flood_records_total` | layer | Records not judged because their source id was new and the window's allowance was used up |
| `records_scoring_failed_total` | layer | Stored records skipped because scoring them raised an error (see "Records that cannot be scored" in [docs/DETECTION.md](docs/DETECTION.md)): alert on any increase |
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
  "per_layer": {"sensor": {"count": 1, "records": 5, "min_score": -0.08, "p_value": 0.01, "strong": false, "repeated": 0, "beyond_limits": 0, "outside_range": 0, "stuck": 0, "disagreeing": 0, "unexplained": 0, "record_ids": [1042]}},
  "model_versions": {"sensor": "2026-01-01T00:00:05"},
  "model_runs": {"sensor": "3f6c1e..."},
  "incident_id": "9a40d2...",
  "alert_reason": "opened",
  "feed_id": null,
  "flood": null,
  "unscored": null
}
```

`kind` is `anomaly` for findings about a source (and for findings stored before kinds existed), or `feed_lost` or `feed_restored` for the loss and recovery of a whole layer's feed (see "Whole layers that stop" in [docs/DETECTION.md](docs/DETECTION.md)). A feed event has `source_id`, `device_class` and `incident_id` null, its layer in `layers`, the time without records as its window, empty `per_layer`, `alert_reason` equal to its kind, and `feed_id`: the `finding_id` of the loss, which its recovery shares (null for anomalies). A loss is `high`, its recovery `low`; both are alerted on each, outside incidents, and delivered by every exporter whatever `ALERT_MIN_SEVERITY` is, so a recovery always follows its loss.

`kind` is `source_flood` when more source ids never seen before appeared within a window than `DETECT_MAX_NEW_SOURCES` allows (see "Floods of new source ids" in [docs/DETECTION.md](docs/DETECTION.md)). Such a finding is `high`, has `source_id`, `device_class`, `incident_id` and `feed_id` null, the layers with records that were not judged in `layers`, the time from the first such record to the latest as its window, empty `per_layer`, `alert_reason` `source_flood`, and `flood`: `records` and `records_by_layer` (not judged so far), `sources` (their distinct source ids; a lower bound when `sources_exact` is false), `sample_sources` (up to 10 of them) and `max_new_sources`. It is alerted on once, outside incidents, when the flood is noticed, with the counts so far; the stored finding keeps counting, as later revisions that are not alerted on, until the flood ends. `flood` is null for the other kinds. It is keyed `flood` on the alert topic.

`kind` is `scoring_failed` when stored records could not be scored because scoring them raised an error (see "Records that cannot be scored" in [docs/DETECTION.md](docs/DETECTION.md)). Such a finding is `high`, has `source_id`, `device_class`, `incident_id` and `feed_id` null, the layer in `layers`, the event times of the first and last such record as its window, empty `per_layer`, `alert_reason` `scoring_failed`, and `unscored`: `records` (how many were skipped), `sources` (how many sources sent them), `sample_sources` and `record_ids` (up to 10 of each) and `errors` (the types of the errors, never their text). There is one per layer and detection cycle with such records, alerted on once, outside incidents. `unscored` is null for the other kinds. It is keyed `scoring:<layer>` on the alert topic.

`incident_id` is the finding's incident, and `alert_reason` is `opened` when the finding opened it or `escalated` when it raised the incident's severity or made it correlated; both are null with `ALERT_INCIDENT_GAP_WINDOWS=off` and for findings stored before incidents existed. `silent_layers` lists the layers the source sent nothing in during the window while records kept arriving from other sources or its other layers (see "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md)); it is empty otherwise, and missing in findings stored before it existed. `linked_layers` lists the layers significant in the source's findings in nearby windows that count towards this one's correlation and severity, and `linked_findings` their `finding_id`s (see "Across windows" in [docs/DETECTION.md](docs/DETECTION.md)); both are empty otherwise. `device_class` is the source's class from `DEVICE_CLASSES_FILE`, or null when the source has none. `model_versions` gives, per layer, when the model that scored the source's records was trained: its class model if one was in use, otherwise the shared model. `model_runs` gives, per layer, that model's training run (see "Model provenance" in [docs/DETECTION.md](docs/DETECTION.md)), or null for a model trained before runs were recorded.

Times are UTC. All findings, including those below `ALERT_MIN_SEVERITY` and those not alerted on, are stored in `cps_data.anomalies` with the same fields in `anomaly_details`; incidents are in `cps_data.incidents`.

The same alerts can also go to a SIEM over syslog and to a threat-intelligence platform as STIX 2.1, below. Each destination is a further exporter over the same stored alerts, with its own delivery records (`exporter` `syslog` or `stix`): each gets the at-least-once delivery, ordering, backoff, `ALERT_MAX_AGE_HOURS` expiry and per-exporter metrics described above, and a slow or unreachable destination never holds back another, or detection. `ALERT_MIN_SEVERITY` applies to all of them, and each exports only alertable findings: those that open or escalate an incident, feed events, source floods and records that could not be scored.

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

`SELECT jsonb_pretty(anomaly_details) FROM cps_data.anomalies WHERE finding_id = '...'` shows one finding in full: the fields of the alert format above (see "Alerts"), including the per-layer counts and the ids of its anomalous records. Outside compose, connect as a role that can read findings (`protego_detect`'s members can; see "Database roles") and keep the session read-only the same way.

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
| cs1 / cs1Label | `source_id` (empty for findings that are not about one source) / `sourceId` |
| cs2 / cs2Label | layers, comma-separated / `layers` |
| cs3 / cs3Label | device class, or empty / `deviceClass` |
| cs4 / cs4Label | correlation mode / `correlationMode` |
| cs5 / cs5Label | `incident_id` / `incidentId`: group a source's alerts as one episode on it |
| cs6 / cs6Label | `alert_reason` / `alertReason` (`opened` or `escalated`, or, for feed events, source floods and records that could not be scored, their kind) |
| dvchost | the Protego host (`ALERT_SYSLOG_HOSTNAME`) |
| msg | one line: severity, source, layers and window; for feed events, since when no records have arrived |

`source_id` is not put in `shost` or `src`: it names a device or service, not necessarily a host or address, and SIEMs treat those fields as network identifiers. Escaping follows the CEF specification: header values escape `\` and `|` (and carry no line breaks), extension values escape `\`, `=`, and CR and LF as `\r` and `\n`; every value is cut to 1023 characters. This is applied to every field, whatever it holds.

Most SIEMs parse CEF over syslog without configuration: point a TLS syslog input (for example rsyslog `imtcp` with `StreamDriver.Mode="1"`, syslog-ng `network(transport("tls"))`, or the SIEM's own collector) at port 6514 with a server certificate the detection service trusts, and set `ALERT_SYSLOG_URL` and `ALERT_SYSLOG_CAFILE`.

### STIX 2.1

With `ALERT_TAXII_URL` or `ALERT_STIX_DIR` set, incidents are exported as STIX 2.1 for threat-intelligence platforms such as OpenCTI and MISP. One Protego incident is one STIX `incident` object. Each alertable finding of the incident publishes it again: the same id, a later `modified`, and the findings so far, which is how STIX versions an object. A platform that keeps the latest version sees the whole episode; findings that join an incident without escalating it are not exported. A finding stored without an incident (before incidents existed, or with `ALERT_INCIDENT_GAP_WINDOWS=off`) is exported as an incident of its own, keyed by its `finding_id`.

A loss of a layer's feed (see "Whole layers that stop" in [docs/DETECTION.md](docs/DETECTION.md)) is a STIX `incident` of its own, published when the loss is noticed and again, as a later version with the same id, when records come back. Its property extension is a second one, [docs/stix/feed-extension-v1.json](docs/stix/feed-extension-v1.json), with its own `extension-definition` in the bundle: `feed_id`, `layer`, `state` (`lost` or `restored`), `since` (the last records before the loss), `lost_detected_at` and, once restored, `restored_at`.

Records that could not be scored (see "Records that cannot be scored" in [docs/DETECTION.md](docs/DETECTION.md)) are an `incident` of their own too, one per layer and detection cycle, published once. Its property extension is a fourth one, [docs/stix/scoring-failure-extension-v1.json](docs/stix/scoring-failure-extension-v1.json): `failure_id` (the `finding_id`), `layers`, `first_record`, `last_record`, `records`, `sources`, `sample_sources`, `record_ids` and `errors`.

A flood of new source ids (see "Floods of new source ids" in [docs/DETECTION.md](docs/DETECTION.md)) is likewise an `incident` of its own, published once, when the flood is noticed. Its property extension is a third one, [docs/stix/source-flood-extension-v1.json](docs/stix/source-flood-extension-v1.json): `flood_id` (the `finding_id`), `layers`, `since`, `until`, `max_new_sources`, and the `records` and `sources` not judged so far, with `sources_exact` and `sample_sources`.

Each bundle holds the `identity` of the Protego project and the `extension-definition` of the incident's property extension, both fixed; the `identity` of this instance (`ALERT_STIX_IDENTITY`), which creates the incidents; and the `incident`, with `name`, `description` and the extension. The extension's JSON schema is [docs/stix/incident-extension-v1.json](docs/stix/incident-extension-v1.json): `incident_id`, `source_id`, `device_class` (when there is one), `severity` and `correlated` (the highest of the alerted findings), `first_window_start`, `last_window_end`, and `findings`, one entry per alerted finding with its `finding_id`, `revision`, `alert_reason`, window, layers, severity and `correlated`. There are no `grouping`, `sighting` or `indicator` objects: a sighting must refer to an indicator or malware, which Protego does not have.

Ids are derived from the incident (UUIDv5 under the project's namespace), so re-deliveries, replays and restarts never create new objects. STIX says object ids SHOULD be UUIDv4; that is the one recommendation not followed, on purpose. The tests run every generated bundle through the OASIS `stix2-validator` in strict mode, with only that check disabled.

- **TAXII**: the objects are posted to `<ALERT_TAXII_URL>objects/` with the TAXII 2.1 media type, with a bearer token or basic authentication, over TLS verified against `ALERT_TAXII_CAFILE`. A 2xx response is delivery. A 400, 413, 415 or 422, or a status reporting failed objects, is a rejection: the alert is counted as failed and not sent again. Anything else (an outage, a timeout, 401, 403, 5xx) is retried. Redirects are not followed, so credentials never go to another address. The standard `HTTPS_PROXY` and `NO_PROXY` variables apply.
- **Directory**: each incident version is written to `ALERT_STIX_DIR` as `<incident id>--<modified>.json`, readable by the service's user only (the directory is created with mode 0700), written to a temporary file, fsynced and renamed, so a reader never sees half a file. (On Windows the modes do not apply, so restrict the directory with its security settings, and the rename is not flushed: a power failure right after it can lose the file.) Writing the same version again gives the same file. Move the files to the other network and import them there as STIX 2.1 bundles.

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

By default `protego-cps detect`, `ingest` and `train` run the migrations at startup, which needs a user allowed to change the schema. For least privilege, use the database roles below, set `DB_AUTO_MIGRATE=false` for the services, and run `protego-cps migrate` as the migrator during deployments.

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

`protego-cps prune --days N` deletes records and findings older than N days. With `RETENTION_DAYS` set, the detection service does the same once an hour (with compose, the `pruner` service, `--profile retention`). By default data is kept forever.

## Ingestion and storage

Each layer's consumer reads messages in batches of up to `INGEST_BATCH_SIZE`, stores the batch's valid records in one database transaction, and then commits the batch's Kafka offsets. Kafka delivery is at least once: if storage fails or the service stops before the commit, the batch is consumed again. Each record stores where it came from (topic, partition, offset and the message's Kafka timestamp) under a unique index, so a redelivered message is not stored twice (`protego_records_duplicate_total` counts them) and duplicates cannot inflate the record counts that correlation tests against. The timestamp keeps records apart when a topic is deleted and recreated and its offsets start again. Records written without Kafka coordinates (the demo, tests) are not deduplicated. Records stored before migration 0005 have no coordinates either, so if the consumer group is rewound to messages consumed before the upgrade, those are stored again.

Each record's measurements are stored as a JSON object in the `measurements` column (migration 0003 copied existing rows into it; the older fixed columns are no longer written). Reading a configured field that a record lacks, or that is not a number, gives a missing value, which models impute.

Ingestion accepts any finite number. No reading is taken to be larger than 1e30 in magnitude, far beyond any physical quantity or 64-bit counter: models score a reading beyond it as 1e30, so the record is anomalous and its source gets a finding, and `protego-cps train` leaves such records out with a warning naming their sources (verifying a model selects the same records). Physical limits per field (see "Physical limits" in [docs/DETECTION.md](docs/DETECTION.md)) are the tighter, per-plant bound.

Records keep the Kafka message timestamp as their event time. Timestamps are set by producers, a wrong clock or an attacker can set any value, so a timestamp more than five minutes after ingestion, or more than `INGEST_MAX_PAST_SKEW_SECONDS` (default one day) before it, is replaced with the ingest time. The record is kept and detected, at the time it arrived: a record stamped a month back would otherwise be correlated in a window a month ago, joining whatever incident was open then instead of raising a current one, and could be pruned by `RETENTION_DAYS` at once. The stored Kafka timestamp keeps the producer's value. `protego_event_times_replaced_total{layer, reason}` counts the replaced times (`past` or `future`), and each batch with any logs one warning with the counts. `protego_records_late_total{layer}` counts the records kept with an event time more than one correlation window before ingestion, which arrive after their window would normally have closed and are correlated as revisions: a share that keeps rising points to a producer holding records back or with a clock running behind. Records held back for less than the limit keep their event time, so an outage of a gateway that buffers its data does not move it, as long as it reconnects within the limit.

To replay historical data through Kafka, for example to backfill a new deployment, run the ingestion that reads it with `INGEST_MAX_PAST_SKEW_SECONDS=0`, and set it back once the replay is done. Detection then sees the records as late, older ones, as described for catching up in "Running detection".

With `DB_MOCK=true` records live in memory in the current process only and are lost on exit.

### Without Kafka

A site with one bridge host and one database does not need a broker between them. With `INGEST_TRANSPORT=direct` in a bridge's environment (and the test data generator's), the bridge stores its records in PostgreSQL itself, and neither Kafka nor `protego-cps ingest` runs (#154). The default, `kafka`, is unchanged.

What stays the same:

- **The checks.** Every record passes the code the Kafka consumers run: the same validation and rejection reasons, the same bounds on event times (`INGEST_MAX_PAST_SKEW_SECONDS`), the same batches (`INGEST_BATCH_SIZE`) and the same metrics (`protego_messages_consumed_total`, `protego_messages_rejected_total`, `protego_records_stored_total`, `protego_records_duplicate_total`), served on the bridge's own status port.
- **Binding sources to producers.** `SOURCE_TOPICS_FILE` applies with the topic the bridge's mapping names (`kafka_topic`), although no such topic exists: a bridge whose mapping names `plant_a` can store only the sources bound to `plant_a`. Without Kafka's ACLs this binds a bridge by its own configuration, not by a credential, so it guards against a mapping mistake and not against a bridge host that is taken over. That host holds a database login that can add records for any source.
- **At least once, stored once.** A bridge acknowledges its source only after the record is stored. A record delivered again (an MQTT broker redelivers what was not acknowledged) is stored once: where a consumed record keeps its topic, partition and offset, a directly stored one keeps its topic, partition `-1`, a digest of its content and its event time under the same unique index. The same reading at another time, or from another source, is a different record.

What changes:

- **The bridge needs the database.** Set `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` and `DB_PASSWORD` (or `DB_PASSWORD_FILE`) for it, with a login that is a member of `protego_ingest`, which can add records and nothing else (see "Database roles"), and `DB_AUTO_MIGRATE=false`. `DB_MOCK=true` is refused. It needs no `KAFKA_*` setting. The readiness check that was `kafka_producer` is `database_sink`.
- **Nothing buffers records while PostgreSQL is away.** When storing fails, the bridge logs one line and exits with status 1 for its supervisor to restart, as it does when Kafka fails. Up to 10,000 records wait in the bridge while the database is slow; beyond that the bridge stops reading its source. What happens to readings in the meantime depends on the source: an MQTT broker keeps QoS 1 messages for the bridge's session and delivers them when it returns (see "MQTT"); a polled Modbus device is simply not read, and those readings are lost. With Kafka, the broker holds them for as long as its retention.
- **Alerts cannot go to a Kafka topic** unless a broker exists for that alone: leave `ALERT_TOPIC` empty and use syslog, STIX or `protego-cps findings` (see "Alerts").
- **`protego-cps ingest` refuses to start**, and `protego-cps detect` detects only, as with `--no-ingest`. `protego-cps-health` leaves out the Kafka check unless `ALERT_TOPIC` is set.
- **One bridge per source of records.** Several bridges can store at once, but nothing shares one source's load between them as a consumer group does.

With docker compose, add `docker-compose.direct.yml`:

```bash
docker compose -f docker-compose.yml -f docker-compose.direct.yml up -d
# with the MQTT bridge:
docker compose -f docker-compose.yml -f docker-compose.direct.yml \
  -f docker-compose.bridge.yml -f docker-compose.bridge.direct.yml up -d
```

Kafka and the ingest service are not started; the generator (`--profile testdata`) and the MQTT bridge connect as `protego_ingester`. `docker-compose.tls.yml` does not apply, since it secures Kafka. Run on 2026-11-26 with the generator (three devices, one round a second): training on 444 records per layer, a first finding in the window after the anomalies began, and at rest about 145 MB for the detection service, 52 MB for PostgreSQL and 67 MB for the generator. Stopping PostgreSQL made the generator exit with one line and the detection service restart until the database was back. With the MQTT bridge against an Eclipse Mosquitto broker: five published messages were stored as records of three sources; five more published while PostgreSQL was stopped were stored after it returned (the bridge restarted, resumed its session, and the broker delivered them); and `INGEST_SERVICE=mqtt-bridge scripts/check-compose-roles.sh` passed, which checks the bridge's privileges as it does the ingest service's.

Choose Kafka when records come from more than one host that should not hold database credentials, when they must survive a database outage whatever the source, or when ingestion has to scale beyond one process per source.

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

Limits: a producer can still write records for every source allowed on its own topics, so a compromised gateway can impersonate every device behind it; `protego-cps-generate`, the synthetic data generator, writes the `KAFKA_TOPIC_*` topics only. In the adversarial evaluation, the spoofer's records written from a topic not allowed to carry the attacked source are rejected, so diluting it no longer hides the sustained attack (see "Adversarial evaluation" in [docs/EVALUATION.md](docs/EVALUATION.md)).

## Bridges from OT sources

Records enter through the layers' Kafka topics, or at a site without Kafka are stored by the bridge itself (`INGEST_TRANSPORT=direct`, see "Without Kafka"; what follows describes the default). A bridge reads an OT source and produces its readings there, as the JSON messages ingestion validates: `protego-cps-bridge <kind> --mapping FILE`. Each bridge is its own process, so OT protocol libraries and OT network access stay out of the detection and ingestion services, and a bridge can run close to the OT network (for example in a DMZ) with only Kafka access onwards. The MQTT bridge (#112) and the Modbus bridge (#114) exist. There is no OPC UA bridge yet (#113); see "OPC UA" below for the way in until there is.

A bridge needs the Kafka settings (`KAFKA_*`, the same TLS and SASL options as the other services), `FEATURES_FILE` and `DEVICE_CLASSES_FILE` when they are used (to know the layers' field names), `STATUS_BIND`/`STATUS_PORT` and `LOG_*`; it never connects to the database and needs none of its settings. The MQTT bridge's dependencies are an optional extra, not in the detection image (the Modbus bridge has none): `pip install '.[mqtt]'` in the repository (the package is not on PyPI), or the bridge image built from the same Dockerfile with the MQTT lock, `docker build --build-arg REQUIREMENTS=requirements-mqtt.txt -t protego-cps-bridge .`. Run it with `DB_MOCK=true` in its environment so that `protego-cps-health --service` (the image's health check) needs no database settings either.

Exit status: 0 when stopped by SIGTERM or SIGINT, 1 when producing to Kafka (or, with `INGEST_TRANSPORT=direct`, storing) fails or the bridge cannot start (for its supervisor to restart it), 2 for a configuration error, reported in one line: the environment, the mapping file, or the extra not installed.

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

**Only complete sets become records.** The bridge holds the readings of a source until it has one of every mapped field with event times no further apart than the window, and sends them as one record whose event time is the latest of them. A reading is used in one record only and a value is never repeated. The bridge deliberately does not send "the latest value of every tag every N seconds": a tag that stopped publishing would then go on appearing in records with its last value, which hides a silenced sensor from the silence check and a frozen one from the stuck-value and replay checks. With complete sets, a source whose tag stops publishing gets no records at all, and "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md) reports it.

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

When the bridge reconnects without restarting, it logs how long it was away, and a warning if the broker did not keep its session, in which case the messages published meanwhile were not delivered. A bridge that restarts cannot know how long it was down; compare with the silence of its sources (see "Sources that go silent" in [docs/DETECTION.md](docs/DETECTION.md)) and with `protego_bridge_last_produced_timestamp_seconds`.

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
```

and the environment files in the shell, since Compose does not read `COMPOSE_ENV_FILES` from `.env`:

```bash
export COMPOSE_ENV_FILES=.env,certs/tls.env
```

Checked on a running stack against an Eclipse Mosquitto broker with TLS and a password: without the other overrides, five published messages were stored as records of five sources and the bridge was healthy; with the TLS and monitoring overrides together, the records were stored over SASL_SSL and Prometheus scraped the bridge.

### OPC UA

There is no OPC UA bridge yet (#113). The client library it would use, `asyncua`, is LGPL-3.0, so it would go into a separate optional image. Its releases declare the Python versions this project runs on since 2.2.0 (December 2026), but 3.0, two weeks later, changed its API; the bridge waits for that to settle. Until then an OPC UA server's values reach the system through a gateway that subscribes to the server and publishes to MQTT, with the MQTT bridge reading the broker:

- Have the gateway publish a whole record of a device per message where it can (the `fields` form), with the server's source timestamp in the payload and mapped as `timestamp`, so that event times are the server's and not the bridge's receive times.
- If it can only publish a topic per node, have it publish every node of a device on each cycle and use "One reading per message". A gateway that publishes on data change only does not fit (see the limits there).
- The gateway holds the OPC UA session: its security mode (use Sign or SignAndEncrypt with Basic256Sha256 or newer, never None), its certificate trust list and its credentials are the gateway's configuration, and this project checks none of them. The link the bridge does check is MQTT over TLS to the broker.

### Modbus

`protego-cps-bridge modbus --mapping modbus.json` turns Modbus/TCP register values into records. It has two modes, and the first is the one to use wherever a monitoring port exists:

- **Passive** (`"mode": "passive"`): Zeek listens on a SPAN or TAP port and logs the values of the read responses that the plant's own masters already cause; the bridge follows that log. Nothing is sent to the control network, and the bridge needs no access to it: only the log file.
- **Polling** (`"mode": "polling"`): the bridge reads the devices itself. For sites without a monitoring port; see "Polling" below for its limits.

The bridge needs no extra and is in the default image. In a container, mount the mapping (and in passive mode Zeek's log directory) read-only:

```bash
docker build -t protego-cps .
docker run -d --name modbus-bridge --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e DB_MOCK=true -e LOG_FILE= -e KAFKA_BOOTSTRAP_SERVERS=kafka.example:9092 -e STATUS_PORT=8080 \
  -v /opt/protego/modbus.json:/app/bridge/mapping.json:ro \
  -v /opt/zeek/logs:/zeek/logs:ro \
  -v modbus_state:/app/state \
  protego-cps protego-cps-bridge modbus --mapping /app/bridge/mapping.json
```

There is no compose override for it: where it runs depends on where Zeek runs, usually a monitoring host outside the compose stack.

```json
{
  "mode": "passive",
  "zeek_log": "/zeek/logs/current/protego_modbus.log",
  "state_file": "/app/state/modbus.json",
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

The same mapping is in `examples/modbus-bridge/mapping.json`. Each entry of `devices` makes the records of one source and layer from one table of one Modbus server (`server`, `port`, default 502) and unit (`unit`, default 1):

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

**One record comes from one read.** The bridge never puts values read at different times into one record, and never repeats a register that was not read again: repeating the last value would hide a frozen or silenced device from the stuck-value, replay and silence checks. The cost is the limit above. In passive mode it also means the plant's master must read an entry's registers in one request: a read that holds only part of an entry's block makes no record (and is not an error, since most traffic on the wire is someone else's). If the master reads a device's values in several requests, map each request's block as its own source, or use polling. The bridge does not combine several reads into one record.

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

- `zeek_log` is the absolute path of that file as the bridge sees it. With ZeekControl that is `<logdir>/current/protego_modbus.log`; mount the directory read-only into the bridge's container. ZeekControl usually makes `current` a link into its spool directory (`ls -l` shows where): mount that directory too, at the path the link names. `server` in the mapping is the device's IP address as it appears on the monitored network.
- The bridge starts at the end of the file and follows it, through Zeek's log rotation (the file renamed and a new one started) and truncation; a file that appears after the bridge started is read from its beginning.
- **Restarts.** With `state_file` (an absolute path outside the log directory, on storage that outlives the container, such as the `modbus_state` volume above) the bridge saves where it is in the log, and a restart goes on from there, so readings logged while it was stopped are not lost. Without it a restart begins at the end of the file.
  - Readings older than `catch_up_seconds` (3600 by default, 1 to 86400) are skipped, counted as `too_old` and reported once in the log. The bound applies only to what was logged while the bridge was stopped. Keep it below `INGEST_MAX_PAST_SKEW_SECONDS`, beyond which ingestion replaces the event time.
  - If Zeek rotated the log meanwhile, the bridge says so and reads the new file from its start. The rest of the old file is not read: a restart that spans a rotation loses the readings between the stop and the rotation.
  - Delivery is at least once. After a clean stop nothing that Kafka took is sent again, apart from a record being sent at that moment; after a crash about the last second is. Such a copy has the same source, event time and values, which the replay check does not count as a replay, but the Kafka consumers store it again (with `INGEST_TRANSPORT=direct` it is stored once).
  - A state file that is missing, damaged or about another log does not stop the bridge: it starts at the end of the file and says so. If the file cannot be written, the bridge goes on and warns.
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

## Production Best Practices

### Security

1. **Secrets**: generate a unique `DB_PASSWORD`, model signing key pair and Kafka credentials per deployment, and supply them through `*_FILE` variables from a secrets manager rather than plain environment variables where possible. Placeholder passwords are rejected.
2. **Kafka TLS and authentication**: set `KAFKA_SECURITY_PROTOCOL=SASL_SSL` (or `SSL`) with the matching `KAFKA_SSL_*` and `KAFKA_SASL_*` settings; see the TLS compose override above.
3. **PostgreSQL TLS**: the driver (libpq) reads the standard `PGSSLMODE` and `PGSSLROOTCERT` environment variables. Set `PGSSLMODE=verify-full` and `PGSSLROOTCERT` to the server's CA file to require an encrypted, verified connection.
4. **Least privilege**: give each service its own database login with one of the roles from `roles.sql` (`protego-cps roles`; the compose stack does this in `db-init`), run them with `DB_AUTO_MIGRATE=false`, and apply migrations separately (see "Database roles").
5. **Network isolation**: keep Kafka, PostgreSQL and the status endpoints on private networks.
6. **Who can write to the topics**: ingestion takes each record's `source_id` from the message, so a producer allowed to write to a topic can write records for any source, diluting or impersonating it (see "Adversarial evaluation" in [docs/EVALUATION.md](docs/EVALUATION.md)). Give each producer or gateway its own authenticated principal and topics, grant Write on them with Kafka ACLs to that principal only, and bind the sources to the topics with `SOURCE_TOPICS_FILE` (see "Binding sources to producers").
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

   The table was measured on 2026-11-25. Each shard's detection pays a fixed cost per cycle (about 20 ms per layer for a shard with records, spread over deriving the features, the checks and counting per window, each a few pandas calls on a small frame), so a single instance spends 0.3 to 0.9 s more per cycle than one service did. That cost grows with the number of shards, which is why there are 16; the number is fixed. A cycle's time grows with the number of sources more than with the number of records, so many sources sending little cost more than few sources sending much. At the default `DETECT_INTERVAL_SECONDS` of 30, one instance scored 3,000 sources sending 5 records a minute per layer in 1.6 s per 60-second window; larger numbers were not measured. Each further instance takes a share of the shards. Sliding windows cost about 15 to 20% more at 1,000 sources and more (one service), and history features (`delta`, `rolling_mean`, `rolling_std`) and device classes 10% or less; in the smaller cases each varied by up to about 20%, within the noise of cycles under half a second. Peak memory stayed below 0.6 GB. Cycles longer than `DETECT_INTERVAL_SECONDS` delay findings. Source ids never seen before cost more than known ones, and a producer allowed on a layer's topic can send as many as it likes unless `SOURCE_TOPICS_FILE` binds the sources to topics (see "Binding sources to producers"); `DETECT_MAX_NEW_SOURCES` bounds what they cost detection (see "Floods of new source ids" in [docs/DETECTION.md](docs/DETECTION.md)). Measured in memory with `--flood N` (20 sources sending as usual, then N new source ids in one window with one record per layer each, every one anomalous in every layer; one service, at the default limit of 1,000): 30,000 new ids took 0.8 s to pass, 300,000 took 7 s and 1,000,000 took 52 s, each as 1,000 findings for the admitted sources and one `source_flood` finding, with the following windows back to their usual time; what remains is reading and counting the refused records. Detection's resident memory rose by 9, 22 and 36 MB at its peak while doing so (89 MB for 30,000 without the limit). Without the limit (`--max-new-sources 0`) 30,000 took 13 s over two windows and 300,000 about 300 s, one finding per id. What detection remembers is bounded: per source, 10,000 sources per layer and shard for history, replay, silence and range tracking, the longest unseen dropped first; 20,000 known source ids per shard, as 8-byte digests; and during a flood up to 100,000 digests of refused ids, to count them. The figures depend on the host; measure on yours with `DB_MOCK=true python scripts/benchmark_detection.py [--sharded]` (in memory) or with `--postgres` and `TEST_DB_*` set (this drops and recreates the `cps_data` schema of that database, so use a scratch one).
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

When reporting a problem, include the version: every command prints it with `--version`, without needing any configuration (`protego-cps --version`, and the same for `protego-cps-health`, `protego-cps-validate`, `protego-cps-generate` and `protego-cps-bridge`). In an image built with the `PROTEGO_BUILD_COMMIT` build argument, as `make docker` does, it also names the commit, for example `protego-cps 0.1.0 (commit 0123abcd)`.

### A command exits immediately with "Configuration error"

The message names the variable that is missing or invalid (exit status 2). Secret values are never printed. `--help` on every command, and `protego-cps keygen`, need no configuration; every other command loads and checks the whole configuration when it starts. `protego-cps-validate` checks the whole configuration and the model keys: it loads `MODEL_SIGNING_KEY_FILE` and `MODEL_TRUSTED_KEYS_FILE` as `train` and `detect` do, fails (exit status 1) when one is set but unusable, and reports whether `train` and `detect` would start on this host and why not. An unset key does not fail it, since the trainer and the detection service each hold only their own key. It also reports whether `MODEL_DIR` holds models yet.

### The detection service reports unhealthy

`protego-cps-health --service` (or `/readyz`) lists the failing checks:

- `model_<layer>`: no verified model yet. Run `protego-cps train` (compose: `docker compose --profile train run --rm trainer`). If a model exists but is rejected, the log and `protego_model_rejected_total{reason}` say why: for example `untrusted_key` when the trainer signs with a key missing from `MODEL_TRUSTED_KEYS_FILE`, or `metadata_mismatch` when the models were trained with another feature definition.
  A model or manifest file the service cannot read (owned by another user, a directory in its place) is reported the same way, once: `Not using sensor model: Unreadable model file models/sensor_model.skops: Permission denied`, counted with the reason `unreadable_model` or `unreadable_manifest`. The service stays up, keeps a model it had verified before, and tries the file again every cycle, so correcting the permissions is enough; no restart is needed. The detection service runs as uid 10001 in the image.
- `Could not score N <layer> record(s) ...` in the log, with a `scoring_failed` finding: the records named were skipped because scoring them raised an error; every other record was scored (see "Records that cannot be scored" in [docs/DETECTION.md](docs/DETECTION.md)).
- `consumer_<layer>`: the Kafka consumer is not running; check broker connectivity and credentials with `protego-cps-health`.
- `detection_loop`: no detection cycle completed recently; check the service logs.

### A service restarts over and over with "could not start: cannot use the database"

`Ingestion service could not start: cannot use the database 'cps_data' at postgres:5432 as 'protego_ingester': ...` (or `Detection service ...`) is logged once per attempt, and the service exits with status 1 for its supervisor to restart it: the database was unreachable or refused the login while the service started. The line names the host, port and user, never the password, followed by the driver's reason (connection refused, a host name that does not resolve, authentication failed). The services start by themselves once the database accepts them, and records waiting in Kafka are stored then. When the database is lost while a service is running, the line is `Ingestion service failed: OperationalError: ...` instead, with the same exit and restart.

### Training fails with "Not enough records"

Each layer needs at least `TRAIN_MIN_RECORDS` records within the last `TRAIN_WINDOW_HOURS`. Check that ingestion is running (`protego_records_stored_total`) and that producers send all three layers.

### No data is being stored

1. Check `protego_messages_rejected_total`. Rejections are also logged, one warning per batch and reason with the count and the topic, partition and offset of the first such message (`Rejected 500 sensor message(s): invalid_json (first: topic=sensor_data partition=0 offset=1234)`), so a producer sending many bad messages cannot flood the log; with `LOG_LEVEL=DEBUG` each message is logged too. Message contents are never logged.
2. Check that the topics exist and receive data, and the consumer group's lag: `kafka-consumer-groups.sh --describe --group protego-cps`.
3. Check database connectivity with `protego-cps-health`.

### Too many findings or alerts

Check the per-layer false positive rate (`protego_record_anomalies_total` divided by `protego_records_scored_total`). If many records are also outside the training range (`protego_records_outside_training_total`, and a warning naming the fields), the plant runs in a way training did not cover: retrain on data that covers it. If one long anomaly sends several alerts, raise `ALERT_INCIDENT_GAP_WINDOWS` so that findings further apart join one incident. Retrain on a longer period of normal operation, lower `DETECTOR_CONTAMINATION`, raise `ALERT_MIN_SEVERITY`, or shorten `CORRELATION_WINDOW_SECONDS` if windows hold many records per layer (the service logs a warning when they do).

### High memory usage

Lower `DETECT_MAX_RECORDS` and `INGEST_BATCH_SIZE`, or `TRAIN_MAX_RECORDS` for training. With compose, set them in a `docker-compose.override.yml`; the stack does not pass them from `.env`. In mock mode, lower `MOCK_MAX_ROWS`.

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
# 1. Dump the application data from the running database, without what the
#    migrations and the running detection instances write themselves
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --data-only --schema=cps_data --exclude-table-data=cps_data.schema_migrations --exclude-table-data=cps_data.detection_leases --exclude-table-data=cps_data.detection_instances' > cps_data_backup.sql

# 2. Stop the stack, then in docker-compose.yml pin the new image (version and
#    digest) and rename the volume, for example postgres18_data -> postgres19_data
docker compose down

# 3. Start PostgreSQL alone; db-init waits until it is healthy, then creates
#    the schema, the roles and the service logins on the new volume
docker compose up -d postgres
docker compose run --rm db-init

# 4. Load the data
docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < cps_data_backup.sql

# 5. Check row counts, then start the rest of the stack. Keep the old volume
#    until the new one is verified.
docker compose up -d
```

### Upgrading from a version before 0.1.0

Versions before 0.1.0 stored models as pickles, with manifests signed by the shared `MODEL_SIGNING_KEY`. Since 0.2.0 nothing in the package reads them: a pickle model is not looked at, a manifest of that kind is rejected (`unsupported_manifest`), and the layer waits for a model. Create a key pair and retrain (see "Model integrity" in [docs/DETECTION.md](docs/DETECTION.md)), or upgrade through 0.1.0, which could convert such models (see that version's DEPLOYMENT.md), and then to this version. `MODEL_SIGNING_KEY` is obsolete: remove it. Until it is removed the detection service refuses to start, so that the shared secret leaves its environment, and training warns.

### Updates

```bash
# Pull latest code
git pull origin main

# Update dependencies (manual install); the image uses requirements.txt
pip install --upgrade .
# To move the image's pinned dependencies forward, run `make lock-upgrade`,
# then the full gate (`make ci`), and commit requirements.txt and requirements-mqtt.txt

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
