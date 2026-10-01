# Production Deployment Guide

This guide provides instructions for deploying Protego CPS in a production environment.

## Prerequisites

- Docker with the Compose plugin (`docker compose`), OR
- Python 3.11+ with pip
- PostgreSQL 13+ (if not using Docker; the compose stack uses 18)
- Apache Kafka 3.x or 4.x (if not using Docker)

## Deployment Options

### Option 1: Docker Compose

```bash
# Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# Create .env; DB_PASSWORD and MODEL_SIGNING_KEY are required
cp .env.example .env
# Edit .env

# Start Kafka, PostgreSQL and the detection service
docker compose up -d

# Optionally start the synthetic data generator (1% of rounds carry an anomaly)
docker compose --profile testdata up -d

# Once enough normal data is stored (TRAIN_MIN_RECORDS per layer), train the models
docker compose --profile train run --rm trainer

# Check service health and logs
docker compose ps
docker compose logs -f protego-cps
```

This starts:
- Kafka 4 as a single-node KRaft broker (no ZooKeeper)
- PostgreSQL 18; the application creates and upgrades the schema through its migrations
- The detection service (`protego-cps detect`), which ingests continuously and waits for models
- The test data generator, only with `--profile testdata`
- The trainer (`protego-cps train`), only when run with `--profile train`

Notes:
- Compose refuses to start if `DB_PASSWORD` or `MODEL_SIGNING_KEY` is missing from `.env`.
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

- Clients verify the broker certificate against `certs/ca.pem` and authenticate as user `protego`. Wrong CA, wrong password and plaintext connections are refused.
- A one-shot `kafka-init` service creates or updates the SCRAM user on every start. It shares the broker's network namespace, so it can use a plaintext listener bound to `127.0.0.1:9095` inside the broker container. That listener is not reachable from other containers or the host.
- Host tools can connect to `localhost:9094` with SASL_SSL, the same CA and the same credentials.
- The generated material is for development. In production, use certificates from your PKI and supply passwords through a secrets store (`KAFKA_SASL_PASSWORD_FILE`).

PostgreSQL data lives in the `postgres18_data` volume; the name carries the major version so a volume from another major is never mounted by accident. A `postgres_data` volume left from an earlier version of this stack (PostgreSQL 15) is no longer used and can be removed with `docker volume rm protego-cps_postgres_data`.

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

# Set environment variables
export MODEL_SIGNING_KEY_FILE=/path/to/model_signing_key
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

# Start ingestion and detection (runs until stopped)
protego-cps detect

# In another shell, once enough normal data is stored, train the models
protego-cps train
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

REM Set DB_HOST, DB_USER, DB_PASSWORD, DB_NAME and MODEL_SIGNING_KEY, then create the schema
scripts\setup_database.bat

REM Start detection and the test data generator, then train once data has arrived
scripts\run_project.bat
protego-cps train
```

`setup_kafka.ps1` accepts `-Version`, `-Destination` and `-Mirror`. It refuses to install when the archive does not match Apache's published checksum. On Windows, stop `protego-cps detect` with Ctrl+C. Docker Desktop or WSL with the compose stack remains the simpler option.

## Environment Variables

Configuration is validated at startup. Invalid or missing values stop the process with a one-line error that names the variable (exit status 2); secret values are never printed.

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
| `DEVICE_CLASSES_FILE` | JSON file assigning sources to device classes that get their own models; see "Device classes". Unset: one shared model per layer. | none |
| `DETECTOR` | `isolation_forest` or `one_class_svm` | isolation_forest |
| `DETECTOR_CONTAMINATION` | Isolation Forest: share of training records treated as anomalous when setting the threshold, i.e. the target false positive rate (0.0001-0.5), or `auto` | 0.01 |
| `DETECTOR_N_ESTIMATORS` | Isolation Forest: number of trees | 200 |
| `DETECTOR_NU` | One-Class SVM: upper bound on the share of training records treated as outliers | 0.01 |
| `DETECTOR_STRONG_QUANTILE` | Training score quantile at or below which a single record counts as a strong anomaly in correlation | 0.0002 |
| `DETECTOR_RANDOM_STATE` | Seed for reproducible training | 42 |
| `CORRELATION_WINDOW_SECONDS` | Length of the time windows used to correlate anomalies across layers | 60 |
| `CORRELATION_MODE` | `tumbling` (fixed windows) or `sliding` (a window starts every quarter window); see "Cross-layer correlation" | tumbling |
| `CORRELATION_ALPHA` | Significance level for a layer's anomaly count in a window, or `auto` to use the layer's measured false positive rate | auto |
| `CORRELATION_MIN_LAYERS` | Anomalous layers needed in one window to mark it correlated (1-3) | 2 |
| `DETECT_INTERVAL_SECONDS` | Seconds between detection cycles | 30 |
| `DETECT_MAX_RECORDS` | Records scored per layer per cycle | 10000 |
| `DETECT_BACKLOG_MAX_SECONDS` | While catching up on stored records, how long windows may wait for their records to be scored before they close by the clock again; 0 always closes by the clock | 600 |
| `TRAIN_WINDOW_HOURS` | How far back `protego-cps train` reads records | 24 |
| `TRAIN_MIN_RECORDS` | Minimum records per layer to train | 50 |
| `TRAIN_MAX_RECORDS` | Maximum records per layer to train on | 200000 |
| `RETENTION_DAYS` | Delete records and findings older than this many days (hourly, from the detection service); 0 keeps everything | 0 |
| `STATUS_BIND` | Address for the status endpoints | 127.0.0.1 |
| `STATUS_PORT` | Port for the status endpoints; 0 disables them | 8000 |
| `ALERT_TOPIC` | Kafka topic for alerts; empty disables publishing | none (compose: cps_alerts) |
| `ALERT_MIN_SEVERITY` | Lowest severity published: low, medium or high | medium |
| `ALERT_MAX_AGE_HOURS` | Alerts still undelivered this long after their finding (or revision) was stored are dropped instead of sent late; 0 keeps trying forever | 24 |
| `MODEL_SIGNING_KEY` | Secret of at least 32 characters used to sign and verify model files. Required by `protego-cps detect`, `train` and `demo`. | none |
| `MODEL_SIGNING_KEY_FILE` | Path to a file containing the signing key, as an alternative to `MODEL_SIGNING_KEY` | none |

## Running detection

`protego-cps detect` runs until it receives SIGTERM or SIGINT, then shuts down cleanly (exit status 0). It runs one Kafka consumer per layer and, every `DETECT_INTERVAL_SECONDS`, a detection cycle:

1. Load any model whose manifest changed. A model that fails verification is not used; a previously verified model for that layer stays in use.
2. Score the records stored since the previous cycle (at most `DETECT_MAX_RECORDS` per layer per cycle; cycles repeat immediately while there is a backlog). Records a model was trained on are never scored. While a layer is catching up (its last fetch was full), windows close only up to the latest event time scored in every layer still behind, instead of by the clock, so a window is never judged on part of its records; processing a backlog in small batches gives the same findings as in one. This relies on records being stored in roughly event-time order, as ingestion from Kafka does: records stored after newer ones but stamped earlier than what has already been scored (for example, a replay of older data into a database that already holds later records) arrive for windows that have closed, and are correlated as late records with revisions. If catching up lasts longer than `DETECT_BACKLOG_MAX_SECONDS` (a sustained overload, or a flood of backdated records holding one layer back), windows close by the clock again and a warning is logged, so findings are delayed by at most that long.
3. Correlate anomalies and store findings in `cps_data.anomalies`. A window is only reported once it has closed (window end plus one window of grace), so a window spanning two cycles is still correlated. Findings are also logged: correlated ones at WARNING, single-layer ones at INFO.

Until all three models exist the service keeps ingesting and logs that it is waiting for `protego-cps train`. If a consumer or a detection cycle fails, the service exits with status 1 so the supervisor restarts it.

The service saves its progress in `cps_data.detection_checkpoint` in the same transaction as each cycle's findings: the last scored record id per layer, the start of the last evaluated window, and (with sliding windows) findings still held back. After a restart or crash it resumes from there. Records are not scored twice, and findings and alerts are not repeated. Windows that were still open are rebuilt by scoring their records again, so an attack spanning the restart is still reported once with all its layers. A crash between scoring and storing loses nothing, because the checkpoint only advances with the findings. Alerts are delivered from the stored findings (see "Alerts"), so a crash at any point delays them rather than losing them. If `CORRELATION_WINDOW_SECONDS` or `CORRELATION_MODE` changed across the restart, held findings are reported at once and windows around the change may be evaluated with partial data. History features continue too: each source's latest records before the open windows are loaded from the database (at most 10,000 sources, as during normal operation), and the open windows' records extend them as they are scored again, so the features after a restart equal those of an uninterrupted run. The service logs how many sources and records it restored and how long it took; the query walks the `(source_id, timestamp)` index and took about 20 ms for 50 sources in a 200,000-record table.

Upgrading from a version without checkpoints: if findings are stored but there is no checkpoint, the service starts after the latest stored finding's window and treats records already stored as scored, instead of reporting everything since training again. Records that were stored but not yet scored when the old version stopped are skipped; to avoid that, stop ingestion before the detection service when upgrading.

### Running ingestion separately

`protego-cps ingest` consumes Kafka and stores records without detecting, until SIGTERM or SIGINT (exit status 0). `--layer sensor|network|application`, repeatable, limits it to some layers; the default is all three. It needs no `MODEL_SIGNING_KEY`, applies migrations like the other commands when `DB_AUTO_MIGRATE` is on, and exits with status 1 when a consumer fails so that the supervisor restarts it. Pair it with exactly one `protego-cps detect --no-ingest`.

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

`protego-cps train` trains every layer on the records stored in the last `TRAIN_WINDOW_HOURS` and fails without writing anything if any layer has fewer than `TRAIN_MIN_RECORDS`. Train on a period believed to be free of attacks: the threshold assumes the training data is normal.

Each stored finding has `anomaly_layer` set to the layers involved (for example `sensor,network`) and `anomaly_details` holding the finding as JSON (window, severity, correlated flag, and per-layer counts, lowest scores and record ids).

### Finding identity and revisions

A finding is identified by its source, window and correlation mode: `finding_id` is the SHA-256 of `protego-cps.finding.v1|source_id|window_start|window_end|mode` (hex), stored in a unique column. Evaluating the same window again, after a lost checkpoint, a replay or records that arrived late, therefore never stores a second finding. New evidence is merged into the stored one instead:

- the layers become the union of both, and severity, layer count and the correlated flag are recomputed;
- per layer, the stronger evidence is kept (a strong anomaly first, then the lower tail probability), and the anomalous record ids of both are listed, up to 100;
- `revision` increases and `revised_at` is set only when the content changes; identical evidence changes nothing.

The id leaves out the layers and the model versions on purpose: a late anomaly in another layer, or a retrained model, revises the incident rather than creating a second one. A late network anomaly in a window that already has a sensor finding turns that finding into a correlated, medium-severity finding at revision 2.

## Monitoring

`protego-cps detect` and `protego-cps ingest` serve status endpoints on `STATUS_BIND:STATUS_PORT` (default `127.0.0.1:8000`; `STATUS_PORT=0` disables them). They have no authentication and expose no record content. Keep them on loopback, or bind to a private interface reachable only by your monitoring system.

| Endpoint | Meaning |
|----------|---------|
| `/healthz` | Detection: 200 while the detection loop has completed a cycle within the last `max(3 x DETECT_INTERVAL_SECONDS, 60s)`; otherwise 503. Ingestion: 200 while the process runs (it exits when a consumer fails) |
| `/readyz` | 200 when live, every layer has a verified model (detection only) and every consumer the process runs is up; otherwise 503 with a JSON list of the failing checks |
| `/metrics` | Prometheus text format |

`protego-cps-health --service` checks `/readyz` and is the image's `HEALTHCHECK`, so a detection container reports unhealthy until models are trained, and an ingestion container until its consumers are up. Without `--service`, `protego-cps-health` checks database connectivity, a Kafka metadata request (skip with `--skip-kafka`) and the runtime directories, and reports mock mode explicitly.

Metrics (all prefixed `protego_`):

| Metric | Labels | Use |
|--------|--------|-----|
| `messages_consumed_total`, `records_stored_total` | layer | Ingestion throughput |
| `records_duplicate_total` | layer | Redelivered messages already stored |
| `messages_rejected_total` | layer, reason | Malformed or hostile input |
| `last_batch_stored_timestamp_seconds` | layer | Stalled ingestion: alert when old |
| `consumer_up` | layer | Consumer state |
| `model_loaded`, `model_trained_timestamp_seconds` | layer | Shared model presence and age |
| `class_model_loaded` | layer, device_class | Device class models in use |
| `model_rejected_total` | layer | Model files (shared or class) failing verification: investigate immediately |
| `records_scored_total`, `record_anomalies_total` | layer | Per-record anomaly rate |
| `findings_total` | severity, correlated | New findings stored |
| `finding_revisions_total` | escalated | Findings revised by later evidence; `escalated="true"` when severity rose |
| `detection_cycles_total`, `last_detection_cycle_timestamp_seconds` | | Detection loop progress |
| `detection_backlog`, `detection_lag_seconds` | layer; none | 1 while a layer is catching up; how far window closing is held behind the clock. Alert when the lag keeps growing |
| `alerts_published_total`, `alert_errors_total` | | Alerts delivered; failed delivery attempts (retried) |
| `alerts_pending`, `alert_oldest_pending_seconds` | exporter | Alerts not yet delivered and the age of the oldest: alert when it keeps rising |
| `alerts_expired_total`, `alerts_failed_total` | exporter | Alerts dropped after `ALERT_MAX_AGE_HOURS`, or rejected as invalid by the destination |

## Alerts

With `ALERT_TOPIC` set (the compose stack uses `cps_alerts`), findings of at least `ALERT_MIN_SEVERITY` are published to that Kafka topic after they are stored. Messages are keyed by `source_id`, so one source's alerts stay in order, and carry a `finding_id` header. A finding is published when it is first stored, and again, with a higher `revision`, only when later evidence raises its severity or makes it correlated; other revisions update the database only. Consumers should deduplicate on `(finding_id, revision)` and treat a higher revision as an update of the same incident. The first alert for an incident can already have a revision above 1, when its earlier revisions were below `ALERT_MIN_SEVERITY`. 

Delivery is at least once. Alerts are sent from the stored findings, not from memory: each finding records the revision worth alerting on (`alert_revision`) and when it was stored, and `cps_data.alert_deliveries` records, per exporter, the revision last delivered. A publisher task, woken after each detection cycle that stores findings and at least every 5 seconds, sends every pending alert oldest first and records the delivery only after the broker acknowledges it. So:

- a crash between storing a finding and publishing it, a broker outage, or a restart delays alerts; they are sent, in order, once the broker is reachable;
- an alert acknowledged just before a crash, but not yet recorded, is sent once more with the same `finding_id` and `revision`, which consumers drop;
- delivery problems never stop detection. Broker errors, timeouts and authorization failures are retried with backoff from 1 to 60 seconds and counted in `protego_alert_errors_total`. Only an alert the broker rejects as invalid (for example too large) is marked failed and skipped, so it cannot block the rest, and is counted in `protego_alerts_failed_total`;
- alerts still pending `ALERT_MAX_AGE_HOURS` after their finding was stored are dropped (`protego_alerts_expired_total`) rather than sent late after a long outage. Set it to 0 to keep trying forever.

Alert on `protego_alert_oldest_pending_seconds` rising (a stuck exporter) and on `protego_alerts_pending` growing. The database stays the record of truth: every finding is in `cps_data.anomalies` whether or not its alert was delivered. Upgrading marks findings stored by earlier versions as delivered (`status` `migrated`), since those versions published them directly. Setting `ALERT_TOPIC` later, or lowering `ALERT_MIN_SEVERITY`, sends the findings that become eligible and are younger than `ALERT_MAX_AGE_HOURS`.

Alert format (`schema` is `protego-cps.alert.v1`; fields may be added within v1, and any change to existing fields gets a new schema name):

```json
{
  "schema": "protego-cps.alert.v1",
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
  "per_layer": {"sensor": {"count": 1, "records": 5, "min_score": -0.08, "p_value": 0.01, "strong": false, "record_ids": [1042]}},
  "model_versions": {"sensor": "2026-01-01T00:00:05"}
}
```

`device_class` is the source's class from `DEVICE_CLASSES_FILE`, or null when the source has none. `model_versions` gives, per layer, when the model that scored the source's records was trained: its class model if one was in use, otherwise the shared model.

Times are UTC. All findings, including those below `ALERT_MIN_SEVERITY`, are stored in `cps_data.anomalies` with the same fields in `anomaly_details`; there is no separate incidents table.

## Schema migrations

The database schema is defined by numbered SQL migrations shipped with the application (`src/protego_cps/storage/migrations/`). `protego-cps migrate` applies any that are missing and records them in `cps_data.schema_migrations`. Each migration runs in its own transaction under a PostgreSQL advisory lock, so services starting at the same time apply it exactly once. Databases created by the earlier `database_setup.sql` script are adopted: the baseline migration only creates what is missing.

By default `protego-cps detect` and `train` run the migrations at startup, which needs a user allowed to change the schema. For least privilege, set `DB_AUTO_MIGRATE=false` for the services, give their user only `SELECT, INSERT, DELETE` on the `cps_data` tables, `UPDATE` on `cps_data.detection_checkpoint`, `cps_data.anomalies` and `cps_data.alert_deliveries` (the detection service updates its checkpoint, revises findings and records alert deliveries), and `USAGE` on the schema and sequences, and run `protego-cps migrate` as the owning user during deployments.

## Retention

`protego-cps prune --days N` deletes records and findings older than N days. With `RETENTION_DAYS` set, the detection service does the same once an hour. By default data is kept forever.

## Ingestion and storage

Each layer's consumer reads messages in batches of up to `INGEST_BATCH_SIZE`, stores the batch's valid records in one database transaction, and then commits the batch's Kafka offsets. Kafka delivery is at least once: if storage fails or the service stops before the commit, the batch is consumed again. Each record stores where it came from (topic, partition, offset and the message's Kafka timestamp) under a unique index, so a redelivered message is not stored twice (`protego_records_duplicate_total` counts them) and duplicates cannot inflate the record counts that correlation tests against. The timestamp keeps records apart when a topic is deleted and recreated and its offsets start again. Records written without Kafka coordinates (the demo, tests) are not deduplicated. Records stored before migration 0005 have no coordinates either, so if the consumer group is rewound to messages consumed before the upgrade, those are stored again.

Each record's measurements are stored as a JSON object in the `measurements` column (migration 0003 copied existing rows into it; the older fixed columns are no longer written). Reading a configured field that a record lacks, or that is not a number, gives a missing value, which models impute.

Records keep the Kafka message timestamp as their event time. Timestamps are set by producers, so one more than five minutes in the future is replaced with the ingest time.

With `DB_MOCK=true` records live in memory in the current process only and are lost on exit.

## Detection models

Each layer has one shared model file (`<layer>_model.pkl`), plus optional per-class model files (see "Device classes"), each holding a fitted scikit-learn pipeline:

1. Feature derivation by name from the layer's feature definition (see "Measurement fields and features"), for example the mean and spread of the three sensor readings.
2. Median imputation of missing values.
3. Robust scaling, fitted on the training data. A constant column scales to zero rather than producing NaN.
4. The detector (`DETECTOR`).

The whole pipeline is fitted at training time and saved together, so detection transforms new records exactly as training did. Without history features a record's score depends only on that record; with them, also on its source's earlier records. The file also records the layer, device class (none for shared models), feature definition and names, detector settings, and the id and time range of the training records. Loading a model for the wrong layer, or one trained with a different feature definition, is refused with a message listing both feature sets and asking to retrain.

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

- `fields`: the numeric fields every message for the layer must carry; messages without them are rejected. Names are lowercase letters, digits and `_`, starting with a letter, up to 63 characters (not `id`, `timestamp`, `source_id` and a few other reserved names), at most 32 per layer. Omit `fields` to keep the built-in fields and their derived values; custom fields have no derived values of their own.
- `history`, up to 16 entries: `delta` (change since the source's previous record), `rolling_mean` and `rolling_std` over the source's last `records` records (2 to 1000, including the current record), each computed per field, and `interval` (seconds since the source's previous record), once per layer.
- Layers not in the file keep their defaults. The file is validated at startup (at most 256 KiB).

History is computed per `source_id` in event-time order. A source's first records, before enough earlier ones exist, get missing values, which are imputed. The detection service keeps the latest records of up to 10,000 sources between cycles to continue their history, and restores them from the database after a restart. A source that drops out of the 10,000 most recently seen starts its history afresh when it returns.

Changing the definition changes the models' inputs, so retrain afterwards: until then the detection service refuses the old models and reports not ready. Give the trainer and the detection service the same file, and update producers first, since messages without the new fields are rejected. Records store only the fields configured when they arrived. Training leaves out records that lack any configured field (and logs how many), so a model for new fields can be trained once enough records with them have been ingested (`TRAIN_MIN_RECORDS` within `TRAIN_WINDOW_HOURS`).

Choose history features sparingly. `protego-cps evaluate --history` compares per-record features with the mean and standard deviation of the last 20 readings on a sensor, over slow drifts (the process value creeps up by 1.7 standard deviations, so every reading stays plausible) and frozen sensors (one normal reading repeated). Over five seeds the per-record model detected none of the 92 drifts and 96 freezes, and the history model detected 77% of the drifts and 71% of the freezes, with the false positive rate still about 1%. Adding the change since the previous reading as well, or using 10 readings instead of 20, detected fewer (29 to 55%), because every extra feature dilutes Isolation Forest.

`protego-cps-generate` and `protego-cps demo` produce the built-in fields only and refuse to run when `FEATURES_FILE` defines other fields; `protego-cps evaluate` always uses the built-in definitions.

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
- The file is validated at startup like the other settings (at most 1 MiB, 100 classes and 10,000 patterns). Give the trainer and the detection service the same file.

`protego-cps train` still trains the shared model for every layer, on all records. It then trains `<layer>__<class>_model.pkl` for each layer and class with at least `TRAIN_MIN_RECORDS` records in the training window. A class with fewer records is logged, and any earlier model for it is removed, so its sources use the shared model rather than a stale class model; the same happens to models of classes no longer in the file, and to all class models when the trainer runs without `DEVICE_CLASSES_FILE`. Class models are signed and verified like shared models, and a class model file cannot be renamed to serve another class or layer.

The detection service scores each record with its class's model when one is loaded, and otherwise with the shared model. Correlation uses the false positive rate and strong-anomaly threshold of the model that scored the record. Readiness requires the shared models only. `protego_class_model_loaded{layer, device_class}` shows which class models are in use, and each finding records the source's `device_class`.

`protego-cps evaluate --device-classes` compares the two approaches on synthetic data from a pump and a boiler (six times larger), where the attack gives the pump values that are normal for a boiler. On the default settings the shared model detects none of these attacks and per-class models detect all of them, at a similar false positive rate.

With compose, mount the file (readable by uid 10001) into the detection service and the trainer, for example in a `docker-compose.override.yml` (`FEATURES_FILE` is mounted the same way):

```yaml
services:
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

- **Its anomaly count is unlikely for its record count.** The binomial probability of seeing that many false positives among the window's records is at most `CORRELATION_ALPHA`. The layer's false positive rate is measured when the model is trained, on 20% of the training data held out from fitting. With the default `auto`, the count must be at least as surprising as a single false positive. One anomalous record in a sparse window is enough; a window holding 60 records needs about four.
- **One record is a strong anomaly.** Its score is at or below the `DETECTOR_STRONG_QUANTILE` quantile of the training scores, so a single severe anomaly is not lost in a busy window.

Each window with a significant layer becomes a finding with the layers involved and, per layer, the anomaly count, record count, lowest score, tail probability, strong flag and up to 100 record ids. Severity is `high` when all three layers are significant, `medium` for two, and `low` for one. A finding is `correlated` when at least `CORRELATION_MIN_LAYERS` layers are significant. Windows whose anomalies are consistent with ordinary false positives produce no finding.

On the synthetic evaluation, correlated false alarms stay under about 1% of normal windows up to about 60 records per layer per window, with every coordinated attack detected. Above that they rise, reaching about 8% at 300 records per window, because each record gets its own chance to look like a strong anomaly. Size the window so each layer has roughly 60 records or fewer in it (for example 12 seconds at 5 readings per second). The detection service logs a warning when a window holds more than 120 records for a layer.

Correlation is per source: records with the same `source_id` (see the message format in the README) are compared across layers, and each finding names its source. Different sources in the same window do not correlate with each other, and record counts are per source. Records without a `source_id` share the source `unknown`.

### Tumbling and sliding windows

With `CORRELATION_MODE=tumbling` (the default) windows are fixed, so related anomalies on either side of a window boundary fall into different windows. A network anomaly at 12:00:59 and an application error at 12:01:01 become two low-severity findings instead of one correlated finding.

With `CORRELATION_MODE=sliding` a window of the same length starts every quarter window, so each record belongs to four overlapping windows, and any two anomalies at most three quarters of a window apart share a window wherever the boundaries fall. One attack then makes several overlapping windows significant, so only the best are reported: of a chain of overlapping windows, the window with the most significant layers (then the fewest anomalous records, then the earliest) is kept, and windows overlapping a kept window are dropped. Each reported finding is one real window of `CORRELATION_WINDOW_SECONDS`. A finding is reported once no later window could overlap it, which with the default settings adds up to 45 seconds of delay.

`protego-cps evaluate --windowing` compares both modes on the standard scenarios and on two-layer attacks (network and application) whose anomalies straddle a window boundary, 5% to 50% of a window apart. Over five seeds with the default settings:

| Scenario | Tumbling | Sliding |
|----------|----------|---------|
| Attacks within one window: detected | 100% | 100% |
| Attacks straddling a boundary: detected | 0 to 7% | 100%, one finding each |
| Correlated false alarms, 5 records per layer per window | 0 | 0 |
| Correlated false alarms, 60 records per layer per window | 0.53% of windows | 0.73% of windows |

Sliding windows cost more false alarms in busy windows because unrelated anomalies further apart can now share a window. Tumbling stays the default; choose sliding when attacks spread across layers over seconds matter more than a small rise in false alarms, and keep windows at about 60 records per layer or fewer. (Session windows, which open at an anomaly and close after a quiet gap, were not implemented: their length depends on the anomalies themselves, which biases the record-count test that keeps false alarms down.)

Records that arrive after every window containing them has been reported are correlated on their own, as with tumbling windows.

## Model integrity

Trained models are stored with joblib, which uses Python pickle; loading a pickle can run arbitrary code. Each model file (`<name>.pkl`) is therefore written with a manifest (`<name>.pkl.manifest.json`) holding an HMAC-SHA256 of the model's file name and contents under `MODEL_SIGNING_KEY`. A model is only unpickled after its HMAC verifies, so a process that can write to `MODEL_DIR` but does not hold the key cannot get code executed or substitute a different model. A missing or mismatched manifest stops the pipeline.

- Generate the key with `python -c 'import secrets; print(secrets.token_hex(32))'` and keep it in a secrets manager; supply it through `MODEL_SIGNING_KEY_FILE` where possible.
- Back up manifests together with model files.
- Rotating the key invalidates existing models; retrain after rotating.
- The manifest also records the scikit-learn version; a mismatch on load is logged as a warning.

## Production Best Practices

### Security

1. **Secrets**: generate a unique `DB_PASSWORD`, `MODEL_SIGNING_KEY` and Kafka credentials per deployment, and supply them through `*_FILE` variables from a secrets manager rather than plain environment variables where possible. Placeholder passwords are rejected.
2. **Kafka TLS and authentication**: set `KAFKA_SECURITY_PROTOCOL=SASL_SSL` (or `SSL`) with the matching `KAFKA_SSL_*` and `KAFKA_SASL_*` settings; see the TLS compose override above.
3. **PostgreSQL TLS**: the driver (libpq) reads the standard `PGSSLMODE` and `PGSSLROOTCERT` environment variables. Set `PGSSLMODE=verify-full` and `PGSSLROOTCERT` to the server's CA file to require an encrypted, verified connection.
4. **Least privilege**: run the services with `DB_AUTO_MIGRATE=false` and a database user limited to `SELECT, INSERT, DELETE` on the `cps_data` tables (plus `UPDATE` on `cps_data.detection_checkpoint`, `cps_data.anomalies` and `cps_data.alert_deliveries`), and apply migrations separately (see "Schema migrations").
5. **Network isolation**: keep Kafka, PostgreSQL and the status endpoints on private networks.
6. **Container image**: the image runs as an unprivileged user (uid 10001), contains only the installed application with hash-pinned dependencies, and its `HEALTHCHECK` runs `protego-cps-health --service`. `make docker` builds it and verifies these properties.
7. **Model files**: only the trainer should be able to write `MODEL_DIR`; the detection service needs read access only (the compose stack mounts it read-only).

### Availability and Scaling

1. **One detection service per database.** Each `protego-cps detect` instance scores every newly stored record, so a second instance would duplicate every finding and alert. Run exactly one, under a supervisor that restarts it (the compose stack uses `restart: unless-stopped`; the service exits with status 1 on consumer or storage failures so it gets restarted).
2. **Ingestion throughput**: run ingestion separately from detection. Start the detection instance with `protego-cps detect --no-ingest` and one or more `protego-cps ingest` processes (see "Running ingestion separately"). Ingestion processes share the consumer group, so Kafka divides each topic's partitions between them: give each topic at least as many partitions as processes consuming it, since processes beyond the partition count stay idle. Raising `INGEST_BATCH_SIZE` also increases throughput.
3. **Kafka**: run at least three brokers with replication for fault tolerance. The consumers use one consumer group, so multiple partitions per topic are consumed correctly.
4. **PostgreSQL**: use a replicated primary with backups (see "Backup"), and set `RETENTION_DAYS` so tables do not grow without bound.

### Monitoring and Logging

1. **Logs**: forward container stderr to your log platform. Correlated findings are logged at WARNING.
2. **Metrics**: scrape `/metrics` (see "Monitoring").
3. **Alerting**: consume the alert topic (`ALERT_TOPIC`), and alert on the metrics for service failures, stalled ingestion, rejected messages and rejected models.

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

### A command exits immediately with "Configuration error"

The message names the variable that is missing or invalid (exit status 2). Secret values are never printed. `protego-cps-validate` checks the whole configuration.

### The detection service reports unhealthy

`protego-cps-health --service` (or `/readyz`) lists the failing checks:

- `model_<layer>`: no verified model yet. Run `protego-cps train` (compose: `docker compose --profile train run --rm trainer`). If a model exists but is rejected, the log says why (for example a signature mismatch after `MODEL_SIGNING_KEY` changed, or a model from an older version that needs retraining).
- `consumer_<layer>`: the Kafka consumer is not running; check broker connectivity and credentials with `protego-cps-health`.
- `detection_loop`: no detection cycle completed recently; check the service logs.

### Training fails with "Not enough records"

Each layer needs at least `TRAIN_MIN_RECORDS` records within the last `TRAIN_WINDOW_HOURS`. Check that ingestion is running (`protego_records_stored_total`) and that producers send all three layers.

### No data is being stored

1. Check `protego_messages_rejected_total`; rejected messages are also logged with their reason.
2. Check that the topics exist and receive data, and the consumer group's lag: `kafka-consumer-groups.sh --describe --group protego-cps`.
3. Check database connectivity with `protego-cps-health`.

### Too many findings or alerts

Check the per-layer false positive rate (`protego_record_anomalies_total` divided by `protego_records_scored_total`). Retrain on a longer period of normal operation, lower `DETECTOR_CONTAMINATION`, raise `ALERT_MIN_SEVERITY`, or shorten `CORRELATION_WINDOW_SECONDS` if windows hold many records per layer (the service logs a warning when they do).

### High memory usage

Lower `DETECT_MAX_RECORDS` and `INGEST_BATCH_SIZE`, or `TRAIN_MAX_RECORDS` for training. In mock mode, lower `MOCK_MAX_ROWS`.

## Maintenance

### Backup

```bash
# Backup PostgreSQL database
pg_dump -U cps_user cps_data > backup_$(date +%Y%m%d).sql

# Backup models (includes the signed manifests)
tar -czf models_backup_$(date +%Y%m%d).tar.gz models/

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
