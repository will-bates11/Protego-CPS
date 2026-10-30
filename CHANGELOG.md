# Changelog

Notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `protego-cps evaluate --dataset` reports eTaPR (enhanced time-series aware precision and recall, the metric of HAI's benchmark) over the flagged readings, so results can be compared with published ones; DEPLOYMENT.md lists it for every dataset and configuration (#79).
- `protego-cps evaluate --adversarial [--scenario NAME]`: seven scenarios in which an attacker targets the detector or the pipeline (poisoned training, replay, timestamp manipulation, source spoofing, low-and-slow attacks, a silenced layer, duplicated and reordered messages), run through the detection service on an in-memory store. DEPLOYMENT.md ("Adversarial evaluation") records what is and is not defended; each weakness found has its own issue (#80 to #85) (#42).
- `plant_dynamics` in `protego-cps evaluate --dataset`: one relation model with lag features over every stage's tags. On HAI it detected more attacks than one model per stage at about half the false alarm episodes, and DEPLOYMENT.md now recommends a whole-plant definition for coupled stages (#79).

### Changed

- Retraining is guarded against attack records in the training window. Where a model is in service, it screens the new training records first, and those it rates as strong anomalies are left out and recorded in the new model's provenance (`screened`); a new deviation model whose threshold lies more than `TRAIN_MAX_THRESHOLD_RISE` (default 10) times further from normal than the one in service is refused, and nothing is written. `protego-cps train --no-screen` and `--accept-threshold-change` override them after a deliberate change in how the plant runs. In the adversarial evaluation, retraining on a window in which 0.5 to 5% of records are the attack now leaves the attack detected (#80).
- The detection service warns about a source running outside its model's training range only when that lasts: at least `TRAINING_RANGE_WARN_SHARE` (default 0.5) of the source's records over `TRAINING_RANGE_WARN_MINUTES` (default 60) of its event time, with at least 30 records. The warning names the source and the fields, is logged once per move, and its end is logged at INFO; `protego_sources_outside_training{layer}` counts the sources warned about. The first records outside the range are now logged at INFO instead of as a warning, since healthy deployments see some. `protego-cps evaluate --dataset` reports how many sources would be warned about on normal data (`normal_sources_warned_outside_training`) (#74).

## [0.1.0] - 2026-10-29

The first release. It replaces the 2025 prototype, whose scripts, layout and configuration are not kept compatible.

### Added

- Installable `protego_cps` package with the `protego-cps` command (`detect`, `ingest`, `train`, `verify-model`, `migrate`, `prune`, `demo`, `evaluate`, `keygen`, `models convert`) and the `protego-cps-health`, `protego-cps-validate` and `protego-cps-generate` commands.
- `protego-cps ingest` for running ingestion in separate processes from detection (`protego-cps detect --no-ingest`), with its own status endpoints.
- Detection service that ingests from Kafka, scores new records with the current models and reloads models when they are retrained, without scoring the records a model was trained on.
- Per-layer scikit-learn pipelines (feature derivation, imputation, robust scaling, and the deviation detector, Isolation Forest or One-Class SVM) with thresholds calibrated on held-out data, saved as signed model bundles.
- Cross-layer correlation per source in tumbling windows, using the number of anomalies each layer's false positive rate explains; findings graded low, medium or high.
- Configurable measurement fields and history features per layer (`FEATURES_FILE`): per-source change, rolling mean and standard deviation, and time between records; models record their feature definition and are refused after it changes. `protego-cps evaluate --history` compares per-record and history features on slow drift and frozen sensor scenarios.
- Optional sliding correlation windows (`CORRELATION_MODE=sliding`) that correlate anomalies either side of a window boundary, reporting each attack once; `protego-cps evaluate --windowing` compares them with tumbling windows.
- Optional `source_id` in every message, so devices are correlated separately.
- Device classes (`DEVICE_CLASSES_FILE`): groups of sources, matched by `source_id` pattern, get their own models and calibration, falling back to the shared layer model; `protego-cps evaluate --device-classes` compares both. Findings and alerts carry `device_class`.
- Findings stored in PostgreSQL and optionally published to a Kafka alert topic (`protego-cps.alert.v1`).
- Versioned SQL schema migrations applied under an advisory lock, and retention by age (`RETENTION_DAYS`, `protego-cps prune`).
- `/healthz`, `/readyz` and Prometheus `/metrics` endpoints; `protego-cps-health --service` as the container health check.
- Kafka TLS, SASL (PLAIN and SCRAM) and a compose override with TLS and SCRAM authentication.
- Synthetic labelled attack scenarios, `protego-cps demo` and `protego-cps evaluate`.
- `protego-cps evaluate --dataset hai|batadal|skab|tep|swat|wadi`: evaluation on public CPS datasets, with per-reading and per-attack metrics (attacks detected, time to detection, false alarm episodes, and a chance baseline). All but SWaT and WADI are downloaded with pinned checksums; results are in DEPLOYMENT.md. Feature definitions allow up to 128 fields per layer (was 32), since real plants report dozens of tags (#43).
- Relations between tags (`"relations": "linear"` in `FEATURES_FILE`): each field is replaced by how far it is from what the layer's other fields imply, so attacks that keep every value plausible are detected. `protego-cps evaluate --dataset` reports it as the `relations` configuration (#55). Readings reported with fewer decimals than in training, across most of a record, have their relation errors reduced by what the rounding can explain, so a historian or export change does not raise alarms; BATADAL, whose test file has two decimals and training file up to nine, is evaluated as published. Such records are counted in `protego_relation_rounded_records_total` and logged once per layer (#58).
- Relation models check the training regime: a record with a reading outside it (each input's 0.05th to 99.95th training percentiles, widened by a tenth of their span) is judged by its values instead of by relations, and counted in `protego_relation_outside_records_total` with a warning once per layer. `"relation_envelope": false` turns the check off; `protego-cps evaluate` adds `dynamics_unchecked`. On HAI 20.07, where normal operation leaves the trained regime, relations with lag features now flag 0.03% of normal readings instead of 35% and detect 53% of attacks; detection on HAI 21.03 and 22.04, whose training covers their test regimes, falls from 98% and 64% to 84% and 45%. `protego-cps evaluate` can also evaluate SKAB and the Tennessee Eastman process; held out, relations with lag features detect 18 of Tennessee Eastman's 21 faults (all but the three known to be nearly invisible) with no false alarm in 44 days (#59).
- Model provenance: every model trained by `protego-cps train` records, in its signed manifest, its training run (`run_id`, shared by the run's models), the package version and the image's git commit (`PROTEGO_BUILD_COMMIT`), the Python and library versions, the training query, record counts, the ids and a SHA-256 of the records used, the device classes in force and the seed. `protego-cps verify-model` checks a model's signature and whether its training records are unchanged; `protego-cps train --reproduce` trains it again without saving and reports whether it scores identically. Findings and alerts carry `model_runs` per layer (#40).
- The compose stack runs every service as its own least-privilege database login: a one-shot `db-init` applies migrations and the database roles as the owner, and creates the logins of ingestion, detection, training and pruning with passwords generated into volumes only each service mounts. Ingestion (`ingest`) and detection (`detect --no-ingest`) are separate services, retention runs in an optional `pruner` service (profile `retention`), and `scripts/check-compose-roles.sh` checks what each container's login may do. New command `protego-cps roles` applies `roles.sql` (now shipped in the package) and creates or updates service logins with SCRAM-hashed passwords and exactly one group membership. Existing stacks upgrade with `docker compose up -d --build`, keeping their data (#51).
- Every model records the range of each field in its training data in its signed metadata, and the detection service counts records with a reading outside it in `protego_records_outside_training_total`, warning once per layer and model with the fields most often outside. Judgement is unchanged; the count shows when the plant runs in a way the model was not trained on. Models trained earlier keep working and report nothing outside. `protego-cps evaluate --dataset` reports the share of normal test readings outside the training range (`normal_outside_training`): 92% on SKAB, where every model fails, 1.3% on HAI 21.03 (#60).
- Lag features (`{"type": "lag", "records": k}` in `FEATURES_FILE`): a field's value k records earlier, or its earliest known value before a source has k records. With `"relations": "linear"`, lag features are predictors only, so each field is judged by the other fields now and every field's earlier values, and each error's tail is equalised before the detector. `DETECTOR_CONTAMINATION` accepts values down to 0.000001; 0.00003 is recommended with these models. `protego-cps evaluate --dataset` adds the `dynamics` configuration, and HAI 20.07 and 23.05 can be evaluated (23.05 with its separate label files). With the training regime check, this is the configuration DEPLOYMENT.md recommends for plant tags (#57, #59).
- Incidents: a source's findings in consecutive windows, or with up to `ALERT_INCIDENT_GAP_WINDOWS` quiet windows between them (default 1), form one incident, stored in `cps_data.incidents` (migration 0007). Only findings that open an incident, or raise its severity or make it correlated, are alerted on, so a long anomaly is one alert instead of one per window; alerts carry `incident_id` and `alert_reason`. Grouping survives restarts and handles late findings; `ALERT_INCIDENT_GAP_WINDOWS=off` alerts on every finding as before. The dataset evaluation's false alarm episodes use the same grouping (#56).
- Test suite (unit tests on Python 3.11 to 3.14 and PostgreSQL integration tests), ruff, mypy, pip-audit, and a Makefile gate that CI mirrors.
- Hash-pinned `requirements.txt` for the image, Dependabot configuration.
- MIT licence, SECURITY.md, CONTRIBUTING.md and this changelog.

### Changed

- Configuration is read from the environment, validated strictly and fails closed; secrets can come from `*_FILE` variables.
- Ingested records are stored in PostgreSQL in batches, with offsets committed after storage (at-least-once). Measurements are stored as JSON (`measurements` column, migration 0003), so fields can change without schema changes.
- The compose stack runs Kafka 4 in KRaft mode and PostgreSQL 18; images are pinned by digest.
- The container image runs as an unprivileged user on Python 3.14.
- The Windows scripts verify the Kafka download's SHA-512 checksum and set up Kafka 4 without ZooKeeper.
- The default detector is now `deviation`: a record is scored by its most deviant feature, and its threshold is set on held-out training data (`DETECTOR_CONTAMINATION` 0.0003, `CORRELATION_ALPHA` 1e-9 by default for it). Calibration holds out the last 20% of each source's training records in time instead of a random 20%, for every detector. On HAI 21.03, per-stage models detect 88% of attacks at about four false alarm episodes a day, against 74% at 20 for the best Isolation Forest configuration; synthetic results are as good or better. `DETECTOR=isolation_forest` keeps the previous behaviour. The dataset report adds false alarm episodes (#54).

### Fixed

- Catching up on stored records no longer judges windows on part of their records: while a layer is behind, windows close only up to what has been scored, so small batches give the same findings as one; `DETECT_BACKLOG_MAX_SECONDS` bounds the wait (#50).
- Alerts are delivered at least once: they are sent from the stored findings through an outbox (`cps_data.alert_deliveries`) and recorded only after the broker acknowledges them, so a crash or broker outage delays alerts instead of losing them. Retriable errors back off; invalid messages are skipped; alerts older than `ALERT_MAX_AGE_HOURS` are dropped (#49).
- History features continue across a detection service restart: each source's latest records are restored from the database, so features after a restart equal those of an uninterrupted run (#38).
- Findings have a stable id (source, window and correlation mode), so evaluating a window again never stores or alerts twice; later evidence revises the finding (merged layers, recomputed severity, `revision`), and alerts carry `finding_id` and `revision`. Redelivered Kafka messages are stored once, identified by topic, partition, offset and timestamp. Migration 0005 assigns ids to existing findings and merges findings stored more than once (#37).
- Restarting the detection service no longer scores every record since training again and repeats their findings and alerts: progress is checkpointed with each cycle's findings, and windows open at shutdown are rebuilt (#36).

### Security

- Models are signed with Ed25519 instead of a shared HMAC secret, so the detection service verifies with public keys only (`MODEL_TRUSTED_KEYS_FILE`) and cannot create models it would accept; the trainer holds the private key (`MODEL_SIGNING_KEY_FILE`, checked for permissions). Manifest version 2 signs the model's SHA-256 and its layer, class and features, which are checked before unpickling. Several trusted keys allow rotation; removing one revokes its models at the next cycle. New command `protego-cps keygen`; rejections are counted by reason. The detection service refuses to start with a private key setting. The demo signs with a temporary key in a temporary directory instead of writing to `MODEL_DIR` (#39).
- Models are stored in skops format instead of pickle and loaded only from an exact list of allowed types, so a model file cannot run code, even one signed with a stolen key. Calibration, feature definition and training provenance move into the signed manifest (format 3). `protego-cps models convert` verifies pickle models of earlier versions and converts them, with identical scores; the detection service never unpickles anything (#48).
- `roles.sql` defines least-privilege database roles for migration, ingestion, detection, training and pruning, with a test of their exact privileges (#39).
- Kafka messages are size-limited and validated field by field; malformed messages are skipped without stopping the consumer.
- Placeholder passwords are rejected and secrets are never logged.

### Removed

- The prototype's `scripts/main.py` single-pass training and detection flow (replaced by the `train` and `detect` commands), `setup.py`, the ZooKeeper-based Kafka setup, and CHANGES.md.

[Unreleased]: https://github.com/will-bates11/Protego-CPS/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/will-bates11/Protego-CPS/releases/tag/v0.1.0
