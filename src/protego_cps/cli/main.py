"""
protego-cps command line: detect, ingest, train, verify-model, migrate, roles,
prune, demo, evaluate, keygen and models.
"""

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
import tempfile
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import psycopg2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protego_cps import metrics, provenance, synthetic
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import (
    ALERTS,
    BUILD,
    CLASS_FEATURES,
    CORRELATION,
    DATABASE,
    DETECTION,
    DEVICE_CLASSES,
    FEATURES,
    INGESTION,
    LEGACY_HMAC_KEY,
    LOGGING,
    MODEL_DIR,
    MODEL_KEYS,
    SERVICE,
    STATUS,
    legacy_hmac_key,
)
from protego_cps.detection import screening
from protego_cps.detection.adversarial import SCENARIOS as ADVERSARIAL_SCENARIOS
from protego_cps.detection.adversarial import evaluate_adversarial
from protego_cps.detection.alerts import AlertPublisher
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    class_model_files,
    fit_bundle,
    legacy_model_files,
    load_signed_bundle,
    manifest_path,
    model_path,
    remove_model,
    save_bundle,
)
from protego_cps.detection.evaluation import (
    evaluate,
    evaluate_device_classes,
    evaluate_history,
    evaluate_windowing,
)
from protego_cps.detection.service import DetectionService
from protego_cps.detection.stix_export import StixDirectory, StixExporter, TaxiiCollection
from protego_cps.detection.syslog_export import SyslogExporter
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import custom_field_layers, model_features, separate_classes
from protego_cps.ingestion.consumer import consume_layer
from protego_cps.layers import LAYERS
from protego_cps.logging_setup import configure_logging
from protego_cps.model_signing import (
    ModelIntegrityError,
    Signer,
    TrustedKeys,
    generate_key_pair,
    load_signer,
    parse_trusted_keys,
)
from protego_cps.status_server import ServiceStatus, start_status_server
from protego_cps.storage import get_storage

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG = 2
# verify-model and train --reproduce: the check could not be made.
EXIT_UNVERIFIED = 3
# A one-shot command could not reach or use the database.
EXIT_DATABASE = 4
# These run until stopped and report database failures themselves, exiting 1
# so that a supervisor restarts them.
LONG_RUNNING = ("detect", "ingest")


def _database_error(error: Exception) -> str:
    """
    One line saying which database could not be used and why: psycopg2's first
    line, which names the host and port but not the password, with the
    password removed all the same should a driver ever echo it.
    """
    detail = (str(error).strip().splitlines() or [type(error).__name__])[0]
    password = DATABASE.get("password")
    if password:
        detail = detail.replace(password, "***")
    return (
        f"cannot use the database {DATABASE['db_name']!r} at "
        f"{DATABASE['host']}:{DATABASE['port']} as {DATABASE['user']!r}: {detail}"
    )


class TrainingDataError(Exception):
    """Not enough stored records to train a layer."""


class ThresholdRiseError(TrainingDataError):
    """A new model's threshold rose too far above the model's in service."""


# Model keys. Training holds the private key; detection holds public keys only.


def trainer_signer():
    """
    Load the private key that train and models convert sign with.
    :raises ConfigError: If MODEL_SIGNING_KEY_FILE is unset, unreadable, too
        permissive or not an Ed25519 private key.
    """
    path = MODEL_KEYS["signing_key_file"]
    if not path:
        raise ConfigError(
            "MODEL_SIGNING_KEY_FILE is required to sign models (create a key pair with "
            "`protego-cps keygen`)"
        )
    return load_signer(path, MODEL_KEYS["signing_key_passphrase_file"])


def detector_trusted_keys():
    """
    Load the public keys the detection service verifies models with.
    :raises ConfigError: If a signing key setting is present, so that a
        misconfiguration cannot put signing power back in the detection service,
        or if MODEL_TRUSTED_KEYS_FILE is unset or invalid.
    """
    present = [
        name
        for name, value in (
            ("MODEL_SIGNING_KEY_FILE", MODEL_KEYS["signing_key_file"]),
            ("MODEL_SIGNING_KEY_PASSPHRASE_FILE", MODEL_KEYS["signing_key_passphrase_file"]),
            ("MODEL_SIGNING_KEY", LEGACY_HMAC_KEY),
        )
        if value
    ]
    if present:
        raise ConfigError(
            f"{', '.join(present)} is set, but the detection service verifies models with "
            "public keys only and must not hold a signing key; remove it here and keep the "
            "private key with the trainer"
        )
    path = MODEL_KEYS["trusted_keys_file"]
    if not path:
        raise ConfigError(
            "MODEL_TRUSTED_KEYS_FILE is required: the public keys models must be signed with"
        )
    return TrustedKeys(path)


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


# train


def train_models(
    storage,
    signer,
    now=None,
    model_dir=None,
    screen=True,
    accept_threshold_change=False,
    export_dir=None,
):
    """
    Train every layer on the records stored in the last TRAIN_WINDOW_HOURS.

    Each layer gets a shared model trained on all its records that carry every
    configured field. When DEVICE_CLASSES_FILE defines device classes, each
    (layer, class) with at least TRAIN_MIN_RECORDS records also gets its own
    model; other classes, and classes no longer defined, have any earlier
    model removed so their sources fall back to the shared model.

    A class with its own fields in a layer (other than the layer's) is left
    out of the layer's shared model, and its sources have no fallback, so its
    model in service stays when it has too few records. In a layer with such
    classes, the shared model is trained only when the other sources have
    enough records; otherwise any model in service stays.

    Where a model is already in service, it screens the new training records
    first: those it rates as strong anomalies are left out and recorded in the
    new model's provenance (see protego_cps.detection.screening). A new
    deviation model whose threshold lies more than TRAIN_MAX_THRESHOLD_RISE
    times further from normal than the one in service is refused, and nothing
    is written.

    All layers are checked before any model is written, so a failed run never
    leaves a mix of old and new models.
    :param signer: The private key the models are signed with.
    :param model_dir: Where to write the models; MODEL_DIR by default.
    :param screen: Screen the training records with the models in service.
    :param accept_threshold_change: Save models even if their threshold rose.
    :param export_dir: Also write each model's training records there (see
        protego_cps.provenance.write_training_data); None writes none.
    :return: Mapping of layer to the saved shared bundle (none for a layer whose
        shared model was not trained).
    :raises TrainingDataError: If a layer has fewer than TRAIN_MIN_RECORDS records,
        before or after screening.
    :raises ThresholdRiseError: If a model's threshold rose too far.
    """
    now = now or _utcnow()
    model_dir = model_dir or MODEL_DIR
    since = now - timedelta(hours=SERVICE["train_window_hours"])
    minimum = SERVICE["train_min_records"]
    query = provenance.TrainingQuery(since, now, SERVICE["train_max_records"])
    run = provenance.new_run(now)
    selections = {
        layer: provenance.fetch_training_records(storage, layer, query) for layer in LAYERS
    }
    for layer, selected in selections.items():
        if selected.fetched >= query.limit:
            logger.warning(
                "%s: training on the first %d records of the window (TRAIN_MAX_RECORDS)",
                layer,
                selected.fetched,
            )
    classifier = DeviceClassifier(DEVICE_CLASSES)

    # (layer, device class or None) -> (records, how many lacked a field), per model.
    selected_records: dict[tuple[str, str | None], tuple[Any, int]] = {}
    short = []
    for layer, selected in selections.items():
        separate = separate_classes(FEATURES, CLASS_FEATURES, layer)
        shared = provenance.model_records(
            selected.records, list(FEATURES[layer].fields), classifier, None, separate
        )
        if len(shared[0]) >= minimum:
            selected_records[(layer, None)] = shared
        elif not separate:
            short.append(f"{layer} has {len(shared[0])}")
        for device_class in classifier.classes:
            fields = list(model_features(FEATURES, CLASS_FEATURES, layer, device_class).fields)
            subset = provenance.model_records(selected.records, fields, classifier, device_class)
            if len(subset[0]) >= minimum:
                selected_records[(layer, device_class)] = subset
            elif device_class in separate:
                in_service = os.path.exists(
                    manifest_path(model_path(model_dir, layer, device_class))
                )
                logger.warning(
                    "%s: device class %s has %d records (need %d); its sources carry their "
                    "own fields, so %s",
                    layer,
                    device_class,
                    len(subset[0]),
                    minimum,
                    "its model in service stays"
                    if in_service
                    else "they are not scored without a model of their own",
                )
            else:
                logger.warning(
                    "%s: device class %s has %d records (need %d); its sources use "
                    "the shared model",
                    layer,
                    device_class,
                    len(subset[0]),
                    minimum,
                )
        if separate and (layer, None) not in selected_records:
            if not any(key[0] == layer for key in selected_records):
                short.append(f"{layer} has no model with enough records")
            else:
                logger.warning(
                    "%s: %d records of sources outside %s (need %d), so no shared model is "
                    "trained; %s",
                    layer,
                    len(shared[0]),
                    ", ".join(separate),
                    minimum,
                    "the one in service stays"
                    if os.path.exists(manifest_path(model_path(model_dir, layer)))
                    else "their records are not scored",
                )
    if short:
        raise TrainingDataError(
            f"Not enough records since {since.isoformat()} to train "
            f"(need {minimum}): {'; '.join(short)}"
        )
    for (layer, model_class), (_, skipped) in selected_records.items():
        if skipped:
            logger.warning(
                "%s: %d records lack configured fields and are not used for training%s",
                layer,
                skipped,
                "" if model_class is None else f" (device class {model_class})",
            )

    def features_of(layer, device_class):
        return model_features(FEATURES, CLASS_FEATURES, layer, device_class)

    def origin(layer, used, skipped, device_class=None, screened=None):
        return provenance.build(
            run=run,
            commit=BUILD["commit"],
            layer=layer,
            query=query,
            selected=selections[layer],
            used=used,
            skipped=skipped,
            fields=list(features_of(layer, device_class).fields),
            device_classes=DEVICE_CLASSES,
            device_class=device_class,
            seed=DETECTION["random_state"],
            screened=screened,
            separate=()
            if device_class is not None
            else separate_classes(FEATURES, CLASS_FEATURES, layer),
        )

    trusted = TrustedKeys.of(signer.public_key())
    fitted: list[tuple[str, dict[str, Any], str, str | None, Any]] = []
    refused: list[str] = []
    for (layer, model_class), (frame, skipped) in selected_records.items():
        features = features_of(layer, model_class)
        path = model_path(model_dir, layer, model_class)
        label = layer if model_class is None else f"{layer} model for device class {model_class}"
        previous = screening.model_in_service(path, trusted)
        screened = None
        if screen:
            result = screening.screen(frame, previous, layer, features, model_class)
            if result.skipped is None and previous is not None:
                screened = {
                    "by": screening.identity(previous),
                    "excluded_ids": result.excluded_ids,
                }
                frame = result.kept
                if result.excluded_ids:
                    logger.warning(
                        "%s: %d of %d training records are strong anomalies for the model in "
                        "service and are left out; check the training window for an attack or "
                        "fault, or, if the plant now runs differently on purpose, retrain "
                        "with --no-screen",
                        label,
                        len(result.excluded_ids),
                        len(result.excluded_ids) + len(frame),
                    )
                if len(frame) < minimum:
                    raise TrainingDataError(
                        f"{label}: {len(frame)} records remain after screening (need {minimum})"
                    )
        bundle = fit_bundle(
            layer,
            frame,
            DETECTION,
            device_class=model_class,
            features=features,
            provenance=origin(layer, frame, skipped, model_class, screened),
            repeat_lookback=SERVICE["replay_lookback_records"],
            repeat_long_hours=SERVICE["replay_long_hours"],
            repeat_tolerance=SERVICE["replay_tolerance_steps"],
        )
        rise = screening.threshold_rise(previous, bundle["pipeline"])
        if rise is not None and rise > SERVICE["train_max_threshold_rise"]:
            message = f"{label}: threshold {rise:.3g} times the model in service's"
            if accept_threshold_change:
                logger.warning("%s; accepted (--accept-threshold-change)", message)
            else:
                refused.append(message)
        fitted.append((path, bundle, layer, model_class, frame))
    if refused:
        raise ThresholdRiseError(
            "Refusing to replace models whose threshold rose more than "
            f"TRAIN_MAX_THRESHOLD_RISE ({SERVICE['train_max_threshold_rise']:g}) times: "
            f"{'; '.join(refused)}. Attack records in the training window can do this; "
            "check it, and rerun with --accept-threshold-change if the rise is expected. "
            "No model was written."
        )

    os.makedirs(model_dir, exist_ok=True)
    bundles: dict[str, dict[str, Any]] = {}
    for path, bundle, layer, model_class, frame in fitted:
        save_bundle(bundle, path, signer)
        if export_dir is not None:
            exported = provenance.export_path(export_dir, path)
            fields = list(features_of(layer, model_class).fields)
            digest = provenance.write_training_data(exported, frame, fields)
            # The export is what the signed digest covers, or it is useless.
            if digest != bundle["provenance"]["data"]["sha256"]:
                raise RuntimeError(f"{exported} does not match its model's data digest")
            logger.info("Exported the training records of %s to %s", path, exported)
        if model_class is None:
            bundles[layer] = bundle
        else:
            logger.info(
                "Trained %s model for device class %s on %d records",
                layer,
                model_class,
                bundle["train_rows"],
            )
    for key, path in class_model_files(model_dir).items():
        # A class with its own fields has no fallback: keep its model in service.
        kept = key[1] in separate_classes(FEATURES, CLASS_FEATURES, key[0])
        if key not in selected_records and not kept:
            remove_model(path)
            logger.info("Removed %s model for device class %s", *key)
    # Pickle models of earlier versions are never loaded; the new models replace them.
    for path in legacy_model_files(model_dir):
        remove_model(path)
        logger.info("Removed %s, a pickle model replaced by the new skops models", path)
    return bundles


def _prepare_storage():
    """Return the shared storage, applying pending migrations if DB_AUTO_MIGRATE is on."""
    storage = get_storage()
    if DATABASE["auto_migrate"]:
        storage.migrate()
    return storage


def verification_keys(trusted_keys_file=None, signer=None):
    """
    The public keys a model being checked must be signed with: those in
    --trusted-keys or MODEL_TRUSTED_KEYS_FILE, and the trainer's own when its
    key is configured.
    :raises ConfigError: If there are none.
    """
    keys = {}
    path = trusted_keys_file or MODEL_KEYS["trusted_keys_file"]
    if path:
        keys.update(TrustedKeys(path).keys)
    if signer is None and MODEL_KEYS["signing_key_file"]:
        signer = trainer_signer()
    if signer is not None:
        keys[signer.key_id] = signer.public_key()
    if not keys:
        raise ConfigError(
            "No keys to verify the model with: set MODEL_TRUSTED_KEYS_FILE or pass "
            "--trusted-keys FILE"
        )
    return TrustedKeys(keys=keys)


def _model_file(path):
    """The model file for a model or manifest path."""
    suffix = manifest_path("")
    return path[: -len(suffix)] if path.endswith(suffix) else path


def _checked_bundle(path, trusted_keys):
    """
    :return: (bundle, None), or (None, report) when the model fails verification.
    """
    try:
        return load_signed_bundle(path, trusted_keys=trusted_keys), None
    except FileNotFoundError as e:
        return None, {"model": path, "status": "invalid", "detail": f"not found: {e.filename}"}
    except (ModelIntegrityError, ModelMismatchError) as e:
        return None, {"model": path, "status": "invalid", "detail": str(e)}


_EXIT_BY_STATUS = {
    "unchanged": EXIT_OK,
    "identical": EXIT_OK,
    "unavailable": EXIT_UNVERIFIED,
}


def _report(report):
    print(json.dumps(report, indent=2, sort_keys=True))
    return _EXIT_BY_STATUS.get(report["status"], EXIT_FAILURE)


def _summary(path, bundle):
    origin = bundle.get("provenance") or {}
    return {
        "model": path,
        "key_id": bundle["key_id"],
        "layer": bundle["layer"],
        "device_class": bundle.get("device_class"),
        "trained_at": bundle.get("trained_at"),
        "run_id": (origin.get("run") or {}).get("run_id"),
        "signature": "valid",
    }


def cmd_verify_model(args):
    path = _model_file(args.path)
    bundle, failure = _checked_bundle(path, verification_keys(args.trusted_keys))
    if failure is not None:
        return _report(failure)
    # With an export the database is not needed, nor opened.
    storage = None if args.training_data else get_storage()
    check = provenance.check_training_data(storage, bundle, DEVICE_CLASSES, args.training_data)
    return _report({**_summary(path, bundle), "status": check.status, "detail": check.detail})


def cmd_reproduce(args):
    path = _model_file(args.reproduce)
    bundle, failure = _checked_bundle(path, verification_keys(signer=args.signer))
    if failure is not None:
        return _report(failure)
    storage = None if args.training_data else get_storage()
    report = provenance.reproduce(storage, bundle, DEVICE_CLASSES, args.training_data)
    return _report({**_summary(path, bundle), **report})


def cmd_train(args):
    if args.training_data and not args.reproduce:
        raise ConfigError("--training-data needs --reproduce MANIFEST")
    if args.reproduce:
        return cmd_reproduce(args)
    export_dir = args.export_training_data
    if export_dir is not None:
        export = os.path.realpath(export_dir)
        models = os.path.realpath(MODEL_DIR)
        # The detection service reads MODEL_DIR; plant data does not belong there.
        if export == models or export.startswith(models + os.sep):
            raise ConfigError(
                "--export-training-data must be outside MODEL_DIR, which the detection "
                "service can read"
            )
    if LEGACY_HMAC_KEY:
        logger.warning(
            "MODEL_SIGNING_KEY is set but no longer used to sign models; remove it once "
            "`protego-cps models convert` has run"
        )
    logger.info("Signing models with key %s", args.signer.key_id)
    try:
        bundles = train_models(
            _prepare_storage(),
            args.signer,
            screen=not args.no_screen,
            accept_threshold_change=args.accept_threshold_change,
            export_dir=export_dir,
        )
    except TrainingDataError as e:
        logger.error("%s", e)
        return EXIT_FAILURE
    for layer, bundle in bundles.items():
        logger.info(
            "Trained %s model on %d records (%s to %s)",
            layer,
            bundle["train_rows"],
            bundle["train_start"],
            bundle["train_end"],
        )
    return EXIT_OK


# detect


def _service(storage, trusted_keys, model_dir=None):
    return DetectionService(
        storage,
        model_dir or MODEL_DIR,
        trusted_keys,
        CORRELATION,
        max_records=SERVICE["detect_max_records"],
        backlog_max_seconds=SERVICE["detect_backlog_max_seconds"],
        device_classes=DEVICE_CLASSES,
        features=FEATURES,
        class_features=CLASS_FEATURES,
        incident_gap_windows=ALERTS["incident_gap_windows"],
        training_range_warn_share=SERVICE["training_range_warn_share"],
        training_range_warn_minutes=SERVICE["training_range_warn_minutes"],
        silence_windows=SERVICE["silence_windows"],
    )


async def detect_forever(
    storage, ingest=True, service=None, publisher=None, trusted_keys=None, exporters=()
):
    """
    Run ingestion (optional) and periodic detection until cancelled or a task fails.
    :param service: The DetectionService; one with trusted_keys is created when None.
    :param publisher: Optional started AlertPublisher; it delivers stored findings
        in its own task, woken after each detection cycle.
    :param exporters: Further started exporters (see protego_cps.detection.alerts),
        each in its own task, likewise.
    """
    service = service or _service(storage, trusted_keys)
    interval = SERVICE["detect_interval_seconds"]
    retention_days = SERVICE["retention_days"]
    last_prune = None
    delivering = [e for e in (publisher, *exporters) if e is not None]
    # One event each, so one exporter waking does not consume another's signal.
    due = [asyncio.Event() for _ in delivering]

    async def detection_loop():
        nonlocal last_prune
        while True:
            findings, more = await asyncio.to_thread(service.run_cycle)
            metrics.DETECTION_CYCLES.inc()
            metrics.LAST_CYCLE.set(time.time())
            if findings:
                for event in due:
                    event.set()
            if retention_days and (last_prune is None or time.monotonic() - last_prune >= 3600):
                await asyncio.to_thread(prune, storage, retention_days)
                last_prune = time.monotonic()
            if not more:
                await asyncio.sleep(interval)

    async with asyncio.TaskGroup() as group:
        if ingest:
            for layer in LAYERS:
                group.create_task(consume_layer(layer, storage=storage))
        group.create_task(detection_loop())
        for exporter, event in zip(delivering, due, strict=True):
            group.create_task(exporter.run(storage, event))


async def _serve(name, status, run):
    """
    Run a long-lived service until SIGINT or SIGTERM, or until one of its tasks fails.
    :param name: Service name for log messages, for example "Detection service".
    :param status: ServiceStatus served on the status endpoints (if STATUS_PORT is set).
    :param run: Coroutine function taking the prepared storage backend.
    :return: EXIT_OK when stopped, EXIT_FAILURE when a task fails or startup fails.
    """
    task = asyncio.current_task()
    if task is None:
        raise RuntimeError("_serve must run inside a task")
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, task.cancel)
        except NotImplementedError:
            # Windows event loops have no signal handlers; Ctrl+C raises
            # KeyboardInterrupt instead, handled by the command functions.
            break
    server = None
    try:
        if STATUS["port"]:
            server = start_status_server(status, STATUS["bind"], STATUS["port"])
        storage = await asyncio.to_thread(_prepare_storage)
        await run(storage)
    except asyncio.CancelledError:
        logger.info("%s stopped", name)
        return EXIT_OK
    except ExceptionGroup as group:
        # A failed consumer or detection cycle stops the service so that the
        # supervisor (for example the container runtime) restarts it.
        for error in group.exceptions:
            logger.error("%s failed: %s: %s", name, type(error).__name__, error)
        return EXIT_FAILURE
    except OSError as e:
        logger.error("%s could not start: %s", name, e)
        return EXIT_FAILURE
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
    return EXIT_OK


def alert_exporters(alerts=None):
    """The exporters ALERT_TOPIC, ALERT_SYSLOG_URL and ALERT_TAXII_URL or ALERT_STIX_DIR set."""
    alerts = ALERTS if alerts is None else alerts
    common = {"max_age_hours": alerts["max_age_hours"]}
    exporters: list[Any] = []
    if alerts["topic"]:
        exporters.append(AlertPublisher(alerts["topic"], alerts["min_severity"], **common))
    syslog = alerts.get("syslog")
    if syslog:
        exporters.append(SyslogExporter(min_severity=alerts["min_severity"], **syslog, **common))
    stix = alerts.get("stix")
    if stix:
        if stix.get("directory"):
            target: Any = StixDirectory(stix["directory"])
        else:
            target = TaxiiCollection(
                stix["url"], stix["token"], stix["user"], stix["password"], stix["cafile"]
            )
        exporters.append(
            StixExporter(target, alerts["min_severity"], identity=stix["identity"], **common)
        )
    return exporters


async def _run_detect(ingest, trusted_keys):
    logger.info(
        "Starting detection service (ingest=%s); trusted model keys: %s",
        ingest,
        ", ".join(sorted(trusted_keys.keys)),
    )
    status = ServiceStatus(SERVICE["detect_interval_seconds"], ingest)

    async def run(storage):
        started = []
        try:
            for exporter in alert_exporters():
                await exporter.start()
                started.append(exporter)
            await detect_forever(
                storage, ingest=ingest, trusted_keys=trusted_keys, exporters=started
            )
        finally:
            for exporter in reversed(started):
                await exporter.stop()

    return await _serve("Detection service", status, run)


def cmd_detect(args):
    try:
        return asyncio.run(_run_detect(not args.no_ingest, args.trusted_keys))
    except KeyboardInterrupt:
        logger.info("Detection service stopped")
        return EXIT_OK


# ingest


async def ingest_forever(storage, layers=LAYERS):
    """Run one Kafka consumer per layer until cancelled or a consumer fails."""
    async with asyncio.TaskGroup() as group:
        for layer in layers:
            group.create_task(consume_layer(layer, storage=storage))


async def _run_ingest(layers):
    logger.info("Starting ingestion service (%s)", ", ".join(layers))
    status = ServiceStatus(
        SERVICE["detect_interval_seconds"], ingest=True, detect=False, layers=layers
    )

    async def run(storage):
        await ingest_forever(storage, layers)

    return await _serve("Ingestion service", status, run)


def cmd_ingest(args):
    # Keep the order of first mention and drop repeats.
    layers = tuple(dict.fromkeys(args.layer)) if args.layer else LAYERS
    try:
        return asyncio.run(_run_ingest(layers))
    except KeyboardInterrupt:
        logger.info("Ingestion service stopped")
        return EXIT_OK


# migrate and prune


def cmd_migrate(args):
    if DATABASE["mock"]:
        logger.info("DB_MOCK is true; the in-memory store has no schema to migrate")
        return EXIT_OK
    applied = get_storage().migrate()
    logger.info(
        "Applied %d migration(s)%s", len(applied), f": {', '.join(applied)}" if applied else ""
    )
    return EXIT_OK


def prune(storage, days, now=None):
    """Delete records and findings older than `days` days. :return: rows deleted."""
    cutoff = (now or _utcnow()) - timedelta(days=days)
    deleted = storage.delete_before(cutoff)
    logger.info("Deleted %d rows older than %s", deleted, cutoff.isoformat())
    return deleted


def cmd_roles(args):
    from protego_cps.storage import roles as db_roles
    from protego_cps.storage.postgres import PostgresStorage

    if args.print:
        sys.stdout.write(db_roles.roles_sql())
        return EXIT_OK
    if DATABASE["mock"]:
        raise ConfigError("roles needs PostgreSQL (DB_MOCK=false)")
    specs = [db_roles.parse_login(text) for text in args.login or []]
    duplicates = sorted({s.name for s in specs if [x.name for x in specs].count(s.name) > 1})
    if duplicates:
        raise ConfigError(f"--login names a role more than once: {', '.join(duplicates)}")
    logins = [
        db_roles.Login(
            s.name, s.group, db_roles.read_password(s.password_file, args.create_passwords)
        )
        for s in specs
    ]
    storage = get_storage()
    if not isinstance(storage, PostgresStorage):
        raise ConfigError("roles needs PostgreSQL (DB_MOCK=false)")
    try:
        storage.apply_roles(logins)
    except ValueError as e:
        raise ConfigError(f"--login: {e}") from None
    logger.info(
        "Applied database roles%s",
        "; login roles: " + ", ".join(f"{x.name} ({x.group})" for x in logins) if logins else "",
    )
    return EXIT_OK


def cmd_prune(args):
    days = args.days if args.days is not None else SERVICE["retention_days"]
    if not days:
        logger.error("Nothing to prune: pass --days or set RETENTION_DAYS")
        return EXIT_CONFIG
    prune(get_storage(), days)
    return EXIT_OK


# demo


def run_demo(seed=0, windows=120, now=None):
    """
    Seed the in-memory store with synthetic history, train, inject a labelled
    timeline with anomalies, and run detection over it.

    The models are signed with a key generated for the run and written to a
    temporary directory, so the demo needs no keys and never touches MODEL_DIR.
    :return: Summary dict.
    """
    storage = get_storage()
    rng = np.random.default_rng(seed)
    window_seconds = CORRELATION["window_seconds"]
    now = (now or _utcnow()).replace(second=0, microsecond=0)
    timeline_start = now - timedelta(seconds=windows * window_seconds)
    history_start = timeline_start - timedelta(hours=1)

    history = 2000
    for layer in LAYERS:
        records = synthetic.normal_records(layer, history, rng)
        for i, record in enumerate(records):
            record["timestamp"] = history_start + timedelta(seconds=i * 3600 / history)
        storage.insert_records(layer, records)
    signer = Signer.from_private_key(Ed25519PrivateKey.generate())
    with tempfile.TemporaryDirectory(prefix="protego-demo-") as model_dir:
        train_models(storage, signer, now=timeline_start, model_dir=model_dir)

        records, incidents = synthetic.labelled_timeline(
            windows, 5, window_seconds, 0.05, 0.05, rng, timeline_start
        )
        for layer in LAYERS:
            storage.insert_records(layer, records[layer])

        service = _service(storage, TrustedKeys.of(signer.public_key()), model_dir=model_dir)
        findings = service.run_until_caught_up(flush=True)

    coordinated = {
        i["window_start"].isoformat() for i in incidents if i["kind"] == synthetic.COORDINATED
    }
    flagged = {f["window_start"] for f in findings if f["correlated"]}
    return {
        "injected": dict(Counter(i["kind"] for i in incidents)),
        "findings_by_severity": dict(Counter(f["severity"] for f in findings)),
        "coordinated_injected": len(coordinated),
        "coordinated_detected": len(coordinated & flagged),
        "correlated_findings": len(flagged),
    }


def cmd_demo(args):
    if not DATABASE["mock"]:
        logger.error("The demo writes synthetic data and only runs with DB_MOCK=true")
        return EXIT_CONFIG
    custom = custom_field_layers(FEATURES)
    if custom:
        logger.error(
            "The demo uses the built-in fields, but FEATURES_FILE defines other fields for: %s",
            ", ".join(custom),
        )
        return EXIT_CONFIG
    summary = run_demo(seed=args.seed)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return EXIT_OK


# evaluate


def _evaluate_dataset(args):
    from protego_cps.datasets import DatasetError, loaders
    from protego_cps.detection.dataset_evaluation import evaluate_dataset

    try:
        dataset = loaders()[args.dataset].load(args.path, args.version, fetch=args.download)
    except (DatasetError, ValueError) as e:
        print(f"Dataset error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    if dataset.notice:
        print(dataset.notice, file=sys.stderr)
    report = evaluate_dataset(
        dataset,
        DETECTION,
        CORRELATION,
        window_seconds=args.window_seconds,
        train_max_records=args.train_max_records or SERVICE["train_max_records"],
        warn_minutes=SERVICE["training_range_warn_minutes"],
        warn_share=SERVICE["training_range_warn_share"],
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_evaluate(args):
    modes = (args.device_classes, args.windowing, args.history, args.adversarial, args.dataset)
    if sum(map(bool, modes)) > 1:
        print(
            "Use only one of --device-classes, --windowing, --history, --adversarial and --dataset",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    if args.scenario and not args.adversarial:
        print("--scenario needs --adversarial", file=sys.stderr)
        return EXIT_CONFIG
    if args.dataset:
        return _evaluate_dataset(args)
    windows = args.windows or 500
    if args.adversarial:
        report = evaluate_adversarial(
            DETECTION,
            CORRELATION,
            seed=args.seed,
            windows=args.windows or 240,
            scenarios=tuple(dict.fromkeys(args.scenario or ADVERSARIAL_SCENARIOS)),
            max_threshold_rise=SERVICE["train_max_threshold_rise"],
            max_past_skew_seconds=INGESTION["max_past_skew_seconds"],
            silence_windows=SERVICE["silence_windows"],
            replay_lookback=SERVICE["replay_lookback_records"],
            replay_long_hours=SERVICE["replay_long_hours"],
        )
    elif args.device_classes:
        report = evaluate_device_classes(DETECTION, CORRELATION, seed=args.seed, windows=windows)
    elif args.windowing:
        report = evaluate_windowing(DETECTION, CORRELATION, seed=args.seed, windows=windows)
    elif args.history:
        # --windows sets the timeline length at 12 readings per window.
        report = evaluate_history(DETECTION, seed=args.seed, records=12 * windows)
    else:
        report = evaluate(DETECTION, CORRELATION, seed=args.seed, windows=windows)
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


# keygen


def _read_passphrase(path):
    try:
        with open(path, "rb") as f:
            passphrase = f.read(64 * 1024).rstrip(b"\r\n")
    except OSError as e:
        raise ConfigError(f"Cannot read the passphrase file: {e.strerror}") from None
    if not passphrase:
        raise ConfigError("The passphrase file is empty")
    return passphrase


def _create(path, data, mode):
    """Write a new file with the given mode; never overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def cmd_keygen(args):
    passphrase = _read_passphrase(args.passphrase_file) if args.passphrase_file else None
    private_pem, public_pem, key = generate_key_pair(passphrase)
    os.makedirs(args.out, mode=0o700, exist_ok=True)
    private_path = os.path.join(args.out, f"{args.name}.pem")
    public_path = os.path.join(args.out, f"{args.name}.pub.pem")
    existing = [path for path in (private_path, public_path) if os.path.exists(path)]
    if args.if_missing and len(existing) == 2:
        with open(public_path, "rb") as f:
            [key] = parse_trusted_keys(f.read(), public_path)
        print(f"key_id: {key} (already exists: {private_path})")
        return EXIT_OK
    if existing:
        print(f"{existing[0]} already exists; choose another --name or --out", file=sys.stderr)
        return EXIT_CONFIG
    _create(private_path, private_pem, 0o600)
    _create(public_path, public_pem, 0o644)
    print(f"key_id: {key}")
    print(f"private key: {private_path}  (MODEL_SIGNING_KEY_FILE, trainer only)")
    print(f"public key: {public_path}")
    if args.trust:
        fd = os.open(args.trust, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        with os.fdopen(fd, "ab") as f:
            f.write(public_pem)
        with open(args.trust, "rb") as f:
            trusted = parse_trusted_keys(f.read(), args.trust)
        print(f"trusted keys: {args.trust} now holds {len(trusted)} (MODEL_TRUSTED_KEYS_FILE)")
    return EXIT_OK


# models


def cmd_models_convert(args):
    from protego_cps.detection.legacy_models import convert_models

    if args.hmac_key_file:
        try:
            with open(args.hmac_key_file, "rb") as f:
                secret = legacy_hmac_key(f.read(64 * 1024).rstrip(b"\r\n"))
        except OSError as e:
            raise ConfigError(f"Cannot read --hmac-key-file: {e.strerror}") from None
    else:
        secret = legacy_hmac_key(LEGACY_HMAC_KEY)
    trusted = TrustedKeys(args.trusted_keys) if args.trusted_keys else None
    results = convert_models(MODEL_DIR, args.signer, secret, trusted)
    for result in results:
        detail = f": {result.detail}" if result.detail else ""
        print(f"{result.status} {result.path}{detail}")
    counts = Counter(result.status for result in results)
    print(
        f"{counts['converted']} converted to skops and signed with key {args.signer.key_id}, "
        f"{counts['failed']} not converted"
    )
    return EXIT_FAILURE if counts["failed"] else EXIT_OK


# entry point

COMMANDS = {
    "detect": cmd_detect,
    "ingest": cmd_ingest,
    "train": cmd_train,
    "verify-model": cmd_verify_model,
    "migrate": cmd_migrate,
    "roles": cmd_roles,
    "prune": cmd_prune,
    "demo": cmd_demo,
    "evaluate": cmd_evaluate,
    "keygen": cmd_keygen,
    "models": cmd_models_convert,
}


def _positive_float(value):
    number = float(value)
    if not number > 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def _positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps", description="Cross-layer anomaly detection for CPS environments."
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    detect = commands.add_parser(
        "detect", help="run ingestion and continuous detection until stopped"
    )
    detect.add_argument(
        "--no-ingest",
        action="store_true",
        help="only detect on stored records; run `protego-cps ingest` to consume Kafka",
    )
    ingest = commands.add_parser(
        "ingest", help="consume Kafka and store records until stopped, without detection"
    )
    ingest.add_argument(
        "--layer",
        action="append",
        choices=LAYERS,
        help="consume only this layer's topic; repeat for several (default: all layers)",
    )
    train = commands.add_parser("train", help="train all layer models on recent stored records")
    train.add_argument(
        "--no-screen",
        action="store_true",
        help="do not leave out training records the models in service rate as strong "
        "anomalies (for retraining after the plant deliberately changed how it runs)",
    )
    train.add_argument(
        "--accept-threshold-change",
        action="store_true",
        help="save new models even if their threshold rose more than TRAIN_MAX_THRESHOLD_RISE "
        "times above the models in service",
    )
    train.add_argument(
        "--reproduce",
        metavar="MANIFEST",
        help="train this model again from its recorded data and settings, without saving, "
        "and report whether it scores identically (exit 0 identical, 1 different, "
        "3 cannot check)",
    )
    train.add_argument(
        "--export-training-data",
        metavar="DIR",
        help="also write each model's training records to DIR (mode 0600), so it can be "
        "verified and reproduced after RETENTION_DAYS prunes them; holds plant data, so "
        "keep DIR as protected as the database, and outside MODEL_DIR",
    )
    train.add_argument(
        "--training-data",
        metavar="FILE",
        help="with --reproduce: train again from this export (see --export-training-data) "
        "instead of the database, after checking it against the model's signed digest",
    )
    verify = commands.add_parser(
        "verify-model",
        help="check a model's signature and whether its training records are unchanged "
        "(exit 0 unchanged, 1 changed or invalid, 3 cannot check)",
    )
    verify.add_argument("path", help="the model file or its manifest")
    verify.add_argument(
        "--training-data",
        metavar="FILE",
        help="check this export of the training records (see train --export-training-data) "
        "against the model's signed digest instead of querying the database",
    )
    verify.add_argument(
        "--trusted-keys",
        metavar="FILE",
        help="public keys the model may be signed with (default: MODEL_TRUSTED_KEYS_FILE)",
    )
    commands.add_parser("migrate", help="apply pending database schema migrations")
    roles = commands.add_parser(
        "roles",
        help="apply the least-privilege database roles (after migrate) and create or update "
        "service login roles; needs the database owner or a superuser",
    )
    roles.add_argument("--print", action="store_true", help="print the roles SQL and exit")
    roles.add_argument(
        "--login",
        action="append",
        metavar="NAME=SERVICE:PASSWORD_FILE",
        help="create or update login role NAME as a member of SERVICE's group only "
        "(migrate, ingest, detect, train or prune), with the password in PASSWORD_FILE; "
        "repeat for several",
    )
    roles.add_argument(
        "--create-passwords",
        action="store_true",
        help="write a new random password (mode 0600) to each missing PASSWORD_FILE",
    )
    prune_parser = commands.add_parser(
        "prune", help="delete records and findings older than a number of days"
    )
    prune_parser.add_argument(
        "--days", type=_positive_float, default=None, help="defaults to RETENTION_DAYS"
    )
    demo = commands.add_parser(
        "demo", help="self-contained demonstration on synthetic data (DB_MOCK=true)"
    )
    demo.add_argument("--seed", type=int, default=0)
    evaluate_parser = commands.add_parser(
        "evaluate",
        help="measure detection quality on synthetic labelled data or a public CPS dataset",
    )
    evaluate_parser.add_argument("--seed", type=int, default=0)
    evaluate_parser.add_argument(
        "--windows",
        type=_positive_int,
        help="timeline length in windows (default: 500, or 240 with --adversarial)",
    )
    evaluate_parser.add_argument(
        "--device-classes",
        action="store_true",
        help="compare a shared model with per-device-class models on two kinds of device",
    )
    evaluate_parser.add_argument(
        "--windowing",
        action="store_true",
        help="compare tumbling and sliding correlation windows, including attacks "
        "that straddle a window boundary",
    )
    evaluate_parser.add_argument(
        "--history",
        action="store_true",
        help="compare per-record sensor features with history features on slow drift "
        "and frozen sensor scenarios",
    )
    evaluate_parser.add_argument(
        "--adversarial",
        action="store_true",
        help="run scenarios in which an attacker targets the detector or the pipeline, "
        "through the detection service on an in-memory store",
    )
    evaluate_parser.add_argument(
        "--scenario",
        action="append",
        choices=ADVERSARIAL_SCENARIOS,
        help="with --adversarial, run only this scenario (repeatable; default: all)",
    )
    evaluate_parser.add_argument(
        "--dataset",
        choices=("hai", "batadal", "skab", "tep", "swat", "wadi"),
        help="evaluate on a public CPS dataset instead of synthetic data",
    )
    evaluate_parser.add_argument(
        "--path",
        default="datasets",
        help="directory holding the dataset's own directory (default: %(default)s)",
    )
    evaluate_parser.add_argument(
        "--download",
        action="store_true",
        help="download the dataset first and verify its pinned checksums (all but SWaT and WADI)",
    )
    evaluate_parser.add_argument(
        "--version", help="dataset version (HAI: 20.07, 21.03, 22.04 or 23.05)"
    )
    evaluate_parser.add_argument(
        "--train-max-records",
        type=_positive_int,
        help="training records per model, evenly spaced (default: TRAIN_MAX_RECORDS)",
    )
    evaluate_parser.add_argument(
        "--window-seconds",
        type=_positive_int,
        help="correlation window (default: per dataset, 60 for HAI)",
    )
    keygen = commands.add_parser("keygen", help="create an Ed25519 key pair for signing models")
    keygen.add_argument("--out", required=True, help="directory for the key files")
    keygen.add_argument(
        "--name", default="model_signing_key", help="file name stem (default: %(default)s)"
    )
    keygen.add_argument(
        "--passphrase-file", help="encrypt the private key with the passphrase in this file"
    )
    keygen.add_argument(
        "--trust", metavar="FILE", help="also append the public key to this trusted keys file"
    )
    keygen.add_argument(
        "--if-missing",
        action="store_true",
        help="do nothing, successfully, when the key pair already exists",
    )
    models = commands.add_parser("models", help="manage model files")
    model_commands = models.add_subparsers(dest="models_command", required=True, metavar="ACTION")
    convert = model_commands.add_parser(
        "convert",
        help="convert the pickle models in MODEL_DIR to skops models signed with "
        "MODEL_SIGNING_KEY_FILE, after verifying them",
    )
    convert.add_argument(
        "--hmac-key-file",
        help="file holding the old MODEL_SIGNING_KEY, for version 1 (HMAC) manifests "
        "(default: the variable)",
    )
    convert.add_argument(
        "--trusted-keys",
        metavar="FILE",
        help="public keys version 2 manifests may be signed with, besides the signing key's own",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        configure_logging(LOGGING["log_level"], LOGGING["log_file"])
    except (OSError, ValueError) as e:
        print(f"Logging configuration error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    try:
        # Key roles are checked before anything else runs, and fail closed.
        if args.command in ("train", "models"):
            args.signer = trainer_signer()
        elif args.command == "detect":
            args.trusted_keys = detector_trusted_keys()
        return COMMANDS[args.command](args)
    except ConfigError as e:
        print(f"Configuration error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    except (psycopg2.OperationalError, psycopg2.InterfaceError) as e:
        # Connection and server failures, not programming errors, which keep
        # their tracebacks.
        if args.command in LONG_RUNNING:
            raise
        print(f"Database error: {_database_error(e)}", file=sys.stderr)
        return EXIT_DATABASE


def run():
    """Console entry point."""
    return main()


if __name__ == "__main__":
    sys.exit(main())
