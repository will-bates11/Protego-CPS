"""
protego-cps command line: detect, ingest, train, verify-model, migrate, roles,
prune, demo, evaluate, keygen and models.
"""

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
import pandas as pd
import psycopg2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protego_cps import incidents, metrics, provenance, synthetic
from protego_cps.cli import view
from protego_cps.cli.arguments import parse_main as parse_args
from protego_cps.cli.keygen import cmd_keygen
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
    LOGGING,
    MODEL_DIR,
    MODEL_KEYS,
    OBSOLETE_SIGNING_KEY,
    SERVICE,
    STATUS,
)
from protego_cps.detection import first_training, screening
from protego_cps.detection.alerts import AlertPublisher, should_alert
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    class_model_files,
    fit_bundle,
    load_signed_bundle,
    manifest_path,
    model_path,
    remove_model,
    save_bundle,
)
from protego_cps.detection.correlation import hop_seconds
from protego_cps.detection.leases import (
    ShardedDetection,
    StartRefused,
    refuse_beside_single_service,
)
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.service import DetectionService
from protego_cps.detection.stix_export import StixDirectory, StixExporter, TaxiiCollection
from protego_cps.detection.syslog_export import SyslogExporter
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import (
    custom_field_layers,
    model_features,
    separate_classes,
    stored_fields,
)
from protego_cps.ingestion.consumer import consume_layer
from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS
from protego_cps.logging_setup import configure_logging
from protego_cps.model_signing import (
    ModelIntegrityError,
    Signer,
    TrustedKeys,
    load_signer,
)
from protego_cps.processing.features import never_flags
from protego_cps.status_server import ServiceStatus, start_status_server
from protego_cps.storage import get_storage
from protego_cps.storage.mock_database import MockStorage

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


class NeverFlagsError(TrainingDataError):
    """A new model's threshold lies where no record can reach it."""


# Model keys. Training holds the private key; detection holds public keys only.


def trainer_signer():
    """
    Load the private key that train signs with.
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
    if OBSOLETE_SIGNING_KEY:
        # Kept for one release after the shared secret's last use (#52), so a
        # deployment that still distributes it to the detection service notices.
        raise ConfigError(
            "MODEL_SIGNING_KEY is set, but it is obsolete: models are signed with an Ed25519 "
            "key and the detection service holds public keys only "
            "(MODEL_TRUSTED_KEYS_FILE); remove it"
        )
    present = [
        name
        for name, value in (
            ("MODEL_SIGNING_KEY_FILE", MODEL_KEYS["signing_key_file"]),
            ("MODEL_SIGNING_KEY_PASSPHRASE_FILE", MODEL_KEYS["signing_key_passphrase_file"]),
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
    since=None,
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
    :param since: Train on the records from this time on instead of the last
        TRAIN_WINDOW_HOURS (for evaluation runs on records of any age).
    :return: Mapping of layer to the saved shared bundle (none for a layer whose
        shared model was not trained).
    :raises TrainingDataError: If a layer has fewer than TRAIN_MIN_RECORDS records,
        before or after screening.
    :raises ThresholdRiseError: If a model's threshold rose too far.
    :raises NeverFlagsError: If a model could never flag a record (#116).
    """
    now = now or _utcnow()
    model_dir = model_dir or MODEL_DIR
    since = since or now - timedelta(hours=SERVICE["train_window_hours"])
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

    def model_selection(records, layer, device_class, separate=()):
        """A model's records, how many lacked a field, and how many were beyond its limits."""
        features = model_features(FEATURES, CLASS_FEATURES, layer, device_class)
        chosen, skipped = provenance.model_records(
            records, list(features.fields), classifier, device_class, separate
        )
        within, beyond = provenance.within_limits(chosen, features.limits)
        return within, skipped, beyond

    # (layer, device class or None) -> (records, how many lacked a field, how many
    # were beyond the physical limits), per model.
    selected_records: dict[tuple[str, str | None], tuple[Any, int, int]] = {}
    short = []
    for layer, selected in selections.items():
        separate = separate_classes(FEATURES, CLASS_FEATURES, layer)
        shared = model_selection(selected.records, layer, None, separate)
        if len(shared[0]) >= minimum:
            selected_records[(layer, None)] = shared
        elif not separate:
            short.append(f"{layer} has {len(shared[0])}")
        for device_class in classifier.classes:
            subset = model_selection(selected.records, layer, device_class)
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
    for (layer, model_class), (_, skipped, beyond) in selected_records.items():
        where = "" if model_class is None else f" (device class {model_class})"
        if skipped:
            logger.warning(
                "%s: %d records lack configured fields and are not used for training%s",
                layer,
                skipped,
                where,
            )
        if beyond:
            logger.warning(
                "%s: %d records have a reading beyond the configured physical limits and are "
                "not used for training%s; check those sources for a fault or an attack",
                layer,
                beyond,
                where,
            )

    def features_of(layer, device_class):
        return model_features(FEATURES, CLASS_FEATURES, layer, device_class)

    def origin(layer, used, skipped, beyond, device_class=None, screened=None):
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
            limits=features_of(layer, device_class).limits,
            beyond=beyond,
        )

    trusted = TrustedKeys.of(signer.public_key())
    fitted: list[tuple[str, dict[str, Any], str, str | None, Any]] = []
    refused: list[str] = []
    silent: list[str] = []
    for (layer, model_class), (frame, skipped, beyond) in selected_records.items():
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
            provenance=origin(layer, frame, skipped, beyond, model_class, screened),
            repeat_lookback=SERVICE["replay_lookback_records"],
            repeat_long_hours=SERVICE["replay_long_hours"],
            repeat_tolerance=SERVICE["replay_tolerance_steps"],
        )
        if previous is None:
            # Nothing to screen with: report what stands out instead (#105).
            report = first_training.report(frame, bundle["pipeline"], layer, features)
            bundle["provenance"]["first_training"] = report
            first_training.log(label, report)
        if never_flags(bundle["pipeline"]):
            silent.append(label)
        rise = screening.threshold_rise(previous, bundle["pipeline"])
        if rise is not None and rise > SERVICE["train_max_threshold_rise"]:
            message = f"{label}: threshold {rise:.3g} times the model in service's"
            if accept_threshold_change:
                logger.warning("%s; accepted (--accept-threshold-change)", message)
            else:
                refused.append(message)
        fitted.append((path, bundle, layer, model_class, frame))
    if silent:
        # Not overridable: such a model would look healthy and detect nothing.
        raise NeverFlagsError(
            f"Refusing to write models that could never flag a record: {', '.join(silent)}. "
            "A held-out training record scored as far out as any value can, so the "
            "threshold lies beyond every possible score; check the training window and the "
            "feature definition for a field that takes extreme values. No model was written."
        )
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
        # Raised without a file name when the model file itself is missing.
        return None, {
            "model": path,
            "status": "invalid",
            "detail": f"not found: {e.filename or path}",
        }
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
    if OBSOLETE_SIGNING_KEY:
        logger.warning(
            "MODEL_SIGNING_KEY is set but obsolete: models are signed with "
            "MODEL_SIGNING_KEY_FILE; remove it"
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
    except (TrainingDataError, ModelIntegrityError) as e:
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


def _service(storage, trusted_keys, model_dir=None, **shared):
    """:param shared: For one shard of sharded detection: models, shard, fencing, activity."""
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
        feed_loss_windows=SERVICE["feed_loss_windows"],
        max_new_sources=SERVICE["detect_max_new_sources"],
        stuck_factor=SERVICE["stuck_value_factor"],
        **shared,
    )


def _sharded(storage, trusted_keys, model_dir=None):
    """Detection of the shards this instance holds leases on (see detection.leases)."""
    models = ModelSet(
        model_dir or MODEL_DIR,
        trusted_keys,
        DeviceClassifier(DEVICE_CLASSES),
        FEATURES,
        CLASS_FEATURES,
        verify_interval=SERVICE["model_verify_interval_seconds"],
    )

    def make_service(models, shard, fencing, activity):
        return _service(
            storage,
            trusted_keys,
            model_dir,
            models=models,
            shard=shard,
            fencing=fencing,
            activity=activity,
        )

    return ShardedDetection(
        storage,
        make_service,
        models,
        hop_seconds(CORRELATION),
        lease_seconds=SERVICE["detect_lease_seconds"],
    )


async def detect_forever(
    storage, ingest=True, service=None, publisher=None, trusted_keys=None, exporters=()
):
    """
    Run ingestion (optional) and periodic detection until cancelled or a task fails.
    :param service: The detection to run cycles of; when None, sharded detection
        with trusted_keys (see protego_cps.detection.leases), which takes its
        shards' leases first and releases them when stopped. With sharded
        detection, pruning and the exporters run only on the instance holding
        the lead shard.
    :param publisher: Optional started AlertPublisher; it delivers stored findings
        in its own task, woken after each detection cycle.
    :param exporters: Further started exporters (see protego_cps.detection.alerts),
        each in its own task, likewise.
    """
    sharded = None
    if service is None:
        # Two detection intervals: an earlier version still running saves its
        # checkpoint at least once in that time.
        await asyncio.to_thread(
            refuse_beside_single_service, storage, 2 * SERVICE["detect_interval_seconds"] + 5
        )
        service = sharded = _sharded(storage, trusted_keys)
        await asyncio.to_thread(sharded.start)
    # Work that is not per source runs once among instances.
    leads = getattr(service, "leads", lambda: True)
    for exporter in exporters:
        exporter.active = leads
    if publisher is not None:
        publisher.active = leads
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
            due_prune = last_prune is None or time.monotonic() - last_prune >= 3600
            if retention_days and due_prune and leads():
                await asyncio.to_thread(prune, storage, retention_days)
                last_prune = time.monotonic()
            if not more:
                await asyncio.sleep(interval)

    try:
        async with asyncio.TaskGroup() as group:
            if ingest:
                for layer in LAYERS:
                    group.create_task(consume_layer(layer, storage=storage))
            group.create_task(detection_loop())
            for exporter, event in zip(delivering, due, strict=True):
                group.create_task(exporter.run(storage, event))
    finally:
        if sharded is not None:
            await asyncio.to_thread(sharded.stop)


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
    except (OSError, StartRefused) as e:
        logger.error("%s could not start: %s", name, e)
        return EXIT_FAILURE
    except (psycopg2.OperationalError, psycopg2.InterfaceError) as e:
        # The database is unreachable or refused the login while starting. One
        # line and exit 1, for the supervisor to restart, as when it is lost
        # while running.
        logger.error("%s could not start: %s", name, _database_error(e))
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
    status = ServiceStatus(
        SERVICE["detect_interval_seconds"],
        ingest,
        lease_seconds=SERVICE["detect_lease_seconds"],
    )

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
        ingest = not args.no_ingest
        if ingest and INGESTION["transport"] == "direct":
            logger.info("INGEST_TRANSPORT=direct: detecting only; the bridges store the records")
            ingest = False
        return asyncio.run(_run_detect(ingest, args.trusted_keys))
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
    if INGESTION["transport"] == "direct":
        raise ConfigError(
            "INGEST_TRANSPORT=direct: there are no topics to consume; the bridges store "
            "their records themselves, so do not run ingest"
        )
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


# findings, incidents


def _note_mock_store():
    """
    With DB_MOCK=true the read-only commands look at an empty store in this
    process's memory, not at a database: say so, so that a shell with a stray
    setting is not taken for a quiet plant.
    """
    if DATABASE.get("mock"):
        print(
            "DB_MOCK=true: reading an empty in-memory store, not a database; unset it and "
            "set the DB_* variables to see stored findings and incidents",
            file=sys.stderr,
        )


def cmd_findings(args):
    _note_mock_store()
    found = get_storage().recent_findings(
        args.limit,
        since=view.since_time(args.since, _utcnow()),
        severities=view.severities_from(args.min_severity),
        source_id=args.source,
        kind=args.kind,
    )
    output = view.findings_output(found, args.json)
    if output:
        print(output)
    return EXIT_OK


def cmd_incidents(args):
    _note_mock_store()
    found = get_storage().recent_incidents(
        args.limit,
        since=view.since_time(args.since, _utcnow()),
        severities=view.severities_from(args.min_severity),
        source_id=args.source,
    )
    output = view.incidents_output(found, args.json)
    if output:
        print(output)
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


# Records an injected evaluation reads from a CSV file, and the file's size.
INJECTED_MAX_CSV_BYTES = 1024**3
INJECTED_MAX_RECORDS = 2_000_000


def read_records_csv(layer, path, fields):
    """
    A layer's records from a CSV file with a "timestamp" column (ISO 8601; UTC
    unless it carries an offset), a column per stored field of the layer, and
    optionally "source_id".
    :raises ValueError: If the file cannot be used; the message says why.
    """
    try:
        size = os.path.getsize(path)
    except OSError as e:
        raise ValueError(f"{path} cannot be read ({e.strerror})") from None
    if size > INJECTED_MAX_CSV_BYTES:
        raise ValueError(f"{path} is larger than {INJECTED_MAX_CSV_BYTES} bytes")
    try:
        frame = pd.read_csv(path, nrows=INJECTED_MAX_RECORDS + 1, low_memory=False)
    except (OSError, ValueError, pd.errors.ParserError, UnicodeDecodeError) as e:
        raise ValueError(f"{path} is not a readable CSV file ({type(e).__name__})") from None
    if len(frame) > INJECTED_MAX_RECORDS:
        raise ValueError(f"{path} has more than {INJECTED_MAX_RECORDS} records")
    missing = [name for name in ("timestamp", *fields) if name not in frame]
    if missing:
        raise ValueError(
            f"{path} lacks the {layer} column(s) {', '.join(str(m)[:70] for m in missing[:5])}"
        )
    stamps = pd.to_datetime(frame["timestamp"], errors="coerce", utc=True, format="ISO8601")
    records = pd.DataFrame({"timestamp": stamps.dt.tz_localize(None)})
    if "source_id" in frame:
        sources = frame["source_id"].astype("string").str.slice(0, 255)
        records["source_id"] = sources.fillna(DEFAULT_SOURCE_ID).astype(object)
    else:
        records["source_id"] = DEFAULT_SOURCE_ID
    for name in fields:
        values = pd.to_numeric(frame[name], errors="coerce").to_numpy(dtype=float)
        records[name] = np.where(np.isfinite(values), values, np.nan)
    # A record needs a time and every field, as ingestion requires.
    records = records.dropna().sort_values("timestamp", kind="stable").reset_index(drop=True)
    if records.empty:
        raise ValueError(f"{path} has no record with a time and every {layer} field")
    return records


def _rows(frame, names):
    """A frame's records as ingestion stores them."""
    columns = [
        pd.to_numeric(frame[name], errors="coerce").to_numpy(dtype=float)
        if name in frame
        else np.full(len(frame), np.nan)
        for name in names
    ]
    stamps = pd.to_datetime(frame["timestamp"]).dt.to_pydatetime()
    sources = frame["source_id"].astype(str).to_numpy(dtype=object)
    return [
        {
            "timestamp": stamps[i],
            "source_id": sources[i],
            # A field the record does not carry (another device class's) stays out.
            **{
                name: float(column[i])
                for name, column in zip(names, columns, strict=True)
                if not np.isnan(column[i])
            },
        }
        for i in range(len(frame))
    ]


def run_injected(frames, seed=0, train_share=0.7, max_events=None, inject_layers=None):
    """
    Evaluate the configured models on a site's own attack-free records (issue
    #120; see protego_cps.evaluation.injected): train as `protego-cps train`
    does on the earlier part, manipulate single fields in the later part, and
    run the detection service over it, in memory.

    The models are signed with a key generated for the run and written to a
    temporary directory: nothing is stored, and MODEL_DIR is not touched.
    :param frames: Layer -> records (timestamp, source_id and the layer's
        stored fields), attack-free.
    :param train_share: The share of the records' time span that trains.
    :param max_events: The most attacks to inject; injected.MAX_EVENTS by default.
    :param inject_layers: The layers whose fields are manipulated; all by default.
    :return: The report.
    :raises TrainingDataError: If the training part has too few records for a layer.
    """
    # Imported here: evaluation code is loaded by `evaluate` only, never by a service.
    from protego_cps.evaluation import injected

    if max_events is None:
        max_events = injected.MAX_EVENTS
    window_seconds = CORRELATION["window_seconds"]
    stored = stored_fields(FEATURES, CLASS_FEATURES)
    split = injected.split_time(frames, train_share)
    train = {layer: f[pd.to_datetime(f["timestamp"]) < split] for layer, f in frames.items()}
    test = {
        layer: f[pd.to_datetime(f["timestamp"]) >= split].reset_index(drop=True)
        for layer, f in frames.items()
    }
    classifier = DeviceClassifier(DEVICE_CLASSES)

    def fields_of(layer, source):
        device_class = classifier.classify(source)
        return model_features(FEATURES, CLASS_FEATURES, layer, device_class).fields

    chosen = set(inject_layers or LAYERS)
    changed, events, attacked = injected.inject(
        train,
        {layer: frame for layer, frame in test.items() if layer in chosen},
        fields_of,
        window_seconds,
        seed,
        max_events,
    )
    for layer, frame in test.items():
        changed.setdefault(layer, frame)
        attacked.setdefault(layer, np.zeros(len(frame), dtype=bool))
    total = sum(len(f) for f in frames.values())
    storage = MockStorage(max_rows=max(total, 1), fields=stored)
    for layer in LAYERS:
        if layer in train:
            storage.insert_records(layer, _rows(train[layer], stored[layer]))
    signer = Signer.from_private_key(Ed25519PrivateKey.generate())
    first = min(pd.to_datetime(f["timestamp"]).min() for f in frames.values() if len(f))
    with tempfile.TemporaryDirectory(prefix="protego-injected-") as model_dir:
        train_models(
            storage,
            signer,
            now=split.to_pydatetime(),
            model_dir=model_dir,
            screen=False,
            since=first.to_pydatetime(),
        )
        for layer in LAYERS:
            if layer in changed:
                storage.insert_records(layer, _rows(changed[layer], stored[layer]))
        service = _service(storage, TrustedKeys.of(signer.public_key()), model_dir=model_dir)
        findings = service.run_until_caught_up(flush=True)
    about_sources = [f for f in findings if f.get("kind", "anomaly") == "anomaly"]
    minimum = ALERTS["min_severity"]
    result = injected.outcome(
        about_sources,
        events,
        window_seconds,
        alerted=lambda f: should_alert(dict(f), minimum),
        episodes=lambda false: len(incidents.group(false, window_seconds)),
    )
    spans = [
        (pd.to_datetime(f["timestamp"]).max() - pd.to_datetime(f["timestamp"]).min())
        for f in test.values()
        if len(f)
    ]
    days = max(spans).total_seconds() / 86400 if spans else 0.0
    result["false_alarm_episodes_per_day"] = (
        round(result["false_alarm_episodes"] / days, 2) if days else None
    )
    return {
        "records": {
            layer: {"train": len(train[layer]), "test": len(test[layer])} for layer in frames
        },
        "split": split.isoformat(),
        "test_days": round(days, 3),
        "clean_outside_training": injected.clean_outside_training(train, test, attacked, stored),
        "other_findings": dict(
            Counter(f["kind"] for f in findings if f.get("kind", "anomaly") != "anomaly")
        ),
        **result,
        "injected": [event.as_dict() for event in events],
        "parameters": {
            "seed": seed,
            "train_share": train_share,
            "inject_layers": [layer for layer in LAYERS if layer in chosen],
            "window_seconds": window_seconds,
            "event_windows": injected.EVENT_WINDOWS,
            "bias_sd": injected.BIAS_SD,
            "ramp_sd": injected.RAMP_SD,
            "alert_min_severity": minimum,
            "min_layers": CORRELATION["min_layers"],
            "detection": dict(DETECTION),
        },
        "notes": [injected.CAVEAT],
    }


def _evaluate_injected(args):
    stored = stored_fields(FEATURES, CLASS_FEATURES)
    try:
        if args.records:
            paths: dict[str, str] = {}
            for item in args.records:
                layer, _, path = item.partition("=")
                if layer not in LAYERS or not path or layer in paths:
                    raise ValueError(
                        "--records takes LAYER=FILE once per layer "
                        f"({', '.join(LAYERS)}), not {item[:80]!r}"
                    )
                paths[layer] = path
            frames = {
                layer: read_records_csv(layer, path, stored[layer]) for layer, path in paths.items()
            }
        else:
            storage = get_storage()
            now = _utcnow()
            since = now - timedelta(hours=SERVICE["train_window_hours"])
            frames = {
                layer: storage.fetch_records(
                    layer, since=since, until=now, limit=SERVICE["train_max_records"]
                )
                for layer in LAYERS
            }
            frames = {layer: frame for layer, frame in frames.items() if len(frame)}
        if not frames:
            raise ValueError("there are no records to evaluate on")
        report = run_injected(
            frames, seed=args.seed, train_share=args.train_share, inject_layers=args.layer
        )
    except (ValueError, TrainingDataError) as e:
        print(f"Injected evaluation: {e}", file=sys.stderr)
        return EXIT_CONFIG
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


def _evaluate_dataset(args):
    from protego_cps.evaluation.dataset_evaluation import (
        CONFIGURATIONS,
        evaluate_dataset,
        invariant_fields,
    )
    from protego_cps.evaluation.datasets import DatasetError, loaders
    from protego_cps.evaluation.invariants import parse as parse_invariants

    try:
        dataset = loaders()[args.dataset].load(args.path, args.version, fetch=args.download)
    except (DatasetError, ValueError) as e:
        print(f"Dataset error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    if dataset.notice:
        print(dataset.notice, file=sys.stderr)
    invariants = None
    if args.invariants:
        try:
            with open(args.invariants, encoding="utf-8") as f:
                invariants = json.load(f)
            # Checked now, not after the configurations have been trained.
            parse_invariants(invariants, invariant_fields(dataset))
        except (OSError, ValueError, RecursionError) as e:
            print(f"Cannot use the invariant file {args.invariants}: {e}", file=sys.stderr)
            return EXIT_CONFIG
    report = evaluate_dataset(
        dataset,
        DETECTION,
        CORRELATION,
        window_seconds=args.window_seconds,
        train_max_records=args.train_max_records or SERVICE["train_max_records"],
        warn_minutes=SERVICE["training_range_warn_minutes"],
        warn_share=SERVICE["training_range_warn_share"],
        # In report order, each once, whatever the order on the command line.
        configurations=tuple(c for c in CONFIGURATIONS if c in (args.config or CONFIGURATIONS)),
        invariants=invariants,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_evaluate(args):
    modes = (
        args.device_classes,
        args.windowing,
        args.history,
        args.adversarial,
        args.dataset,
        args.injected,
    )
    if sum(map(bool, modes)) > 1:
        print(
            "Use only one of --device-classes, --windowing, --history, --adversarial, "
            "--dataset and --injected",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    if (args.records or args.layer or args.train_share is not None) and not args.injected:
        print("--records, --layer and --train-share need --injected", file=sys.stderr)
        return EXIT_CONFIG
    if args.injected:
        if args.train_share is None:
            args.train_share = 0.7
        return _evaluate_injected(args)
    if args.scenario and not args.adversarial:
        print("--scenario needs --adversarial", file=sys.stderr)
        return EXIT_CONFIG
    if args.config and not args.dataset:
        print("--config needs --dataset", file=sys.stderr)
        return EXIT_CONFIG
    if args.invariants and not args.dataset:
        print("--invariants needs --dataset", file=sys.stderr)
        return EXIT_CONFIG
    if args.dataset:
        return _evaluate_dataset(args)
    # Imported here: evaluation code is loaded by `evaluate` only, never by a service.
    from protego_cps.evaluation.adversarial import evaluate_adversarial
    from protego_cps.evaluation.adversarial_scenarios import SCENARIOS as ADVERSARIAL_SCENARIOS
    from protego_cps.evaluation.synthetic import (
        evaluate,
        evaluate_device_classes,
        evaluate_history,
        evaluate_windowing,
    )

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


# entry point

COMMANDS = {
    "detect": cmd_detect,
    "ingest": cmd_ingest,
    "train": cmd_train,
    "verify-model": cmd_verify_model,
    "migrate": cmd_migrate,
    "roles": cmd_roles,
    "prune": cmd_prune,
    "findings": cmd_findings,
    "incidents": cmd_incidents,
    "demo": cmd_demo,
    "evaluate": cmd_evaluate,
    "keygen": cmd_keygen,
}


def main(argv=None):
    args = parse_args(argv)
    try:
        configure_logging(LOGGING["log_level"], LOGGING["log_file"])
    except (OSError, ValueError) as e:
        print(f"Logging configuration error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    try:
        # Key roles are checked before anything else runs, and fail closed.
        if args.command == "train":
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
