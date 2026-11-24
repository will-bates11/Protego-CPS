"""
The verified models a detection service scores with, loaded once and shared.

A detection instance runs one service per shard it detects (see
protego_cps.detection.shards); they share one ModelSet, so each model file
is verified and loaded once, and a model replaced or revoked changes for all
of them at once. A single service makes its own.
"""

import hashlib
import logging
import os
import time
from typing import Any

import pandas as pd

from protego_cps import metrics
from protego_cps.detection.anomaly_detection import (
    LEGACY_SUFFIX,
    MODEL_SUFFIX,
    ModelIntegrityError,
    ModelMismatchError,
    ModelUnreadableError,
    load_layer_model,
    manifest_path,
    model_path,
    read_manifest,
)
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import DEFAULTS, model_features, separate_classes
from protego_cps.layers import LAYERS

logger = logging.getLogger(__name__)

# Default for MODEL_VERIFY_INTERVAL_SECONDS.
VERIFY_INTERVAL_SECONDS = 300.0
# A changed model file is reported when its manifest has not followed after this long.
ALTERED_GRACE_SECONDS = 5.0
# While a model file stays altered, it is logged again this often.
ALTERED_LOG_SECONDS = 600.0
PENDING, ALTERED = "pending", "altered"


def _name(key):
    layer, device_class = key
    return layer if device_class is None else f"{layer} ({device_class})"


def _file_stat(path):
    """(size, modification time) of a file, or None when it cannot be looked at."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return stat.st_size, stat.st_mtime_ns


def _sha256(path):
    """SHA-256 of a model file, or None when it cannot be read."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


class ModelSet:
    """
    :ivar bundles: Layer -> verified shared model bundle.
    :ivar class_bundles: (layer, device class) -> verified class model bundle.
    :ivar trained_until: Per layer, the highest training record id of any model
        loaded; such records are never scored.
    :ivar generations: (layer, device class or None) -> how often a model was
        loaded there, so services sharing the set can tell what changed.
    """

    def __init__(
        self,
        model_dir,
        trusted_keys,
        classifier=None,
        features=None,
        class_features=None,
        verify_interval=VERIFY_INTERVAL_SECONDS,
    ):
        self.model_dir = model_dir
        # TrustedKeys: the public keys models must be signed with.
        self.trusted_keys = trusted_keys
        self.classifier = classifier if classifier is not None else DeviceClassifier(None)
        self.features = dict(features or DEFAULTS)
        self.class_features = {
            name: dict(layers)
            for name, layers in (class_features or {}).items()
            if name in self.classifier.classes
        }
        # Per layer, the classes whose fields differ: only their own models score them.
        self.separate = {
            layer: separate_classes(self.features, self.class_features, layer) for layer in LAYERS
        }
        self.bundles: dict[str, dict[str, Any]] = {}
        self.class_bundles: dict[tuple[str, str], dict[str, Any]] = {}
        self.trained_until = {layer: 0 for layer in LAYERS}
        self.generations: dict[tuple[str, str | None], int] = {}
        # Keyed by (layer, device class or None).
        self._mtimes: dict[tuple[str, str | None], int] = {}
        # Pickle models of earlier versions already reported as not used.
        self._legacy_hinted: set[str] = set()
        # Unreadable models already logged and counted: {key: (manifest mtime, reason)}.
        self._reported_unreadable: dict[tuple[str, str | None], tuple[int | None, str]] = {}
        self._waiting_logged = False
        # (layer, model generation) whose first readings outside the training
        # range were noted in the log: once per instance, not once per shard.
        self.outside_noted: set[tuple[str, int]] = set()
        # How often the files of the models in use are hashed again (seconds;
        # 0: only when their size or modification time changes).
        self.verify_interval = verify_interval
        # The file each model in use was loaded from (see _check_files).
        self._files: dict[tuple[str, str | None], dict[str, Any]] = {}
        self._monotonic = time.monotonic

    def load(self) -> bool:
        """
        Load any model whose manifest changed since it was last loaded.

        A model that fails verification or does not match its layer is not
        used. A previously verified model for that layer stays in use, so a
        tampered or half-written replacement never replaces a good model.
        When the trusted keys change, models signed by a key that was removed
        stop being used at once, and every model is verified again.
        :return: True when every layer has a model.
        """
        if self.trusted_keys.refresh():
            self._revoke_untrusted()
        for layer in LAYERS:
            bundle = self._load_if_changed(layer, None)
            if bundle is None:
                continue
            self.bundles[layer] = bundle
            metrics.MODEL_LOADED.clear(layer=layer)
            metrics.MODEL_LOADED.set(1, layer=layer, key_id=bundle["key_id"])
            trained_at = bundle.get("trained_at")
            if trained_at:
                metrics.MODEL_TRAINED.set(
                    pd.Timestamp(trained_at).tz_localize("UTC").timestamp(), layer=layer
                )
        for layer in LAYERS:
            for device_class in self.classifier.classes:
                self._load_class_model(layer, device_class)
        self._check_files()
        missing = [layer for layer in LAYERS if not self.layer_ready(layer)]
        ready = not missing
        if not ready and not self._waiting_logged:
            logger.warning(
                "Waiting for models (%s); run `protego-cps train`. Ingestion continues.",
                ", ".join(missing),
            )
            self._waiting_logged = True
        if ready:
            self._waiting_logged = False
        return ready

    def layer_ready(self, layer):
        """
        A layer can be scored with its shared model, or, where classes have
        their own fields, with one of their models.
        """
        return layer in self.bundles or any(
            (layer, name) in self.class_bundles for name in self.separate[layer]
        )

    def _revoke_untrusted(self):
        """Stop using models whose signing key is no longer trusted; re-verify all models."""
        loaded: list[tuple[tuple[str, str | None], dict[str, Any]]] = [
            ((layer, None), bundle) for layer, bundle in self.bundles.items()
        ]
        loaded += list(self.class_bundles.items())
        for (layer, device_class), bundle in loaded:
            if bundle["key_id"] in self.trusted_keys:
                continue
            name = layer if device_class is None else f"{layer} ({device_class})"
            logger.error(
                "Not using %s model any more: its signing key %s was removed from "
                "MODEL_TRUSTED_KEYS_FILE",
                name,
                bundle["key_id"],
            )
            metrics.MODEL_REJECTED.inc(layer=layer, reason="revoked")
            if device_class is None:
                del self.bundles[layer]
                metrics.MODEL_LOADED.clear(layer=layer)
            else:
                del self.class_bundles[(layer, device_class)]
                metrics.CLASS_MODEL_LOADED.clear(layer=layer, device_class=device_class)
        # Models rejected under the old keys may verify under the new ones.
        self._mtimes.clear()

    def _load_if_changed(self, layer, device_class):
        """
        Load a model whose manifest changed since it was last seen.
        :return: The verified bundle, or None when unchanged, missing or rejected.
        """
        path = model_path(self.model_dir, layer, device_class)
        key = (layer, device_class)
        try:
            mtime = os.stat(manifest_path(path)).st_mtime_ns
        except FileNotFoundError:
            self._hint_legacy(path, layer)
            return None
        except OSError as e:
            self._unreadable(key, None, layer, f"cannot look at its manifest: {e.strerror}")
            return None
        if self._mtimes.get(key) == mtime:
            return None
        self._mtimes[key] = mtime
        name = layer if device_class is None else f"{layer} ({device_class})"
        try:
            bundle = load_layer_model(
                layer,
                path,
                trusted_keys=self.trusted_keys,
                device_class=device_class,
                features=model_features(self.features, self.class_features, layer, device_class),
            )
        except FileNotFoundError as e:
            logger.error("Not using %s model: %s", name, e)
            metrics.MODEL_REJECTED.inc(layer=layer, reason="missing_model")
            return None
        except ModelUnreadableError as e:
            self._unreadable(key, mtime, layer, str(e), e.reason)
            return None
        except (ModelIntegrityError, ModelMismatchError) as e:
            logger.error("Not using %s model: %s", name, e)
            metrics.MODEL_REJECTED.inc(layer=layer, reason=e.reason)
            return None
        self._reported_unreadable.pop(key, None)
        self._files[key] = {
            # The hash the signature covers, which the loaded bytes matched.
            "sha": self._signed_hash(path),
            "manifest_mtime": mtime,
            "stat": _file_stat(path),
            "checked": self._monotonic(),
            "state": None,
            "since": 0.0,
            "logged": 0.0,
        }
        # Never score records the model was trained on.
        trained_until = bundle.get("train_last_id") or 0
        self.trained_until[layer] = max(self.trained_until[layer], trained_until)
        self.generations[key] = self.generations.get(key, 0) + 1
        logger.info(
            "Loaded %s model trained at %s on %s records, signed by key %s",
            name,
            bundle.get("trained_at"),
            bundle.get("train_rows"),
            bundle["key_id"],
        )
        if "training_range" not in bundle:
            logger.info(
                "%s model was trained before training ranges were recorded; retrain it to "
                "report readings outside its training range",
                name,
            )
        return bundle

    def _check_files(self):
        """
        Notice a model file changed in place after it was verified (issue #129).

        A model is loaded again only when its manifest changes, so a model file
        altered without touching the manifest would go unnoticed until the next
        restart, which would then refuse it and leave the layer without a
        model. The file of each model in use is hashed again when its size or
        modification time changes, and every verify_interval, and compared with
        what was verified at load. The verified model in memory stays in use
        either way.
        """
        now = self._monotonic()
        for key, known in list(self._files.items()):
            layer, device_class = key
            if device_class is None:
                in_use = layer in self.bundles
            else:
                in_use = (layer, device_class) in self.class_bundles
            if not in_use:
                del self._files[key]
                continue
            if self._mtimes.get(key) != known["manifest_mtime"]:
                # A replacement was seen and refused, and reported then.
                continue
            path = model_path(self.model_dir, layer, device_class)
            stat = _file_stat(path)
            due = bool(self.verify_interval) and now - known["checked"] >= self.verify_interval
            pending = known["state"] == PENDING and now - known["since"] >= ALTERED_GRACE_SECONDS
            if stat == known["stat"] and not due and not pending:
                if known["state"] == ALTERED and now - known["logged"] >= ALTERED_LOG_SECONDS:
                    self._report_altered(key, known, path, now, again=True)
                continue
            known["stat"], known["checked"] = stat, now
            if _sha256(path) == known["sha"]:
                if known["state"] == ALTERED:
                    logger.info(
                        "The %s model file %s matches its signed manifest again",
                        _name(key),
                        path,
                    )
                known["state"] = None
            elif known["state"] is None:
                # Training writes the model file just before its manifest: give
                # the manifest a moment to follow before calling it tampering.
                known["state"], known["since"] = PENDING, now
            elif known["state"] == PENDING:
                if now - known["since"] >= ALTERED_GRACE_SECONDS:
                    known["state"] = ALTERED
                    metrics.MODEL_REJECTED.inc(layer=layer, reason="model_hash")
                    self._report_altered(key, known, path, now)
            elif now - known["logged"] >= ALTERED_LOG_SECONDS:
                self._report_altered(key, known, path, now, again=True)
        for layer in LAYERS:
            altered = sum(
                1
                for key, known in self._files.items()
                if key[0] == layer and known["state"] == ALTERED
            )
            metrics.MODEL_FILE_ALTERED.set(altered, layer=layer)

    @staticmethod
    def _signed_hash(path):
        try:
            return str(read_manifest(path).get("model_sha256"))
        except (ModelIntegrityError, AttributeError):
            # The manifest changed under us; the next load looks at it again.
            return _sha256(path)

    def _report_altered(self, key, known, path, now, again=False):
        known["logged"] = now
        logger.error(
            "The %s model file %s %s the signed manifest it was verified against: it was "
            "changed, removed or made unreadable after loading. The verified model in memory "
            "stays in use, but a restart would refuse the file and leave the layer without "
            "a model; restore the file or retrain",
            _name(key),
            path,
            "still does not match" if again else "no longer matches",
        )

    def _unreadable(self, key, mtime, layer, message, reason="unreadable_manifest"):
        """
        A model the operating system would not let this process read.

        Unlike a model that fails verification, it may become readable without
        its manifest changing (permissions corrected, a volume mounted), so it
        is tried again every cycle; it is logged and counted once per version.
        """
        self._mtimes.pop(key, None)
        if self._reported_unreadable.get(key) == (mtime, reason):
            return
        self._reported_unreadable[key] = (mtime, reason)
        name = layer if key[1] is None else f"{layer} ({key[1]})"
        logger.error("Not using %s model: %s", name, message)
        metrics.MODEL_REJECTED.inc(layer=layer, reason=reason)

    def _hint_legacy(self, path, layer):
        """Say once why a pickle model left by an earlier version is not used."""
        legacy = path[: -len(MODEL_SUFFIX)] + LEGACY_SUFFIX
        if legacy in self._legacy_hinted or not os.path.exists(manifest_path(legacy)):
            return
        self._legacy_hinted.add(legacy)
        logger.error(
            "Not using %s: pickle models are no longer loaded. Run `protego-cps models "
            "convert` where models are trained, or retrain (see DEPLOYMENT.md, Upgrading)",
            legacy,
        )
        metrics.MODEL_REJECTED.inc(layer=layer, reason="pickle")

    def _load_class_model(self, layer, device_class):
        key = (layer, device_class)
        path = model_path(self.model_dir, layer, device_class)
        if not os.path.exists(manifest_path(path)):
            # Removed, for example by training when the class had too few records.
            if self.class_bundles.pop(key, None) is not None:
                logger.info(
                    "%s model for device class %s was removed; its sources use the shared model",
                    layer,
                    device_class,
                )
                metrics.CLASS_MODEL_LOADED.clear(layer=layer, device_class=device_class)
            self._mtimes.pop(key, None)
            return
        bundle = self._load_if_changed(layer, device_class)
        if bundle is not None:
            self.class_bundles[key] = bundle
            metrics.CLASS_MODEL_LOADED.clear(layer=layer, device_class=device_class)
            metrics.CLASS_MODEL_LOADED.set(
                1, layer=layer, device_class=device_class, key_id=bundle["key_id"]
            )
