"""
Continuous detection over stored records.

Each cycle scores the records stored since the previous cycle, correlates
anomalies across layers and stores the findings. Detection never scores the
records a model was trained on: the per-layer watermark starts after the
model's last training record id.

When device classes are configured (DEVICE_CLASSES_FILE), a record whose
source belongs to a class with a verified model is scored by that model and
correlated with its calibration; every other record uses the shared layer
model. The shared models are required; class models are optional. A class
with its own fields in a layer is different: its records carry other fields,
so only its own model can score them; without one they are counted as
unscored. A layer where such classes exist can do without a shared model,
once one of its class models is loaded; its other sources are then unscored.

Progress is saved in a checkpoint (last scored record id per layer, the
start of the last evaluated window, sliding-window findings still held
back, and silence tracking) in the same transaction as each cycle's findings. A restarted service
resumes from it: records are not scored twice, findings are not stored or
published twice, and windows that were still open are rebuilt by scoring
their records again.

Correlation windows can span cycles, so anomalous records and per-window
record counts wait in a buffer until their window has closed (window end plus
a grace period of one window, by wall-clock time) and are only then
correlated. Records that arrive after their window was closed are correlated
on their own as a separate finding for that window.
"""

import logging
import os
import time
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import numpy as np
import pandas as pd

from protego_cps import metrics
from protego_cps.detection.anomaly_detection import (
    LEGACY_SUFFIX,
    MODEL_SUFFIX,
    ModelIntegrityError,
    ModelMismatchError,
    load_layer_model,
    manifest_path,
    model_path,
)
from protego_cps.detection.correlation import (
    FindingLinker,
    FindingMerger,
    hop_seconds,
    window_findings,
    window_starts,
    window_totals,
)
from protego_cps.detection.feed import FeedWatch
from protego_cps.detection.outside_share import OutsideShare
from protego_cps.detection.repeats import RepeatTracker
from protego_cps.detection.silence import SilenceTracker
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import DEFAULTS, beyond_limits, model_features, separate_classes
from protego_cps.findings import (
    escalated,
    finding_id,
    finding_severity,
    is_feed_event,
    merge_findings,
)
from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS
from protego_cps.processing.features import add_history, outside_training, score_records

logger = logging.getLogger(__name__)

# Records per layer read back after a restart to refill the replay check's
# long memory (see protego_cps.detection.repeats).
REPEAT_REBUILD_RECORDS = 1_000_000

# A source is learned over this many windows before its silences are judged
# (see protego_cps.detection.silence).
SILENCE_LEARN_WINDOWS = 30

# Above this many records per layer in one window, the strong-anomaly rule
# adds noticeable correlated false alarms; see DEPLOYMENT.md.
BUSY_WINDOW_RECORDS = 120


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


# Checkpoint row used by a single detection service.
CHECKPOINT_SCOPE = "default"

# Sources whose latest records are kept to continue history features.
MAX_HISTORY_SOURCES = 10_000
# Marks a record no loaded model can score; never a class name (see device_classes).
UNSCORED = ""


def _latest_per_source(frame, depth):
    """The last `depth` records of each source, for the most recently seen sources."""
    sources = (
        frame["source_id"].astype(str) if "source_id" in frame else pd.Series("", index=frame.index)
    )
    keys = frame.assign(_source=sources).sort_values(["_source", "timestamp", "id"], kind="stable")
    tail = keys.groupby("_source", sort=False).tail(depth)
    if tail["_source"].nunique() > MAX_HISTORY_SOURCES:
        recent = tail.groupby("_source")["timestamp"].max().nlargest(MAX_HISTORY_SOURCES).index
        tail = tail[tail["_source"].isin(recent)]
    return tail.drop(columns="_source").reset_index(drop=True)


def _classes(values):
    """The distinct device classes in a Series, None (not NaN) for no class."""
    return [None if pd.isna(value) else value for value in pd.unique(values)]


def _incident_note(outcome):
    """How a stored finding relates to its incident, for the log."""
    incident = outcome.finding.get("incident_id")
    if not incident:
        return ""
    if outcome.alerted:
        return f"; {outcome.finding.get('alert_reason')} incident {incident[:12]}"
    return f"; in incident {incident[:12]}, no new alert"


class DetectionService:
    def __init__(
        self,
        storage,
        model_dir,
        trusted_keys,
        correlation,
        max_records=10000,
        clock=_utcnow,
        device_classes=None,
        features=None,
        class_features=None,
        backlog_max_seconds=600.0,
        monotonic=time.monotonic,
        incident_gap_windows=1,
        training_range_warn_share=0.5,
        training_range_warn_minutes=60.0,
        silence_windows=2,
        feed_loss_windows=0,
    ):
        self.storage = storage
        self.model_dir = model_dir
        # TrustedKeys: the public keys models must be signed with.
        self.trusted_keys = trusted_keys
        self.window_seconds = correlation["window_seconds"]
        self.min_layers = correlation["min_layers"]
        self.alpha = correlation.get("alpha", "auto")
        self.mode = correlation.get("mode", "tumbling")
        self.hop = hop_seconds(correlation)
        self._steps = round(self.window_seconds / self.hop)
        self._merger = FindingMerger(self.window_seconds, self.hop)
        # Links a source's findings across nearby windows (CORRELATION_LOOKBACK_WINDOWS).
        self._linker = FindingLinker(
            self.window_seconds,
            correlation.get("lookback_windows", 0),
            self.min_layers,
            self.mode,
        )
        # Findings this close to an incident join it instead of alerting again
        # (see protego_cps.incidents); None alerts on every finding.
        self.incident_gap_seconds = (
            None if incident_gap_windows is None else incident_gap_windows * self.window_seconds
        )
        # Start of the last window evaluated; later windows are still open.
        self._horizon: pd.Timestamp | None = None
        self.max_records = max_records
        self.clock = clock
        self.classifier = DeviceClassifier(device_classes)
        # Layer -> LayerFeatures; models trained with another definition are refused.
        self.features = dict(features or DEFAULTS)
        # Class -> layer -> LayerFeatures, for device classes with their own fields.
        self.class_features = {
            name: dict(layers)
            for name, layers in (class_features or {}).items()
            if name in self.classifier.classes
        }
        # Per layer, the classes whose fields differ: only their own models score them.
        self._separate = {
            layer: separate_classes(self.features, self.class_features, layer) for layer in LAYERS
        }
        # Per (layer, class with its own features there, or None), each source's
        # latest records, to continue history features.
        self._tails: dict[tuple[str, str | None], pd.DataFrame] = {}
        # (layer, class or None) whose records were reported as not scored.
        self._unscored_warned: set[tuple[str, str | None]] = set()
        self.bundles = {}
        # (layer, device class) -> bundle, for classes with a verified model.
        self.class_bundles: dict[tuple[str, str], dict[str, Any]] = {}
        # Keyed by (layer, device class or None).
        self._model_mtimes: dict[tuple[str, str | None], int] = {}
        self.watermarks = {layer: 0 for layer in LAYERS}
        # Highest training record id per layer; such records are never scored.
        self._trained_until = {layer: 0 for layer in LAYERS}
        self._restored = False
        # Catching up: layers whose last fetch hit max_records, the latest event
        # time scored per layer, and when the current backlog began (wall clock).
        self._backlog = {layer: False for layer in LAYERS}
        self._scored_until: dict[str, pd.Timestamp] = {}
        self._backlog_since: float | None = None
        self._backlog_warned = False
        self.backlog_max_seconds = backlog_max_seconds
        self._monotonic = monotonic
        self._saved_checkpoint: dict[str, Any] | None = None
        # Findings recovered from a checkpoint saved with other window settings.
        self._carried: list[dict[str, Any]] = []
        self._pending: dict[str, list[pd.DataFrame]] = {layer: [] for layer in LAYERS}
        # Record counts per (source_id, bucket start), for buckets an open window needs.
        # Buckets are one hop long; a window is SLIDING_STEPS buckets when sliding.
        self._totals: dict[str, Counter[tuple[str, pd.Timestamp]]] = {
            layer: Counter() for layer in LAYERS
        }
        self._waiting_logged = False
        # Pickle models of earlier versions already reported as not used.
        self._legacy_hinted: set[str] = set()
        self._busy_warned = False
        # Layers already warned about coarsely reported readings (see _report_rounding).
        self._rounding_warned: set[str] = set()
        # Layers already told about readings outside the training range, since
        # their models were last loaded.
        self._outside_warned: set[str] = set()
        # Per layer, which sources keep running outside the training range.
        self._outside_share = {
            layer: OutsideShare(training_range_warn_minutes * 60.0, training_range_warn_share)
            for layer in LAYERS
        }
        # Each judged source's recent records, to flag replayed readings.
        self._repeats = RepeatTracker()
        # Sources that stop sending in a layer; None when SILENCE_WINDOWS is 0.
        self._silence = (
            SilenceTracker(
                self.hop, silence_windows * self._steps, SILENCE_LEARN_WINDOWS * self._steps
            )
            if silence_windows
            else None
        )
        # Layers whose records stop arriving altogether (FEED_LOSS_WINDOWS; see
        # protego_cps.detection.feed); judged on the service's own clock.
        self._feed = (
            FeedWatch(feed_loss_windows * self.window_seconds) if feed_loss_windows else None
        )
        self._seen_layers: set[str] = set()

    # Models

    def load_models(self) -> bool:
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
        missing = [layer for layer in LAYERS if not self._layer_ready(layer)]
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

    def _layer_ready(self, layer):
        """
        A layer can be scored with its shared model, or, where classes have
        their own fields, with one of their models.
        """
        return layer in self.bundles or any(
            (layer, name) in self.class_bundles for name in self._separate[layer]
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
        self._model_mtimes.clear()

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
        if self._model_mtimes.get(key) == mtime:
            return None
        self._model_mtimes[key] = mtime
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
        except (ModelIntegrityError, ModelMismatchError) as e:
            logger.error("Not using %s model: %s", name, e)
            metrics.MODEL_REJECTED.inc(layer=layer, reason=e.reason)
            return None
        # Never score records the model was trained on.
        trained_until = bundle.get("train_last_id") or 0
        self._trained_until[layer] = max(self._trained_until[layer], trained_until)
        self.watermarks[layer] = max(self.watermarks[layer], trained_until)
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
        # A new model may cover what the previous one did not: start afresh.
        self._outside_warned.discard(layer)
        self._outside_share[layer].reset()
        metrics.SOURCES_OUTSIDE_TRAINING.set(0, layer=layer)
        return bundle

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
            self._model_mtimes.pop(key, None)
            return
        bundle = self._load_if_changed(layer, device_class)
        if bundle is not None:
            self.class_bundles[key] = bundle
            metrics.CLASS_MODEL_LOADED.clear(layer=layer, device_class=device_class)
            metrics.CLASS_MODEL_LOADED.set(
                1, layer=layer, device_class=device_class, key_id=bundle["key_id"]
            )

    # Detection

    def _model_classes(self, layer, sources):
        """
        :return: Per record, the device class whose model scores it, None for the
            shared model, or UNSCORED when no loaded model can.
        """
        classes = self.classifier.classify_all(sources)
        separate = self._separate[layer]
        shared = layer in self.bundles

        def model(device_class):
            if device_class is not None and (layer, device_class) in self.class_bundles:
                return device_class
            if device_class in separate or not shared:
                return UNSCORED
            return None

        return classes.map(model).astype(object)

    def _history_group(self, layer, device_class):
        """The class whose own features a record's history follows, or None for the layer's."""
        if device_class is not None and layer in self.class_features.get(device_class, {}):
            return device_class
        return None

    def _with_history(self, layer, records, group=None):
        """
        Add history features, continuing each source's history from earlier batches.

        The latest records of each source (as many as the history needs) are
        kept between cycles for at most MAX_HISTORY_SOURCES sources, and restored
        from stored records after a restart. A source seen again after being
        dropped starts its history afresh, and the missing values are imputed.
        :param group: The device class whose own features the records follow,
            or None for the layer's.
        """
        features = model_features(self.features, self.class_features, layer, group)
        if not features.history:
            return records
        tail = self._tails.get((layer, group))
        frame = pd.concat(
            [tail, records] if tail is not None and not tail.empty else [records],
            ignore_index=True,
        )
        enriched = add_history(frame, layer, features)
        result = enriched.iloc[len(frame) - len(records) :].copy()
        result.index = records.index
        self._tails[(layer, group)] = _latest_per_source(frame, features.history_depth())
        return result

    def _score(self, layer, records):
        """
        Score records with their class models, falling back to the shared model.
        Records no loaded model can score are left out (see _report_unscored).
        """
        if "source_id" in records:
            sources = records["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
        else:
            sources = pd.Series(DEFAULT_SOURCE_ID, index=records.index)
        model_classes = self._model_classes(layer, sources)
        unscored = (model_classes == UNSCORED).to_numpy(dtype=bool)
        if unscored.any():
            self._report_unscored(layer, records[unscored], sources[unscored])
        groups = model_classes.map(
            lambda c: None if c == UNSCORED else self._history_group(layer, c)
        )
        parts = []
        for group in _classes(groups[~unscored]):
            in_group = (groups.isna() if group is None else groups == group).to_numpy(dtype=bool)
            in_group = in_group & ~unscored
            enriched = self._with_history(layer, records[in_group], group)
            classes = model_classes[in_group]
            for device_class in _classes(classes):
                if device_class is None:
                    rows = classes.isna()
                    bundle = self.bundles[layer]
                else:
                    rows = classes == device_class
                    bundle = self.class_bundles[(layer, device_class)]
                subset = enriched[rows.to_numpy(dtype=bool)]
                part = score_records(bundle["pipeline"], subset)
                part["device_class"] = device_class
                self._mark_outside(part, subset, bundle)
                self._mark_repeated(layer, part, subset, bundle)
                self._mark_beyond_limits(layer, part, subset, device_class)
                parts.append(part)
        if not parts:
            empty = score_records(None, records.iloc[:0])
            empty["device_class"] = pd.Series(dtype=object)
            self._mark_outside(empty, records.iloc[:0], {})
            empty["repeated"] = pd.Series(dtype=bool)
            self._mark_beyond_limits(layer, empty, records.iloc[:0], None)
            return empty
        return pd.concat(parts).sort_index()

    def _report_unscored(self, layer, records, sources):
        """Count records no loaded model can score, and say why once per class."""
        metrics.RECORDS_UNSCORED.inc(len(records), layer=layer)
        classes = self.classifier.classify_all(sources)
        for device_class in _classes(classes):
            key = (layer, device_class)
            if key in self._unscored_warned:
                continue
            self._unscored_warned.add(key)
            if device_class is not None and device_class in self._separate[layer]:
                logger.warning(
                    "%s records of device class %s are not scored: the class has its own "
                    "fields and no model of its own yet; run `protego-cps train` once it "
                    "has TRAIN_MIN_RECORDS records",
                    layer,
                    device_class,
                )
            else:
                logger.warning(
                    "%s records of sources outside the device classes with their own fields "
                    "are not scored: the layer has no shared model; run `protego-cps train` "
                    "once they have TRAIN_MIN_RECORDS records",
                    layer,
                )

    def _score_new_records(self):
        """Score records past each watermark. :return: True if any layer hit the batch limit."""
        more = False
        for layer in LAYERS:
            records = self.storage.fetch_records(
                layer, after_id=self.watermarks[layer], limit=self.max_records
            )
            if records.empty:
                self._backlog[layer] = False
                continue
            self.watermarks[layer] = int(records["id"].max())
            self._seen_layers.add(layer)
            full = len(records) >= self.max_records
            self._backlog[layer] = full
            more = more or full
            self._absorb(layer, records)
        for layer in LAYERS:
            metrics.DETECTION_BACKLOG.set(1 if self._backlog[layer] else 0, layer=layer)
        if more:
            if self._backlog_since is None:
                self._backlog_since = self._monotonic()
        else:
            self._backlog_since = None
            self._backlog_warned = False
            for layer in LAYERS:
                self._backlog[layer] = False
        return more

    def _absorb(self, layer, records, count=True):
        """Score records and add them to the correlation buffers."""
        scored = self._score(layer, records)
        if not records.empty:
            latest = pd.Timestamp(records["timestamp"].max())
            known = self._scored_until.get(layer)
            self._scored_until[layer] = latest if known is None else max(known, latest)
        if count:
            metrics.RECORDS_SCORED.inc(len(scored), layer=layer)
            metrics.RECORD_ANOMALIES.inc(int(scored["is_anomaly"].sum()), layer=layer)
            self._report_repeated(layer, scored)
            self._report_beyond_limits(layer, scored)
            self._report_rounding(layer, scored)
            self._report_outside(layer, scored)
        # Only counted; correlation and the checkpoint never see them.
        scored = scored.drop(
            columns=["outside_training", "outside_fields", "beyond_fields"], errors="ignore"
        )
        # Correlation needs every window's record count, not only its anomalies.
        self._totals[layer].update(window_totals(scored, self.hop))
        busiest = self._busiest_window(layer)
        if busiest > BUSY_WINDOW_RECORDS and not self._busy_warned:
            logger.warning(
                "%s has %d records in one %ss correlation window; above about %d, "
                "correlated false alarms rise. Consider a shorter "
                "CORRELATION_WINDOW_SECONDS.",
                layer,
                busiest,
                self.window_seconds,
                BUSY_WINDOW_RECORDS,
            )
            self._busy_warned = True
        anomalies = scored[scored["is_anomaly"]]
        if not anomalies.empty:
            self._pending[layer].append(anomalies)

    def _report_rounding(self, layer, scored):
        """Count records more coarsely reported than a relation model's training data."""
        if "rounded" not in scored:
            return
        # Records scored by class models without relations have no value (NaN).
        rounded = int(scored["rounded"].eq(True).sum())
        if not rounded:
            return
        metrics.RELATION_ROUNDED.inc(rounded, layer=layer)
        if layer not in self._rounding_warned:
            logger.warning(
                "%d %s records were reported with fewer decimals than the relation model was "
                "trained on (for example after a historian or export change). Their relation "
                "errors allow for the rounding, so relations that rely on those readings are "
                "less sensitive until the model is retrained on data at the new resolution.",
                rounded,
                layer,
            )
            self._rounding_warned.add(layer)

    @staticmethod
    def _mark_outside(scored, records, bundle):
        """
        Add "outside_training" (any reading outside the model's training range)
        and "outside_fields" (those fields) to scored records. Models trained
        before ranges were recorded mark nothing.
        """
        trained = bundle.get("training_range")
        if not trained or scored.empty:
            scored["outside_training"] = False
            scored["outside_fields"] = [()] * len(scored)
            return
        outside = outside_training(records, trained)
        names = np.array(trained["fields"], dtype=object)
        flagged = outside.any(axis=1)
        fields: list[tuple[str, ...]] = [()] * len(scored)
        # Usually few records are outside; name fields for those only.
        for i in np.flatnonzero(flagged):
            fields[i] = tuple(names[outside[i]])
        scored["outside_training"] = flagged
        scored["outside_fields"] = fields

    def _mark_repeated(self, layer, scored, records, bundle):
        """
        Add "repeated" to scored records: a judged source's record that repeats
        one of its recent records, within the training range (see
        protego_cps.detection.repeats). Such a record is anomalous, whatever
        its score.
        """
        fields = self._model_fields(layer, bundle)
        flags = self._repeats.check(layer, records, fields, bundle.get("repeats"))
        scored["repeated"] = flags & ~scored["outside_training"].to_numpy(dtype=bool)
        scored["is_anomaly"] = scored["is_anomaly"].to_numpy(dtype=bool) | scored["repeated"]

    def _mark_beyond_limits(self, layer, scored, records, device_class):
        """
        Add "beyond_limits" (a reading beyond its field's configured physical
        limits, see protego_cps.feature_config) and "beyond_fields" (those
        fields) to scored records. Such a reading is impossible in normal
        operation, so the record is anomalous whatever its score, and a strong
        anomaly in correlation. The limits in force now apply, whatever the
        model was trained with.
        """
        limits = model_features(self.features, self.class_features, layer, device_class).limits
        fields: list[tuple[str, ...]] = [()] * len(scored)
        if not limits or scored.empty:
            scored["beyond_limits"] = False
            scored["beyond_fields"] = fields
            return
        beyond = beyond_limits(records, limits)
        flagged = beyond.any(axis=1)
        names = np.array([field for field, _, _ in limits], dtype=object)
        for i in np.flatnonzero(flagged):
            fields[i] = tuple(names[beyond[i]])
        scored["beyond_limits"] = flagged
        scored["beyond_fields"] = fields
        scored["is_anomaly"] = scored["is_anomaly"].to_numpy(dtype=bool) | flagged

    def _report_beyond_limits(self, layer, scored):
        if "beyond_limits" not in scored:
            return
        beyond = scored[scored["beyond_limits"].eq(True)]
        if beyond.empty:
            return
        metrics.RECORDS_BEYOND_LIMITS.inc(len(beyond), layer=layer)
        fields = sorted({field for names in beyond["beyond_fields"] for field in names})
        sources = (
            sorted(set(beyond["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)))
            if "source_id" in beyond
            else []
        )
        logger.warning(
            "%d %s records have readings beyond the configured physical limits (fields: %s)%s",
            len(beyond),
            layer,
            ", ".join(fields[:10]),
            f"; sources: {', '.join(sources[:10])}" if sources else "",
        )

    def _model_fields(self, layer, bundle):
        """The fields a model was trained on (a class's own, or the layer's)."""
        spec = bundle.get("features")
        return list(spec["fields"]) if isinstance(spec, dict) else list(self.features[layer].fields)

    def _report_repeated(self, layer, scored):
        repeated = scored[scored["repeated"]] if "repeated" in scored else scored.iloc[:0]
        if repeated.empty:
            return
        metrics.RECORDS_REPEATED.inc(len(repeated), layer=layer)
        sources = repeated["source_id"].astype(str) if "source_id" in repeated else None
        logger.warning(
            "%d %s records repeat earlier records of their source (replayed readings?)%s",
            len(repeated),
            layer,
            "" if sources is None else f"; sources: {', '.join(sorted(set(sources))[:10])}",
        )

    def _report_outside(self, layer, scored):
        """
        Count records outside their model's training range, and warn about the
        sources that keep running outside it (see OutsideShare).
        """
        if "outside" in scored:
            # Records scored by class models without relations have no value (NaN).
            relation_outside = int(scored["outside"].eq(True).sum())
            if relation_outside:
                metrics.RELATION_OUTSIDE.inc(relation_outside, layer=layer)
        if "outside_training" not in scored or scored.empty:
            return
        flagged = scored["outside_training"].eq(True)
        outside = int(flagged.sum())
        if outside:
            metrics.OUTSIDE_TRAINING.inc(outside, layer=layer)
        if outside and layer not in self._outside_warned:
            logger.info(
                "%d of %d %s records had readings outside the range the model was trained on; "
                "a source is warned about when this lasts (TRAINING_RANGE_WARN_SHARE, "
                "TRAINING_RANGE_WARN_MINUTES)",
                outside,
                len(scored),
                layer,
            )
            self._outside_warned.add(layer)
        sources = (
            scored["source_id"].fillna(DEFAULT_SOURCE_ID)
            if "source_id" in scored
            else pd.Series(DEFAULT_SOURCE_ID, index=scored.index)
        )
        tracker = self._outside_share[layer]
        changes = tracker.add(sources, scored["timestamp"], flagged, list(scored["outside_fields"]))
        for change in changes:
            minutes = tracker.period_seconds / 60
            if change.reported:
                logger.warning(
                    "%s source %s: %.0f%% of its %d records over the last %.0f minutes had "
                    "readings outside the range the model was trained on (most often %s). The "
                    "model has not seen this operation, so its findings for the source are "
                    "unreliable. If this is how the plant now runs, retrain on data that "
                    "covers it; if not, find out why it changed.",
                    layer,
                    change.source,
                    100 * change.share,
                    change.records,
                    minutes,
                    ", ".join(change.fields) or "unknown",
                )
            else:
                logger.info(
                    "%s source %s is back within the model's training range (%.0f%% of its "
                    "records outside over the last %.0f minutes)",
                    layer,
                    change.source,
                    100 * change.share,
                    minutes,
                )
        metrics.SOURCES_OUTSIDE_TRAINING.set(tracker.reported, layer=layer)

    # Checkpoint

    def _checkpoint(self):
        state = {
            "window_seconds": self.window_seconds,
            "hop_seconds": self.hop,
            "chains": self._merger.state(),
        }
        if self._silence is not None:
            state["silence"] = self._silence.state()
        if self._linker.lookback:
            state["linked"] = self._linker.state()
        if self._feed is not None:
            state["feed"] = self._feed.state()
        return {
            "watermarks": dict(self.watermarks),
            "horizon": self._horizon.isoformat() if self._horizon is not None else None,
            "state": state,
        }

    def _checkpoint_from_findings(self):
        """
        A starting point for a database with findings but no checkpoint.

        Versions before checkpoints stored findings without recording their
        progress. Starting from the training records would report everything
        since training again, so start after the latest stored finding's
        window instead, treating the records already stored as scored. No
        finding exists after that window, so nothing is reported twice; records
        stored but not yet scored when the earlier version stopped are skipped.
        """
        progress = self.storage.detection_progress()
        latest = progress.get("latest_window_start")
        if latest is None:
            return None
        # Sliding windows overlapping the latest finding held the same records and
        # were set aside in its favour, so they count as evaluated too.
        overlap = pd.Timedelta(seconds=self.window_seconds - self.hop)
        horizon = (pd.Timestamp(latest) + overlap).floor(pd.Timedelta(seconds=self.hop))
        logger.warning(
            "No detection checkpoint, but findings are stored (latest window %s); resuming "
            "after it instead of scoring everything since training again",
            latest,
        )
        return {
            "watermarks": dict(progress.get("max_ids", {})),
            "horizon": horizon.isoformat(),
            "state": {"window_seconds": self.window_seconds, "hop_seconds": self.hop},
        }

    def _restore(self):
        """
        Resume from the saved checkpoint, once the models are loaded.

        Watermarks never go below the models' training records. Records of
        windows that were still open (buckets after the saved horizon, up to
        the saved watermark) are scored again to rebuild the buffers; windows
        up to the horizon were evaluated and are not evaluated again.
        """
        self._restored = True
        saved = self.storage.load_checkpoint(CHECKPOINT_SCOPE)
        if saved is None:
            saved = self._checkpoint_from_findings()
        if saved is None:
            return
        self._saved_checkpoint = saved
        for layer in LAYERS:
            stored = int(saved.get("watermarks", {}).get(layer, 0))
            self.watermarks[layer] = max(self.watermarks[layer], stored)
        state = saved.get("state") or {}
        chains = state.get("chains") or {}
        horizon = pd.Timestamp(saved["horizon"]) if saved.get("horizon") else None
        same_windows = (
            state.get("window_seconds") == self.window_seconds
            and state.get("hop_seconds") == self.hop
        )
        if same_windows:
            self._merger.restore(chains)
        else:
            logger.warning(
                "Correlation window settings changed since the last run (%ss every %ss, now "
                "%ss every %ss); findings held back are reported now and windows around the "
                "change may be evaluated with partial data",
                state.get("window_seconds"),
                state.get("hop_seconds"),
                self.window_seconds,
                self.hop,
            )
            if chains:
                old = FindingMerger(state["window_seconds"], state["hop_seconds"])
                old.restore(chains)
                self._carried = old.flush()
            if horizon is not None:
                horizon = horizon.floor(pd.Timedelta(seconds=self.hop))
        self._horizon = horizon
        self._restore_silence(state)
        if self._feed is not None and "feed" in state:
            self._feed.restore(state["feed"])
        if self._linker.lookback and same_windows and "linked" in state:
            if not self._linker.restore(state["linked"]):
                logger.warning(
                    "Saved finding links are of another lookback or malformed; findings "
                    "before the restart are not linked"
                )

        since = horizon + pd.Timedelta(seconds=self.hop) if horizon is not None else None
        if since is not None:
            self._rebuild_history(since)
            self._rebuild_repeats(since)
        rebuilt = 0
        for layer in LAYERS:
            after = self._trained_until[layer]
            while after < self.watermarks[layer]:
                records = self.storage.fetch_records(
                    layer,
                    since=since,
                    after_id=after,
                    max_id=self.watermarks[layer],
                    limit=self.max_records,
                )
                if records.empty:
                    break
                after = int(records["id"].max())
                rebuilt += len(records)
                self._absorb(layer, records, count=False)
        logger.info(
            "Resumed from checkpoint: watermarks %s, last evaluated window %s, "
            "%d records of open windows scored again",
            self.watermarks,
            horizon.isoformat() if horizon is not None else "none",
            rebuilt,
        )

    def _restore_silence(self, state):
        """Continue silence tracking from the checkpoint (see protego_cps.detection.silence)."""
        if self._silence is None:
            return
        if "silence" not in state:
            logger.info("No saved silence tracking; every source is learned again")
            return
        if self._silence.restore(state["silence"]):
            silent = {layer: self._silence.silent(layer) for layer in LAYERS}
            for layer, count in silent.items():
                metrics.SOURCES_SILENT.set(count, layer=layer)
            logger.info("Resumed silence tracking: sources silent now %s", silent)

    def _rebuild_repeats(self, before):
        """
        Restore each judged source's recent records for the repeat check after a
        restart (see protego_cps.detection.repeats), as for history features,
        from the records before the open windows, which are scored again next:
        those of the last long_hours hours, at most REPEAT_REBUILD_RECORDS per
        layer, or without a long horizon each source's latest `lookback`.
        """
        started = time.monotonic()
        restored = []
        for layer in LAYERS:
            models = [self.bundles.get(layer)] + [
                bundle for (lyr, _), bundle in self.class_bundles.items() if lyr == layer
            ]
            saved = [b.get("repeats") or {} for b in models if b]
            lookback = max((r.get("lookback", 0) for r in saved), default=0)
            long_hours = max((r.get("long_hours", 0) for r in saved), default=0)
            if not lookback:
                continue
            if long_hours:
                batches = self._records_since(
                    layer, before - pd.Timedelta(hours=long_hours), before
                )
            else:
                batches = [
                    self.storage.fetch_latest_per_source(
                        layer,
                        lookback,
                        after_id=self._trained_until[layer],
                        max_id=self.watermarks[layer],
                        before=before.to_pydatetime(),
                        max_sources=MAX_HISTORY_SOURCES,
                    )
                ]
            count = 0
            for records in batches:
                count += len(records)
                self._follow_repeats(layer, records)
            restored.append(f"{layer}: {count} records")
        if restored:
            logger.info(
                "Restored replay check memory (%s) in %.2fs",
                "; ".join(restored),
                time.monotonic() - started,
            )

    def _records_since(self, layer, since, before):
        """A layer's scored records from `since` until `before`, in id order, in batches."""
        after = self._trained_until[layer]
        fetched = 0
        while fetched < REPEAT_REBUILD_RECORDS:
            records = self.storage.fetch_records(
                layer,
                since=since.to_pydatetime(),
                until=before.to_pydatetime(),
                after_id=after,
                max_id=self.watermarks[layer],
                limit=min(self.max_records, REPEAT_REBUILD_RECORDS - fetched),
            )
            if records.empty:
                return
            after = int(records["id"].max())
            fetched += len(records)
            yield records
        logger.warning(
            "%s: replay check memory restored from the first %d records of the window; "
            "later ones are compared only from now on",
            layer,
            REPEAT_REBUILD_RECORDS,
        )

    def _follow_repeats(self, layer, records):
        """Add records to the repeat check's memory, per the model that scores each source."""
        if records.empty:
            return
        sources = records["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
        classes = self._model_classes(layer, sources)
        for device_class in _classes(classes):
            if device_class == UNSCORED:
                continue
            rows = classes.isna() if device_class is None else classes == device_class
            bundle = (
                self.bundles[layer]
                if device_class is None
                else self.class_bundles[(layer, device_class)]
            )
            fields = self._model_fields(layer, bundle)
            self._repeats.check(layer, records[rows.to_numpy()], fields, bundle.get("repeats"))

    def _rebuild_history(self, before):
        """
        Restore each source's latest records for history features after a restart.

        The records of open windows (from `before` on) are scored again next and
        extend the history themselves, so only earlier records are loaded here:
        the latest ones per source that the previous run had scored, at most
        MAX_HISTORY_SOURCES sources as in normal operation.
        """
        started = time.monotonic()
        restored = []
        for layer in LAYERS:
            groups = [None] + [
                name for name, layers in self.class_features.items() if layer in layers
            ]
            for group in groups:
                features = model_features(self.features, self.class_features, layer, group)
                depth = features.history_depth()
                if not depth:
                    continue
                tail = self.storage.fetch_latest_per_source(
                    layer,
                    depth,
                    after_id=self._trained_until[layer],
                    max_id=self.watermarks[layer],
                    before=before.to_pydatetime(),
                    max_sources=MAX_HISTORY_SOURCES,
                )
                if group is not None:
                    sources = tail["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
                    tail = tail[(self.classifier.classify_all(sources) == group).to_numpy()]
                self._tails[(layer, group)] = tail.reset_index(drop=True)
                name = layer if group is None else f"{layer} ({group})"
                restored.append(
                    f"{name}: {tail['source_id'].nunique()} sources, {len(tail)} records"
                )
        if restored:
            logger.info(
                "Restored history features (%s) in %.2fs",
                "; ".join(restored),
                time.monotonic() - started,
            )

    def _busiest_window(self, layer):
        """Most records one source has in one window, among buffered windows."""
        counts = self._totals[layer]
        if self._steps == 1:
            return max(counts.values(), default=0)
        hop = pd.Timedelta(seconds=self.hop)
        return max(
            (
                sum(counts.get((source, start + i * hop), 0) for i in range(self._steps))
                for source, start in counts
            ),
            default=0,
        )

    def _cutoff(self, window):
        """
        The time up to which records are assumed to have arrived (before the grace period).

        Normally the clock. While catching up on stored records, windows past the
        records scored so far would be judged on part of their records, so the
        cutoff stops at the earliest latest-scored event time among the layers
        still behind. Records are fetched by id, so this assumes they were
        stored in roughly event-time order; records stamped earlier than what
        was already scored are handled as late records. If a backlog lasts
        longer than backlog_max_seconds (a
        sustained overload, or a flood of backdated records holding a layer back),
        the clock is used again so that findings are not delayed indefinitely.
        """
        clock_cutoff = self.clock() - window
        behind = [
            self._scored_until[layer]
            for layer in LAYERS
            if self._backlog[layer] and layer in self._scored_until
        ]
        if not behind or not self.backlog_max_seconds:
            metrics.DETECTION_LAG.set(0)
            return clock_cutoff
        scored_cutoff = min(behind).to_pydatetime() - window
        metrics.DETECTION_LAG.set(max((clock_cutoff - scored_cutoff).total_seconds(), 0.0))
        now = self._monotonic()
        lasting = now - (self._backlog_since if self._backlog_since is not None else now)
        if lasting > self.backlog_max_seconds:
            if not self._backlog_warned:
                logger.warning(
                    "Detection has been catching up for %.0fs (DETECT_BACKLOG_MAX_SECONDS); "
                    "closing windows by the clock again, so some may be judged on part of "
                    "their records",
                    lasting,
                )
                self._backlog_warned = True
            return clock_cutoff
        return min(clock_cutoff, scored_cutoff)

    def _closed_findings(self, flush):
        """
        Correlate the windows that have closed and drop the data no open window needs.

        A window is final once its end plus one window of grace has passed. Each
        cycle evaluates the windows that became final since the previous cycle,
        with all buffered buckets. Records that arrive for buckets whose windows
        were all evaluated already are correlated on their own. Buckets are
        dropped once the window starting at them is final, since every window
        that contains them then is too. With flush, every buffered window is
        evaluated regardless of time.
        """
        window = pd.Timedelta(seconds=self.window_seconds)
        hop = pd.Timedelta(seconds=self.hop)
        if flush:
            horizon = None
        else:
            cutoff = self._cutoff(window)
            horizon = pd.Timestamp(cutoff - window).floor(hop)
        previous = self._horizon

        frames, totals = {}, {}
        for layer in LAYERS:
            totals[layer] = dict(self._totals[layer])
            if self._pending[layer]:
                frames[layer] = pd.concat(self._pending[layer], ignore_index=True)

        def on_time(start):
            after = previous is None or start > previous
            return after and (horizon is None or start <= horizon)

        options = {
            "calibration": {
                layer: bundle.get("calibration")
                for layer, bundle in self.bundles.items()
                if bundle.get("calibration")
            },
            "alpha": self.alpha,
            "source_calibration": self._source_calibration(frames),
            "hop_seconds": self.hop,
        }
        findings = []
        if frames:
            windows = window_findings(
                frames,
                self.window_seconds,
                self.min_layers,
                totals=totals,
                include=on_time,
                **options,
            )
            findings = self._merger.add(windows)
        findings += self._merger.flush(horizon)

        if previous is not None and frames:
            # Late records: every window containing their bucket was evaluated.
            late = {
                layer: frame[window_starts(frame["timestamp"], self.hop) <= previous]
                for layer, frame in frames.items()
            }
            late_totals = {
                layer: {k: n for k, n in counts.items() if k[1] <= previous}
                for layer, counts in totals.items()
            }
            if any(not frame.empty for frame in late.values()):
                late_windows = window_findings(
                    late,
                    self.window_seconds,
                    self.min_layers,
                    totals=late_totals,
                    include=lambda start: start <= previous,
                    **options,
                )
                late_merger = FindingMerger(self.window_seconds, self.hop)
                findings += late_merger.add(late_windows) + late_merger.flush()

        findings = self._with_silences(findings, totals, horizon)
        findings = self._linker.link(findings)

        # Drop buckets whose windows are all final.
        for layer in LAYERS:
            self._totals[layer] = Counter(
                {
                    k: n
                    for k, n in self._totals[layer].items()
                    if horizon is not None and k[1] > horizon
                }
            )
            frame = frames.get(layer)
            if frame is None or horizon is None:
                self._pending[layer] = []
                continue
            keep = window_starts(frame["timestamp"], self.hop) > horizon
            remaining = frame[keep.to_numpy(dtype=bool)]
            self._pending[layer] = [remaining] if not remaining.empty else []
        if horizon is None:
            # Everything buffered was evaluated; windows can only start at or before
            # the last bucket that held records.
            buckets = [
                start
                for layer in LAYERS
                for start in (
                    list(window_starts(frames[layer]["timestamp"], self.hop))
                    if layer in frames
                    else []
                )
            ] + [k[1] for layer in LAYERS for k in totals[layer]]
            if buckets:
                latest = max(pd.Timestamp(b) for b in buckets)
                self._horizon = latest if previous is None else max(previous, latest)
        else:
            self._horizon = horizon if previous is None else max(previous, horizon)
        findings.sort(key=lambda f: (f["window_start"], f["source_id"]))
        if findings:
            correlated = sum(f["correlated"] for f in findings)
            logger.info("Correlation: %d findings, %d correlated", len(findings), correlated)
        return findings

    def _with_silences(self, findings, totals, horizon):
        """
        Follow which sources stopped sending in a layer, over the buckets that
        closed, and add the silences to the findings: each finding lists the
        layers its source was silent in during its window (silent_layers),
        which count towards its severity, and a silence that starts adds a
        finding for each window from its start to when it was noticed, which
        merges into any stored finding for that window.
        """
        if self._silence is None:
            return findings
        present: dict[str, dict[pd.Timestamp, set[str]]] = {layer: {} for layer in LAYERS}
        for layer, counts in totals.items():
            for (source, bucket), n in counts.items():
                if n:
                    present[layer].setdefault(pd.Timestamp(bucket), set()).add(str(source))
        started, ended = self._silence.update(present, horizon)
        for s in started:
            metrics.SOURCE_SILENCES.inc(layer=s.layer)
            logger.warning(
                "Source %s has sent nothing in the %s layer since %s, while records "
                "kept arriving from other sources or layers",
                s.source,
                s.layer,
                s.start.isoformat(),
            )
        for s in ended:
            logger.info(
                "Source %s is sending in the %s layer again, from %s",
                s.source,
                s.layer,
                s.end.isoformat() if s.end is not None else "",
            )
        for layer in LAYERS:
            metrics.SOURCES_SILENT.set(self._silence.silent(layer), layer=layer)

        window = pd.Timedelta(seconds=self.window_seconds)
        known = {(f["source_id"], f["window_start"]) for f in findings}
        for s in started:
            start = s.start
            while start <= s.detected:
                key = (s.source, start.isoformat())
                if key not in known:
                    known.add(key)
                    findings.append(
                        {
                            "source_id": s.source,
                            "window_start": start.isoformat(),
                            "window_end": (start + window).isoformat(),
                            "layers": [],
                            "layer_count": 0,
                            "correlated": False,
                            "severity": "low",
                            "per_layer": {},
                        }
                    )
                start += window
        for f in findings:
            silent = self._silence.silent_layers(
                f["source_id"], pd.Timestamp(f["window_start"]), pd.Timestamp(f["window_end"])
            )
            f["silent_layers"] = [layer for layer in LAYERS if layer in silent]
            f["severity"] = finding_severity(f)
        findings.sort(key=lambda f: (f["window_start"], f["source_id"]))
        return findings

    def _source_calibration(self, ready):
        """Calibration of the class model that scored each source's records, per layer."""
        result = {}
        for layer, frame in ready.items():
            if frame.empty or "device_class" not in frame:
                continue
            scored_by_class = frame[frame["device_class"].notna()]
            if "source_id" in scored_by_class:
                sources = scored_by_class["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
            else:
                sources = pd.Series(DEFAULT_SOURCE_ID, index=scored_by_class.index)
            overrides = {}
            for source, device_class in zip(sources, scored_by_class["device_class"], strict=True):
                bundle = self.class_bundles.get((layer, device_class))
                if bundle is not None and bundle.get("calibration"):
                    overrides[str(source)] = bundle["calibration"]
            if overrides:
                result[layer] = overrides
        return result

    def _bundle_for(self, layer, source_id):
        """The bundle that scores a source's records in a layer."""
        device_class = self.classifier.classify(source_id) if self.classifier else None
        if device_class is not None and (layer, device_class) in self.class_bundles:
            return self.class_bundles[(layer, device_class)]
        if device_class in self._separate[layer]:
            return None
        return self.bundles.get(layer)

    def _merge(self, stored, new):
        if is_feed_event(stored) or is_feed_event(new):
            # Each feed event is stored once; its id names the loss it belongs to.
            return None
        return merge_findings(stored, new, self.min_layers, self.clock().isoformat())

    def _emit(self, findings):
        """
        Store findings with the checkpoint, then count and log them.

        A finding for a source and window that is already stored is merged into
        it (see protego_cps.findings).
        :return: The findings to report: new ones, and revisions that raised the
            severity or made a finding correlated.
        """
        checkpoint = self._checkpoint()
        if not findings and checkpoint == self._saved_checkpoint:
            return []
        detected_at = self.clock().isoformat()
        for f in findings:
            f["detected_at"] = detected_at
            f["correlation_mode"] = self.mode
            f["min_layers"] = self.min_layers
            if is_feed_event(f):
                # Not about a source: no class, models, silences or links; the
                # event carries its own finding_id and alert_reason.
                f.update(
                    device_class=None,
                    model_versions={},
                    model_runs={},
                    silent_layers=[],
                    linked_layers=[],
                    linked_findings=[],
                    incident_id=None,
                    revision=1,
                    alert_revision=1,
                )
                continue
            f["kind"] = "anomaly"
            f["device_class"] = (
                self.classifier.classify(f["source_id"]) if self.classifier else None
            )
            bundles = {layer: self._bundle_for(layer, f["source_id"]) for layer in f["layers"]}
            f["model_versions"] = {
                layer: bundle.get("trained_at")
                for layer, bundle in bundles.items()
                if bundle is not None
            }
            # The training run of each model (see protego_cps.provenance); models
            # trained before provenance was recorded have none.
            f["model_runs"] = {
                layer: ((bundle.get("provenance") or {}).get("run") or {}).get("run_id")
                for layer, bundle in bundles.items()
                if bundle is not None
            }
            f.setdefault("silent_layers", [])
            f.setdefault("linked_layers", [])
            f.setdefault("linked_findings", [])
            f["finding_id"] = finding_id(
                f["source_id"], f["window_start"], f["window_end"], self.mode
            )
            f["revision"] = 1
            f["alert_revision"] = 1
        outcomes = self.storage.save_cycle(
            [{"layer": ",".join(f["layers"]), "details": f} for f in findings],
            checkpoint,
            CHECKPOINT_SCOPE,
            merge=self._merge,
            incident_gap_seconds=self.incident_gap_seconds,
        )
        self._saved_checkpoint = checkpoint
        reported = []
        for outcome in outcomes:
            f = outcome.finding
            if is_feed_event(f):
                # Counted and logged by _feed_events and the feed watch.
                if outcome.status == "new":
                    reported.append(f)
                continue
            if outcome.status == "new":
                metrics.FINDINGS.inc(
                    severity=f["severity"], correlated=str(f["correlated"]).lower()
                )
                if outcome.incident is not None:
                    metrics.INCIDENTS.inc(event=outcome.incident)
                log = logger.warning if f["correlated"] and outcome.alerted else logger.info
                log(
                    "%s finding in window %s: layers=%s%s",
                    f["severity"].upper(),
                    f["window_start"],
                    ",".join(f["layers"]),
                    _incident_note(outcome),
                )
                reported.append(f)
            elif outcome.status == "revised" and outcome.previous is not None:
                raised = escalated(outcome.previous, f)
                metrics.FINDING_REVISIONS.inc(escalated=str(raised).lower())
                (logger.warning if raised else logger.info)(
                    "%s finding in window %s revised (revision %d): layers=%s%s",
                    f["severity"].upper(),
                    f["window_start"],
                    f["revision"],
                    ",".join(f["layers"]),
                    _incident_note(outcome),
                )
                if raised:
                    reported.append(f)
            else:
                logger.debug("Finding %s already stored", f.get("finding_id"))
        return reported

    def run_cycle(self) -> tuple[list[dict[str, Any]], bool]:
        """
        Run one detection cycle: score new records and emit findings for closed windows.
        :return: (findings to report this cycle: new findings and revisions that
            raised severity; whether more records are waiting).
        """
        if not self.load_models():
            return [], False
        if not self._restored:
            self._restore()
        self._seen_layers = set()
        more = self._score_new_records()
        findings = self._carried + self._closed_findings(flush=False) + self._feed_events()
        self._carried = []
        return self._emit(findings), more

    def _feed_events(self):
        """This cycle's losses and recoveries of whole layers' feeds (see detection.feed)."""
        if self._feed is None:
            return []
        events = self._feed.update(self._seen_layers, self.clock())
        for event in events:
            if event["kind"] == "feed_lost":
                metrics.FEED_LOSSES.inc(layer=event["layers"][0])
        lost = set(self._feed.lost_layers())
        for layer in LAYERS:
            metrics.FEED_LOST.set(1 if layer in lost else 0, layer=layer)
        return events

    def run_until_caught_up(self, flush: bool = False) -> list[dict[str, Any]]:
        """
        Run cycles until no layer has more waiting records.
        :param flush: Afterwards, also emit findings for windows that are still open
            (used for batch runs such as the demo, not by the service).
        :return: All findings stored.
        """
        findings = []
        while True:
            batch, more = self.run_cycle()
            findings.extend(batch)
            if not more:
                break
        if flush and (self.bundles or self.class_bundles):
            findings.extend(self._emit(self._closed_findings(flush=True)))
        return findings
