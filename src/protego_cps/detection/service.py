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

With several detection instances, each runs one service per shard of the
sources it holds (see protego_cps.detection.leases): the service reads only
that shard's records and keeps that shard's checkpoint, and its writes are
fenced by the shard's lease.

Correlation windows can span cycles, so anomalous records and per-window
record counts wait in a buffer until their window has closed (window end plus
a grace period of one window, by wall-clock time) and are only then
correlated. Records that arrive after their window was closed are correlated
on their own as a separate finding for that window.
"""

import hashlib
import logging
import time
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import numpy as np
import pandas as pd

from protego_cps import metrics
from protego_cps.detection import crosscheck, pairs
from protego_cps.detection.correlation import (
    FindingLinker,
    FindingMerger,
    hop_seconds,
    window_findings,
    window_starts,
    window_totals,
)
from protego_cps.detection.feed import FeedWatch
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.new_sources import NewSourceGate, merge_flood
from protego_cps.detection.outside_share import OutsideShare
from protego_cps.detection.repeats import RepeatTracker
from protego_cps.detection.shards import (
    LEAD_SHARD,
    SHARD_SCOPE_PREFIX,
    checkpoint_scope,
    split_checkpoint,
)
from protego_cps.detection.silence import SilenceTracker
from protego_cps.detection.stuck import DEFAULT_FACTOR, StuckTracker
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import beyond_limits, model_features
from protego_cps.findings import (
    SCORING_FAILED,
    escalated,
    finding_id,
    finding_severity,
    is_service_event,
    is_source_flood,
    merge_findings,
)
from protego_cps.layers import DEFAULT_SOURCE_ID, LAYERS
from protego_cps.processing.features import (
    add_history,
    outside_extent,
    outside_training,
    score_records,
)

logger = logging.getLogger(__name__)

# Records per layer read back after a restart to refill the replay check's
# long memory (see protego_cps.detection.repeats), and likewise the
# cross-check's (see protego_cps.detection.crosscheck).
REPEAT_REBUILD_RECORDS = 1_000_000

# A source is learned over this many windows before its silences are judged
# (see protego_cps.detection.silence).
SILENCE_LEARN_WINDOWS = 30

# Above this many records per layer in one window, the strong-anomaly rule
# adds noticeable correlated false alarms; see docs/DETECTION.md.
BUSY_WINDOW_RECORDS = 120


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


# Checkpoint row used by a single detection service.
CHECKPOINT_SCOPE = "default"
# Checkpoint state key: the start of a service that found stored findings and
# no checkpoint, as {"watermarks", "horizon", "window_seconds", "hop_seconds"}.
# Kept in every later checkpoint so that shards starting afterwards begin at
# the same place (see DetectionService._start_without_checkpoint).
FROM_FINDINGS = "from_findings"

# Sources whose latest records are kept to continue history features.
MAX_HISTORY_SOURCES = 10_000
# Marks a record no loaded model can score; never a class name (see device_classes).
UNSCORED = ""


# Failed attempts at scoring parts of one batch before the rest of it is skipped.
SCORING_ATTEMPTS = 64
# Sources and record ids named in the log line and the finding of a scoring failure.
FAILURE_SAMPLE = 10
SCORING_FAILED_DOMAIN = "protego-cps.scoring-failed.v1"


class ScoringError(Exception):
    """
    Scoring a batch of records raised.
    :ivar cause: The error.
    :ivar retry: Whether nothing was changed, so that parts of the batch can be
        scored again; False when the replay memory may already hold its records.
    """

    def __init__(self, cause: Exception, retry: bool):
        super().__init__(f"{type(cause).__name__}: {cause}")
        self.cause = cause
        self.retry = retry


def _from_findings(start):
    """A saved FROM_FINDINGS entry, or None if there is none or it is malformed."""
    try:
        horizon = pd.Timestamp(start["horizon"])
        if not isinstance(start["watermarks"], Mapping) or pd.isna(horizon):
            return None
        return {
            "watermarks": {str(layer): int(i) for layer, i in start["watermarks"].items()},
            "horizon": horizon.isoformat(),
            "window_seconds": float(start["window_seconds"]),
            "hop_seconds": float(start["hop_seconds"]),
        }
    except (KeyError, TypeError, ValueError):
        return None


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
        max_new_sources=0,
        stuck_factor=DEFAULT_FACTOR,
        models=None,
        shard=None,
        fencing=None,
        activity=None,
    ):
        self.storage = storage
        # Shared with the services of an instance's other shards, if any.
        if models is None:
            models = ModelSet(
                model_dir, trusted_keys, DeviceClassifier(device_classes), features, class_features
            )
        self.models = models
        self.model_dir = models.model_dir
        # TrustedKeys: the public keys models must be signed with.
        self.trusted_keys = models.trusted_keys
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
        self.classifier = models.classifier
        # Layer -> LayerFeatures; models trained with another definition are refused.
        self.features = models.features
        # Class -> layer -> LayerFeatures, for device classes with their own fields.
        self.class_features = models.class_features
        # Per layer, the classes whose fields differ: only their own models score them.
        self._separate = models.separate
        # Per (layer, class with its own features there, or None), each source's
        # latest records, to continue history features.
        self._tails: dict[tuple[str, str | None], pd.DataFrame] = {}
        # (layer, class or None) whose records were reported as not scored.
        self._unscored_warned: set[tuple[str, str | None]] = set()
        self.bundles = models.bundles
        # (layer, device class) -> bundle, for classes with a verified model.
        self.class_bundles = models.class_bundles
        # The model generations this service has taken account of (see ModelSet).
        self._generations: dict[tuple[str, str | None], int] = {}
        # Sharded detection (see protego_cps.detection.shards): the shard whose
        # sources this service detects, or None for every source; the fencing
        # value of its lease, which its writes must still match; and a function
        # telling which buckets had records of any shard (see _with_silences).
        self.shard = shard
        self.fencing = fencing
        self._activity = activity
        self.scope = CHECKPOINT_SCOPE if shard is None else checkpoint_scope(shard)
        # Per (metric name, labels), the gauge values this service would report;
        # with shards, the instance reports them combined over its shards.
        self.gauges: dict[tuple[str, tuple[tuple[str, Any], ...]], float] = {}
        # The lead shard watches whole-layer feeds over every shard's records:
        # the highest record id per layer at the previous cycle.
        self._feed_ids: dict[str, int] | None = None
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
        self._from_findings: dict[str, Any] | None = None
        # What a start from a checkpoint found, for the instance's one summary
        # line when this is one of its shards (see ShardedDetection).
        self.resumed: dict[str, int] = {}
        # Records that could not be scored since the last cycle's findings, per layer.
        self._scoring_failures: dict[str, dict[str, Any]] = {}
        # Findings recovered from a checkpoint saved with other window settings.
        self._carried: list[dict[str, Any]] = []
        self._pending: dict[str, list[pd.DataFrame]] = {layer: [] for layer in LAYERS}
        # Record counts per (source_id, bucket start), for buckets an open window needs.
        # Buckets are one hop long; a window is SLIDING_STEPS buckets when sliding.
        self._totals: dict[str, Counter[tuple[str, pd.Timestamp]]] = {
            layer: Counter() for layer in LAYERS
        }
        self._busy_warned = False
        # Layers already warned about coarsely reported readings (see _report_rounding).
        self._rounding_warned: set[str] = set()
        # (layer, device class) whose model has no training extent for a range alert.
        self._range_warned: set[tuple[str, str | None]] = set()
        self._pairs_warned: set[tuple[str, str | None]] = set()
        self._cross_warned: set[tuple[str, str | None]] = set()
        # Per layer, which sources keep running outside the training range.
        self._outside_share = {
            layer: OutsideShare(training_range_warn_minutes * 60.0, training_range_warn_share)
            for layer in LAYERS
        }
        # Each judged source's recent records, to flag replayed readings.
        self._repeats = RepeatTracker()
        self._stuck = StuckTracker()
        self.stuck_factor = stuck_factor
        self._cross = crosscheck.CrossCheckTracker()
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
        # With shards, the lead shard's service watches the feeds of all of them.
        watches_feed = feed_loss_windows and shard in (None, LEAD_SHARD)
        self._feed = FeedWatch(feed_loss_windows * self.window_seconds) if watches_feed else None
        self._seen_layers: set[str] = set()
        # At most this many sources never judged before are admitted per window
        # (DETECT_MAX_NEW_SOURCES; see protego_cps.detection.new_sources);
        # None judges every source.
        self._new_sources = (
            NewSourceGate(max_new_sources, self.window_seconds, self.scope)
            if max_new_sources
            else None
        )

    # Models

    def load_models(self) -> bool:
        """
        Load any model whose manifest changed since it was last loaded (see ModelSet.load).
        :return: True when every layer has a model.
        """
        ready = self.models.load()
        for (layer, device_class), generation in self.models.generations.items():
            if self._generations.get((layer, device_class)) == generation:
                continue
            self._generations[(layer, device_class)] = generation
            # Never score records the model was trained on.
            self._trained_until[layer] = self.models.trained_until[layer]
            self.watermarks[layer] = max(self.watermarks[layer], self._trained_until[layer])
            # A new model may cover what the previous one did not: start afresh
            # (the note in the log is per model generation, see _report_outside).
            self._outside_share[layer].reset()
            self._gauge(metrics.SOURCES_OUTSIDE_TRAINING, 0, layer=layer)
        return ready

    def _gauge(self, metric, value, **labels):
        """
        Set a gauge. With shards, only note the value: the instance reports
        it combined over its shards (see protego_cps.detection.leases).
        """
        self.gauges[(metric.name, tuple(sorted(labels.items())))] = value
        if self.shard is None:
            metric.set(value, **labels)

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
        sources = self._sources(records)
        model_classes = self._model_classes(layer, sources)
        unscored = (model_classes == UNSCORED).to_numpy(dtype=bool)
        groups = model_classes.map(
            lambda c: None if c == UNSCORED else self._history_group(layer, c)
        )
        # First everything that changes nothing but the history tails, which
        # are replaced whole: if any of it raises, the tails are put back and
        # the batch can be tried again in parts (see _score_isolating).
        tails = dict(self._tails)
        staged = []
        try:
            for group in _classes(groups[~unscored]):
                in_group = (groups.isna() if group is None else groups == group).to_numpy(
                    dtype=bool
                )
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
                    staged.append((part, subset, bundle, device_class))
        except Exception as e:
            self._tails = tails
            raise ScoringError(e, retry=True) from e
        if unscored.any():
            self._report_unscored(layer, records[unscored], sources[unscored])
        parts = []
        try:
            for part, subset, bundle, device_class in staged:
                # Remembers the records for the replay check: not to be repeated.
                self._mark_repeated(layer, part, subset, bundle)
                self._mark_beyond_limits(layer, part, subset, device_class)
                self._mark_outside_range(layer, part, subset, bundle, device_class)
                self._mark_stuck(layer, part, subset, bundle, device_class)
                self._mark_disagreeing(layer, part, subset, bundle, device_class)
                self._mark_unexplained(layer, part, subset, bundle, device_class)
                parts.append(part)
        except Exception as e:
            raise ScoringError(e, retry=False) from e
        if not parts:
            empty = score_records(None, records.iloc[:0])
            empty["device_class"] = pd.Series(dtype=object)
            self._mark_outside(empty, records.iloc[:0], {})
            empty["repeated"] = pd.Series(dtype=bool)
            self._mark_beyond_limits(layer, empty, records.iloc[:0], None)
            self._mark_outside_range(layer, empty, records.iloc[:0], {}, None)
            self._mark_stuck(layer, empty, records.iloc[:0], {}, None)
            self._mark_disagreeing(layer, empty, records.iloc[:0], {}, None)
            self._mark_unexplained(layer, empty, records.iloc[:0], {}, None)
            return empty
        return pd.concat(parts).sort_index()

    def _score_isolating(self, layer, records):
        """
        Score records, leaving out those whose scoring raises (issue #137).

        A stored record that makes feature derivation, a detector or a check
        raise would otherwise fail the cycle, and every cycle after it, for
        every source. The batch is tried again in halves of its sources until
        the sources whose records raise are alone; those records are skipped,
        counted and reported (see _scoring_events), and the others are scored
        as usual. After SCORING_ATTEMPTS failed attempts in one batch the rest
        of it is skipped too, so a batch that fails throughout costs a bounded
        amount of work.
        :return: The scored records, or None if none could be scored.
        """
        try:
            return self._score(layer, records)
        except ScoringError as raised:
            first = raised
        sources = self._sources(records)
        attempts = [1]
        parts: list[pd.DataFrame] = []
        failed: list[tuple[pd.DataFrame, ScoringError]] = []

        def attempt(names, error):
            subset = records[sources.isin(names).to_numpy(dtype=bool)]
            if not error.retry or len(names) == 1 or attempts[0] >= SCORING_ATTEMPTS:
                failed.append((subset, error))
                return
            half = len(names) // 2
            for part in (names[:half], names[half:]):
                rows = records[sources.isin(part).to_numpy(dtype=bool)]
                try:
                    parts.append(self._score(layer, rows))
                except ScoringError as e:
                    attempts[0] += 1
                    attempt(part, e)

        attempt(list(dict.fromkeys(sources)), first)
        for subset, reason in failed:
            self._note_scoring_failure(layer, subset, self._sources(subset), reason)
        parts = [part for part in parts if not part.empty]
        return pd.concat(parts).sort_index() if parts else None

    def _note_scoring_failure(self, layer, records, sources, error):
        """Count and log records that could not be scored, and keep them for the finding."""
        names = list(dict.fromkeys(sources))
        ids = [int(i) for i in records["id"]] if "id" in records else []
        kind = type(error.cause).__name__
        metrics.RECORDS_SCORING_FAILED.inc(len(records), layer=layer)
        # The error's own text may quote readings; only its type is logged and stored.
        logger.error(
            "Could not score %d %s record(s) of %d source(s)%s: %s. Skipped and reported "
            "as a scoring_failed finding; sources %s%s, record ids %s%s",
            len(records),
            layer,
            len(names),
            "" if self.shard is None else f" in shard {self.shard}",
            kind,
            ", ".join(names[:FAILURE_SAMPLE]),
            ", ..." if len(names) > FAILURE_SAMPLE else "",
            ", ".join(str(i) for i in ids[:FAILURE_SAMPLE]),
            ", ..." if len(ids) > FAILURE_SAMPLE else "",
        )
        times = pd.to_datetime(records["timestamp"]) if "timestamp" in records else None
        known = self._scoring_failures.setdefault(
            layer,
            {"records": 0, "sources": {}, "ids": [], "errors": {}, "start": None, "end": None},
        )
        known["records"] += len(records)
        known["sources"].update(dict.fromkeys(names))
        known["ids"].extend(ids)
        known["errors"][kind] = None
        if times is not None and len(times):
            start, end = times.min(), times.max()
            known["start"] = start if known["start"] is None else min(known["start"], start)
            known["end"] = end if known["end"] is None else max(known["end"], end)

    def _scoring_events(self):
        """This cycle's records that could not be scored, one finding per layer."""
        failures, self._scoring_failures = self._scoring_failures, {}
        now = pd.Timestamp(self.clock())
        events = []
        for layer in LAYERS:
            known = failures.get(layer)
            if known is None:
                continue
            ids = sorted(known["ids"])
            start = known["start"] if known["start"] is not None else now
            end = known["end"] if known["end"] is not None else now
            anchor = f"{ids[0]}" if ids else now.isoformat()
            identity = f"{SCORING_FAILED_DOMAIN}|{self.scope}|{layer}|{anchor}"
            events.append(
                {
                    "kind": SCORING_FAILED,
                    "source_id": None,
                    "window_start": start.isoformat(),
                    "window_end": end.isoformat(),
                    "layers": [layer],
                    "layer_count": 0,
                    "correlated": False,
                    "severity": "high",
                    "per_layer": {},
                    "finding_id": hashlib.sha256(identity.encode()).hexdigest(),
                    "alert_reason": SCORING_FAILED,
                    "unscored": {
                        "records": known["records"],
                        "sources": len(known["sources"]),
                        "sample_sources": list(known["sources"])[:FAILURE_SAMPLE],
                        "record_ids": ids[:FAILURE_SAMPLE],
                        "errors": sorted(known["errors"]),
                    },
                }
            )
        return events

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
                layer, after_id=self.watermarks[layer], limit=self.max_records, shard=self.shard
            )
            if records.empty:
                self._backlog[layer] = False
                continue
            self.watermarks[layer] = int(records["id"].max())
            self._seen_layers.add(layer)
            full = len(records) >= self.max_records
            self._backlog[layer] = full
            more = more or full
            # Catching up is measured over every record read, judged or not.
            self._note_scored_until(layer, records)
            records = self._admitted(layer, records)
            if not records.empty:
                self._absorb(layer, records)
        for layer in LAYERS:
            self._gauge(metrics.DETECTION_BACKLOG, 1 if self._backlog[layer] else 0, layer=layer)
        if more:
            if self._backlog_since is None:
                self._backlog_since = self._monotonic()
        else:
            self._backlog_since = None
            self._backlog_warned = False
            for layer in LAYERS:
                self._backlog[layer] = False
        return more

    @staticmethod
    def _sources(records):
        """The source id of each record, as the service names it."""
        if "source_id" in records:
            return records["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
        return pd.Series(DEFAULT_SOURCE_ID, index=records.index)

    def _admitted(self, layer, records):
        """
        The records whose sources are judged: all of them, unless more new
        source ids appeared than DETECT_MAX_NEW_SOURCES allows (see
        protego_cps.detection.new_sources). The others are only counted.
        """
        if self._new_sources is None:
            return records
        keep = self._new_sources.admit(layer, self._sources(records), self.clock())
        refused = len(records) - int(keep.sum())
        if not refused:
            return records
        metrics.SOURCE_FLOOD_RECORDS.inc(refused, layer=layer)
        return records[keep]

    def _note_scored_until(self, layer, records):
        if records.empty:
            return
        latest = pd.Timestamp(records["timestamp"].max())
        known = self._scored_until.get(layer)
        self._scored_until[layer] = latest if known is None else max(known, latest)

    def _absorb(self, layer, records, count=True):
        """Score records and add them to the correlation buffers."""
        scored = self._score_isolating(layer, records)
        self._note_scored_until(layer, records)
        if scored is None:
            return
        if count:
            metrics.RECORDS_SCORED.inc(len(scored), layer=layer)
            metrics.RECORD_ANOMALIES.inc(int(scored["is_anomaly"].sum()), layer=layer)
            self._report_repeated(layer, scored)
            self._report_beyond_limits(layer, scored)
            self._report_outside_range(layer, scored)
            self._report_stuck(layer, scored)
            self._report_disagreeing(layer, scored)
            self._report_unexplained(layer, scored)
            self._report_rounding(layer, scored)
            self._report_outside(layer, scored)
        # Only counted; correlation and the checkpoint never see them.
        scored = scored.drop(
            columns=[
                "outside_training",
                "outside_fields",
                "beyond_fields",
                "range_fields",
                "stuck_fields",
                "pair_fields",
                "unexplained_fields",
            ],
            errors="ignore",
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

    def _mark_outside_range(self, layer, scored, records, bundle, device_class):
        """
        Add "outside_range" (a reading of a field with a range alert outside
        the field's training minimum and maximum, widened by the alert's
        margin; see protego_cps.feature_config) and "range_fields" (those
        fields) to scored records. Such a record is anomalous whatever its
        score, and a strong anomaly in correlation. The alert configured now
        applies, to the minimum and maximum saved with the model.
        """
        alert = model_features(self.features, self.class_features, layer, device_class).range_alert
        fields: list[tuple[str, ...]] = [()] * len(scored)
        scored["outside_range"] = False
        scored["range_fields"] = fields
        if alert is None or scored.empty:
            return
        extent = bundle.get("training_extent")
        if not extent:
            if (layer, device_class) not in self._range_warned:
                logger.warning(
                    "%s has a range alert configured, but its model%s was trained before "
                    "training minima and maxima were recorded; retrain it for the alert to "
                    "apply",
                    layer,
                    f" for class {device_class}" if device_class else "",
                )
                self._range_warned.add((layer, device_class))
            return
        names, margin = alert
        outside = outside_extent(records, extent, names, margin)
        flagged = outside.any(axis=1)
        labels = np.array(names, dtype=object)
        for i in np.flatnonzero(flagged):
            fields[i] = tuple(labels[outside[i]])
        scored["outside_range"] = flagged
        scored["range_fields"] = fields
        scored["is_anomaly"] = scored["is_anomaly"].to_numpy(dtype=bool) | flagged

    def _mark_stuck(self, layer, scored, records, bundle, device_class):
        """
        Add "stuck" (a field that has held its value for longer than it ever
        did in the model's training records; see protego_cps.detection.stuck)
        and "stuck_fields" (those fields) to scored records. Such a record is
        anomalous whatever its score, and a strong anomaly in correlation.
        Follows the records, so each is to be passed once.
        """
        fields: list[tuple[str, ...]] = [()] * len(scored)
        scored["stuck"] = False
        scored["stuck_fields"] = fields
        if scored.empty or not self.stuck_factor:
            return
        names = self._model_fields(layer, bundle)
        excepted = model_features(
            self.features, self.class_features, layer, device_class
        ).stuck_except
        held = self._stuck.check(
            layer, records, names, bundle.get("stuck"), self.stuck_factor, excepted
        )
        flagged = held.any(axis=1)
        labels = np.array(names, dtype=object)
        for i in np.flatnonzero(flagged):
            fields[i] = tuple(labels[held[i]])
        scored["stuck"] = flagged
        scored["stuck_fields"] = fields
        scored["is_anomaly"] = scored["is_anomaly"].to_numpy(dtype=bool) | flagged

    def _mark_disagreeing(self, layer, scored, records, bundle, device_class):
        """
        Add "disagreeing" (two paired fields whose readings differ by more
        than they ever did in the model's training records, widened by the
        check's margin; see protego_cps.detection.pairs) and "pair_fields"
        (those pairs, as "a~b") to scored records. Such a record is anomalous
        whatever its score, and a strong anomaly in correlation. The pairs
        are the model's; the margin configured now applies.
        """
        check = model_features(self.features, self.class_features, layer, device_class).pair_check
        fields: list[tuple[str, ...]] = [()] * len(scored)
        scored["disagreeing"] = False
        scored["pair_fields"] = fields
        if check is None or scored.empty:
            return
        saved = bundle.get("pairs")
        if saved is None:
            if (layer, device_class) not in self._pairs_warned:
                logger.warning(
                    "%s has a pair check configured, but its model%s was trained without "
                    "one; retrain it for the check to apply",
                    layer,
                    f" for class {device_class}" if device_class else "",
                )
                self._pairs_warned.add((layer, device_class))
            return
        apart = pairs.disagreeing(records, saved, check[2])
        flagged = apart.any(axis=1)
        names = np.array(pairs.labels(saved), dtype=object)
        for i in np.flatnonzero(flagged):
            fields[i] = tuple(names[apart[i]])
        scored["disagreeing"] = flagged
        scored["pair_fields"] = fields
        scored["is_anomaly"] = scored["is_anomaly"].to_numpy(dtype=bool) | flagged

    def _mark_unexplained(self, layer, scored, records, bundle, device_class):
        """
        Add "unexplained" (a field whose readings the other fields do not
        explain; see protego_cps.detection.crosscheck) and
        "unexplained_fields" (those fields) to scored records. Such a record
        is anomalous whatever its score, and a strong anomaly in correlation.
        Follows the records, so each is to be passed once. The limits are the
        model's; the exceptions and the margin configured now apply.
        """
        check = model_features(self.features, self.class_features, layer, device_class).cross_check
        fields: list[tuple[str, ...]] = [()] * len(scored)
        scored["unexplained"] = False
        scored["unexplained_fields"] = fields
        if check is None or scored.empty:
            return
        saved = bundle.get("cross_check")
        if saved is None:
            if (layer, device_class) not in self._cross_warned:
                logger.warning(
                    "%s has a cross-check configured, but its model%s was trained without "
                    "one; retrain it for the check to apply",
                    layer,
                    f" for class {device_class}" if device_class else "",
                )
                self._cross_warned.add((layer, device_class))
            return
        names = self._model_fields(layer, bundle)
        excepted, margin = check
        odd = self._cross.check(layer, records, names, saved, margin, excepted)
        flagged = odd.any(axis=1)
        labels = np.array(names, dtype=object)
        for i in np.flatnonzero(flagged):
            fields[i] = tuple(labels[odd[i]])
        scored["unexplained"] = flagged
        scored["unexplained_fields"] = fields
        scored["is_anomaly"] = scored["is_anomaly"].to_numpy(dtype=bool) | flagged

    def _report_unexplained(self, layer, scored):
        if "unexplained" not in scored:
            return
        odd = scored[scored["unexplained"].eq(True)]
        if odd.empty:
            return
        metrics.RECORDS_UNEXPLAINED.inc(len(odd), layer=layer)
        fields = sorted({field for names in odd["unexplained_fields"] for field in names})
        sources = (
            sorted(set(odd["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)))
            if "source_id" in odd
            else []
        )
        logger.warning(
            "%d %s records have readings that the other fields do not explain (fields: %s)%s",
            len(odd),
            layer,
            ", ".join(fields[:10]),
            f"; sources: {', '.join(sources[:10])}" if sources else "",
        )

    def _report_disagreeing(self, layer, scored):
        if "disagreeing" not in scored:
            return
        apart = scored[scored["disagreeing"].eq(True)]
        if apart.empty:
            return
        metrics.RECORDS_DISAGREEING.inc(len(apart), layer=layer)
        found = sorted({pair for names in apart["pair_fields"] for pair in names})
        sources = (
            sorted(set(apart["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)))
            if "source_id" in apart
            else []
        )
        logger.warning(
            "%d %s records have paired fields that disagree by more than they ever did in "
            "training (pairs: %s)%s",
            len(apart),
            layer,
            ", ".join(found[:10]),
            f"; sources: {', '.join(sources[:10])}" if sources else "",
        )

    def _report_stuck(self, layer, scored):
        if "stuck" not in scored:
            return
        held = scored[scored["stuck"].eq(True)]
        if held.empty:
            return
        metrics.RECORDS_STUCK.inc(len(held), layer=layer)
        fields = sorted({field for names in held["stuck_fields"] for field in names})
        sources = (
            sorted(set(held["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)))
            if "source_id" in held
            else []
        )
        logger.warning(
            "%d %s records have fields that have not changed for longer than they ever did "
            "in training (stuck values?) (fields: %s)%s",
            len(held),
            layer,
            ", ".join(fields[:10]),
            f"; sources: {', '.join(sources[:10])}" if sources else "",
        )

    def _report_outside_range(self, layer, scored):
        if "outside_range" not in scored:
            return
        outside = scored[scored["outside_range"].eq(True)]
        if outside.empty:
            return
        metrics.RECORDS_OUTSIDE_RANGE.inc(len(outside), layer=layer)
        fields = sorted({field for names in outside["range_fields"] for field in names})
        sources = (
            sorted(set(outside["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)))
            if "source_id" in outside
            else []
        )
        logger.warning(
            "%d %s records have readings outside the training range of fields with a range "
            "alert (fields: %s)%s",
            len(outside),
            layer,
            ", ".join(fields[:10]),
            f"; sources: {', '.join(sources[:10])}" if sources else "",
        )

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
        # Once per layer and loaded model, for the whole instance.
        noted = (layer, self.models.generations.get((layer, None), 0))
        if outside and noted not in self.models.outside_noted:
            logger.info(
                "%d of %d %s records had readings outside the range the model was trained on; "
                "a source is warned about when this lasts (TRAINING_RANGE_WARN_SHARE, "
                "TRAINING_RANGE_WARN_MINUTES)",
                outside,
                len(scored),
                layer,
            )
            self.models.outside_noted.add(noted)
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
        self._gauge(metrics.SOURCES_OUTSIDE_TRAINING, tracker.reported, layer=layer)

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
            if self._feed_ids is not None:
                state["feed_ids"] = dict(self._feed_ids)
        if self._new_sources is not None:
            state["new_sources"] = self._new_sources.state()
        if self._from_findings is not None:
            state[FROM_FINDINGS] = self._from_findings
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
        start = {
            "watermarks": dict(progress.get("max_ids", {})),
            "horizon": horizon.isoformat(),
            "window_seconds": self.window_seconds,
            "hop_seconds": self.hop,
        }
        return self._started_from_findings(start)

    @staticmethod
    def _started_from_findings(start):
        """The checkpoint of a start after the stored findings (see FROM_FINDINGS)."""
        return {
            "watermarks": dict(start["watermarks"]),
            "horizon": start["horizon"],
            "state": {
                "window_seconds": start["window_seconds"],
                "hop_seconds": start["hop_seconds"],
                FROM_FINDINGS: dict(start),
            },
        }

    def _start_without_checkpoint(self):
        """
        Where to start when nothing was saved for this service or shard.

        A single service, and the first shard to start on a database, resume
        after the stored findings if there are any (_checkpoint_from_findings).
        A shard that starts after another shard saved its checkpoint must not
        look at the findings: those may have been stored a moment ago by that
        shard, and taking them for the work of an earlier version would skip
        this shard's unscored records (issue #138). It starts where the first
        shard did: after the stored findings if that shard did, and from the
        models' training records otherwise.
        """
        if self.shard is None:
            return self._checkpoint_from_findings()
        others = sorted(
            scope
            for scope in self.storage.checkpoint_times()
            if scope.startswith(SHARD_SCOPE_PREFIX) and scope != self.scope
        )
        if not others:
            return self._checkpoint_from_findings()
        for scope in others:
            other = self.storage.load_checkpoint(scope) or {}
            start = _from_findings((other.get("state") or {}).get(FROM_FINDINGS))
            if start is not None:
                logger.warning(
                    "No detection checkpoint for shard %d; resuming after the findings stored "
                    "before checkpoints existed (latest window up to %s), as %s did",
                    self.shard,
                    start["horizon"],
                    scope,
                )
                return self._started_from_findings(start)
        return None

    def _note(self, message, *args):
        """
        A line about resuming: INFO for a single service. A shard's is DEBUG,
        since an instance resumes up to 16 of them at once, most with nothing
        to say, and logs one summary for all (see ShardedDetection).
        """
        logger.log(logging.INFO if self.shard is None else logging.DEBUG, message, *args)

    def _restore(self):
        """
        Resume from the saved checkpoint, once the models are loaded.

        Watermarks never go below the models' training records. Records of
        windows that were still open (buckets after the saved horizon, up to
        the saved watermark) are scored again to rebuild the buffers; windows
        up to the horizon were evaluated and are not evaluated again.
        """
        self._restored = True
        saved = self.storage.load_checkpoint(self.scope)
        if saved is None and self.shard is not None:
            # The first sharded run after a single service: each shard continues
            # from that service's checkpoint, with its own sources' state.
            single = self.storage.load_checkpoint(CHECKPOINT_SCOPE)
            if single is not None:
                saved = split_checkpoint(single, self.shard)
        if saved is None:
            saved = self._start_without_checkpoint()
        if saved is None:
            self._restore_new_sources({})
            return
        self._saved_checkpoint = saved
        self._from_findings = _from_findings((saved.get("state") or {}).get(FROM_FINDINGS))
        for layer in LAYERS:
            stored = int(saved.get("watermarks", {}).get(layer, 0))
            self.watermarks[layer] = max(self.watermarks[layer], stored)
        state = saved.get("state") or {}
        self._restore_new_sources(state)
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
        if self.shard is not None and isinstance(state.get("feed_ids"), dict):
            try:
                self._feed_ids = {layer: int(state["feed_ids"][layer]) for layer in LAYERS}
            except (KeyError, TypeError, ValueError):
                self._feed_ids = None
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
            self._rebuild_cross_check(since)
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
                    shard=self.shard,
                )
                if records.empty:
                    break
                after = int(records["id"].max())
                rebuilt += len(records)
                if self._new_sources is not None:
                    # Records refused before the restart stay unjudged.
                    records = records[self._new_sources.knows(self._sources(records))]
                    if records.empty:
                        continue
                self._absorb(layer, records, count=False)
        self.resumed["rescored"] = rebuilt
        self._note(
            "Resumed from checkpoint: watermarks %s, last evaluated window %s, "
            "%d records of open windows scored again",
            self.watermarks,
            horizon.isoformat() if horizon is not None else "none",
            rebuilt,
        )

    def _restore_new_sources(self, state):
        """
        Continue the known sources from the checkpoint (see detection.new_sources).

        Without saved ones (a first start, an upgrade, or the limit just
        turned on), the sources of the records stored up to the watermarks
        are known: those the models were trained on and those judged so far.
        """
        gate = self._new_sources
        if gate is None:
            return
        if "new_sources" in state and gate.restore(state["new_sources"]):
            self._gauge(metrics.SOURCE_FLOOD, 1 if gate.flooded else 0)
            return
        started = time.monotonic()
        for layer in LAYERS:
            if not self.watermarks[layer]:
                continue
            latest = self.storage.fetch_latest_per_source(
                layer,
                1,
                after_id=0,
                max_id=self.watermarks[layer],
                max_sources=gate.max_known,
                shard=self.shard,
            )
            gate.seed(self._sources(latest))
        self._note(
            "No saved known sources: took the %d sources of the records stored so far as "
            "known, in %.2fs",
            len(gate),
            time.monotonic() - started,
        )

    def _restore_silence(self, state):
        """Continue silence tracking from the checkpoint (see protego_cps.detection.silence)."""
        if self._silence is None:
            return
        if "silence" not in state:
            self._note("No saved silence tracking; every source is learned again")
            return
        if self._silence.restore(state["silence"]):
            silent = {layer: self._silence.silent(layer) for layer in LAYERS}
            for layer, count in silent.items():
                self._gauge(metrics.SOURCES_SILENT, count, layer=layer)
            self.resumed["silent"] = sum(silent.values())
            self._note("Resumed silence tracking: sources silent now %s", silent)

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
                    layer, before - pd.Timedelta(hours=long_hours), before, "replay check"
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
                        shard=self.shard,
                    )
                ]
            count = 0
            for records in batches:
                count += len(records)
                self._follow_repeats(layer, records)
            restored.append(f"{layer}: {count} records")
        if restored:
            self._note(
                "Restored replay check memory (%s) in %.2fs",
                "; ".join(restored),
                time.monotonic() - started,
            )

    def _rebuild_cross_check(self, before):
        """
        Restore what the cross-check knows of each source after a restart (see
        protego_cps.detection.crosscheck), as for the replay check: otherwise a
        lasting shift it had forgiven would be reported again.
        """
        started = time.monotonic()
        restored = []
        for layer in LAYERS:
            bundles = {None: self.bundles.get(layer)} | {
                name: bundle for (lyr, name), bundle in self.class_bundles.items() if lyr == layer
            }
            reach = [
                crosscheck.history_seconds(bundle["cross_check"])
                for name, bundle in bundles.items()
                if bundle
                and "cross_check" in bundle
                and model_features(self.features, self.class_features, layer, name).cross_check
            ]
            if not reach:
                continue
            since = before - pd.Timedelta(seconds=max(reach))
            count = 0
            for records in self._records_since(layer, since, before, "cross-check"):
                count += len(records)
                self._follow_cross_check(layer, records)
            restored.append(f"{layer}: {count} records")
        if restored:
            self._note(
                "Restored cross-check memory (%s) in %.2fs",
                "; ".join(restored),
                time.monotonic() - started,
            )

    def _records_since(self, layer, since, before, check):
        """
        A layer's scored records from `since` until `before`, in id order, in
        batches, to refill the memory of `check` (its name, for the log).
        """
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
                shard=self.shard,
            )
            if records.empty:
                return
            after = int(records["id"].max())
            fetched += len(records)
            yield records
        logger.warning(
            "%s: %s memory restored from the first %d records of the window; "
            "later ones are compared only from now on",
            layer,
            check,
            REPEAT_REBUILD_RECORDS,
        )

    def _follow_repeats(self, layer, records):
        """Add records to the repeat check's memory, per the model that scores each source."""
        for _, bundle, rows in self._per_model(layer, records):
            fields = self._model_fields(layer, bundle)
            self._repeats.check(layer, rows, fields, bundle.get("repeats"))

    def _follow_cross_check(self, layer, records):
        """The same for the cross-check's memory, where it is configured."""
        for device_class, bundle, rows in self._per_model(layer, records):
            features = model_features(self.features, self.class_features, layer, device_class)
            if features.cross_check is not None:
                fields = self._model_fields(layer, bundle)
                self._cross.check(layer, rows, fields, bundle.get("cross_check"))

    def _per_model(self, layer, records):
        """(device class, model, the records it scores) for each model that scores any."""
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
            yield device_class, bundle, records[rows.to_numpy()]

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
                    shard=self.shard,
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
            self._note(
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
            self._gauge(metrics.DETECTION_LAG, 0)
            return clock_cutoff
        scored_cutoff = min(behind).to_pydatetime() - window
        self._gauge(metrics.DETECTION_LAG, max((clock_cutoff - scored_cutoff).total_seconds(), 0.0))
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
        delivered = None
        if self._activity is not None:
            # This shard's records alone would take a bucket in which none of its
            # sources sent anything for an outage, and miss a source that went
            # silent in every layer; other shards' records say otherwise.
            local = [b for by_bucket in present.values() for b in by_bucket]
            after = self._silence.done
            if after is None and local:
                after = min(local) - pd.Timedelta(seconds=self.hop)
            until = horizon if horizon is not None else max(local, default=None)
            if after is not None and until is not None and until > after:
                delivered = self._activity(after, until)
        started, ended = self._silence.update(present, horizon, delivered)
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
            self._gauge(metrics.SOURCES_SILENT, self._silence.silent(layer), layer=layer)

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
        if is_source_flood(stored) and is_source_flood(new):
            return merge_flood(stored, new, self.clock().isoformat())
        if is_service_event(stored) or is_service_event(new):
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
            if is_service_event(f):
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
            self.scope,
            merge=self._merge,
            incident_gap_seconds=self.incident_gap_seconds,
            fence=None if self.shard is None else (self.shard, self.fencing),
        )
        self._saved_checkpoint = checkpoint
        reported = []
        for outcome in outcomes:
            f = outcome.finding
            if is_service_event(f):
                # Counted and logged by _feed_events, _flood_events and their trackers.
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
        findings += self._flood_events()
        findings += self._scoring_events()
        self._carried = []
        return self._emit(findings), more

    def _feed_events(self):
        """This cycle's losses and recoveries of whole layers' feeds (see detection.feed)."""
        if self._feed is None:
            return []
        seen = self._seen_layers
        if self.shard is not None:
            # This shard's records say nothing of the others': a layer is fed
            # when any shard's records grew since the previous cycle. Without a
            # previous count (first cycle), nothing is judged yet.
            ids = self.storage.max_record_ids()
            previous = self._feed_ids
            self._feed_ids = {layer: int(ids.get(layer, 0)) for layer in LAYERS}
            if previous is None:
                return []
            seen = {layer for layer in LAYERS if self._feed_ids[layer] > previous[layer]}
        events = self._feed.update(seen, self.clock())
        for event in events:
            if event["kind"] == "feed_lost":
                metrics.FEED_LOSSES.inc(layer=event["layers"][0])
        lost = set(self._feed.lost_layers())
        for layer in LAYERS:
            self._gauge(metrics.FEED_LOST, 1 if layer in lost else 0, layer=layer)
        return events

    def _flood_events(self):
        """This cycle's floods of new source ids, new or with new counts (see new_sources)."""
        gate = self._new_sources
        if gate is None:
            return []
        gate.tick(self.clock())
        if gate.started:
            metrics.SOURCE_FLOODS.inc(gate.started)
            gate.started = 0
        self._gauge(metrics.SOURCE_FLOOD, 1 if gate.flooded else 0)
        return gate.events()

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
