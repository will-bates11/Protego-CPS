"""
Minimal thread-safe metrics with Prometheus text exposition.

Implemented here rather than with a client library to avoid a dependency for
a handful of counters and gauges. Label values come only from fixed sets
(layers, rejection reasons, severities), never from message content, so the
number of series stays small.
"""

import threading

_lock = threading.Lock()
_metrics: dict[str, "_Metric"] = {}


def _escape(value):
    # Prometheus label values escape backslash, newline and double quote.
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class _Metric:
    kind = ""

    def __init__(self, name, help_text, labels=()):
        self.name = name
        self.help = help_text
        self.labels = tuple(labels)
        self._values = {}

    def _key(self, labels):
        if set(labels) != set(self.labels):
            raise ValueError(f"{self.name} expects labels {self.labels}, got {sorted(labels)}")
        return tuple(str(labels[name]) for name in self.labels)

    def value(self, **labels):
        with _lock:
            return self._values.get(self._key(labels), 0)

    def render(self):
        lines = [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} {self.kind}"]
        with _lock:
            items = sorted(self._values.items())
        for key, value in items:
            if self.labels:
                pairs = ",".join(
                    f'{name}="{_escape(v)}"' for name, v in zip(self.labels, key, strict=True)
                )
                lines.append(f"{self.name}{{{pairs}}} {value}")
            else:
                lines.append(f"{self.name} {value}")
        return lines


class Counter(_Metric):
    kind = "counter"

    def inc(self, amount=1, **labels):
        if amount < 0:
            raise ValueError("counters only increase")
        key = self._key(labels)
        with _lock:
            self._values[key] = self._values.get(key, 0) + amount


class Gauge(_Metric):
    kind = "gauge"

    def set(self, value, **labels):
        key = self._key(labels)
        with _lock:
            self._values[key] = value

    def _matches(self, key, match):
        return all(key[self.labels.index(name)] == str(v) for name, v in match.items())

    def matching(self, **match):
        """:return: Values of the series whose labels include `match`."""
        with _lock:
            return [value for key, value in self._values.items() if self._matches(key, match)]

    def clear(self, **match):
        """Remove the series whose labels include `match`, for example an old key_id."""
        with _lock:
            for key in [key for key in self._values if self._matches(key, match)]:
                del self._values[key]


def _register(metric):
    with _lock:
        _metrics[metric.name] = metric
    return metric


def counter(name, help_text, labels=()):
    return _register(Counter(name, help_text, labels))


def gauge(name, help_text, labels=()):
    return _register(Gauge(name, help_text, labels))


def render():
    """Return all metrics in Prometheus text format."""
    with _lock:
        metrics = [_metrics[name] for name in sorted(_metrics)]
    lines = []
    for metric in metrics:
        lines.extend(metric.render())
    return "\n".join(lines) + "\n"


def reset():
    """Clear all recorded values (tests only)."""
    with _lock:
        for metric in _metrics.values():
            metric._values.clear()


# Ingestion
MESSAGES_CONSUMED = counter(
    "protego_messages_consumed_total", "Kafka messages consumed.", ["layer"]
)
MESSAGES_REJECTED = counter(
    "protego_messages_rejected_total", "Messages rejected by validation.", ["layer", "reason"]
)
RECORDS_STORED = counter("protego_records_stored_total", "Records written to storage.", ["layer"])
RECORDS_DUPLICATE = counter(
    "protego_records_duplicate_total",
    "Redelivered Kafka messages whose records were already stored.",
    ["layer"],
)
EVENT_TIMES_REPLACED = counter(
    "protego_event_times_replaced_total",
    "Records stored at the ingest time because their event time was out of bounds.",
    ["layer", "reason"],
)
RECORDS_LATE = counter(
    "protego_records_late_total",
    "Records kept with an event time more than one correlation window before ingestion.",
    ["layer"],
)
LAST_BATCH_STORED = gauge(
    "protego_last_batch_stored_timestamp_seconds",
    "Unix time of the last stored batch.",
    ["layer"],
)
CONSUMER_UP = gauge(
    "protego_consumer_up", "1 while the layer's Kafka consumer is running.", ["layer"]
)

# Detection
MODEL_LOADED = gauge(
    "protego_model_loaded",
    "1 when a verified model is in use, labelled with the id of the key that signed it.",
    ["layer", "key_id"],
)
CLASS_MODEL_LOADED = gauge(
    "protego_class_model_loaded",
    "1 when a verified model for a device class is in use.",
    ["layer", "device_class", "key_id"],
)
LAYER_READY = gauge(
    "protego_layer_ready",
    "1 while a verified model is in use that makes the layer ready for detection.",
    ["layer"],
)
MODEL_TRAINED = gauge(
    "protego_model_trained_timestamp_seconds",
    "Unix time the model in use was trained.",
    ["layer"],
)
MODEL_FILE_ALTERED = gauge(
    "protego_model_file_altered",
    "Model files in use that no longer match their signed manifest on disk.",
    ["layer"],
)
MODEL_REJECTED = counter(
    "protego_model_rejected_total",
    "Model files that failed verification or checks, or whose key was revoked.",
    ["layer", "reason"],
)
RECORDS_SCORED = counter("protego_records_scored_total", "Records scored.", ["layer"])
RECORDS_UNSCORED = counter(
    "protego_records_unscored_total",
    "Records no loaded model can score: their device class has its own fields and no model, "
    "or the layer has no shared model.",
    ["layer"],
)
RELATION_ROUNDED = counter(
    "protego_relation_rounded_records_total",
    "Records scored by relation models whose readings were reported more coarsely than in "
    "training.",
    ["layer"],
)
RELATION_OUTSIDE = counter(
    "protego_relation_outside_records_total",
    "Records scored by relation models with readings outside the training regime, whose "
    "relation errors were reduced by what those readings can explain.",
    ["layer"],
)
OUTSIDE_TRAINING = counter(
    "protego_records_outside_training_total",
    "Records scored with a reading outside the range of the model's training data.",
    ["layer"],
)
SOURCES_OUTSIDE_TRAINING = gauge(
    "protego_sources_outside_training",
    "Sources whose records keep running outside the model's training range "
    "(TRAINING_RANGE_WARN_SHARE over TRAINING_RANGE_WARN_MINUTES).",
    ["layer"],
)
RECORD_ANOMALIES = counter(
    "protego_record_anomalies_total", "Records scored as anomalous.", ["layer"]
)
FINDINGS = counter("protego_findings_total", "Findings stored.", ["severity", "correlated"])
RECORDS_REPEATED = counter(
    "protego_records_repeated_total",
    "Records repeating earlier records of their source: replayed readings.",
    ["layer"],
)
RECORDS_BEYOND_LIMITS = counter(
    "protego_records_beyond_limits_total",
    "Records with a reading beyond its field's configured physical limits.",
    ["layer"],
)
RECORDS_OUTSIDE_RANGE = counter(
    "protego_records_outside_range_total",
    "Records with a reading outside the training range of a field with a range alert.",
    ["layer"],
)
RECORDS_STUCK = counter(
    "protego_records_stuck_total",
    "Records with a field that has held its value for longer than it ever did in training.",
    ["layer"],
)
RECORDS_DISAGREEING = counter(
    "protego_records_disagreeing_total",
    "Records in which two paired fields disagree by more than they ever did in training.",
    ["layer"],
)
RECORDS_UNEXPLAINED = counter(
    "protego_records_unexplained_total",
    "Records with a reading that the other fields do not explain (see cross_check).",
    ["layer"],
)
SOURCES_SILENT = gauge(
    "protego_sources_silent",
    "Sources sending nothing in the layer while records keep arriving from elsewhere.",
    ["layer"],
)
SOURCE_SILENCES = counter(
    "protego_source_silences_total",
    "Times a source was found to have stopped sending in the layer.",
    ["layer"],
)
FEED_LOST = gauge(
    "protego_feed_lost",
    "1 while no records of the layer have arrived for FEED_LOSS_WINDOWS windows.",
    ["layer"],
)
FEED_LOSSES = counter(
    "protego_feed_losses_total",
    "Times the records of a layer stopped arriving altogether.",
    ["layer"],
)
RECORDS_SCORING_FAILED = counter(
    "protego_records_scoring_failed_total",
    "Stored records skipped because scoring them raised an error.",
    ["layer"],
)
SOURCE_FLOOD = gauge(
    "protego_source_flood",
    "1 while records of new source ids beyond DETECT_MAX_NEW_SOURCES are not judged.",
)
SOURCE_FLOODS = counter(
    "protego_source_floods_total",
    "Times more new source ids appeared within a window than DETECT_MAX_NEW_SOURCES allows.",
)
SOURCE_FLOOD_RECORDS = counter(
    "protego_source_flood_records_total",
    "Records not judged: their source id was new and DETECT_MAX_NEW_SOURCES for the window "
    "was used up.",
    ["layer"],
)
FINDING_REVISIONS = counter(
    "protego_finding_revisions_total",
    "Stored findings revised by later evidence; escalated when severity rose.",
    ["escalated"],
)
INCIDENTS = counter(
    "protego_incidents_total",
    "Findings grouped into incidents: opened a new incident, or joined an open one.",
    ["event"],
)
DETECTION_BACKLOG = gauge(
    "protego_detection_backlog",
    "1 while detection is catching up on stored records of a layer.",
    ["layer"],
)
DETECTION_LAG = gauge(
    "protego_detection_lag_seconds",
    "How far window closing is held behind the clock while catching up; 0 when caught up.",
)
DETECTION_CYCLES = counter("protego_detection_cycles_total", "Detection cycles completed.")
SHARDS_OWNED = gauge(
    "protego_detection_shards_owned", "Shards of the sources this detection instance detects."
)
UNOWNED_SHARDS = gauge(
    "protego_unowned_shards",
    "Shards no detection instance has held for longer than two lease periods; their "
    "sources are not being detected.",
)
DETECTION_INSTANCES = gauge(
    "protego_detection_instances", "Detection instances running, as last seen by this one."
)
LEASES_LOST = counter(
    "protego_detection_leases_lost_total",
    "Shards this instance lost to another because its lease expired.",
)
LEASE_FAILURES = counter(
    "protego_detection_lease_failures_total", "Lease renewals that failed (database errors)."
)
LAST_LEASE_RENEWAL = gauge(
    "protego_detection_last_lease_renewal_timestamp_seconds",
    "Unix time this detection instance last renewed its leases.",
)
LAST_CYCLE = gauge(
    "protego_last_detection_cycle_timestamp_seconds",
    "Unix time of the last completed detection cycle.",
)

# Bridges (see protego_cps.bridge)
BRIDGE_MESSAGES = counter(
    "protego_bridge_messages_total",
    "Messages a bridge received: produced to Kafka, or dropped with the reason.",
    ["bridge", "outcome"],
)
BRIDGE_CONNECTED = gauge(
    "protego_bridge_connected", "1 while a bridge is connected to its source.", ["bridge"]
)
BRIDGE_CONNECT_FAILURES = counter(
    "protego_bridge_connect_failures_total",
    "Attempts of a bridge to connect to its source that failed, by reason.",
    ["bridge", "reason"],
)
BRIDGE_LAST_PRODUCED = gauge(
    "protego_bridge_last_produced_timestamp_seconds",
    "Unix time a bridge last produced a record to Kafka.",
    ["bridge"],
)

# Alerts
ALERTS_PUBLISHED = counter("protego_alerts_published_total", "Alerts published to Kafka.")
ALERTS_DELIVERED = counter(
    "protego_alerts_delivered_total",
    "Alerts a destination accepted (kafka, syslog or stix).",
    ["exporter"],
)
ALERT_DELIVERY_ERRORS = counter(
    "protego_alert_delivery_errors_total",
    "Failed attempts to deliver alerts, per destination; they are retried.",
    ["exporter"],
)
ALERTS_PENDING = gauge(
    "protego_alerts_pending", "Alerts stored but not yet delivered.", ["exporter"]
)
ALERT_OLDEST_PENDING = gauge(
    "protego_alert_oldest_pending_seconds",
    "Age of the oldest alert not yet delivered; 0 when none is pending.",
    ["exporter"],
)
ALERTS_EXPIRED = counter(
    "protego_alerts_expired_total",
    "Alerts dropped without delivery because they were older than ALERT_MAX_AGE_HOURS.",
    ["exporter"],
)
ALERTS_FAILED = counter(
    "protego_alerts_failed_total",
    "Alerts the destination rejected as invalid; they are not retried.",
    ["exporter"],
)
ALERT_ERRORS = counter(
    "protego_alert_errors_total", "Failed attempts to deliver an alert; they are retried."
)
