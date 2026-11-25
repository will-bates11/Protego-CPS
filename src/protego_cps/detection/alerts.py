"""
Publish findings as alerts to a Kafka topic (ALERT_TOPIC).

Alerts are delivered from the findings stored in cps_data.anomalies (an
outbox): the database is the record of truth, and a crash or broker outage
delays alerts instead of losing them. Delivery problems are logged, counted
and retried; they never stop detection.

Alert format (JSON, UTF-8), keyed by source_id so a source's alerts stay in
order on one partition (feed events by "feed:" and their layer, source floods
by "flood"), with a
"finding_id" header. A source's findings close
together in time form one incident (see protego_cps.incidents), and a finding
is published only when it opens an incident or raises the incident's
severity or makes it correlated, when it is stored or when a later revision
of it does; the other findings are stored only. With
ALERT_INCIDENT_GAP_WINDOWS off, every finding is published when it is first
stored, and again (with a higher revision) when later evidence raises its
severity or makes it correlated. Consumers deduplicate on
(finding_id, revision):

    {
      "schema": "protego-cps.alert.v1",
      "kind": "anomaly",              "anomaly", or for the feed of a whole layer
                                      "feed_lost" or "feed_restored", or
                                      "source_flood" (both below)
      "finding_id": "...",            stable per source, window and correlation mode
      "revision": 1,                  increases when later evidence raises severity
      "detected_at": "...",           ISO 8601, UTC
      "source_id": "plc-7",
      "device_class": "pump",         from DEVICE_CLASSES_FILE; null when unclassified
      "severity": "high",             low, medium or high
      "correlated": true,
      "window_start": "...", "window_end": "...",
      "layers": ["sensor", "network"],
      "silent_layers": ["application"],  layers the source sent nothing in during the
                                      window while records kept arriving from other
                                      sources or layers; they count towards severity
      "linked_layers": ["sensor"],    layers significant in the source's findings in
                                      nearby windows (CORRELATION_LOOKBACK_WINDOWS);
                                      they count towards correlated and severity
      "linked_findings": ["..."],     the finding_ids they come from
      "per_layer": {layer: {count, records, min_score, p_value, strong, repeated,
                            beyond_limits, record_ids}},
      "model_versions": {layer: trained_at},  of the model that scored each layer
      "model_runs": {layer: run_id},  the training run of that model (verify it with
                                      `protego-cps verify-model`); null for a model
                                      trained before runs were recorded
      "incident_id": "...",           the incident the finding belongs to; null when
                                      ALERT_INCIDENT_GAP_WINDOWS is off
      "alert_reason": "opened"        the finding opened its incident, or "escalated":
                                      it raised the incident's severity or made it
                                      correlated; null when incidents are off
    }

A feed event (see protego_cps.detection.feed) reports that no record of a
layer has arrived for FEED_LOSS_WINDOWS windows ("feed_lost", severity high),
and then that records arrive again ("feed_restored", severity low). It has
source_id, device_class and incident_id null, the layer in "layers", the
time without records as its window (to when the loss was noticed, or to when
records came back), alert_reason equal to its kind, and "feed_id": the
finding_id of the loss, shared by its recovery. Feed events are alerted on
each, outside incidents, and delivered whatever ALERT_MIN_SEVERITY is, so a
recovery always follows its loss. Alerts of findings stored before kinds
existed say "anomaly".

A source flood (see protego_cps.detection.new_sources) reports that more
source ids never seen before appeared than DETECT_MAX_NEW_SOURCES allows per
window, and that records of the further ones are not judged ("source_flood",
severity high). It has source_id, device_class, incident_id and feed_id
null, the layers with refused records in "layers", the time from the first
refused record to the latest as its window, alert_reason "source_flood", and
"flood": {"records" and "records_by_layer" (refused so far), "sources"
(distinct ids refused so far; a lower bound when "sources_exact" is false),
"sample_sources" (up to 10 of them) and "max_new_sources"}. It is alerted on
once, outside incidents, when the flood is noticed; the stored finding keeps
counting until the flood ends. "flood" is null for every other kind.

A scoring failure reports stored records the detection service could not
score, because scoring them raised an error: they were skipped, and every
other record was scored ("scoring_failed", severity high). It has source_id,
device_class, incident_id and feed_id null, the layer in "layers", the event
times of the first and last such record as its window, alert_reason
"scoring_failed", and "unscored": {"records" (how many), "sources" (how many
sources sent them), "sample_sources" and "record_ids" (up to 10 of each) and
"errors" (the types of the errors, never their text)}. There is one per layer
and detection cycle with such records, alerted on once, outside incidents.
"unscored" is null for every other kind.

New fields may be added within v1; a change to existing fields gets a new
schema name.
"""

import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from aiokafka.errors import (
    CorruptRecordException,
    MessageSizeTooLargeError,
    RecordTooLargeError,
)

from protego_cps import metrics
from protego_cps.findings import (
    ANOMALY,
    FEED_KINDS,
    SCORING_FAILED,
    SOURCE_FLOOD,
    is_feed_event,
)

logger = logging.getLogger(__name__)
# The Kafka client module that logs topics missing from the cluster metadata.
KAFKA_CLUSTER_LOGGER = "aiokafka.cluster"

ALERT_SCHEMA = "protego-cps.alert.v1"
_RANK = {"low": 0, "medium": 1, "high": 2}
_FIELDS = (
    "kind",
    "finding_id",
    "revision",
    "detected_at",
    "source_id",
    "device_class",
    "severity",
    "correlated",
    "window_start",
    "window_end",
    "layers",
    "silent_layers",
    "linked_layers",
    "linked_findings",
    "per_layer",
    "model_versions",
    "model_runs",
    "incident_id",
    "alert_reason",
    "feed_id",
    "flood",
    "unscored",
)


def should_alert(finding: dict[str, Any], min_severity: str) -> bool:
    """Whether an exporter with this minimum severity delivers the finding; feed events always."""
    return is_feed_event(finding) or _RANK[finding["severity"]] >= _RANK[min_severity]


def build_alert(finding: dict[str, Any]) -> dict[str, Any]:
    alert: dict[str, Any] = {"schema": ALERT_SCHEMA}
    for field in _FIELDS:
        alert[field] = finding.get(field)
    alert["kind"] = alert["kind"] or ANOMALY
    return alert


def alert_key(alert: dict[str, Any]) -> str:
    """
    The partition key: the source; for a feed event or a scoring failure its
    layer, for a source flood "flood".
    """
    if alert.get("source_id") is None and alert.get("kind") == SOURCE_FLOOD:
        return "flood"
    if alert.get("source_id") is None and alert.get("kind") == SCORING_FAILED:
        return "scoring:" + ",".join(alert.get("layers") or [])
    if alert.get("source_id") is None and alert.get("kind") in FEED_KINDS:
        return "feed:" + ",".join(alert.get("layers") or [])
    return str(alert["source_id"])


def severities_at_least(min_severity: str) -> list[str]:
    """The severities an exporter with this minimum delivers."""
    return [name for name, rank in _RANK.items() if rank >= _RANK[min_severity]]


# Errors caused by the message itself: retrying cannot succeed, so the alert is
# marked failed instead of blocking those behind it. Everything else (broker
# down, timeouts, authorization) is retried, since giving up on those would
# silently drop alerts during an outage or a misconfiguration.
MESSAGE_ERRORS: tuple[type[BaseException], ...] = (
    MessageSizeTooLargeError,
    RecordTooLargeError,
    CorruptRecordException,
    TypeError,
    ValueError,
)
# Alerts read from storage per query.
DELIVERY_BATCH = 100
# How often the outbox is checked when the detection loop has not signalled.
POLL_SECONDS = 5.0
MAX_BACKOFF_SECONDS = 60.0


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


# Backoff sleep, replaceable in tests without patching asyncio itself.
_sleep = asyncio.sleep


async def _wait(wake: asyncio.Event) -> None:
    """Until the next detection cycle stored findings, or POLL_SECONDS."""
    try:
        await asyncio.wait_for(wake.wait(), timeout=POLL_SECONDS)
    except TimeoutError:
        pass
    wake.clear()


class OutboxExporter:
    """
    Deliver alerts from the alert outbox (cps_data.anomalies) to one
    destination, at least once.

    Findings are stored first; an exporter sends every finding whose alertable
    revision it has not delivered (see protego_cps.findings), oldest first,
    and records the delivery only once the destination accepted it. A crash or
    outage therefore delays alerts but does not lose them, and an alert
    accepted but not yet recorded may be sent once more with the same
    finding_id and revision. Each exporter has its own name and delivery
    records, so a slow destination never holds back another, or detection.

    Subclasses set `exporter` and `destination` (for logs), implement
    _send(finding, alert) and may override _deliver_batch.

    With several detection instances, only the one holding the lead shard
    delivers (see protego_cps.detection.leases): `active` says whether this
    one does now. Two instances may both deliver briefly while the lead shard
    changes hands; deliveries stay at least once, never lost.
    """

    exporter = ""
    # Errors caused by the alert itself: it is marked failed instead of retried.
    message_errors: tuple[type[BaseException], ...] = (TypeError, ValueError)

    def __init__(self, min_severity, max_age_hours=24.0, clock=_utcnow):
        self.min_severity = min_severity
        self.severities = severities_at_least(min_severity)
        self.max_age = timedelta(hours=max_age_hours) if max_age_hours else None
        self.clock = clock
        self.active: Callable[[], bool] = lambda: True

    @property
    def destination(self) -> str:
        return self.exporter

    async def start(self):
        logger.info("Delivering %s+ findings to %s", self.min_severity, self.destination)

    async def stop(self):
        pass

    async def _send(self, finding, alert):
        raise NotImplementedError

    def _delivered(self, count=1):
        metrics.ALERTS_DELIVERED.inc(count, exporter=self.exporter)

    def _errored(self):
        metrics.ALERT_DELIVERY_ERRORS.inc(exporter=self.exporter)

    async def _mark(self, storage, finding, status="published"):
        revision = int(finding.get("alert_revision", finding.get("revision", 1)))
        await asyncio.to_thread(
            storage.mark_alert_delivered, self.exporter, finding["finding_id"], revision, status
        )

    async def _fail(self, storage, finding, error):
        metrics.ALERTS_FAILED.inc(exporter=self.exporter)
        logger.error(
            "%s rejected the alert for finding %s (%s); it will not be retried",
            self.destination,
            finding.get("finding_id"),
            error,
        )
        await self._mark(storage, finding, "failed")

    async def _deliver_batch(self, storage, batch) -> int:
        """
        Send a batch of pending findings, one alert each, recording each delivery.
        :return: Number of alerts sent.
        """
        sent = 0
        for finding in batch:
            alert = build_alert(finding)
            try:
                await self._send(finding, alert)
            except self.message_errors as e:
                await self._fail(storage, finding, e)
                continue
            except Exception:
                self._errored()
                raise
            await self._mark(storage, finding)
            self._delivered()
            sent += 1
        return sent

    async def _before_batch(self, storage):
        """Called before each batch is read; see SyslogExporter."""

    async def deliver(self, storage) -> int:
        """
        Send every pending alert, oldest first.
        :return: Number of alerts sent.
        :raises Exception: The first error that may succeed on retry; that alert and
            the ones after it stay pending.
        """
        if self.max_age is not None:
            expired = await asyncio.to_thread(
                storage.expire_alerts, self.exporter, self.severities, self.clock() - self.max_age
            )
            if expired:
                metrics.ALERTS_EXPIRED.inc(expired, exporter=self.exporter)
                logger.warning(
                    "Dropped %d alerts older than ALERT_MAX_AGE_HOURS without sending them to %s",
                    expired,
                    self.destination,
                )
        sent = 0
        while True:
            await self._before_batch(storage)
            batch = await asyncio.to_thread(
                storage.pending_alerts, self.exporter, self.severities, DELIVERY_BATCH
            )
            sent += await self._deliver_batch(storage, batch)
            if len(batch) < DELIVERY_BATCH:
                return sent

    async def _update_backlog(self, storage):
        count, oldest = await asyncio.to_thread(
            storage.alert_backlog, self.exporter, self.severities
        )
        metrics.ALERTS_PENDING.set(count, exporter=self.exporter)
        age = (self.clock() - oldest).total_seconds() if oldest is not None else 0.0
        metrics.ALERT_OLDEST_PENDING.set(max(age, 0.0), exporter=self.exporter)

    async def _measure(self, storage):
        try:
            await self._update_backlog(storage)
        except Exception as e:
            logger.debug("Could not measure the alert backlog: %s", e)

    async def run(self, storage, wake: asyncio.Event) -> None:
        """
        Deliver pending alerts until cancelled.

        Runs after each detection cycle (when `wake` is set) and at least every
        POLL_SECONDS. Errors are logged and retried with exponential backoff up
        to MAX_BACKOFF_SECONDS; they never stop detection.
        """
        backoff = 1.0
        while True:
            if not self.active():
                await _wait(wake)
                continue
            # Measured before delivering too: a send to an unreachable destination
            # can block for its timeout.
            await self._measure(storage)
            try:
                await self.deliver(storage)
                failed = False
            except Exception as e:
                failed = True
                logger.warning(
                    "Alert delivery to %s paused: %s: %s; retrying in %.0fs",
                    self.destination,
                    type(e).__name__,
                    e,
                    backoff,
                )
            await self._measure(storage)
            if failed:
                await _sleep(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
                continue
            backoff = 1.0
            await _wait(wake)


class _FirstMissingTopic(logging.Filter):
    """
    Lowers to INFO the Kafka client's first "Topic ... not found in cluster
    metadata" line for the alert topic (issue #147).

    On a broker that creates topics on first use, the first alert makes the
    client ask for a topic that does not exist yet; the client logs that at
    ERROR, the broker creates the topic and the alert is delivered. One such
    line is the expected start of a new deployment, not a failure. Every
    later one passes unchanged: where the topic is never created, the client
    keeps logging it at ERROR and delivery is retried and counted (see
    OutboxExporter.run).
    """

    MESSAGE = "Topic %s not found in cluster metadata"

    def __init__(self, topic: str):
        super().__init__()
        self.topic = topic
        self.seen = False

    def filter(self, record: logging.LogRecord) -> bool:
        if self.seen or record.msg != self.MESSAGE or record.args != (self.topic,):
            return True
        self.seen = True
        record.levelno, record.levelname = logging.INFO, "INFO"
        record.msg = (
            "Topic %s does not exist yet; a broker that creates topics on first use "
            "creates it now. If this is followed by errors, create the topic"
        )
        return True


class AlertPublisher(OutboxExporter):
    """
    Deliver findings from storage to a Kafka topic, at least once (see
    OutboxExporter). An alert acknowledged by the broker but not yet recorded
    may be sent once more with the same finding_id and revision, which
    consumers deduplicate on.
    """

    exporter = "kafka"
    message_errors = MESSAGE_ERRORS

    def __init__(
        self, topic, min_severity, producer_factory=None, max_age_hours=24.0, clock=_utcnow
    ):
        super().__init__(min_severity, max_age_hours, clock)
        self.topic = topic
        if producer_factory is None:
            from protego_cps.kafka_client import create_producer

            producer_factory = create_producer
        self._producer = producer_factory()
        self._client_log = logging.getLogger(KAFKA_CLUSTER_LOGGER)
        self._missing_topic = _FirstMissingTopic(topic)

    @property
    def destination(self) -> str:
        return f"Kafka topic {self.topic}"

    async def start(self):
        self._client_log.addFilter(self._missing_topic)
        await self._producer.start()
        logger.info("Publishing %s+ findings to Kafka topic %s", self.min_severity, self.topic)

    async def stop(self):
        try:
            await self._producer.stop()
        finally:
            self._client_log.removeFilter(self._missing_topic)

    def _delivered(self, count=1):
        super()._delivered(count)
        metrics.ALERTS_PUBLISHED.inc(count)

    def _errored(self):
        super()._errored()
        metrics.ALERT_ERRORS.inc()

    async def _send(self, finding, alert):
        await self._producer.send_and_wait(
            self.topic,
            alert,
            key=alert_key(alert).encode("utf-8"),
            headers=[("finding_id", str(alert["finding_id"] or "").encode("ascii"))],
        )
