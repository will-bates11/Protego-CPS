"""
Publish findings as alerts to a Kafka topic (ALERT_TOPIC).

Alerts are published after the finding is stored in cps_data.anomalies, so
the database is the record of truth. A failed publish is logged and counted
(protego_alert_errors_total) but does not stop detection.

Alert format (JSON, UTF-8), keyed by source_id so a source's alerts stay in
order on one partition, with a "finding_id" header. A finding is published
when it is first stored, and again (with a higher revision) only when later
evidence raises its severity or makes it correlated; consumers deduplicate
on (finding_id, revision):

    {
      "schema": "protego-cps.alert.v1",
      "finding_id": "...",            stable per source, window and correlation mode
      "revision": 1,                  increases when later evidence raises severity
      "detected_at": "...",           ISO 8601, UTC
      "source_id": "plc-7",
      "device_class": "pump",         from DEVICE_CLASSES_FILE; null when unclassified
      "severity": "high",             low, medium or high
      "correlated": true,
      "window_start": "...", "window_end": "...",
      "layers": ["sensor", "network"],
      "per_layer": {layer: {count, records, min_score, p_value, strong, record_ids}},
      "model_versions": {layer: trained_at}   of the model that scored each layer
    }

New fields may be added within v1; a change to existing fields gets a new
schema name.
"""

import logging
from typing import Any

from protego_cps import metrics

logger = logging.getLogger(__name__)

ALERT_SCHEMA = "protego-cps.alert.v1"
_RANK = {"low": 0, "medium": 1, "high": 2}
_FIELDS = (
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
    "per_layer",
    "model_versions",
)


def should_alert(finding: dict[str, Any], min_severity: str) -> bool:
    return _RANK[finding["severity"]] >= _RANK[min_severity]


def build_alert(finding: dict[str, Any]) -> dict[str, Any]:
    alert: dict[str, Any] = {"schema": ALERT_SCHEMA}
    for field in _FIELDS:
        alert[field] = finding.get(field)
    return alert


class AlertPublisher:
    def __init__(self, topic, min_severity, producer_factory=None):
        self.topic = topic
        self.min_severity = min_severity
        if producer_factory is None:
            from protego_cps.kafka_client import create_producer

            producer_factory = create_producer
        self._producer = producer_factory()

    async def start(self):
        await self._producer.start()
        logger.info("Publishing %s+ findings to Kafka topic %s", self.min_severity, self.topic)

    async def stop(self):
        await self._producer.stop()

    async def publish(self, findings):
        """Publish the findings that meet the minimum severity. :return: number sent."""
        sent = 0
        for finding in findings:
            if not should_alert(finding, self.min_severity):
                continue
            alert = build_alert(finding)
            try:
                await self._producer.send_and_wait(
                    self.topic,
                    alert,
                    key=str(alert["source_id"]).encode("utf-8"),
                    headers=[("finding_id", str(alert["finding_id"] or "").encode("ascii"))],
                )
            except Exception as e:
                metrics.ALERT_ERRORS.inc()
                logger.error(
                    "Failed to publish %s alert for %s window %s: %s",
                    alert["severity"],
                    alert["source_id"],
                    alert["window_start"],
                    e,
                )
                continue
            metrics.ALERTS_PUBLISHED.inc()
            sent += 1
        return sent
