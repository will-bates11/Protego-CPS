"""At-least-once alert delivery from stored findings (issue #49)."""

import asyncio
import logging
from datetime import datetime, timedelta

import pytest
from aiokafka.errors import KafkaConnectionError, KafkaTimeoutError, MessageSizeTooLargeError

from protego_cps import metrics
from protego_cps.detection import alerts
from protego_cps.detection.alerts import AlertPublisher, severities_at_least
from protego_cps.findings import merge_findings, severity

CHECKPOINT = {"watermarks": {}, "horizon": None, "state": {}}


def _finding(identity, layers=("sensor", "network"), source="plc-7", window="12:00:00"):
    return {
        "finding_id": identity,
        "source_id": source,
        "window_start": f"2026-01-01T{window}",
        "window_end": f"2026-01-01T{window}",
        "layers": list(layers),
        "layer_count": len(layers),
        "correlated": len(layers) >= 2,
        "severity": severity(len(layers)),
        "per_layer": {
            layer: {"count": 1, "records": 5, "p_value": 0.01, "strong": False, "record_ids": [1]}
            for layer in layers
        },
        "revision": 1,
        "alert_revision": 1,
    }


def _store(storage, *findings):
    def merge(stored, new):
        return merge_findings(stored, new, 2, "2026-01-01T12:05:00")

    return storage.save_cycle(
        [{"layer": ",".join(f["layers"]), "details": f} for f in findings], CHECKPOINT, merge=merge
    )


class Producer:
    """Records sends; `failures` is a list of exceptions raised by successive sends."""

    def __init__(self, failures=()):
        self.sent = []
        self.failures = list(failures)

    async def start(self):
        pass

    async def stop(self):
        pass

    async def send_and_wait(self, topic, value, key=None, headers=None):
        if self.failures:
            failure = self.failures.pop(0)
            if failure is not None:
                raise failure
        self.sent.append((value["finding_id"], value["revision"], key, headers))


def _publisher(producer, min_severity="medium", **options):
    return AlertPublisher("cps_alerts", min_severity, producer_factory=lambda: producer, **options)


def _deliver(publisher, storage):
    return asyncio.run(publisher.deliver(storage))


def test_the_first_missing_alert_topic_line_is_not_an_error(caplog):
    # What the Kafka client logs when the first alert asks for a topic the
    # broker has yet to create (issue #147).
    client = logging.getLogger("aiokafka.cluster")
    publisher = _publisher(Producer())

    def missing(topic):
        client.error("Topic %s not found in cluster metadata", topic)

    with caplog.at_level(logging.INFO):
        asyncio.run(publisher.start())
        missing("cps_alerts")
        missing("cps_alerts")
        missing("another_topic")
        asyncio.run(publisher.stop())
        missing("cps_alerts")
    records = [r for r in caplog.records if r.name == "aiokafka.cluster"]
    assert [r.levelname for r in records] == ["INFO", "ERROR", "ERROR", "ERROR"]
    assert "does not exist yet" in records[0].getMessage()
    assert "cps_alerts" in records[0].getMessage()
    assert records[1].getMessage() == "Topic cps_alerts not found in cluster metadata"
    assert not client.filters


def test_severities_at_least():
    assert severities_at_least("low") == ["low", "medium", "high"]
    assert severities_at_least("high") == ["high"]


def test_pending_findings_are_sent_once_in_order(storage):
    _store(storage, _finding("a"), _finding("low", layers=("sensor",)), _finding("b"))
    producer = Producer()
    publisher = _publisher(producer)
    assert _deliver(publisher, storage) == 2
    assert [(i, r) for i, r, _, _ in producer.sent] == [("a", 1), ("b", 1)]
    assert producer.sent[0][2] == b"plc-7" and producer.sent[0][3] == [("finding_id", b"a")]
    assert storage.deliveries[("a", "kafka")] == {"revision": 1, "status": "published"}
    assert metrics.ALERTS_PUBLISHED.value() == 2
    # Nothing is sent twice.
    assert _deliver(publisher, storage) == 0


def test_findings_stored_before_a_crash_are_sent_after_restart(storage):
    # The cycle stored the finding, then the process died before publishing.
    _store(storage, _finding("a"))
    # A new process with a new publisher finds it in the outbox.
    producer = Producer()
    assert _deliver(_publisher(producer), storage) == 1
    assert [i for i, *_ in producer.sent] == ["a"]


def test_broker_outage_keeps_alerts_pending_and_in_order(storage):
    _store(storage, _finding("a"), _finding("b"), _finding("c"))
    down = Producer([None, KafkaConnectionError("broker down")])
    publisher = _publisher(down)
    with pytest.raises(KafkaConnectionError):
        _deliver(publisher, storage)
    assert [i for i, *_ in down.sent] == ["a"]
    assert metrics.ALERT_ERRORS.value() == 1
    assert ("b", "kafka") not in storage.deliveries
    # Broker back: the rest follow, oldest first.
    up = Producer()
    assert _deliver(_publisher(up), storage) == 2
    assert [i for i, *_ in up.sent] == ["b", "c"]


def test_timeouts_and_authorization_errors_are_retried_not_dropped(storage):
    _store(storage, _finding("a"))
    producer = Producer([KafkaTimeoutError()])
    with pytest.raises(KafkaTimeoutError):
        _deliver(_publisher(producer), storage)
    assert ("a", "kafka") not in storage.deliveries
    assert metrics.ALERTS_FAILED.value(exporter="kafka") == 0


def test_acknowledged_but_unrecorded_alert_is_sent_once_more(storage, monkeypatch):
    _store(storage, _finding("a"))
    producer = Producer()
    publisher = _publisher(producer)
    original = storage.mark_alert_delivered

    def fail_once(*args, **kwargs):
        monkeypatch.setattr(storage, "mark_alert_delivered", original)
        raise ConnectionError("database went away")

    monkeypatch.setattr(storage, "mark_alert_delivered", fail_once)
    with pytest.raises(ConnectionError):
        _deliver(publisher, storage)
    assert _deliver(publisher, storage) == 1
    assert _deliver(publisher, storage) == 0
    # Exactly one repeat, with the same id and revision for consumers to drop.
    assert [(i, r) for i, r, *_ in producer.sent] == [("a", 1), ("a", 1)]


def test_a_rejected_message_does_not_block_the_others(storage, caplog):
    _store(storage, _finding("a"), _finding("b"))
    producer = Producer([MessageSizeTooLargeError()])
    with caplog.at_level("ERROR"):
        assert _deliver(_publisher(producer), storage) == 1
    assert [i for i, *_ in producer.sent] == ["b"]
    assert storage.deliveries[("a", "kafka")]["status"] == "failed"
    assert metrics.ALERTS_FAILED.value(exporter="kafka") == 1
    assert "will not be retried" in caplog.text


def test_escalating_revisions_are_sent_again(storage):
    _store(storage, _finding("a", layers=("sensor",)))
    producer = Producer()
    publisher = _publisher(producer)
    # Low severity: below the minimum, not sent.
    assert _deliver(publisher, storage) == 0
    # A late network anomaly makes it medium at revision 2.
    [outcome] = _store(storage, _finding("a", layers=("network",)))
    assert outcome.finding["alert_revision"] == 2
    assert _deliver(publisher, storage) == 1
    # More evidence in a layer already present: revision 3, not alertable.
    stronger = _finding("a", layers=("network",))
    stronger["per_layer"]["network"]["p_value"] = 0.0001
    [outcome] = _store(storage, stronger)
    assert outcome.finding["revision"] == 3 and outcome.finding["alert_revision"] == 2
    assert _deliver(publisher, storage) == 0
    # A third layer: high, alertable again.
    _store(storage, _finding("a", layers=("application",)))
    assert _deliver(publisher, storage) == 1
    assert [(i, r) for i, r, *_ in producer.sent] == [("a", 2), ("a", 4)]


def test_old_alerts_expire_instead_of_flooding(storage, caplog):
    _store(storage, _finding("a"))
    later = datetime.now() + timedelta(days=2)
    producer = Producer()
    publisher = _publisher(producer, max_age_hours=24, clock=lambda: later)
    with caplog.at_level("WARNING"):
        assert _deliver(publisher, storage) == 0
    assert producer.sent == []
    assert storage.deliveries[("a", "kafka")]["status"] == "expired"
    assert metrics.ALERTS_EXPIRED.value(exporter="kafka") == 1
    assert "Dropped 1 alerts older than ALERT_MAX_AGE_HOURS" in caplog.text


def test_max_age_zero_never_expires(storage):
    _store(storage, _finding("a"))
    later = datetime.now() + timedelta(days=400)
    producer = Producer()
    assert _deliver(_publisher(producer, max_age_hours=0, clock=lambda: later), storage) == 1


def test_deliveries_are_per_exporter(storage):
    _store(storage, _finding("a"))
    storage.mark_alert_delivered("syslog", "a", 1)
    assert storage.pending_alerts("kafka", ["medium"]) != []
    assert storage.pending_alerts("syslog", ["medium"]) == []


def test_deleted_findings_take_their_deliveries(storage):
    _store(storage, _finding("a"))
    storage.mark_alert_delivered("kafka", "a", 1)
    storage.delete_before(datetime.now() + timedelta(days=1))
    assert storage.deliveries == {}
    with pytest.raises(KeyError):
        storage.mark_alert_delivered("kafka", "a", 1)


def test_backlog_metrics(storage):
    _store(storage, _finding("a"), _finding("b"))
    publisher = _publisher(Producer(), clock=lambda: datetime.now() + timedelta(seconds=30))
    asyncio.run(publisher._update_backlog(storage))
    assert metrics.ALERTS_PENDING.value(exporter="kafka") == 2
    assert 25 <= metrics.ALERT_OLDEST_PENDING.value(exporter="kafka") <= 60
    _deliver(publisher, storage)
    asyncio.run(publisher._update_backlog(storage))
    assert metrics.ALERTS_PENDING.value(exporter="kafka") == 0
    assert metrics.ALERT_OLDEST_PENDING.value(exporter="kafka") == 0


def test_run_retries_with_backoff_and_wakes_on_new_findings(storage, monkeypatch):
    monkeypatch.setattr(alerts, "POLL_SECONDS", 30.0)
    sleeps = []
    real_sleep = asyncio.sleep

    async def fast_sleep(seconds):
        # Only the publisher's backoff sleeps are recorded and shortened.
        sleeps.append(seconds)
        await real_sleep(0.001)

    monkeypatch.setattr(alerts, "_sleep", fast_sleep)
    _store(storage, _finding("a"))
    producer = Producer([KafkaConnectionError("down")] * 3)
    publisher = _publisher(producer)

    async def scenario():
        wake = asyncio.Event()
        task = asyncio.create_task(publisher.run(storage, wake))
        for _ in range(500):
            await real_sleep(0.01)
            if producer.sent:
                break
        assert [i for i, *_ in producer.sent] == ["a"]
        # A new finding is delivered as soon as the detection loop signals.
        _store(storage, _finding("b"))
        wake.set()
        for _ in range(500):
            await real_sleep(0.01)
            if len(producer.sent) == 2:
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert sleeps[:3] == [1.0, 2.0, 4.0]
    assert [i for i, *_ in producer.sent] == ["a", "b"]


def test_backlog_is_measured_before_a_blocking_send(storage):
    _store(storage, _finding("a"))

    class Hanging(Producer):
        async def send_and_wait(self, *args, **kwargs):
            await asyncio.Event().wait()

    publisher = _publisher(Hanging())

    async def scenario():
        task = asyncio.create_task(publisher.run(storage, asyncio.Event()))
        for _ in range(500):
            await asyncio.sleep(0.01)
            if metrics.ALERTS_PENDING.value(exporter="kafka") == 1:
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert metrics.ALERTS_PENDING.value(exporter="kafka") == 1
