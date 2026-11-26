"""
The MQTT bridge (issue #112): MQTT messages in, ingestion's Kafka messages out.

It subscribes to the topic filters of its mapping (see mqtt_mapping) and
never publishes. Each message becomes one record, or with a "readings"
subscription one reading that is combined with the source's others into a
record (see mqtt_combine). A record is checked exactly as ingestion will
check it (protego_cps.ingestion.consumer.parse_message), and
is produced to the layer's Kafka topic with its event time as the Kafka
timestamp, keyed by source_id.

Delivery is at least once. With QoS 1, a message is acknowledged to the
broker only after Kafka has accepted its record (or it was rejected), in the
order the messages arrived, as MQTT requires; the broker keeps the session,
and what is not yet acknowledged, while the bridge is down (a fixed client id,
no clean start). If the bridge stops between Kafka accepting a record and the
acknowledgement, the broker delivers the message again and the record reaches
Kafka twice. A single reading is acknowledged once it is held, so that the
broker keeps delivering the rest of its set: readings of sets still
incomplete when the bridge stops are lost, at most a window's worth. A full
queue blocks the MQTT network thread, so a slow Kafka
slows the broker down instead of losing messages.

A message that cannot become a record (malformed JSON, a missing or
non-numeric field, an invalid source_id or timestamp, too large) is counted,
acknowledged and dropped, logged once per batch and reason without its
contents. Failing to produce to Kafka stops the bridge with status 1, for its
supervisor to restart it; MQTT connection losses are retried with backoff.
"""

import asyncio
import concurrent.futures
import json
import logging
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from protego_cps import metrics
from protego_cps.bridge import sink_check
from protego_cps.bridge.mqtt_combine import Combiner
from protego_cps.bridge.mqtt_mapping import MqttMapping, Rejected, to_reading, to_record
from protego_cps.ingestion.consumer import MessageRejected, parse_message

logger = logging.getLogger(__name__)

BRIDGE = "mqtt"
# Messages received but not yet produced; beyond it, receiving waits.
QUEUE_SIZE = 1000
# Records produced to Kafka together, then acknowledged in order.
BATCH_SIZE = 200
# While connecting keeps failing for the same reason, it is logged this often.
FAILURE_LOG_SECONDS = 300.0
# Readings dropped from incomplete sets, and readings of tags the mapping does
# not name, can arrive steadily: they are logged together this often.
QUIET_LOG_SECONDS = 60.0
QUIET_REASONS = ("incomplete_set", "unmapped_tag")
# How often readings that waited too long are dropped while nothing arrives.
SWEEP_SECONDS = 1.0


def tls_context(mapping: MqttMapping) -> ssl.SSLContext:
    """TLS to the broker: its certificate verified against the CA file, host name checked."""
    broker = mapping.broker
    context = ssl.create_default_context(cafile=broker.ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if broker.cert_file:
        context.load_cert_chain(broker.cert_file, broker.key_file)
    return context


def create_client(mapping: MqttMapping, on_connect, on_disconnect, on_message):
    """A paho client for the mapping's broker, acknowledging messages by hand."""
    import paho.mqtt.client as mqtt
    from paho.mqtt.packettypes import PacketTypes
    from paho.mqtt.properties import Properties

    broker = mapping.broker
    v5 = broker.protocol == "5"
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=broker.client_id,
        protocol=mqtt.MQTTv5 if v5 else mqtt.MQTTv311,
        # 3.1.1: keep the session; 5 uses clean_start and the expiry below.
        clean_session=None if v5 else False,
        manual_ack=True,
    )
    if not broker.insecure_plaintext:
        client.tls_set_context(tls_context(mapping))
    if broker.username is not None:
        client.username_pw_set(broker.username, broker.password)
    client.reconnect_delay_set(min_delay=1, max_delay=60)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_message = on_message
    properties = None
    if v5:
        properties = Properties(PacketTypes.CONNECT)
        properties.SessionExpiryInterval = broker.session_expiry_seconds
    client.connect_async(
        broker.host,
        broker.port,
        keepalive=broker.keepalive_seconds,
        clean_start=False if v5 else mqtt.MQTT_CLEAN_START_FIRST_ONLY,
        properties=properties,
    )
    return client


def connect_failure(error: BaseException | None) -> tuple[str, str]:
    """
    Why a connection attempt failed, for the log and the metric.
    :return: (reason label, description). The description comes from the
        operating system or OpenSSL and holds no credentials.
    """
    if isinstance(error, ssl.SSLCertVerificationError):
        detail = getattr(error, "verify_message", None) or "verification failed"
        return "certificate", f"the broker's certificate was not accepted: {detail}"
    if isinstance(error, ssl.SSLError):
        # Not every SSLError carries OpenSSL's reason.
        reason = getattr(error, "reason", None) or type(error).__name__
        return "tls", f"TLS handshake failed: {reason}"
    if isinstance(error, socket.gaierror):
        return "name_resolution", f"the host name does not resolve: {error.strerror}"
    if isinstance(error, ConnectionRefusedError):
        return "refused", "connection refused"
    if isinstance(error, TimeoutError):
        return "timeout", "connection timed out"
    if isinstance(error, OSError):
        return "network", error.strerror or type(error).__name__
    return "unknown", "no reason given"


class MqttBridge:
    """
    :param producer: A started aiokafka producer (or one with its send and
        flush), serializing values as JSON.
    :param topics: Per layer, the Kafka topic (KAFKA_TOPIC_*).
    :param max_message_bytes: KAFKA_MAX_MESSAGE_BYTES, as ingestion checks it.
    :param client_factory: create_client, or a substitute in tests.
    """

    def __init__(
        self,
        mapping: MqttMapping,
        producer,
        topics: dict[str, str],
        max_message_bytes: int,
        client_factory: Callable[..., Any] = create_client,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.mapping = mapping
        self.producer = producer
        self.topics = topics
        self.max_message_bytes = max_message_bytes
        self.client_factory = client_factory
        self.clock = clock
        self.connected = threading.Event()
        # Set while the broker has accepted every subscription of this
        # connection: only from then on does it deliver to the bridge.
        self.subscribed = threading.Event()
        self._stopping = threading.Event()
        self._queue: asyncio.Queue | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._client: Any = None
        # Monotonic time of the last disconnection, and whether this process
        # has been connected before (see _on_connect).
        self._disconnected_at: float | None = None
        self._connected_before = False
        # The last connection failure logged, and when (see _on_connect_fail).
        self._failure_logged: tuple[str, float] | None = None
        self._combiner = Combiner()
        self._combining = any(s.readings is not None for s in mapping.subscriptions)
        # Per quiet reason: [count since the last log, first topic or source,
        # monotonic time of the last log].
        self._quiet: dict[str, list[Any]] = {}

    # MQTT network thread

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        if reason_code.is_failure:
            logger.error("MQTT broker refused the connection: %s", reason_code)
            return
        self.connected.set()
        self.subscribed.clear()
        self._failure_logged = None
        metrics.BRIDGE_CONNECTED.set(1, bridge=BRIDGE)
        logger.info(
            "Connected to MQTT broker %s:%d (session %s)",
            self.mapping.broker.host,
            self.mapping.broker.port,
            "resumed" if flags.session_present else "new",
        )
        if self._connected_before:
            away = time.monotonic() - (self._disconnected_at or time.monotonic())
            if flags.session_present:
                # What the broker queued meanwhile is delivered now, if it queues
                # for offline sessions; the bridge cannot tell what was dropped.
                logger.info("Reconnected to the MQTT broker after %.0f s", away)
            else:
                logger.warning(
                    "The MQTT broker did not keep the bridge's session over a disconnection "
                    "of %.0f s: messages published meanwhile were not delivered (broker "
                    "restarted without persistence, or the session expired)",
                    away,
                )
        self._connected_before = True
        client.subscribe([(s.topic, s.qos) for s in self.mapping.subscriptions])

    def _on_subscribe(self, client, userdata, mid, reason_codes, properties=None):
        """
        The broker's answer to the subscriptions, one reason code per topic
        filter in the order asked. A refused filter (no permission, a filter
        the broker does not accept) delivers nothing and the broker does not
        say so again, so it is reported here and keeps the bridge not ready.
        """
        filters = [s.topic for s in self.mapping.subscriptions]
        refused = [
            f"{topic[:200]} ({code})"
            for topic, code in zip(filters, reason_codes, strict=False)
            if code.is_failure
        ]
        if refused:
            logger.error(
                "The MQTT broker refused %d of %d subscription(s): %s. Nothing is delivered "
                "for them; check what this user may subscribe to on the broker",
                len(refused),
                len(filters),
                ", ".join(refused),
            )
            return
        self.subscribed.set()

    def _on_disconnect(self, client, userdata, flags, reason_code, properties=None):
        self.connected.clear()
        self.subscribed.clear()
        self._disconnected_at = time.monotonic()
        metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)
        if self._stopping.is_set():
            logger.info("Disconnected from MQTT broker (stopping)")
        else:
            logger.warning("Disconnected from MQTT broker (%s); reconnecting", reason_code)

    def _on_connect_fail(self, client, userdata):
        """
        A connection attempt failed before the broker answered: its certificate
        was not accepted, nothing listens there, the name does not resolve.
        paho retries with backoff and says nothing, so say why here: on the
        first failure, when the reason changes, and every FAILURE_LOG_SECONDS
        while it lasts.
        """
        # paho calls this while handling the socket's exception.
        reason, description = connect_failure(sys.exception())
        metrics.BRIDGE_CONNECT_FAILURES.inc(bridge=BRIDGE, reason=reason)
        now = time.monotonic()
        logged = self._failure_logged
        if logged is not None and logged[0] == description:
            if now - logged[1] < FAILURE_LOG_SECONDS:
                return
        self._failure_logged = (description, now)
        logger.warning(
            "Cannot connect to MQTT broker %s:%d: %s; retrying",
            self.mapping.broker.host,
            self.mapping.broker.port,
            description,
        )

    def _on_message(self, client, userdata, message):
        loop, queue = self._loop, self._queue
        if loop is None or queue is None or loop.is_closed():
            return
        item = (message.topic, bytes(message.payload), message.mid, message.qos, self.clock())
        try:
            future = asyncio.run_coroutine_threadsafe(queue.put(item), loop)
        except RuntimeError:
            return  # the loop is closing
        # Waits while the queue is full: the broker is slowed, nothing is lost.
        # When the bridge stops, the message stays unacknowledged and the
        # broker delivers it again.
        while True:
            try:
                future.result(timeout=0.5)
                return
            except concurrent.futures.TimeoutError:
                if self._stopping.is_set():
                    future.cancel()
                    return
            except (concurrent.futures.CancelledError, RuntimeError):
                return

    # Event loop

    def _note(self, reason: str, count: int, first: str | None) -> None:
        """Count dropped messages of a quiet reason and log them at a low rate."""
        if count <= 0:
            return
        metrics.BRIDGE_MESSAGES.inc(count, bridge=BRIDGE, outcome=reason)
        state = self._quiet.setdefault(reason, [0, None, None])
        state[0] += count
        state[1] = state[1] or first
        now = time.monotonic()
        if state[2] is not None and now - state[2] < QUIET_LOG_SECONDS:
            return
        if reason == "incomplete_set":
            logger.warning(
                "Dropped %d single reading(s) that did not form a complete record within "
                "their window (first for source %s): a tag of the set is missing, late or "
                "published less often than the others",
                state[0],
                str(state[1])[:200],
            )
        else:
            logger.warning(
                "Dropped %d MQTT message(s) that cannot become records: %s (first on topic %s)",
                state[0],
                reason,
                str(state[1])[:200],
            )
        self._quiet[reason] = [0, None, now]

    def _sweep(self, now: datetime) -> None:
        dropped, source = self._combiner.sweep(now)
        self._note("incomplete_set", dropped, source)

    def _record(self, topic: str, payload: bytes, received: datetime):
        """
        :return: (Kafka topic, record, Kafka timestamp in ms), or None when the
            message is a reading held for its set.
        :raises Rejected:
        """
        subscription = self.mapping.subscription_for(topic)
        if subscription is None:
            raise Rejected("unmapped_topic")
        layer = subscription.layer
        if subscription.readings is not None:
            source_id, name, value, stamp = to_reading(
                self.mapping, subscription, topic, payload, received
            )
            fields, latest, dropped = self._combiner.add(
                subscription.topic, subscription.readings, source_id, name, value, stamp, received
            )
            self._note("incomplete_set", dropped, source_id)
            if fields is None or latest is None:
                return None
            record: dict[str, Any] = {"source_id": source_id, **fields}
            event_time = latest
            metrics.BRIDGE_MESSAGES.inc(len(fields), bridge=BRIDGE, outcome="combined")
        else:
            layer, record, event_time = to_record(
                self.mapping, subscription, topic, payload, received
            )
        raw = json.dumps(record).encode("utf-8")
        try:
            # Exactly ingestion's check, so nothing is produced that it rejects.
            parse_message(layer, raw, self.max_message_bytes)
        except MessageRejected as e:
            raise Rejected(str(e)) from None
        kafka_topic = subscription.kafka_topic or self.topics[layer]
        return kafka_topic, record, int(event_time.timestamp() * 1000)

    async def _handle(self, batch) -> None:
        """Produce a batch's records, then acknowledge its messages in order."""
        sent = []
        rejected: Counter[str] = Counter()
        first_topic: dict[str, str] = {}
        for topic, payload, mid, qos, received in batch:
            try:
                made = self._record(topic, payload, received)
            except Rejected as e:
                reason = str(e)
                rejected[reason] += 1
                first_topic.setdefault(reason, topic)
                sent.append((None, mid, qos))
                continue
            if made is None:
                sent.append((None, mid, qos))
                continue
            kafka_topic, record, stamp = made
            future = await self.producer.send(
                kafka_topic,
                value=record,
                key=record["source_id"].encode("utf-8"),
                timestamp_ms=stamp,
            )
            sent.append((future, mid, qos))
        produced = 0
        for future, mid, qos in sent:
            if future is not None:
                await future
                produced += 1
                metrics.BRIDGE_MESSAGES.inc(bridge=BRIDGE, outcome="produced")
            if qos > 0 and self._client is not None:
                self._client.ack(mid, qos)
        if produced:
            metrics.BRIDGE_LAST_PRODUCED.set(time.time(), bridge=BRIDGE)
        for reason, count in rejected.items():
            if reason in QUIET_REASONS:
                self._note(reason, count, first_topic[reason])
                continue
            metrics.BRIDGE_MESSAGES.inc(count, bridge=BRIDGE, outcome=reason)
            logger.warning(
                "Dropped %d MQTT message(s) that cannot become records: %s (first on topic %s)",
                count,
                reason,
                first_topic[reason][:200],
            )

    async def run(self) -> None:
        """Bridge until cancelled; raises if producing to Kafka (or storing directly) fails."""
        broker = self.mapping.broker
        if broker.insecure_plaintext:
            logger.warning(
                "Connecting to MQTT broker %s:%d WITHOUT TLS (insecure_plaintext): readings "
                "and the password cross the network in clear text and the broker is not "
                "authenticated",
                broker.host,
                broker.port,
            )
        self._loop = asyncio.get_running_loop()
        self._queue = asyncio.Queue(maxsize=QUEUE_SIZE)
        metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)
        client = self.client_factory(
            self.mapping, self._on_connect, self._on_disconnect, self._on_message
        )
        self._client = client
        client.on_connect_fail = self._on_connect_fail
        client.on_subscribe = self._on_subscribe
        client.loop_start()
        getter: asyncio.Future | None = None
        try:
            while True:
                if self._combining:
                    # One waiting task kept across timeouts: cancelling a get
                    # on a timeout could take a message with it.
                    if getter is None:
                        getter = asyncio.ensure_future(self._queue.get())
                    done, _ = await asyncio.wait({getter}, timeout=SWEEP_SECONDS)
                    if not done:
                        # Nothing is waiting, so the clock says how long readings were held.
                        self._sweep(self.clock())
                        continue
                    first = getter.result()
                    getter = None
                else:
                    first = await self._queue.get()
                batch = [first]
                while len(batch) < BATCH_SIZE and not self._queue.empty():
                    batch.append(self._queue.get_nowait())
                await self._handle(batch)
                if self._combining:
                    # By the last message's receive time, not the clock: when Kafka
                    # is slow, the rest of a set may still be waiting in the queue.
                    self._sweep(batch[-1][4])
        finally:
            if getter is not None:
                getter.cancel()
            self._stopping.set()
            client.disconnect()
            # In a thread: the network thread may be handing a message to this loop.
            await asyncio.to_thread(client.loop_stop)
            self.connected.clear()
            self.subscribed.clear()
            metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)


class BridgeStatus:
    """Status endpoints of a bridge (see protego_cps.status_server)."""

    def __init__(self, bridge: MqttBridge, producer_started: Callable[[], bool]):
        self.bridge = bridge
        self.producer_started = producer_started

    def live(self):
        return True

    def checks(self):
        return {
            "mqtt_connected": self.bridge.connected.is_set(),
            "mqtt_subscribed": self.bridge.subscribed.is_set(),
            sink_check(): self.producer_started(),
        }

    def feed_lost(self):
        return []

    def models_altered(self):
        return []

    def shards(self):
        return None

    def ready(self):
        return all(self.checks().values())
