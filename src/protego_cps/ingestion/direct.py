"""
Records straight into the database, for a site that runs no Kafka (issue #154).

With INGEST_TRANSPORT=direct a bridge (or the test data generator) holds a
DirectSink where it would hold a Kafka producer. The sink has the part of the
producer's interface the bridges use, so they do not change: send() returns a
future that is done when the record is stored.

Nothing is trusted that ingestion would not trust. Every record passes
store_batch, the same code the Kafka consumers run: the same validation, the
same binding of sources to topics (SOURCE_TOPICS_FILE, with the topic the
bridge's mapping names), the same bounds on event times, the same metrics.

Delivery is at least once. A bridge acknowledges its source only after the
future is done, and a failed insert fails the future, so the bridge stops and
its supervisor restarts it. A record delivered again is stored once: a record
has no Kafka offset here, so its place in the Kafka columns is taken by its
topic, DIRECT_PARTITION, a digest of its content and its event time.

What Kafka gave and this does not: records are not buffered while the
database is away. A source that keeps them for the bridge (an MQTT broker with
a persistent session) delivers them later; one that does not (a polled Modbus
device) loses those readings.
"""

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from protego_cps.config.settings import DATABASE, INGESTION, KAFKA
from protego_cps.ingestion import consumer
from protego_cps.ingestion.consumer import max_past_skew, store_batch
from protego_cps.layers import LAYERS

logger = logging.getLogger(__name__)

# No Kafka partition is negative, so a stored record with this partition was
# written by a sink and its offset is a content digest.
DIRECT_PARTITION = -1

# Records waiting to be stored. send() waits when it is full, which holds the
# bridge back instead of growing memory while the database is slow.
QUEUE_SIZE = 10_000

# How long stop() waits for what is queued to be stored.
STOP_FLUSH_SECONDS = 5.0


class SinkFailed(RuntimeError):
    """Storing records failed; the sink takes no more."""


@dataclass(frozen=True)
class DirectMessage:
    """What store_batch reads of a consumed Kafka message."""

    topic: str
    value: bytes
    timestamp: int
    offset: int
    partition: int = DIRECT_PARTITION


def content_offset(value: bytes) -> int:
    """A record's stand-in for a Kafka offset: 63 bits of its content's SHA-256."""
    return int.from_bytes(hashlib.sha256(value).digest()[:8], "big") >> 1


def layer_topics(topics: Mapping[str, str] | None = None, binding: Any = None) -> dict[str, str]:
    """Each topic a layer's records may be sent on (its bound topics, or its own), to its layer."""
    topics = KAFKA["topics"] if topics is None else topics
    binding = consumer.BINDING if binding is None else binding
    return {topic: layer for layer in LAYERS for topic in binding.topics(layer, topics[layer])}


def _retrieved(future: asyncio.Future) -> None:
    # A caller that does not wait for a record (the generator) must not make
    # asyncio report its failure as never retrieved; the next send raises it.
    if not future.cancelled():
        future.exception()


class DirectSink:
    """Stores the records it is sent, in batches, through ingestion's checks."""

    def __init__(
        self,
        storage: Any,
        topics: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
        batch_size: int | None = None,
        clock: Callable[[], float] = time.time,
        queue_size: int = QUEUE_SIZE,
    ):
        self.storage = storage
        self.layers = layer_topics(topics)
        self.max_bytes = KAFKA["max_message_bytes"] if max_bytes is None else max_bytes
        self.batch_size = INGESTION["batch_size"] if batch_size is None else batch_size
        self.clock = clock
        self.queue_size = queue_size
        self.failure: BaseException | None = None
        self._queue: asyncio.Queue | None = None
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        self._queue = asyncio.Queue(maxsize=self.queue_size)
        self._task = asyncio.create_task(self._store(self._queue))

    def _check(self) -> None:
        if self.failure is not None:
            error = self.failure
            raise SinkFailed(f"storing records failed: {type(error).__name__}: {error}")

    async def send(
        self,
        topic: str,
        value: Any = None,
        key: bytes | None = None,
        timestamp_ms: int | None = None,
    ) -> asyncio.Future:
        """
        Queue one record for storing.
        :param topic: The Kafka topic the record would be produced to; it names
            the layer and is what SOURCE_TOPICS_FILE binds sources to.
        :param value: The record, as a dict or as its JSON bytes.
        :param key: Accepted for the producer's interface; not used.
        :param timestamp_ms: The event time; the time of the call when None.
        :return: A future that is done when the record is stored or was rejected
            by ingestion's checks (counted and logged there), and fails when
            storing failed.
        :raises SinkFailed: If storing failed before.
        :raises ValueError: If the topic is not one of a layer's.
        """
        if self._queue is None:
            raise RuntimeError("the sink is not started")
        self._check()
        layer = self.layers.get(topic)
        if layer is None:
            raise ValueError(f"{topic!r} is not a topic of any layer")
        raw = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
        if not isinstance(timestamp_ms, int) or isinstance(timestamp_ms, bool):
            # Without a time of its own a record must still differ from the
            # same reading sent again later, or the second would be skipped.
            timestamp_ms = int(self.clock() * 1000)
        message = DirectMessage(topic, raw, timestamp_ms, content_offset(raw))
        future = asyncio.get_running_loop().create_future()
        future.add_done_callback(_retrieved)
        await self._queue.put((layer, message, future))
        return future

    async def _store(self, queue: asyncio.Queue) -> None:
        past_skew = max_past_skew()
        while True:
            batch = [await queue.get()]
            while len(batch) < self.batch_size and not queue.empty():
                batch.append(queue.get_nowait())
            try:
                if self.failure is None:
                    for layer in LAYERS:
                        messages = [m for item_layer, m, _ in batch if item_layer == layer]
                        if messages:
                            await store_batch(
                                layer, messages, self.storage, self.max_bytes, past_skew
                            )
            except Exception as e:
                # Not retried here: the bridge sees the failure, stops, and is
                # restarted, and its source delivers the records again.
                self.failure = e
                logger.error("Storing records failed: %s: %s", type(e).__name__, e)
            finally:
                for _, _, future in batch:
                    if future.done():
                        continue
                    if self.failure is None:
                        future.set_result(None)
                    else:
                        future.set_exception(
                            SinkFailed(
                                "storing records failed: "
                                f"{type(self.failure).__name__}: {self.failure}"
                            )
                        )
                for _ in batch:
                    queue.task_done()

    async def flush(self) -> None:
        """Wait until everything sent is stored. :raises SinkFailed: If storing failed."""
        if self._queue is not None:
            await self._queue.join()
        self._check()

    async def stop(self) -> None:
        """Store what is queued, within STOP_FLUSH_SECONDS, and stop."""
        task, self._task = self._task, None
        if task is None or self._queue is None:
            return
        try:
            await asyncio.wait_for(self._queue.join(), STOP_FLUSH_SECONDS)
        except TimeoutError:
            logger.warning("Stopped with records not yet stored; their source delivers them again")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def direct_needs_database(
    ingestion: Mapping[str, Any] | None = None, database: Mapping[str, Any] | None = None
) -> str | None:
    """Why INGEST_TRANSPORT=direct cannot work as configured, or None."""
    ingestion = INGESTION if ingestion is None else ingestion
    database = DATABASE if database is None else database
    if ingestion["transport"] == "direct" and database["mock"]:
        return (
            "INGEST_TRANSPORT=direct stores records in PostgreSQL, and DB_MOCK=true is an "
            "in-memory store inside this process that nothing else can read; set DB_MOCK=false"
        )
    return None


def direct_sink() -> DirectSink:
    """The sink for the configured database. :raises SinkFailed: If it cannot be used."""
    from protego_cps.storage import get_storage

    try:
        storage = get_storage()
    except Exception as e:
        # The driver's first line names the host and port but not the password;
        # it is removed all the same should a driver ever echo it.
        detail = (str(e).strip().splitlines() or [""])[0]
        if DATABASE.get("password"):
            detail = detail.replace(DATABASE["password"], "***")
        raise SinkFailed(
            f"cannot use the database {DATABASE['db_name']!r} at {DATABASE['host']}:"
            f"{DATABASE['port']} as {DATABASE['user']!r}: {type(e).__name__}: {detail}"
        ) from None
    logger.info("INGEST_TRANSPORT=direct: storing records in the database, without Kafka")
    return DirectSink(storage)
