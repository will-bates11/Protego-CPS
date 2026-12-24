"""
The Modbus bridge (issue #114): Modbus/TCP readings in, ingestion's Kafka
messages out.

Passive mode follows the log that docs/zeek/protego-modbus.zeek writes on a
monitoring port (SPAN or TAP): one JSON line per read response seen on the
wire. The bridge opens that file for reading and never opens a connection to
the control network. A line whose values hold every field of a mapped device
becomes that device's record, with the time Zeek saw the response as its
event time. The bridge starts at the end of the file, or with a "state_file"
in the mapping where it stopped (see log_position): then the lines logged
meanwhile are read, up to "catch_up_seconds" old. Of a log rotated meanwhile
only the new file is read.

Polling mode reads the devices itself, for sites without a monitoring port.
The only requests it can build are the four read function codes (1 to 4, see
read_request); it sends one request at a time to a server, reads each mapped
block at most once per interval, and the mapping must name who approved it.
Modbus/TCP has no authentication or encryption: what a device, or anyone on
the path, answers is taken as the reading.

In both modes a record is checked exactly as ingestion will check it and
produced to the layer's Kafka topic keyed by source_id. A reading that cannot
become a record is counted and dropped, logged without its contents. Failing
to produce to Kafka stops the bridge with status 1; a log file that is not
there yet, or a device that does not answer, is retried.
"""

import asyncio
import ipaddress
import json
import logging
import os
import struct
import time
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, BinaryIO

from protego_cps import metrics
from protego_cps.bridge import log_position, sink_check
from protego_cps.bridge.modbus_mapping import (
    ADDRESSES,
    BIT_FUNCTIONS,
    MAX_BITS,
    MAX_REGISTERS,
    READ_FUNCTIONS,
    Device,
    ModbusMapping,
    Rejected,
    to_record,
)
from protego_cps.ingestion.consumer import MessageRejected, parse_message

logger = logging.getLogger(__name__)

BRIDGE = "modbus"
# Passive mode: how often the log is looked at, the longest line read, and
# how much is read in one go.
FOLLOW_SECONDS = 0.5
MAX_LINE_BYTES = 64 * 1024
READ_BYTES = 1024 * 1024
# How often the position in the log is saved while lines arrive: after a crash
# (not a stop), the lines of at most this long are read again.
SAVE_SECONDS = 1.0
# While the same problem lasts, it is logged this often.
PROBLEM_LOG_SECONDS = 300.0
# Polling mode: waits between attempts to reach a server that fails.
RETRY_MIN_SECONDS = 1.0
RETRY_MAX_SECONDS = 60.0
# MBAP header: transaction id, protocol id (0), length, unit id.
_HEADER = struct.Struct(">HHHB")
MAX_PDU_BYTES = 253


class ModbusError(Exception):
    """A device's answer is not the answer to the request; the message says why."""


class ProduceFailed(Exception):
    """Kafka did not take a record. Kept apart from the errors of reading a device."""


def read_request(transaction: int, unit: int, function: int, address: int, count: int) -> bytes:
    """
    The bytes of one Modbus/TCP read request. This is the only place the
    bridge builds a request, and it builds nothing but reads: the function
    codes that write (5, 6, 15, 16, 22, 23) or act on a device (8, 43, ...)
    are refused here whatever the caller asks for.
    :raises ValueError: For any function code other than 1 to 4, or a block
        outside what one read may ask for.
    """
    if function not in READ_FUNCTIONS:
        raise ValueError(f"function code {function} is not a read (1 to 4); refused")
    limit = MAX_BITS if function in BIT_FUNCTIONS else MAX_REGISTERS
    if not 1 <= count <= limit or not 0 <= address or address + count > ADDRESSES:
        raise ValueError("the block is outside what one read may ask for")
    if not 0 <= unit <= 255 or not 0 <= transaction <= 0xFFFF:
        raise ValueError("unit or transaction id out of range")
    return _HEADER.pack(transaction, 0, 6, unit) + struct.pack(">BHH", function, address, count)


def parse_response(
    header: bytes, body: bytes, transaction: int, unit: int, function: int, count: int
) -> list[int]:
    """
    The values of a read response: registers as 0 to 65535, bits as 0 or 1.
    :param header: The 7 bytes of the MBAP header.
    :param body: The PDU that followed it.
    :raises ModbusError: If it is not the answer to the request, or the
        device answered with an exception.
    """
    got_transaction, protocol, length, got_unit = _HEADER.unpack(header)
    if protocol != 0 or length != len(body) + 1 or not body:
        raise ModbusError("malformed_response")
    if got_transaction != transaction or got_unit != unit:
        raise ModbusError("unexpected_response")
    if body[0] == function | 0x80 and len(body) == 2:
        raise ModbusError(f"exception_{body[1]}")
    if body[0] != function or len(body) < 2:
        raise ModbusError("unexpected_response")
    data = body[2:]
    if function in BIT_FUNCTIONS:
        if body[1] != (count + 7) // 8 or len(data) != body[1]:
            raise ModbusError("malformed_response")
        return [(data[i // 8] >> (i % 8)) & 1 for i in range(count)]
    if body[1] != 2 * count or len(data) != body[1]:
        raise ModbusError("malformed_response")
    return list(struct.unpack(f">{count}H", data))


def response_length(header: bytes) -> int:
    """
    How many bytes follow the header of a response.
    :raises ModbusError: If the header claims more than a PDU can hold.
    """
    _, protocol, length, _ = _HEADER.unpack(header)
    if protocol != 0 or not 2 <= length <= MAX_PDU_BYTES + 1:
        raise ModbusError("malformed_response")
    return length - 1


def parse_log_line(line: bytes) -> tuple[str, int, int, int, int, list[int], datetime]:
    """
    One line of protego_modbus.log.
    :return: (server address, port, unit, function code, start address,
        values, when Zeek saw the response).
    :raises Rejected: With a reason code. Everything in the line comes from
        the network: nothing in it is trusted.
    """
    if len(line) > MAX_LINE_BYTES:
        raise Rejected("too_large")
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        raise Rejected("invalid_json") from None
    if not isinstance(data, dict):
        raise Rejected("not_an_object")

    def whole(key: str, low: int, high: int) -> int:
        value = data.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise Rejected("invalid_line")
        return value

    server = data.get("server")
    if not isinstance(server, str):
        # ip_address would take a number for an address.
        raise Rejected("invalid_line")
    try:
        server = str(ipaddress.ip_address(server))
    except ValueError:
        raise Rejected("invalid_line") from None
    function = whole("func", 0, 255)
    if function not in READ_FUNCTIONS:
        raise Rejected("not_a_read")
    address = whole("address", 0, ADDRESSES - 1)
    values = data.get("values")
    bits = function in BIT_FUNCTIONS
    if not isinstance(values, list) or not 1 <= len(values) <= (MAX_BITS if bits else 127):
        raise Rejected("invalid_line")
    top = 1 if bits else 0xFFFF
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
            raise Rejected("invalid_line")
    if address + len(values) > ADDRESSES:
        raise Rejected("invalid_line")
    stamp = data.get("ts")
    if isinstance(stamp, bool) or not isinstance(stamp, int | float):
        raise Rejected("invalid_timestamp")
    try:
        when = datetime.fromtimestamp(stamp, UTC)
    except (ValueError, OverflowError, OSError):
        raise Rejected("invalid_timestamp") from None
    return (
        server,
        whole("server_port", 1, 65535),
        whole("unit", 0, 255),
        function,
        address,
        values,
        when,
    )


class _Problems:
    """Say a lasting problem once, again when it changes, and now and then while it lasts."""

    def __init__(self):
        self._logged: dict[str, tuple[str, float]] = {}

    def warn(self, key: str, message: str, *args) -> None:
        text = message % args
        logged = self._logged.get(key)
        now = time.monotonic()
        if logged and logged[0] == text and now - logged[1] < PROBLEM_LOG_SECONDS:
            return
        self._logged[key] = (text, now)
        logger.warning("%s", text)

    def clear(self, key: str) -> bool:
        return self._logged.pop(key, None) is not None


class ModbusBridge:
    """
    :param producer: A started aiokafka producer (or one with its send),
        serializing values as JSON.
    :param topics: Per layer, the Kafka topic (KAFKA_TOPIC_*).
    :param max_message_bytes: KAFKA_MAX_MESSAGE_BYTES, as ingestion checks it.
    :param open_connection: asyncio.open_connection, or a substitute in tests.
    """

    def __init__(
        self,
        mapping: ModbusMapping,
        producer,
        topics: dict[str, str],
        max_message_bytes: int,
        open_connection: Callable[..., Any] = asyncio.open_connection,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.mapping = mapping
        self.producer = producer
        self.topics = topics
        self.max_message_bytes = max_message_bytes
        self.open_connection = open_connection
        self.clock = clock
        self._problems = _Problems()
        # Passive: the log file is open. Polling: per server, whether the
        # last read of it was answered.
        self.log_open = False
        # Passive: the offset after the last line dealt with, and the last saved.
        self._done = 0
        self._saved: tuple[int | None, float] = (None, 0.0)
        self.answering: dict[tuple[str, int], bool] = {}
        self._by_endpoint: dict[tuple[str, int, int, int], list[Device]] = {}
        for device in mapping.devices:
            key = (device.server, device.port, device.unit, device.function)
            self._by_endpoint.setdefault(key, []).append(device)

    def source_ready(self) -> bool:
        """Whether the bridge is reading its source."""
        if self.mapping.mode == "passive":
            return self.log_open
        return bool(self.answering) and all(self.answering.values())

    # Records

    async def _produce(self, device: Device, start: int, values: Sequence[int], when: datetime):
        """
        Produce the device's record from one read and wait until Kafka has it.
        :raises Rejected: If the read cannot become a record.
        :raises ProduceFailed: If Kafka does not take it.
        """
        record = to_record(device, start, values)
        raw = json.dumps(record).encode("utf-8")
        try:
            # Exactly ingestion's check, so nothing is produced that it rejects.
            parse_message(device.layer, raw, self.max_message_bytes)
        except MessageRejected as e:
            raise Rejected(str(e)) from None
        try:
            future = await self.producer.send(
                device.kafka_topic or self.topics[device.layer],
                value=record,
                key=device.source_id.encode("utf-8"),
                timestamp_ms=int(when.timestamp() * 1000),
            )
            await future
        except Exception as e:
            # A network error from Kafka must not be taken for a device's.
            raise ProduceFailed(f"delivering the record failed: {type(e).__name__}: {e}") from e
        metrics.BRIDGE_MESSAGES.inc(bridge=BRIDGE, outcome="produced")
        metrics.BRIDGE_LAST_PRODUCED.set(time.time(), bridge=BRIDGE)

    def _dropped(self, rejected: Counter, first: dict[str, str]) -> None:
        for reason, count in rejected.items():
            metrics.BRIDGE_MESSAGES.inc(count, bridge=BRIDGE, outcome=reason)
            logger.warning(
                "Dropped %d Modbus reading(s) that cannot become records: %s (first: %s)",
                count,
                reason,
                first[reason],
            )

    # Passive mode

    async def _lines(
        self, handle: BinaryIO, lines: list[tuple[bytes, int]], oldest: datetime | None = None
    ) -> int:
        """
        Produce the records of complete lines, moving self._done past each.
        :param handle: The log, to save the position on the way.
        :param lines: Each line, and the offset in the log after it.
        :param oldest: Readings from before this are skipped.
        :return: How many were.
        """
        skipped = 0
        rejected: Counter[str] = Counter()
        first: dict[str, str] = {}
        for line, end in lines:
            self._save_position(handle)
            try:
                server, port, unit, function, start, values, when = parse_log_line(line)
            except Rejected as e:
                rejected[str(e)] += 1
                first.setdefault(str(e), "a line of the Zeek log")
                self._done = end
                continue
            devices = self._by_endpoint.get((server, port, unit, function), ())
            if devices and oldest is not None and when < oldest:
                skipped += 1
                devices = ()
            # A read that holds none of a device's blocks is someone else's
            # traffic, not a fault.
            for device in devices:
                try:
                    await self._produce(device, start, values, when)
                except Rejected as e:
                    if str(e) == "incomplete_read":
                        continue
                    rejected[str(e)] += 1
                    first.setdefault(str(e), f"source {device.source_id}")
            self._done = end
        self._dropped(rejected, first)
        if skipped:
            metrics.BRIDGE_MESSAGES.inc(skipped, bridge=BRIDGE, outcome="too_old")
        return skipped

    def _load_position(self, path: str) -> log_position.Position | None:
        """Where an earlier run stopped, or None to start at the end of the log."""
        state_file = self.mapping.state_file
        if state_file is None:
            return None
        try:
            saved = log_position.load(state_file)
            if saved is not None and saved.log != path:
                raise log_position.Unusable("it is about another log")
        except log_position.Unusable as e:
            logger.warning(
                "Cannot use the state file %s (%s): starting at the end of the Zeek log",
                state_file,
                e,
            )
            return None
        if saved is None:
            logger.info("No saved position in %s: starting at the end of the Zeek log", state_file)
        return saved

    def _resume(self, handle: BinaryIO, saved: log_position.Position, size: int) -> None:
        """Go to where an earlier run stopped, or to the start of a log begun since."""
        if saved.offset <= size and saved == log_position.position_at(
            handle, saved.log, saved.offset
        ):
            handle.seek(saved.offset)
            return
        logger.warning(
            "The Zeek log %s was rotated or replaced while the bridge was stopped: reading the "
            "new file from its start; what else was logged to the old one is not read",
            saved.log,
        )

    def _save_position(self, handle: BinaryIO, now: bool = False) -> None:
        """Save self._done if it moved: at most every SAVE_SECONDS, or `now`."""
        state_file = self.mapping.state_file
        offset, at = self._saved
        if state_file is None or self._done == offset:
            return
        if not now and time.monotonic() - at < SAVE_SECONDS:
            return
        self._saved = (offset, time.monotonic())
        try:
            log_position.save(
                state_file,
                log_position.position_at(handle, self.mapping.zeek_log or "", self._done),
            )
        except OSError as e:
            self._problems.warn(
                "state",
                "Cannot save the position in the Zeek log to %s: %s; after a restart, lines may "
                "be read again or missed",
                state_file,
                e.strerror or type(e).__name__,
            )
            return
        self._saved = (self._done, time.monotonic())
        self._problems.clear("state")

    async def _follow(self) -> None:
        path = self.mapping.zeek_log or ""
        saved = self._load_position(path)
        # Up to here the lines were logged while the bridge was stopped.
        catch_up_end = 0
        skipped = 0
        handle: BinaryIO | None = None
        identity = None
        pending = b""
        skipping = False
        first_open = True
        try:
            while True:
                if handle is None:
                    try:
                        handle = open(path, "rb")  # noqa: SIM115 (kept open across iterations)
                    except OSError as e:
                        # A file that appears later is new: read from its start.
                        first_open = False
                        self.log_open = False
                        metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)
                        metrics.BRIDGE_CONNECT_FAILURES.inc(bridge=BRIDGE, reason="log_file")
                        self._problems.warn(
                            "log",
                            "Cannot open the Zeek log %s: %s; retrying",
                            path,
                            e.strerror or type(e).__name__,
                        )
                        await asyncio.sleep(FOLLOW_SECONDS)
                        continue
                    status = os.fstat(handle.fileno())
                    identity = (status.st_dev, status.st_ino)
                    catch_up_end = skipped = 0
                    if saved is not None:
                        self._resume(handle, saved, status.st_size)
                        saved = None
                        catch_up_end = status.st_size
                    elif first_open:
                        # The file was there when the bridge started: only what
                        # Zeek logs from now on; see the module docstring.
                        handle.seek(0, os.SEEK_END)
                    first_open = False
                    pending, skipping = b"", False
                    self._done = handle.tell()
                    self._saved = (None, 0.0)
                    self._save_position(handle, now=True)
                    self.log_open = True
                    metrics.BRIDGE_CONNECTED.set(1, bridge=BRIDGE)
                    self._problems.clear("log")
                    logger.info("Following the Zeek log %s", path)
                behind = catch_up_end - handle.tell()
                oldest = None
                if behind > 0:
                    oldest = self.clock() - timedelta(seconds=self.mapping.catch_up_seconds)
                start = handle.tell() - len(pending)
                chunk = handle.read(min(behind, READ_BYTES) if behind > 0 else READ_BYTES)
                if chunk:
                    lines, pending, skipping, dropped = _split(pending + chunk, skipping)
                    if dropped:
                        metrics.BRIDGE_MESSAGES.inc(dropped, bridge=BRIDGE, outcome="too_large")
                        logger.warning(
                            "Dropped %d line(s) of the Zeek log longer than %d bytes",
                            dropped,
                            MAX_LINE_BYTES,
                        )
                    skipped += await self._lines(
                        handle, [(line, start + end) for line, end in lines], oldest
                    )
                    if not skipping:
                        self._done = handle.tell() - len(pending)
                    self._save_position(handle)
                    if behind > 0 and handle.tell() >= catch_up_end:
                        logger.info("Read what was logged to %s while the bridge was stopped", path)
                        if skipped:
                            logger.warning(
                                "Skipped %d reading(s) logged while the bridge was stopped: older "
                                "than %g s (catch_up_seconds)",
                                skipped,
                                self.mapping.catch_up_seconds,
                            )
                    # A long backlog must not keep the bridge from being stopped.
                    await asyncio.sleep(0)
                    continue
                self._save_position(handle)
                # Nothing new: has Zeek rotated the log (a new file under the
                # same name), or was it truncated?
                try:
                    status = os.stat(path)
                    rotated = (status.st_dev, status.st_ino) != identity
                    rotated = rotated or status.st_size < handle.tell()
                except OSError:
                    rotated = True
                if rotated:
                    handle.close()
                    handle = None
                    continue
                await asyncio.sleep(FOLLOW_SECONDS)
        finally:
            if handle is not None:
                self._save_position(handle, now=True)
                handle.close()
            self.log_open = False
            metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)

    # Polling mode

    async def _read(self, reader, writer, device: Device, transaction: int) -> list[int]:
        writer.write(
            read_request(transaction, device.unit, device.function, device.address, device.count)
        )
        await writer.drain()
        header = await reader.readexactly(_HEADER.size)
        body = await reader.readexactly(response_length(header))
        return parse_response(header, body, transaction, device.unit, device.function, device.count)

    async def _poll(self, server: str, port: int, devices: list[Device]) -> None:
        """Read one server's devices, one request at a time, once per interval."""
        endpoint = (server, port)
        key = f"{server}:{port}"
        timeout = self.mapping.timeout_seconds
        retry = RETRY_MIN_SECONDS
        transaction = 0
        reader = writer = None
        try:
            while True:
                started = time.monotonic()
                rejected: Counter[str] = Counter()
                first: dict[str, str] = {}
                try:
                    if writer is None:
                        reader, writer = await asyncio.wait_for(
                            self.open_connection(server, port), timeout
                        )
                    for device in devices:
                        transaction = (transaction + 1) & 0xFFFF
                        try:
                            values = await asyncio.wait_for(
                                self._read(reader, writer, device, transaction), timeout
                            )
                        except ModbusError as e:
                            if not str(e).startswith("exception_"):
                                raise
                            # The device answered, with a refusal: the
                            # connection is in step, the block is not served.
                            rejected[f"modbus_{e}"] += 1
                            first.setdefault(f"modbus_{e}", f"source {device.source_id}")
                            continue
                        try:
                            await self._produce(device, device.address, values, self.clock())
                        except Rejected as e:
                            rejected[str(e)] += 1
                            first.setdefault(str(e), f"source {device.source_id}")
                    if self._problems.clear(key) or not self.answering.get(endpoint):
                        logger.info("Reading Modbus server %s", key)
                    self.answering[endpoint] = True
                    retry = RETRY_MIN_SECONDS
                    wait = self.mapping.interval_seconds - (time.monotonic() - started)
                except (OSError, TimeoutError, asyncio.IncompleteReadError, ModbusError) as e:
                    # A late answer would be taken for the next one's: start
                    # again on a new connection.
                    if writer is not None:
                        writer.close()
                    reader = writer = None
                    self.answering[endpoint] = False
                    reason = _failure(e)
                    metrics.BRIDGE_CONNECT_FAILURES.inc(bridge=BRIDGE, reason=reason[0])
                    self._problems.warn(
                        key, "Cannot read Modbus server %s: %s; retrying", key, reason[1]
                    )
                    # Never sooner than the interval: a failing device is not
                    # asked more often than a working one.
                    wait = max(retry, self.mapping.interval_seconds)
                    retry = min(retry * 2, RETRY_MAX_SECONDS)
                self._dropped(rejected, first)
                metrics.BRIDGE_CONNECTED.set(1 if self.source_ready() else 0, bridge=BRIDGE)
                await asyncio.sleep(max(wait, 0.0))
        finally:
            if writer is not None:
                writer.close()
            self.answering[endpoint] = False

    async def run(self) -> None:
        """Bridge until cancelled; raises if producing to Kafka (or storing directly) fails."""
        metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)
        if self.mapping.mode == "passive":
            await self._follow()
            return
        logger.warning(
            "Polling mode: sending Modbus read requests to %d server(s) every %g s, approved "
            "by: %s",
            len({(d.server, d.port) for d in self.mapping.devices}),
            self.mapping.interval_seconds,
            self.mapping.polling_approved_by,
        )
        servers: dict[tuple[str, int], list[Device]] = {}
        for device in self.mapping.devices:
            servers.setdefault((device.server, device.port), []).append(device)
        self.answering = dict.fromkeys(servers, False)
        tasks = [
            asyncio.create_task(self._poll(server, port, devices))
            for (server, port), devices in servers.items()
        ]
        try:
            # The first to fail (Kafka) ends the bridge.
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            metrics.BRIDGE_CONNECTED.set(0, bridge=BRIDGE)


def _split(data: bytes, skipping: bool) -> tuple[list[tuple[bytes, int]], bytes, bool, int]:
    """
    Complete lines of the data read so far.
    :param skipping: Whether the data starts inside a line that was too long.
    :return: (lines, each with where the next one starts in the data; the
        unfinished rest; whether the rest is inside a line that is too long;
        lines dropped for their length)
    """
    lines = []
    dropped = 0
    end = 0
    parts = data.split(b"\n")
    rest = parts.pop()
    for part in parts:
        end += len(part) + 1
        if skipping:
            skipping = False
            dropped += 1
        elif len(part) > MAX_LINE_BYTES:
            dropped += 1
        elif part.strip():
            lines.append((part, end))
    if skipping:
        rest = b""
    elif len(rest) > MAX_LINE_BYTES:
        # Do not keep a line without end in memory: drop it up to its end.
        rest, skipping = b"", True
    return lines, rest, skipping, dropped


def _failure(error: BaseException) -> tuple[str, str]:
    """(reason label, description) of a failed read, for the metric and the log."""
    if isinstance(error, ModbusError):
        return "protocol", f"its answer was not the answer to the request ({error})"
    if isinstance(error, TimeoutError):
        return "timeout", "no answer in time"
    if isinstance(error, asyncio.IncompleteReadError):
        return "closed", "it closed the connection"
    if isinstance(error, ConnectionRefusedError):
        return "refused", "connection refused"
    if isinstance(error, OSError):
        return "network", error.strerror or type(error).__name__
    return "unknown", type(error).__name__


class ModbusStatus:
    """Status endpoints of the bridge (see protego_cps.status_server)."""

    def __init__(self, bridge: ModbusBridge, producer_started: Callable[[], bool]):
        self.bridge = bridge
        self.producer_started = producer_started

    def live(self):
        return True

    def checks(self):
        source = "zeek_log" if self.bridge.mapping.mode == "passive" else "modbus_servers"
        return {source: self.bridge.source_ready(), sink_check(): self.producer_started()}

    def feed_lost(self):
        return []

    def models_altered(self):
        return []

    def shards(self):
        return None

    def ready(self):
        return all(self.checks().values())
