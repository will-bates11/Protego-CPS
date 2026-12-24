"""
The Modbus bridge's mapping file (issue #114).

A JSON file, read and validated at startup, says where the readings come from
and how registers become records:

    {
      "mode": "passive",
      "zeek_log": "/zeek/logs/current/protego_modbus.log",
      "devices": [
        {"server": "10.0.0.5", "port": 502, "unit": 1,
         "source_id": "pump-1", "layer": "sensor", "table": "holding",
         "fields": {
           "sensor_1": {"address": 100, "type": "float32"},
           "sensor_2": {"address": 102, "type": "uint16", "scale": 0.1},
           "sensor_3": {"address": 103, "type": "int16", "scale": 0.01, "offset": -5}
         }}
      ]
    }

"mode" is "passive" (read the log that docs/zeek/protego-modbus.zeek writes on
a monitoring port; nothing is ever sent) or "polling" (the bridge reads the
devices itself). Polling needs "polling_approved_by", naming who approved
sending requests to these devices, and takes "interval_seconds" (default 5,
at least 1) and "timeout_seconds" (default 3).

In passive mode "state_file", an absolute path the bridge can write, makes a
restart resume the log where the bridge stopped, for lines at most
"catch_up_seconds" old (default 3600). Without it a restart begins at the end
of the log.

Each entry of "devices" makes the records of one source and layer from one
table of one Modbus server and unit: "holding" (function code 3), "input"
(4), "coil" (1) or "discrete" (2). Addresses are the protocol's, from 0 (the
holding register often written 40001 is address 0). A field is "bit" in the
coil and discrete tables, and one of int16, uint16, int32, uint32, int64,
uint64, float32, float64 in the register tables; values of more than one
register take "word_order" ("big", the default: most significant register
first, or "little"), and "byte_order" ("big" or "little") says how each
register's two bytes are ordered. The value is multiplied by "scale" and
"offset" is added.

One record is made from one read response, so an entry's fields must lie
within 125 registers (or 2000 coils), the most one read returns: values read
at different times are never put together, and a register that is not read
again is never repeated.
"""

import ipaddress
import json
import math
import os
import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from protego_cps.layers import LAYERS, SOURCE_ID_MAX_LENGTH, SOURCE_ID_PATTERN

MAX_FILE_BYTES = 1024 * 1024
MAX_DEVICES = 2000
MODES = ("passive", "polling")
# Table name to the read function code; these four are the only ones.
TABLES = {"coil": 1, "discrete": 2, "holding": 3, "input": 4}
READ_FUNCTIONS = frozenset(TABLES.values())
BIT_FUNCTIONS = frozenset((1, 2))
# The most one read request may ask for (Modbus application protocol 1.1b3).
MAX_REGISTERS = 125
MAX_BITS = 2000
ADDRESSES = 65536
# Type name to (registers, struct format of the big-endian value).
REGISTER_TYPES = {
    "int16": (1, ">h"),
    "uint16": (1, ">H"),
    "int32": (2, ">i"),
    "uint32": (2, ">I"),
    "float32": (2, ">f"),
    "int64": (4, ">q"),
    "uint64": (4, ">Q"),
    "float64": (4, ">d"),
}
ORDERS = ("big", "little")
DEFAULT_INTERVAL_SECONDS = 5.0
MIN_INTERVAL_SECONDS = 1.0
MAX_INTERVAL_SECONDS = 3600.0
DEFAULT_TIMEOUT_SECONDS = 3.0
DEFAULT_CATCH_UP_SECONDS = 3600.0
# Ingestion's default bound on past event times (INGEST_MAX_PAST_SKEW_SECONDS):
# older readings would be stored as if they were new.
MAX_CATCH_UP_SECONDS = 86400.0

_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_SOURCE_ID = re.compile(SOURCE_ID_PATTERN)
_HOST = re.compile(r"[A-Za-z0-9.-]{1,253}|\[?[0-9A-Fa-f:]{2,39}\]?")
_KAFKA_TOPIC = re.compile(r"[A-Za-z0-9._-]{1,249}")
_TOP_KEYS = {
    "mode",
    "zeek_log",
    "state_file",
    "catch_up_seconds",
    "polling_approved_by",
    "interval_seconds",
    "timeout_seconds",
    "devices",
}
_DEVICE_KEYS = {"server", "port", "unit", "source_id", "layer", "table", "fields", "kafka_topic"}
_FIELD_KEYS = {"address", "type", "word_order", "byte_order", "scale", "offset"}


class MappingError(ValueError):
    """The mapping file is invalid; the message says why."""


class Rejected(ValueError):
    """A reading cannot become a record. The message is the reason code."""


@dataclass(frozen=True)
class Field:
    name: str
    address: int
    kind: str
    registers: int
    word_order: str
    byte_order: str
    scale: float
    offset: float


@dataclass(frozen=True)
class Device:
    server: str
    port: int
    unit: int
    source_id: str
    layer: str
    table: str
    function: int
    fields: tuple[Field, ...]
    # The block one read must cover: every field lies inside it.
    address: int
    count: int
    kafka_topic: str | None = None


@dataclass(frozen=True)
class ModbusMapping:
    mode: str
    devices: tuple[Device, ...]
    zeek_log: str | None
    polling_approved_by: str | None
    interval_seconds: float
    timeout_seconds: float
    state_file: str | None = None
    catch_up_seconds: float = DEFAULT_CATCH_UP_SECONDS


def _only(data: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(str(k)[:40] for k in data if k not in allowed)
    if unknown:
        raise MappingError(f"{where} has unknown keys {unknown}; allowed: {sorted(allowed)}")


def _int(data, key, where, default, low, high):
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise MappingError(f"{where}.{key} must be a whole number from {low} to {high}")
    return value


def _number(data, key, where, default, low=None, high=None):
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise MappingError(f"{where}.{key} must be a number")
    if (low is not None and value < low) or (high is not None and value > high):
        raise MappingError(f"{where}.{key} must be from {low:g} to {high:g}")
    return float(value)


def _field(name: Any, data: Any, where: str, bits: bool) -> Field:
    if not isinstance(name, str) or not _FIELD.fullmatch(name):
        raise MappingError(f"{where}: {str(name)[:40]!r} is not a valid field name")
    where = f"{where}.{name}"
    if not isinstance(data, dict):
        raise MappingError(f'{where} must be an object such as {{"address": 100, "type": ...}}')
    _only(data, _FIELD_KEYS, where)
    address = _int(data, "address", where, None, 0, ADDRESSES - 1)
    kind = data.get("type", "bit" if bits else None)
    if bits:
        if kind != "bit":
            raise MappingError(f'{where}.type must be "bit" in the coil and discrete tables')
        registers = 1
        if "word_order" in data or "byte_order" in data:
            raise MappingError(f"{where}: word_order and byte_order do not apply to a bit")
    else:
        if kind not in REGISTER_TYPES:
            raise MappingError(f"{where}.type must be one of {', '.join(REGISTER_TYPES)}")
        registers = REGISTER_TYPES[kind][0]
    word_order = data.get("word_order", "big")
    byte_order = data.get("byte_order", "big")
    if word_order not in ORDERS or byte_order not in ORDERS:
        raise MappingError(f'{where}: word_order and byte_order must be "big" or "little"')
    if address + registers > ADDRESSES:
        raise MappingError(f"{where} reaches beyond address {ADDRESSES - 1}")
    scale = _number(data, "scale", where, 1.0)
    if scale == 0:
        raise MappingError(f"{where}.scale must not be 0")
    return Field(
        name=name,
        address=address,
        kind=kind,
        registers=registers,
        word_order=word_order,
        byte_order=byte_order,
        scale=scale,
        offset=_number(data, "offset", where, 0.0),
    )


def _server(value: Any, where: str, passive: bool) -> str:
    if not isinstance(value, str) or not _HOST.fullmatch(value):
        raise MappingError(f"{where}.server must be a host name or address")
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        if passive:
            # The capture has addresses only.
            raise MappingError(f"{where}.server must be an IP address in passive mode") from None
        return value


def _device(data: Any, index: int, fields_of: Mapping[str, set[str]], passive: bool) -> Device:
    where = f"devices[{index}]"
    if not isinstance(data, dict):
        raise MappingError(f"{where} must be an object")
    _only(data, _DEVICE_KEYS, where)
    server = _server(data.get("server"), where, passive)
    source_id = data.get("source_id")
    if (
        not isinstance(source_id, str)
        or len(source_id) > SOURCE_ID_MAX_LENGTH
        or not _SOURCE_ID.fullmatch(source_id)
    ):
        raise MappingError(f"{where}.source_id is not a valid source_id")
    layer = data.get("layer")
    if layer not in LAYERS:
        raise MappingError(f"{where}.layer must be one of {', '.join(LAYERS)}")
    table = data.get("table")
    if table not in TABLES:
        raise MappingError(f"{where}.table must be one of {', '.join(TABLES)}")
    function = TABLES[table]
    bits = function in BIT_FUNCTIONS
    raw_fields = data.get("fields")
    if not isinstance(raw_fields, dict) or not raw_fields:
        raise MappingError(f"{where}.fields must map field names to register addresses")
    known = fields_of[layer]
    fields = []
    for name, definition in raw_fields.items():
        field = _field(name, definition, f"{where}.fields", bits)
        if name not in known:
            raise MappingError(
                f"{where}.fields: {name!r} is not a field of the {layer} layer "
                "(FEATURES_FILE, or a device class's own fields)"
            )
        fields.append(field)
    address = min(f.address for f in fields)
    count = max(f.address + f.registers for f in fields) - address
    limit = MAX_BITS if bits else MAX_REGISTERS
    if count > limit:
        raise MappingError(
            f"{where}.fields span {count} addresses; one read returns at most {limit}, and a "
            "record is made from one read"
        )
    kafka_topic = data.get("kafka_topic")
    if kafka_topic is not None and (
        not isinstance(kafka_topic, str) or not _KAFKA_TOPIC.fullmatch(kafka_topic)
    ):
        raise MappingError(
            f"{where}.kafka_topic must be 1 to 249 characters from A-Z a-z 0-9 . _ -"
        )
    return Device(
        server=server,
        port=_int(data, "port", where, 502, 1, 65535),
        # 0 is broadcast and 248 to 254 are reserved; 255 is what Modbus/TCP
        # devices that ignore the unit expect.
        unit=_int(data, "unit", where, 1, 0, 255),
        source_id=source_id,
        layer=layer,
        table=table,
        function=function,
        fields=tuple(fields),
        address=address,
        count=count,
        kafka_topic=kafka_topic,
    )


def _state_file(data: Mapping[str, Any], zeek_log: str) -> str | None:
    if "state_file" not in data:
        if "catch_up_seconds" in data:
            raise MappingError("catch_up_seconds needs state_file")
        return None
    path = data["state_file"]
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
        raise MappingError("state_file must be an absolute path")
    if os.path.normpath(path) == os.path.normpath(zeek_log):
        # The bridge replaces its state file.
        raise MappingError("state_file must not be the Zeek log")
    return path


def parse_mapping(text: str, fields_of: Mapping[str, set[str]]) -> ModbusMapping:
    """
    Parse and validate a mapping.
    :param fields_of: Per layer, the field names records may carry.
    :raises MappingError: If the mapping is invalid; the message says why.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise MappingError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict):
        raise MappingError("must be a JSON object")
    _only(data, _TOP_KEYS, "the mapping")
    mode = data.get("mode")
    if mode not in MODES:
        raise MappingError('mode must be "passive" or "polling"')
    passive = mode == "passive"
    zeek_log = state_file = approved = None
    if passive:
        for key in ("polling_approved_by", "interval_seconds", "timeout_seconds"):
            if key in data:
                raise MappingError(f"{key} applies to polling mode only")
        zeek_log = data.get("zeek_log")
        if not isinstance(zeek_log, str) or not os.path.isabs(zeek_log) or "\x00" in zeek_log:
            raise MappingError(
                "zeek_log must be the absolute path of the log written by protego-modbus.zeek"
            )
        state_file = _state_file(data, zeek_log)
    else:
        for key in ("zeek_log", "state_file", "catch_up_seconds"):
            if key in data:
                raise MappingError(f"{key} applies to passive mode only")
        approved = data.get("polling_approved_by")
        if not isinstance(approved, str) or not 3 <= len(approved.strip()) <= 200:
            # Polling sends requests to control devices; someone answerable for
            # the plant must have agreed, and the mapping records who.
            raise MappingError(
                "polling mode sends read requests to the devices: polling_approved_by must "
                "name who approved that (3 to 200 characters)"
            )
        approved = approved.strip()
    devices = data.get("devices")
    if not isinstance(devices, list) or not devices:
        raise MappingError("devices must be a non-empty list")
    if len(devices) > MAX_DEVICES:
        raise MappingError(f"more than {MAX_DEVICES} devices")
    parsed = tuple(_device(d, i, fields_of, passive) for i, d in enumerate(devices))
    seen: set[tuple[str, str]] = set()
    for device in parsed:
        entry = (device.source_id, device.layer)
        if entry in seen:
            raise MappingError(
                f"source_id {device.source_id!r} has two entries for the {device.layer} layer; "
                "a record is made from one entry"
            )
        seen.add(entry)
    return ModbusMapping(
        mode=mode,
        devices=parsed,
        zeek_log=zeek_log,
        polling_approved_by=approved,
        interval_seconds=_number(
            data,
            "interval_seconds",
            "the mapping",
            DEFAULT_INTERVAL_SECONDS,
            MIN_INTERVAL_SECONDS,
            MAX_INTERVAL_SECONDS,
        ),
        timeout_seconds=_number(
            data, "timeout_seconds", "the mapping", DEFAULT_TIMEOUT_SECONDS, 0.1, 60.0
        ),
        state_file=state_file,
        catch_up_seconds=_number(
            data,
            "catch_up_seconds",
            "the mapping",
            DEFAULT_CATCH_UP_SECONDS,
            1.0,
            MAX_CATCH_UP_SECONDS,
        ),
    )


def load_mapping(path: str, fields_of: Mapping[str, set[str]]) -> ModbusMapping:
    """
    Read and validate a mapping file.
    :raises MappingError: If the file cannot be read or is invalid.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise MappingError(f"cannot be read ({e.strerror})") from None
    if len(data) > MAX_FILE_BYTES:
        raise MappingError(f"larger than {MAX_FILE_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise MappingError("not UTF-8") from None
    return parse_mapping(text, fields_of)


# Values to records


def _value(field: Field, values: Sequence[int], start: int) -> float:
    words = values[field.address - start : field.address - start + field.registers]
    if field.kind == "bit":
        number = float(words[0])
    else:
        if field.word_order == "little":
            words = words[::-1]
        raw = b"".join(
            word.to_bytes(2, "big" if field.byte_order == "big" else "little") for word in words
        )
        number = float(struct.unpack(REGISTER_TYPES[field.kind][1], raw)[0])
    number = number * field.scale + field.offset
    if not math.isfinite(number):
        # A float register holding NaN or infinity, or a scale that overflows.
        raise Rejected("non_finite_value")
    return number


def to_record(device: Device, start: int, values: Sequence[int]) -> dict[str, Any]:
    """
    Make the device's record from the values of one read.
    :param start: The address of values[0].
    :param values: Registers (0 to 65535) or bits (0 or 1), already checked.
    :raises Rejected: "incomplete_read" if the read does not hold every field,
        "non_finite_value" if a value is not a finite number.
    """
    if start > device.address or start + len(values) < device.address + device.count:
        raise Rejected("incomplete_read")
    record: dict[str, Any] = {"source_id": device.source_id}
    for field in device.fields:
        record[field.name] = _value(field, values, start)
    return record
