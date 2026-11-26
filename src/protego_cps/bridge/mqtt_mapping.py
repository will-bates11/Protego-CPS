"""
The MQTT bridge's mapping file (issue #112).

A JSON file, read and validated at startup, says which broker to subscribe
to and how messages become records:

    {
      "broker": {
        "host": "broker.plant.example", "port": 8883, "protocol": "5",
        "client_id": "protego-bridge-1",
        "tls": {"ca_file": "/etc/protego/mqtt/ca.pem",
                "cert_file": "/etc/protego/mqtt/bridge.pem",
                "key_file": "/etc/protego/mqtt/bridge.key"},
        "username": "protego-bridge", "password_file": "/etc/protego/mqtt/password"
      },
      "subscriptions": [
        {"topic": "plant/+/process", "qos": 1, "layer": "sensor",
         "source_id": {"topic_level": 1},
         "fields": {"sensor_1": "temp", "sensor_2": "pressure", "sensor_3": "flow.value"},
         "timestamp": {"path": "ts", "format": "iso8601"}}
      ]
    }

Each MQTT message must be a JSON object holding one record of one source.
A field's value is found by a dotted path into it (a part that is a whole
number indexes a list), and must be a number or a string holding one. The
source_id is fixed ("value"), a level of the topic ("topic_level", from 0),
or found by a path ("path"). Without "timestamp", the receive time is the
event time; with it, the value is ISO 8601 (naive times are UTC) or seconds
or milliseconds since the epoch ("epoch_s", "epoch_ms"). Records go to the
layer's KAFKA_TOPIC_*, or to the subscription's "kafka_topic" (for example a
topic SOURCE_TOPICS_FILE binds the sources to).

A subscription with "readings" instead of "fields" takes one reading per
message, a topic per tag (issue #117):

    {"topic": "plant/+/+", "layer": "sensor",
     "source_id": {"topic_level": 1},
     "readings": {"topic_level": 2,
                  "fields": {"sensor_1": "temp", "sensor_2": "pressure",
                             "sensor_3": "flow"},
                  "window_seconds": 2}}

The topic level names the tag, "fields" says which field each tag is, and the
payload is the number itself, or with "value" a JSON object holding it at
that path. The bridge combines the readings of one source into a record (see
mqtt_combine).

TLS is required, with the broker's certificate verified against "ca_file"
(and its host name checked); "insecure_plaintext": true instead connects
without TLS, which the bridge logs as a warning at every start. Passwords are
read from "password_file", never written in the mapping.
"""

import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from protego_cps.layers import LAYERS, SOURCE_ID_MAX_LENGTH, SOURCE_ID_PATTERN

MAX_FILE_BYTES = 256 * 1024
MAX_SUBSCRIPTIONS = 1000
MAX_PATH_PARTS = 16
DEFAULT_MAX_PAYLOAD_BYTES = 65536
PROTOCOLS = ("3.1.1", "5")
TIMESTAMP_FORMATS = ("iso8601", "epoch_s", "epoch_ms")
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_SOURCE_ID = re.compile(SOURCE_ID_PATTERN)
_CLIENT_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_HOST = re.compile(r"[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,39}\]")
_PATH_PART = re.compile(r"[^.]{1,128}")

_BROKER_KEYS = {
    "host",
    "port",
    "protocol",
    "client_id",
    "tls",
    "username",
    "password_file",
    "insecure_plaintext",
    "keepalive_seconds",
    "session_expiry_seconds",
}
_TLS_KEYS = {"ca_file", "cert_file", "key_file"}
_SUBSCRIPTION_KEYS = {
    "topic",
    "qos",
    "layer",
    "source_id",
    "fields",
    "readings",
    "timestamp",
    "kafka_topic",
}
_READINGS_KEYS = {"topic_level", "fields", "value", "window_seconds"}
DEFAULT_WINDOW_SECONDS = 2.0
MAX_WINDOW_SECONDS = 60.0
MIN_WINDOW_SECONDS = 0.1
MAX_TAG_LENGTH = 128
# Kafka's topic names.
_KAFKA_TOPIC = re.compile(r"[A-Za-z0-9._-]{1,249}")


class MappingError(ValueError):
    """The mapping file is invalid; the message says why."""


class Rejected(ValueError):
    """A message cannot become a record. The message is the reason code."""


@dataclass(frozen=True)
class Broker:
    host: str
    port: int
    protocol: str
    client_id: str
    ca_file: str | None
    cert_file: str | None
    key_file: str | None
    username: str | None
    password: str | None
    insecure_plaintext: bool
    keepalive_seconds: int
    session_expiry_seconds: int


@dataclass(frozen=True)
class Readings:
    """One reading per message: the topic level naming the tag, and its field."""

    level: int
    # (field, tag), in the mapping's order.
    fields: tuple[tuple[str, str], ...]
    # Where the number is in a JSON object payload; None when the payload is the number.
    value_path: tuple[str, ...] | None
    window_seconds: float
    field_of: Mapping[str, str] = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class Subscription:
    topic: str
    qos: int
    layer: str
    source_value: str | None
    source_level: int | None
    source_path: tuple[str, ...] | None
    fields: tuple[tuple[str, tuple[str, ...]], ...]
    timestamp_path: tuple[str, ...] | None
    timestamp_format: str | None
    # The Kafka topic to produce to; None for the layer's KAFKA_TOPIC_*.
    kafka_topic: str | None = None
    # Set when each message holds one reading; then fields is empty.
    readings: Readings | None = None

    def matches(self, topic: str) -> bool:
        return topic_matches(self.topic, topic)


@dataclass(frozen=True)
class MqttMapping:
    broker: Broker
    subscriptions: tuple[Subscription, ...]
    max_payload_bytes: int

    def subscription_for(self, topic: str) -> Subscription | None:
        """The first subscription whose filter matches the topic."""
        for subscription in self.subscriptions:
            if subscription.matches(topic):
                return subscription
        return None


def topic_matches(topic_filter: str, topic: str) -> bool:
    """MQTT topic filter matching: '+' one level, '#' the rest (and the parent)."""
    filter_levels = topic_filter.split("/")
    levels = topic.split("/")
    # A filter starting with a wildcard does not match topics starting with '$'.
    if topic.startswith("$") and filter_levels[0] in ("+", "#"):
        return False
    for i, part in enumerate(filter_levels):
        if part == "#":
            return True
        if i >= len(levels):
            return False
        if part != "+" and part != levels[i]:
            return False
    return len(levels) == len(filter_levels)


def _valid_filter(topic_filter: str) -> bool:
    if not topic_filter or len(topic_filter.encode("utf-8")) > 65535 or "\x00" in topic_filter:
        return False
    levels = topic_filter.split("/")
    for i, level in enumerate(levels):
        if "#" in level and (level != "#" or i != len(levels) - 1):
            return False
        if "+" in level and level != "+":
            return False
    return True


def _path(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, str) or not value:
        raise MappingError(f"{where} must be a non-empty dotted path")
    parts = tuple(value.split("."))
    if len(parts) > MAX_PATH_PARTS or not all(_PATH_PART.fullmatch(p) for p in parts):
        raise MappingError(
            f"{where} must be up to {MAX_PATH_PARTS} non-empty parts separated by dots"
        )
    return parts


def _only(data: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(str(k)[:40] for k in data if k not in allowed)
    if unknown:
        raise MappingError(f"{where} has unknown keys {unknown}; allowed: {sorted(allowed)}")


def _int(data, key, where, default, low, high):
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise MappingError(f"{where}.{key} must be a whole number from {low} to {high}")
    return value


def _file(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise MappingError(f"{where} must name a file")
    if not os.path.isfile(value) or not os.access(value, os.R_OK):
        raise MappingError(f"{where} does not name a readable file")
    return value


def _broker(data: Any) -> Broker:
    if not isinstance(data, dict):
        raise MappingError("broker must be an object")
    _only(data, _BROKER_KEYS, "broker")
    host = data.get("host")
    if not isinstance(host, str) or not _HOST.fullmatch(host):
        raise MappingError("broker.host must be a host name or address")
    protocol = data.get("protocol", "5")
    if protocol not in PROTOCOLS:
        raise MappingError(f"broker.protocol must be one of {', '.join(PROTOCOLS)}")
    client_id = data.get("client_id")
    if not isinstance(client_id, str) or not _CLIENT_ID.fullmatch(client_id):
        # A fixed id keeps the broker session, and the messages it holds,
        # across restarts of the bridge.
        raise MappingError(
            "broker.client_id must be 1 to 64 characters from A-Z a-z 0-9 . _ - "
            "(fixed, so the broker keeps the session across restarts)"
        )
    insecure = data.get("insecure_plaintext", False)
    if not isinstance(insecure, bool):
        raise MappingError("broker.insecure_plaintext must be true or false")
    tls = data.get("tls")
    ca_file = cert_file = key_file = None
    if insecure:
        if tls is not None:
            raise MappingError("broker.tls and broker.insecure_plaintext cannot both be set")
    else:
        if not isinstance(tls, dict):
            raise MappingError(
                "broker.tls is required (with ca_file); set broker.insecure_plaintext to "
                "true to connect without TLS"
            )
        _only(tls, _TLS_KEYS, "broker.tls")
        ca_file = _file(tls.get("ca_file"), "broker.tls.ca_file")
        if ("cert_file" in tls) != ("key_file" in tls):
            raise MappingError("broker.tls.cert_file and key_file must be set together")
        if "cert_file" in tls:
            cert_file = _file(tls["cert_file"], "broker.tls.cert_file")
            key_file = _file(tls["key_file"], "broker.tls.key_file")
    username = data.get("username")
    if username is not None and (not isinstance(username, str) or not 0 < len(username) <= 256):
        raise MappingError("broker.username must be 1 to 256 characters")
    password = None
    if "password_file" in data:
        if username is None:
            raise MappingError("broker.password_file needs broker.username")
        path = _file(data["password_file"], "broker.password_file")
        try:
            with open(path, encoding="utf-8") as f:
                password = f.read(4097).rstrip("\r\n")
        except (OSError, UnicodeDecodeError):
            raise MappingError("broker.password_file cannot be read as UTF-8 text") from None
        if not password or len(password) > 4096:
            raise MappingError("broker.password_file must hold a password of 1 to 4096 characters")
    default_port = 1883 if insecure else 8883
    return Broker(
        host=host,
        port=_int(data, "port", "broker", default_port, 1, 65535),
        protocol=protocol,
        client_id=client_id,
        ca_file=ca_file,
        cert_file=cert_file,
        key_file=key_file,
        username=username,
        password=password,
        insecure_plaintext=insecure,
        keepalive_seconds=_int(data, "keepalive_seconds", "broker", 60, 5, 3600),
        session_expiry_seconds=_int(data, "session_expiry_seconds", "broker", 3600, 0, 604800),
    )


def _field_name(name: Any, where: str, layer: str, known: set[str]) -> None:
    if not isinstance(name, str) or not _FIELD.fullmatch(name):
        raise MappingError(f"{where}: {str(name)[:40]!r} is not a valid field name")
    if name not in known:
        raise MappingError(
            f"{where}: {name!r} is not a field of the {layer} layer "
            "(FEATURES_FILE, or a device class's own fields)"
        )


def _readings(
    data: Any, where: str, topic: str, layer: str, known: set[str], source_level: int | None
) -> Readings:
    where = f"{where}.readings"
    if not isinstance(data, dict):
        raise MappingError(f"{where} must be an object")
    _only(data, _READINGS_KEYS, where)
    level = _int(data, "topic_level", where, None, 0, 63)
    levels = topic.split("/")
    if level >= len(levels) or "#" in levels[: level + 1]:
        raise MappingError(f"{where}.topic_level is beyond the topic filter")
    if level == source_level:
        raise MappingError(f"{where}.topic_level is the level source_id is read from")
    fields = data.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise MappingError(f"{where}.fields must map field names to tags")
    mapped = []
    field_of: dict[str, str] = {}
    for name, tag in fields.items():
        _field_name(name, f"{where}.fields", layer, known)
        if (
            not isinstance(tag, str)
            or not 0 < len(tag) <= MAX_TAG_LENGTH
            or any(c in tag for c in "/+#\x00")
        ):
            raise MappingError(
                f"{where}.fields.{name} must be a topic level: 1 to {MAX_TAG_LENGTH} "
                "characters without / + #"
            )
        if tag in field_of:
            raise MappingError(f"{where}.fields: the tag {tag[:40]!r} is listed twice")
        if levels[level] not in ("+", tag):
            raise MappingError(
                f"{where}.fields.{name}: the topic filter never matches the tag {tag[:40]!r}"
            )
        field_of[tag] = name
        mapped.append((name, tag))
    value_path = None
    if "value" in data:
        value_path = _path(data["value"], f"{where}.value")
    window = data.get("window_seconds", DEFAULT_WINDOW_SECONDS)
    if (
        isinstance(window, bool)
        or not isinstance(window, int | float)
        or not MIN_WINDOW_SECONDS <= window <= MAX_WINDOW_SECONDS
    ):
        raise MappingError(
            f"{where}.window_seconds must be a number from {MIN_WINDOW_SECONDS} to "
            f"{MAX_WINDOW_SECONDS:g}"
        )
    return Readings(
        level=level,
        fields=tuple(mapped),
        value_path=value_path,
        window_seconds=float(window),
        field_of=field_of,
    )


def _subscription(data: Any, index: int, fields_of: Mapping[str, set[str]]) -> Subscription:
    where = f"subscriptions[{index}]"
    if not isinstance(data, dict):
        raise MappingError(f"{where} must be an object")
    _only(data, _SUBSCRIPTION_KEYS, where)
    topic = data.get("topic")
    if not isinstance(topic, str) or not _valid_filter(topic):
        raise MappingError(f"{where}.topic must be an MQTT topic filter")
    qos = data.get("qos", 1)
    if qos not in (0, 1) or isinstance(qos, bool):
        # QoS 2 adds nothing here: records are stored once by their Kafka position.
        raise MappingError(f"{where}.qos must be 0 or 1")
    layer = data.get("layer")
    if layer not in LAYERS:
        raise MappingError(f"{where}.layer must be one of {', '.join(LAYERS)}")
    source = data.get("source_id")
    if not isinstance(source, dict) or len(source) != 1:
        raise MappingError(
            f'{where}.source_id must be one of {{"value": ...}}, {{"topic_level": n}} '
            'or {"path": ...}'
        )
    source_value = source_level = source_path = None
    if "value" in source:
        source_value = source["value"]
        if (
            not isinstance(source_value, str)
            or len(source_value) > SOURCE_ID_MAX_LENGTH
            or not _SOURCE_ID.fullmatch(source_value)
        ):
            raise MappingError(f"{where}.source_id.value is not a valid source_id")
    elif "topic_level" in source:
        source_level = _int(source, "topic_level", f"{where}.source_id", None, 0, 63)
        # The level must exist in every matching topic: within the filter, and
        # not at or after a '#'.
        levels = topic.split("/")
        if source_level >= len(levels) or "#" in levels[: source_level + 1]:
            raise MappingError(f"{where}.source_id.topic_level is beyond the topic filter")
    elif "path" in source:
        source_path = _path(source["path"], f"{where}.source_id.path")
    else:
        raise MappingError(f"{where}.source_id must have value, topic_level or path")
    if ("fields" in data) == ("readings" in data):
        raise MappingError(
            f"{where} must have either fields (a whole record per message) or readings "
            "(one reading per message)"
        )
    known = fields_of[layer]
    mapped = []
    readings = None
    if "readings" in data:
        readings = _readings(data["readings"], where, topic, layer, known, source_level)
        if readings.value_path is None and (source_path is not None or "timestamp" in data):
            raise MappingError(
                f"{where}: source_id.path and timestamp need readings.value, since without "
                "it the payload is only the number"
            )
    else:
        fields = data["fields"]
        if not isinstance(fields, dict) or not fields:
            raise MappingError(f"{where}.fields must map field names to paths")
        for name, path in fields.items():
            _field_name(name, f"{where}.fields", layer, known)
            mapped.append((name, _path(path, f"{where}.fields.{name}")))
    timestamp_path = timestamp_format = None
    if "timestamp" in data:
        stamp = data["timestamp"]
        if not isinstance(stamp, dict) or set(stamp) - {"path", "format"} or "path" not in stamp:
            raise MappingError(f'{where}.timestamp must be {{"path": ..., "format": ...}}')
        timestamp_path = _path(stamp["path"], f"{where}.timestamp.path")
        timestamp_format = stamp.get("format", "iso8601")
        if timestamp_format not in TIMESTAMP_FORMATS:
            raise MappingError(
                f"{where}.timestamp.format must be one of {', '.join(TIMESTAMP_FORMATS)}"
            )
    kafka_topic = data.get("kafka_topic")
    if kafka_topic is not None and (
        not isinstance(kafka_topic, str) or not _KAFKA_TOPIC.fullmatch(kafka_topic)
    ):
        raise MappingError(
            f"{where}.kafka_topic must be 1 to 249 characters from A-Z a-z 0-9 . _ -"
        )
    return Subscription(
        kafka_topic=kafka_topic,
        topic=topic,
        qos=qos,
        layer=layer,
        source_value=source_value,
        source_level=source_level,
        source_path=source_path,
        fields=tuple(mapped),
        timestamp_path=timestamp_path,
        timestamp_format=timestamp_format,
        readings=readings,
    )


def parse_mapping(text: str, fields_of: Mapping[str, set[str]]) -> MqttMapping:
    """
    Parse and validate a mapping.
    :param fields_of: Per layer, the field names records may carry (the layer's
        configured fields and any device class's own fields).
    :raises MappingError: If the mapping is invalid; the message says why.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise MappingError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict):
        raise MappingError("must be a JSON object")
    _only(data, {"broker", "subscriptions", "max_payload_bytes"}, "the mapping")
    broker = _broker(data.get("broker"))
    subscriptions = data.get("subscriptions")
    if not isinstance(subscriptions, list) or not subscriptions:
        raise MappingError("subscriptions must be a non-empty list")
    if len(subscriptions) > MAX_SUBSCRIPTIONS:
        raise MappingError(f"more than {MAX_SUBSCRIPTIONS} subscriptions")
    parsed = tuple(_subscription(s, i, fields_of) for i, s in enumerate(subscriptions))
    filters = [s.topic for s in parsed]
    repeated = sorted({f for f in filters if filters.count(f) > 1})
    if repeated:
        raise MappingError(f"topic filters listed twice: {repeated[:5]}")
    return MqttMapping(
        broker=broker,
        subscriptions=parsed,
        max_payload_bytes=_int(
            data, "max_payload_bytes", "the mapping", DEFAULT_MAX_PAYLOAD_BYTES, 64, 1024 * 1024
        ),
    )


def load_mapping(path: str, fields_of: Mapping[str, set[str]]) -> MqttMapping:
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


# Messages to records


def _reject_constant(name):
    raise Rejected("non_finite_value")


def _lookup(payload: Any, path: tuple[str, ...]) -> Any:
    value = payload
    for part in path:
        if isinstance(value, dict):
            if part not in value:
                raise KeyError(part)
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            raise KeyError(part)
    return value


def _number(value: Any) -> float:
    if isinstance(value, bool):
        raise Rejected("non_numeric_value")
    if isinstance(value, int | float):
        number = float(value)
    elif isinstance(value, str) and len(value) <= 64:
        try:
            number = float(value)
        except ValueError:
            raise Rejected("non_numeric_value") from None
    else:
        raise Rejected("non_numeric_value")
    if not math.isfinite(number):
        raise Rejected("non_finite_value")
    return number


def _timestamp(value: Any, kind: str) -> datetime:
    try:
        if kind == "iso8601":
            if not isinstance(value, str) or len(value) > 64:
                raise ValueError
            moment = datetime.fromisoformat(value)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=UTC)
            return moment.astimezone(UTC)
        seconds = _number(value) / (1000.0 if kind == "epoch_ms" else 1.0)
        return datetime.fromtimestamp(seconds, UTC)
    except (ValueError, OverflowError, OSError, Rejected):
        raise Rejected("invalid_timestamp") from None


def _source_id(subscription: Subscription, topic: str, data: Any) -> str:
    if subscription.source_value is not None:
        source_id: Any = subscription.source_value
    elif subscription.source_level is not None:
        levels = topic.split("/")
        level = subscription.source_level
        source_id = levels[level] if level < len(levels) else None
    else:
        try:
            source_id = _lookup(data, subscription.source_path or ())
        except KeyError:
            raise Rejected("missing_source_id") from None
    if (
        not isinstance(source_id, str)
        or len(source_id) > SOURCE_ID_MAX_LENGTH
        or not _SOURCE_ID.fullmatch(source_id)
    ):
        raise Rejected("invalid_source_id")
    return source_id


def _event_time(subscription: Subscription, data: Any, received: datetime) -> datetime:
    if subscription.timestamp_path is None:
        return received
    try:
        raw = _lookup(data, subscription.timestamp_path)
    except KeyError:
        raise Rejected("missing_timestamp") from None
    return _timestamp(raw, subscription.timestamp_format or "iso8601")


def _decode(mapping: MqttMapping, payload: bytes) -> str:
    if len(payload) > mapping.max_payload_bytes:
        raise Rejected("too_large")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        raise Rejected("invalid_encoding") from None


def to_reading(
    mapping: MqttMapping,
    subscription: Subscription,
    topic: str,
    payload: bytes,
    received: datetime,
) -> tuple[str, str, float, datetime]:
    """
    Turn one MQTT message of a "readings" subscription into a reading.
    :return: (source_id, field, value, event time).
    :raises Rejected: With a short reason code if it cannot become a reading.
    """
    readings = subscription.readings
    if readings is None:
        raise Rejected("unmapped_topic")
    levels = topic.split("/")
    tag = levels[readings.level] if readings.level < len(levels) else None
    name = readings.field_of.get(tag) if tag is not None else None
    if name is None:
        raise Rejected("unmapped_tag")
    text = _decode(mapping, payload)
    if readings.value_path is None:
        # The payload is the number: as JSON (23.5, "23.5") or as plain text.
        try:
            data: Any = json.loads(text, parse_constant=_reject_constant)
        except (json.JSONDecodeError, RecursionError):
            data = text.strip()
        return _source_id(subscription, topic, None), name, _number(data), received
    try:
        data = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError):
        raise Rejected("invalid_json") from None
    if not isinstance(data, dict):
        raise Rejected("not_an_object")
    source_id = _source_id(subscription, topic, data)
    try:
        value = _lookup(data, readings.value_path)
    except KeyError:
        raise Rejected("missing_field") from None
    return source_id, name, _number(value), _event_time(subscription, data, received)


def to_record(
    mapping: MqttMapping,
    subscription: Subscription,
    topic: str,
    payload: bytes,
    received: datetime,
) -> tuple[str, dict[str, Any], datetime]:
    """
    Turn one MQTT message into a record.
    :param received: When the bridge received it (aware, UTC).
    :return: (layer, record as ingestion's message format, event time).
    :raises Rejected: With a short reason code if it cannot become a record.
    """
    text = _decode(mapping, payload)
    try:
        data = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError):
        raise Rejected("invalid_json") from None
    if not isinstance(data, dict):
        raise Rejected("not_an_object")
    source_id = _source_id(subscription, topic, data)
    record: dict[str, Any] = {"source_id": source_id}
    for name, path in subscription.fields:
        try:
            value = _lookup(data, path)
        except KeyError:
            raise Rejected("missing_field") from None
        record[name] = _number(value)
    return subscription.layer, record, _event_time(subscription, data, received)


def mapped_fields(fields_of: Mapping[str, set[str]]) -> dict[str, set[str]]:
    """A copy with every layer present, for parse_mapping."""
    return {layer: set(fields_of.get(layer, ())) for layer in LAYERS}
