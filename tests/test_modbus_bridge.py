"""
The Modbus bridge (issue #114): the mapping file, registers to records, the
read-only client, passive mode on a log recorded by Zeek, and polling against
a Modbus/TCP server (tests/modbus_server.py).
"""

import asyncio
import json
import logging
import struct
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from modbus_server import ModbusServer

from protego_cps import metrics
from protego_cps.bridge import modbus
from protego_cps.bridge.cli import fields_by_layer
from protego_cps.bridge.modbus import (
    ModbusBridge,
    ModbusError,
    ModbusStatus,
    parse_log_line,
    parse_response,
    read_request,
    response_length,
)
from protego_cps.bridge.modbus_mapping import (
    MappingError,
    Rejected,
    load_mapping,
    parse_mapping,
    to_record,
)
from protego_cps.feature_config import DEFAULTS
from protego_cps.ingestion.consumer import parse_message

FIELDS = fields_by_layer(DEFAULTS, {})
TOPICS = {"sensor": "sensor_data", "network": "network_data", "application": "app_data"}
# Written by docs/zeek/protego-modbus.zeek (Zeek 9.0.1) watching the traffic
# of 20 reads, one write and one refused read on TCP port 15020.
ZEEK_LOG = Path(__file__).parent / "data" / "protego_modbus_log.jsonl"

SENSOR_FIELDS = {
    "sensor_1": {"address": 100, "type": "float32"},
    "sensor_2": {"address": 102, "type": "uint16"},
    "sensor_3": {"address": 103, "type": "uint16", "scale": 0.1},
}


def _device(**overrides):
    device = {
        "server": "127.0.0.1",
        "port": 15020,
        "unit": 1,
        "source_id": "pump-1",
        "layer": "sensor",
        "table": "holding",
        "fields": SENSOR_FIELDS,
    }
    device.update(overrides)
    return device


def _passive(log="/zeek/protego_modbus.log", devices=None, **top):
    data = {"mode": "passive", "zeek_log": str(log), "devices": devices or [_device()]}
    data.update(top)
    return json.dumps(data)


def _polling(devices, **top):
    data = {
        "mode": "polling",
        "polling_approved_by": "A. Operator, plant manager, 2026-11-25",
        "interval_seconds": 1,
        "timeout_seconds": 0.5,
        "devices": devices,
    }
    data.update(top)
    return json.dumps(data)


# The mapping file


def test_a_passive_mapping():
    mapping = parse_mapping(_passive(), FIELDS)
    assert mapping.mode == "passive" and mapping.zeek_log == "/zeek/protego_modbus.log"
    assert mapping.polling_approved_by is None
    (device,) = mapping.devices
    assert (device.server, device.port, device.unit, device.function) == ("127.0.0.1", 15020, 1, 3)
    # The block one read must cover.
    assert (device.address, device.count) == (100, 4)
    assert [(f.name, f.registers, f.scale) for f in device.fields] == [
        ("sensor_1", 2, 1.0),
        ("sensor_2", 1, 1.0),
        ("sensor_3", 1, 0.1),
    ]


def test_defaults_are_port_502_unit_1():
    device = _device()
    del device["port"], device["unit"]
    (parsed,) = parse_mapping(_passive(devices=[device]), FIELDS).devices
    assert (parsed.port, parsed.unit) == (502, 1)


def test_polling_refuses_to_start_without_who_approved_it():
    """Issue #114: polling sends requests to control devices; the mapping records who agreed."""
    data = json.loads(_polling([_device()]))
    assert parse_mapping(json.dumps(data), FIELDS).polling_approved_by.startswith("A. Operator")
    for value in (None, "", "  ", "ok", True, 7, ["someone"]):
        broken = dict(data)
        if value is None:
            del broken["polling_approved_by"]
        else:
            broken["polling_approved_by"] = value
        with pytest.raises(MappingError, match="polling_approved_by must name who approved"):
            parse_mapping(json.dumps(broken), FIELDS)


@pytest.mark.parametrize(
    "change, message",
    [
        ({"mode": "active"}, "mode must be"),
        ({"zeek_log": "relative.log"}, "absolute path"),
        ({"polling_approved_by": "someone"}, "polling mode only"),
        ({"interval_seconds": 5}, "polling mode only"),
        ({"devices": []}, "non-empty list"),
        ({"devices": "all"}, "non-empty list"),
        ({"extra": 1}, "unknown keys"),
    ],
)
def test_passive_mapping_errors(change, message):
    data = json.loads(_passive())
    data.update(change)
    with pytest.raises(MappingError, match=message):
        parse_mapping(json.dumps(data), FIELDS)


@pytest.mark.parametrize(
    "change, message",
    [
        ({"zeek_log": "/zeek/x.log"}, "passive mode only"),
        ({"interval_seconds": 0.5}, "from 1 to 3600"),
        ({"interval_seconds": "5"}, "must be a number"),
        ({"interval_seconds": True}, "must be a number"),
        ({"timeout_seconds": 0}, "from 0.1 to 60"),
    ],
)
def test_polling_mapping_errors(change, message):
    data = json.loads(_polling([_device()]))
    data.update(change)
    with pytest.raises(MappingError, match=message):
        parse_mapping(json.dumps(data), FIELDS)


@pytest.mark.parametrize(
    "change, message",
    [
        ({"server": "plc-1.plant.example"}, "IP address in passive mode"),
        ({"server": "not a host"}, "host name or address"),
        ({"port": 0}, "port must be"),
        ({"unit": 256}, "unit must be"),
        ({"unit": True}, "unit must be"),
        ({"source_id": "bad id"}, "not a valid source_id"),
        ({"layer": "physical"}, "layer must be"),
        ({"table": "registers"}, "table must be"),
        ({"fields": {}}, "must map field names"),
        ({"fields": {"sensor_9": {"address": 1, "type": "uint16"}}}, "not a field of the sensor"),
        ({"fields": {"sensor_1": 100}}, "must be an object"),
        ({"fields": {"sensor_1": {"address": 65536, "type": "uint16"}}}, "address must be"),
        ({"fields": {"sensor_1": {"address": 65535, "type": "uint32"}}}, "reaches beyond"),
        ({"fields": {"sensor_1": {"address": 1, "type": "bit"}}}, "type must be one of"),
        ({"fields": {"sensor_1": {"address": 1}}}, "type must be one of"),
        ({"fields": {"sensor_1": {"address": 1, "type": "uint16", "scale": 0}}}, "must not be 0"),
        (
            {"fields": {"sensor_1": {"address": 1, "type": "uint16", "scale": "0.1"}}},
            "scale must be a number",
        ),
        (
            {"fields": {"sensor_1": {"address": 1, "type": "uint32", "word_order": "mixed"}}},
            'must be "big" or "little"',
        ),
        ({"fields": {"sensor_1": {"address": 1, "type": "uint16", "gain": 2}}}, "unknown keys"),
        ({"kafka_topic": "bad topic"}, "kafka_topic must be"),
        ({"write": True}, "unknown keys"),
    ],
)
def test_device_errors(change, message):
    with pytest.raises(MappingError, match=message):
        parse_mapping(_passive(devices=[_device(**change)]), FIELDS)


def test_fields_must_fit_in_one_read():
    """A record is made from one read: never from values read at different times."""
    fields = {
        "sensor_1": {"address": 0, "type": "uint16"},
        "sensor_2": {"address": 124, "type": "uint16"},
    }
    (device,) = parse_mapping(_passive(devices=[_device(fields=fields)]), FIELDS).devices
    assert device.count == 125
    fields["sensor_2"]["address"] = 125
    with pytest.raises(MappingError, match="span 126 addresses; one read returns at most 125"):
        parse_mapping(_passive(devices=[_device(fields=fields)]), FIELDS)
    bits = {"sensor_1": {"address": 0}, "sensor_2": {"address": 2000}}
    with pytest.raises(MappingError, match="at most 2000"):
        parse_mapping(_passive(devices=[_device(table="coil", fields=bits)]), FIELDS)


def test_bit_tables_take_bits_only():
    fields = {"sensor_1": {"address": 5}, "sensor_2": {"address": 6, "type": "bit"}}
    (device,) = parse_mapping(
        _passive(devices=[_device(table="discrete", fields=fields)]), FIELDS
    ).devices
    assert device.function == 2 and [f.kind for f in device.fields] == ["bit", "bit"]
    fields["sensor_1"]["type"] = "uint16"
    with pytest.raises(MappingError, match='type must be "bit"'):
        parse_mapping(_passive(devices=[_device(table="coil", fields=fields)]), FIELDS)


def test_one_entry_per_source_and_layer():
    devices = [_device(), _device(table="input")]
    with pytest.raises(MappingError, match="two entries for the sensor layer"):
        parse_mapping(_passive(devices=devices), FIELDS)


def test_load_mapping_reports_an_unreadable_or_invalid_file(tmp_path):
    with pytest.raises(MappingError, match="cannot be read"):
        load_mapping(str(tmp_path / "missing.json"), FIELDS)
    path = tmp_path / "mapping.json"
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(MappingError, match="not UTF-8"):
        load_mapping(str(path), FIELDS)
    path.write_text("{")
    with pytest.raises(MappingError, match="not valid JSON"):
        load_mapping(str(path), FIELDS)
    path.write_text(_passive())
    assert load_mapping(str(path), FIELDS).mode == "passive"


def test_the_example_mapping_is_valid():
    example = Path(__file__).parent.parent / "examples" / "modbus-bridge" / "mapping.json"
    mapping = load_mapping(str(example), FIELDS)
    assert mapping.mode == "passive" and mapping.devices


# Registers to records


def _one(kind, registers, **definition):
    fields = {"sensor_1": {"address": 10, "type": kind, **definition}}
    table = "coil" if kind == "bit" else "holding"
    (device,) = parse_mapping(
        _passive(devices=[_device(table=table, fields=fields)]), FIELDS
    ).devices
    return to_record(device, 10, registers)["sensor_1"]


@pytest.mark.parametrize(
    "kind, registers, expected",
    [
        ("uint16", [65535], 65535.0),
        ("int16", [65535], -1.0),
        ("int16", [0x8000], -32768.0),
        ("uint32", [0x0001, 0x0002], 65538.0),
        ("int32", [0xFFFF, 0xFFFE], -2.0),
        ("float32", [0x41A4, 0x0000], 20.5),
        ("uint64", [0, 0, 1, 0], 65536.0),
        ("int64", [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF], -1.0),
        ("float64", [0x4034, 0x8000, 0, 0], 20.5),
        ("bit", [1], 1.0),
        ("bit", [0], 0.0),
    ],
)
def test_types(kind, registers, expected):
    assert _one(kind, registers) == expected


def test_word_and_byte_order():
    # 20.5 as float32 is 41 A4 00 00.
    assert _one("float32", [0x0000, 0x41A4], word_order="little") == 20.5
    assert _one("float32", [0xA441, 0x0000], byte_order="little") == 20.5
    assert _one("float32", [0x0000, 0xA441], word_order="little", byte_order="little") == 20.5
    assert _one("uint32", [0x0002, 0x0001], word_order="little") == 65538.0


def test_scale_and_offset():
    assert _one("uint16", [235], scale=0.1, offset=-5) == pytest.approx(18.5)
    assert _one("int16", [0xFFF6], scale=-2) == 20.0


def test_a_value_that_is_not_a_finite_number_is_rejected():
    for registers in ([0x7FC0, 0x0000], [0x7F80, 0x0000], [0xFF80, 0x0000]):
        with pytest.raises(Rejected, match="non_finite_value"):
            _one("float32", registers)
    with pytest.raises(Rejected, match="non_finite_value"):
        _one("float64", [0x7FEF, 0xFFFF, 0xFFFF, 0xFFFF], scale=10)


def test_a_read_that_does_not_hold_every_field_makes_no_record():
    (device,) = parse_mapping(_passive(), FIELDS).devices
    values = [0x41A4, 0, 235, 17]
    assert to_record(device, 100, values) == {
        "source_id": "pump-1",
        "sensor_1": 20.5,
        "sensor_2": 235.0,
        "sensor_3": pytest.approx(1.7),
    }
    # A larger read that contains the block.
    assert to_record(device, 98, [9, 9, *values, 9])["sensor_2"] == 235.0
    for start, read in ((101, values), (100, values[:3]), (0, values), (104, values)):
        with pytest.raises(Rejected, match="incomplete_read"):
            to_record(device, start, read)


# The read-only client


def test_requests_match_the_specification():
    # Modbus application protocol 1.1b3, 6.3: read holding registers 108 to 110.
    assert read_request(1, 17, 3, 0x006B, 3) == bytes.fromhex("0001 0000 0006 11 03 006B 0003")
    # 6.1: read coils 20 to 38.
    assert read_request(0xABCD, 1, 1, 0x0013, 0x0013) == bytes.fromhex(
        "ABCD 0000 0006 01 01 0013 0013"
    )
    assert read_request(2, 255, 4, 8, 1)[7:] == bytes.fromhex("04 0008 0001")
    assert read_request(2, 0, 2, 0xFFFF, 1)[7:] == bytes.fromhex("02 FFFF 0001")


@pytest.mark.parametrize("function", [0, 5, 6, 7, 8, 11, 15, 16, 17, 20, 21, 22, 23, 24, 43, 0x83])
def test_no_request_but_a_read_can_be_built(function):
    """Issue #114: writes and diagnostics cannot be constructed, whatever asks for them."""
    with pytest.raises(ValueError, match="not a read"):
        read_request(1, 1, function, 0, 1)


def test_only_the_four_read_function_codes_exist_in_the_bridge():
    for function in range(256):
        if function in (1, 2, 3, 4):
            assert read_request(1, 1, function, 0, 1)[7] == function
        else:
            with pytest.raises(ValueError):
                read_request(1, 1, function, 0, 1)
    assert modbus.READ_FUNCTIONS == frozenset({1, 2, 3, 4})


@pytest.mark.parametrize(
    "function, address, count",
    [(3, 0, 0), (3, 0, 126), (4, 65535, 2), (1, 0, 2001), (3, -1, 1), (2, 65536, 1)],
)
def test_a_request_asks_for_no_more_than_one_read_may(function, address, count):
    with pytest.raises(ValueError, match="outside what one read may ask for"):
        read_request(1, 1, function, address, count)


def _response(transaction, unit, pdu, length=None):
    header = struct.pack(">HHHB", transaction, 0, len(pdu) + 1 if length is None else length, unit)
    return header, pdu


def test_responses_match_the_specification():
    # 6.3: registers 108 to 110 hold 0x022B, 0x0000, 0x0064.
    header, body = _response(1, 17, bytes.fromhex("03 06 022B 0000 0064"))
    assert response_length(header) == len(body)
    assert parse_response(header, body, 1, 17, 3, 3) == [0x022B, 0, 0x64]
    # 6.1: coils 20 to 38 as CD 6B 05, the first coil in the lowest bit.
    header, body = _response(7, 1, bytes.fromhex("01 03 CD 6B 05"))
    bits = parse_response(header, body, 7, 1, 1, 19)
    assert bits == [1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1]


@pytest.mark.parametrize(
    "transaction, unit, pdu, reason",
    [
        (2, 1, "03 02 0001", "unexpected_response"),  # another transaction
        (1, 2, "03 02 0001", "unexpected_response"),  # another unit
        (1, 1, "04 02 0001", "unexpected_response"),  # another function
        (1, 1, "03 04 0001 0002", "malformed_response"),  # more registers than asked
        (1, 1, "03 02 0001 00", "malformed_response"),  # byte count and data disagree
        (1, 1, "03 02 00", "malformed_response"),
        (1, 1, "03", "unexpected_response"),
        (1, 1, "83 02", "exception_2"),
        (1, 1, "83 0B", "exception_11"),
    ],
)
def test_an_answer_that_is_not_the_answer_is_refused(transaction, unit, pdu, reason):
    header, body = _response(transaction, unit, bytes.fromhex(pdu))
    with pytest.raises(ModbusError, match=reason):
        parse_response(header, body, 1, 1, 3, 1)


def test_a_response_header_cannot_claim_more_than_a_frame_holds():
    assert response_length(struct.pack(">HHHB", 1, 0, 254, 1)) == 253
    for protocol, length in ((0, 255), (0, 65535), (0, 1), (0, 0), (1, 6)):
        with pytest.raises(ModbusError, match="malformed_response"):
            response_length(struct.pack(">HHHB", 1, protocol, length, 1))
    header, body = _response(1, 1, bytes.fromhex("03 02 0001"), length=9)
    with pytest.raises(ModbusError, match="malformed_response"):
        parse_response(header, body, 1, 1, 3, 1)
    with pytest.raises(ModbusError, match="malformed_response"):
        parse_response(struct.pack(">HHHB", 1, 0, 1, 1), b"", 1, 1, 3, 1)


# The Zeek log


def test_a_line_of_the_zeek_log():
    line = ZEEK_LOG.read_bytes().splitlines()[0]
    server, port, unit, function, address, values, when = parse_log_line(line)
    assert (server, port, unit, function, address) == ("127.0.0.1", 15020, 1, 3, 100)
    assert values == [16804, 0, 235, 65535, 32768, 0]
    assert when == datetime.fromtimestamp(1795630910.82502, UTC)


GOOD = {
    "ts": 1795630910.5,
    "uid": "C1",
    "server": "10.0.0.5",
    "server_port": 502,
    "unit": 1,
    "func": 3,
    "address": 100,
    "quantity": 2,
    "values": [1, 2],
}


@pytest.mark.parametrize(
    "change, reason",
    [
        ({"server": "plc-1"}, "invalid_line"),
        ({"server": 5}, "invalid_line"),
        ({"server_port": 0}, "invalid_line"),
        ({"server_port": "502"}, "invalid_line"),
        ({"unit": 256}, "invalid_line"),
        ({"unit": True}, "invalid_line"),
        ({"func": 6}, "not_a_read"),
        ({"func": 16}, "not_a_read"),
        ({"func": 1.0}, "invalid_line"),
        ({"address": -1}, "invalid_line"),
        ({"address": 65535}, "invalid_line"),
        ({"values": []}, "invalid_line"),
        ({"values": "12"}, "invalid_line"),
        ({"values": [1, 65536]}, "invalid_line"),
        ({"values": [1, -1]}, "invalid_line"),
        ({"values": [1, 2.5]}, "invalid_line"),
        ({"values": [1, True]}, "invalid_line"),
        ({"values": [1] * 128}, "invalid_line"),
        ({"func": 1, "values": [0, 2]}, "invalid_line"),
        ({"func": 2, "values": [0] * 2001}, "invalid_line"),
        ({"ts": "now"}, "invalid_timestamp"),
        ({"ts": 1e300}, "invalid_timestamp"),
        ({"ts": True}, "invalid_timestamp"),
    ],
)
def test_nothing_in_a_log_line_is_trusted(change, reason):
    assert parse_log_line(json.dumps(GOOD).encode())[5] == [1, 2]
    with pytest.raises(Rejected, match=reason):
        parse_log_line(json.dumps({**GOOD, **change}).encode())


@pytest.mark.parametrize(
    "line, reason",
    [
        (b"#fields\tts\tuid", "invalid_json"),
        (b"\xff\xfe", "invalid_json"),
        (b"[1, 2]", "not_an_object"),
        (b"{}", "invalid_line"),
        (b"[" * 100_000, "too_large"),
        (b"[" * 60_000, "invalid_json"),
        (b'{"ts": NaN}', "invalid_line"),
        (
            b'{"ts": 1e999, "server": "10.0.0.5", "server_port": 502, "unit": 1, "func": 3, '
            b'"address": 1, "values": [1]}',
            "invalid_timestamp",
        ),
    ],
)
def test_malformed_log_lines_are_rejected(line, reason):
    with pytest.raises(Rejected, match=reason):
        parse_log_line(line)


# The bridge


class FakeProducer:
    def __init__(self, fail=None):
        self.sent = []
        self.fail = fail

    async def send(self, topic, value, key, timestamp_ms):
        if self.fail is not None:
            raise self.fail
        future = asyncio.get_running_loop().create_future()
        self.sent.append((topic, value, key, timestamp_ms))
        future.set_result(None)
        return future


async def _until(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    return condition()


FIXTURE_DEVICES = [
    _device(),
    _device(
        unit=2,
        source_id="pump-2",
        table="input",
        fields={
            "sensor_1": {"address": 10, "type": "uint16"},
            "sensor_2": {"address": 11, "type": "uint16", "scale": 0.5},
            "sensor_3": {"address": 12, "type": "int16", "offset": -3000},
        },
    ),
    _device(
        source_id="valve-1",
        table="coil",
        fields={
            "sensor_1": {"address": 5},
            "sensor_2": {"address": 6},
            "sensor_3": {"address": 14},
        },
    ),
    # Nothing in the capture reads this block in full: no records.
    _device(
        source_id="pump-9",
        fields={
            "sensor_1": {"address": 104, "type": "float32"},
            "sensor_2": {"address": 106, "type": "uint16"},
            "sensor_3": {"address": 107, "type": "uint16"},
        },
    ),
    # Another server: none of its traffic is in the capture.
    _device(server="127.0.0.2", source_id="pump-8"),
]


async def _follow(path, lines_to_append, expected, devices=None, producer=None, before=None):
    """Run a passive bridge on the file, append the lines once it follows, wait for records."""
    mapping = parse_mapping(_passive(path, devices or FIXTURE_DEVICES), FIELDS)
    producer = producer or FakeProducer()
    bridge = ModbusBridge(mapping, producer, TOPICS, 65536)
    task = asyncio.create_task(bridge.run())
    if before is not None:
        await before(bridge)
    await _until(lambda: bridge.log_open)
    ready = ModbusStatus(bridge, lambda: True).ready()
    with open(path, "ab") as f:
        f.write(lines_to_append)
    await _until(lambda: len(producer.sent) >= expected or task.done())
    await asyncio.sleep(0.1)
    if not task.done():
        task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    return bridge, producer, task, ready


def test_passive_mode_on_a_log_recorded_by_zeek(tmp_path, monkeypatch):
    """
    Issue #114: the fixture is what Zeek wrote, with docs/zeek/protego-modbus.zeek,
    for 5 rounds of 4 reads (holding, input, coils, discrete inputs), a write
    and a refused read, which the script does not log.
    """
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)
    path = tmp_path / "protego_modbus.log"
    path.write_bytes(b"")
    bridge, producer, _, ready = asyncio.run(_follow(path, ZEEK_LOG.read_bytes(), 15))
    assert ready and not bridge.log_open
    assert len(producer.sent) == 15
    by_source = {}
    for topic, record, key, stamp in producer.sent:
        assert topic == "sensor_data" and key == record["source_id"].encode()
        # What ingestion will accept.
        parse_message("sensor", json.dumps(record).encode(), 65536)
        by_source.setdefault(record["source_id"], []).append((record, stamp))
    assert sorted(by_source) == ["pump-1", "pump-2", "valve-1"]
    pump = [r for r, _ in by_source["pump-1"]]
    assert [r["sensor_1"] for r in pump] == [20.5, 21.5, 22.5, 23.5, 24.5]
    assert [r["sensor_2"] for r in pump] == [235.0, 236.0, 237.0, 238.0, 239.0]
    assert [r["sensor_3"] for r in pump] == pytest.approx([6553.5, 6553.4, 6553.3, 6553.2, 6553.1])
    assert [r for r, _ in by_source["pump-2"]][4] == {
        "source_id": "pump-2",
        "sensor_1": 1004.0,
        "sensor_2": 1002.0,
        "sensor_3": 4.0,
    }
    valve = [r for r, _ in by_source["valve-1"]]
    assert [r["sensor_1"] for r in valve] == [0.0, 1.0, 0.0, 1.0, 0.0]
    assert {(r["sensor_2"], r["sensor_3"]) for r in valve} == {(1.0, 1.0)}
    # The event time is when Zeek saw the response.
    assert by_source["pump-1"][0][1] == 1795630910825
    assert metrics.BRIDGE_MESSAGES.value(bridge="modbus", outcome="produced") == 15


def test_passive_mode_reads_only_what_is_logged_from_now_on(tmp_path, monkeypatch):
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)
    lines = ZEEK_LOG.read_bytes().splitlines(keepends=True)
    path = tmp_path / "protego_modbus.log"
    path.write_bytes(b"".join(lines[:8]))
    _, producer, _, _ = asyncio.run(_follow(path, b"".join(lines[8:12]), 3))
    assert [r["sensor_1"] for _, r, _, _ in producer.sent if r["source_id"] == "pump-1"] == [22.5]
    assert len(producer.sent) == 3


def test_passive_mode_follows_a_rotated_log(tmp_path, monkeypatch, caplog):
    """Zeek renames the log and starts a new one; a missing file is waited for."""
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)
    lines = ZEEK_LOG.read_bytes().splitlines(keepends=True)
    path = tmp_path / "protego_modbus.log"

    async def run():
        mapping = parse_mapping(_passive(path, FIXTURE_DEVICES), FIELDS)
        producer = FakeProducer()
        bridge = ModbusBridge(mapping, producer, TOPICS, 65536)
        task = asyncio.create_task(bridge.run())
        # Not there yet: not ready, and said once.
        await asyncio.sleep(0.15)
        states = [ModbusStatus(bridge, lambda: True).ready()]
        # Zeek creates the file with its first line: read from the start.
        path.write_bytes(b"".join(lines[:4]))
        await _until(lambda: bridge.log_open)
        states.append(ModbusStatus(bridge, lambda: True).ready())
        await _until(lambda: len(producer.sent) >= 3)
        # Rotation: the old file is renamed, the new one read from its start.
        path.rename(tmp_path / "protego_modbus.2026-11-25.log")
        path.write_bytes(b"".join(lines[4:8]))
        await _until(lambda: len(producer.sent) >= 6)
        # Truncated in place.
        path.write_bytes(lines[8])
        await _until(lambda: len(producer.sent) >= 7)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return producer, states

    with caplog.at_level(logging.INFO):
        producer, states = asyncio.run(run())
    assert states == [False, True]
    assert [r["sensor_1"] for _, r, _, _ in producer.sent if r["source_id"] == "pump-1"] == [
        20.5,
        21.5,
        22.5,
    ]
    warnings = [r.getMessage() for r in caplog.records if "Cannot open the Zeek log" in r.message]
    assert len(warnings) == 1 and "No such file" in warnings[0]
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="modbus", reason="log_file") >= 2


def test_passive_mode_drops_what_cannot_become_a_record_and_goes_on(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)
    good = ZEEK_LOG.read_bytes().splitlines(keepends=True)
    nan = {**GOOD, "server": "127.0.0.1", "server_port": 15020, "values": [0x7FC0, 0, 1, 2]}
    lines = [
        b"#separator \\x09\n",
        b"\n",
        b'{"ts": 1, "server": "127.0.0.1"}\n',
        json.dumps({**GOOD, "func": 6}).encode() + b"\n",
        b"x" * (modbus.MAX_LINE_BYTES + 10) + b"\n",
        json.dumps(nan).encode() + b"\n",
        good[0],
        b"y" * (3 * modbus.READ_BYTES) + b"\n",
        good[4],
        good[8].rstrip(b"\n"),  # not finished yet: not read
    ]
    path = tmp_path / "protego_modbus.log"
    path.write_bytes(b"")
    with caplog.at_level(logging.WARNING):
        _, producer, task, _ = asyncio.run(_follow(path, b"".join(lines), 2))
    assert task.cancelled()
    assert [r["sensor_1"] for _, r, _, _ in producer.sent] == [20.5, 21.5]
    value = metrics.BRIDGE_MESSAGES.value
    assert value(bridge="modbus", outcome="invalid_json") == 1
    assert value(bridge="modbus", outcome="invalid_line") == 1
    assert value(bridge="modbus", outcome="not_a_read") == 1
    assert value(bridge="modbus", outcome="too_large") == 2
    assert value(bridge="modbus", outcome="non_finite_value") == 1
    # Said without the contents of what was dropped.
    assert "non_finite_value (first: source pump-1)" in caplog.text
    assert "xxxx" not in caplog.text and "yyyy" not in caplog.text


def test_passive_mode_never_opens_a_connection(tmp_path, monkeypatch):
    """Passive means passive: the bridge has the log file and nothing else."""
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)

    async def refuse(*args, **kwargs):
        raise AssertionError("passive mode opened a connection")

    async def run():
        mapping = parse_mapping(_passive(path, FIXTURE_DEVICES), FIELDS)
        producer = FakeProducer()
        bridge = ModbusBridge(mapping, producer, TOPICS, 65536, open_connection=refuse)
        monkeypatch.setattr(asyncio, "open_connection", refuse)
        task = asyncio.create_task(bridge.run())
        await _until(lambda: bridge.log_open)
        with open(path, "ab") as f:
            f.write(ZEEK_LOG.read_bytes())
        await _until(lambda: len(producer.sent) >= 15)
        task.cancel()
        return await asyncio.gather(task, return_exceptions=True), producer

    path = tmp_path / "protego_modbus.log"
    path.write_bytes(b"")
    (result,), producer = asyncio.run(run())
    assert isinstance(result, asyncio.CancelledError) and len(producer.sent) == 15


def test_a_kafka_failure_stops_the_bridge(tmp_path, monkeypatch):
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)
    path = tmp_path / "protego_modbus.log"
    path.write_bytes(b"")
    producer = FakeProducer(fail=ConnectionError("Kafka down"))
    _, _, task, _ = asyncio.run(_follow(path, ZEEK_LOG.read_bytes(), 1, producer=producer))
    assert isinstance(task.exception(), modbus.ProduceFailed)
    assert "Kafka down" in str(task.exception())


# Polling


def _float(value):
    return list(struct.unpack(">HH", struct.pack(">f", value)))


async def _poll(devices, server, wait, producer=None, **top):
    mapping = parse_mapping(_polling(devices, **top), FIELDS)
    producer = producer or FakeProducer()
    bridge = ModbusBridge(mapping, producer, TOPICS, 65536)
    task = asyncio.create_task(bridge.run())
    result = await wait(bridge, producer, task)
    if not task.done():
        task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await server.stop()
    return bridge, producer, task, result


def _served():
    server = ModbusServer()
    server.set(1, 3, 100, [*_float(20.5), 235, 17])
    server.set(2, 4, 10, [1000, 2000, 3000])
    server.set(1, 1, 5, [1, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    return server


def test_polling_reads_the_mapped_blocks_and_sends_only_reads(caplog):
    """Issue #114: against a server that records every request it is sent."""
    server = _served()

    async def run():
        port = await server.start()
        devices = [dict(d, port=port) for d in FIXTURE_DEVICES[:3]]

        async def wait(bridge, producer, task):
            await _until(lambda: len(producer.sent) >= 6, timeout=8)
            return ModbusStatus(bridge, lambda: True).checks()

        return await _poll(devices, server, wait)

    with caplog.at_level(logging.INFO):
        bridge, producer, _, checks = asyncio.run(run())
    assert checks == {"modbus_servers": True, "kafka_producer": True}
    assert not bridge.source_ready()  # stopped
    records = {r["source_id"]: r for _, r, _, _ in producer.sent[:3]}
    assert records["pump-1"] == {
        "source_id": "pump-1",
        "sensor_1": 20.5,
        "sensor_2": 235.0,
        "sensor_3": pytest.approx(1.7),
    }
    assert records["pump-2"]["sensor_2"] == 1000.0 and records["pump-2"]["sensor_3"] == 0.0
    assert records["valve-1"] == {
        "source_id": "valve-1",
        "sensor_1": 1.0,
        "sensor_2": 0.0,
        "sensor_3": 1.0,
    }
    for _, record, key, _ in producer.sent:
        parse_message("sensor", json.dumps(record).encode(), 65536)
        assert key == record["source_id"].encode()
    # Every request the server saw: a read of exactly a mapped block.
    assert len(server.requests) >= 6
    assert {
        (unit, function, address, count) for _, unit, function, address, count in server.requests
    } == {
        (1, 3, 100, 4),
        (2, 4, 10, 3),
        (1, 1, 5, 10),
    }
    assert {function for _, _, function, _, _ in server.requests} <= {1, 2, 3, 4}
    # Who approved it is in the log at every start.
    approved = [r for r in caplog.records if "approved by: A. Operator" in r.getMessage()]
    assert len(approved) == 1 and approved[0].levelno == logging.WARNING


def test_polling_keeps_to_its_interval_with_one_request_at_a_time():
    """Each block at most once per interval, and never two requests outstanding."""
    server = _served()
    server.delay = 0.05

    async def run():
        port = await server.start()
        devices = [dict(d, port=port) for d in FIXTURE_DEVICES[:3]]

        async def wait(bridge, producer, task):
            await asyncio.sleep(3.4)

        return await _poll(devices, server, wait)

    asyncio.run(run())
    assert server.most_in_flight == 1
    by_block: dict[tuple, list[float]] = {}
    for when, unit, function, address, count in server.requests:
        by_block.setdefault((unit, function, address, count), []).append(when)
    assert len(by_block) == 3
    for times in by_block.values():
        # About 3.4 s at one read a second: 3 or 4 reads, never more.
        assert 3 <= len(times) <= 4
        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        assert min(gaps) >= 0.95


def test_polling_a_server_that_does_not_answer_is_not_asked_more_often(caplog):
    server = _served()
    server.silent = True

    async def run():
        port = await server.start()

        async def wait(bridge, producer, task):
            await asyncio.sleep(2.6)
            return ModbusStatus(bridge, lambda: True).ready()

        return await _poll([dict(FIXTURE_DEVICES[0], port=port)], server, wait)

    with caplog.at_level(logging.WARNING):
        _, producer, task, ready = asyncio.run(run())
    assert not ready and producer.sent == [] and task.cancelled()
    # One request per interval at most, also while it fails.
    assert 2 <= len(server.requests) <= 3
    times = [when for when, *_ in server.requests]
    assert min(b - a for a, b in zip(times, times[1:], strict=False)) >= 0.95
    warnings = [r.getMessage() for r in caplog.records if "Cannot read Modbus server" in r.message]
    assert len(warnings) == 1 and "no answer in time" in warnings[0]
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="modbus", reason="timeout") >= 2


def test_polling_reports_a_refused_connection_and_recovers():
    server = _served()

    async def run():
        port = await server.start()
        await server.stop()

        async def wait(bridge, producer, task):
            await asyncio.sleep(0.3)
            down = ModbusStatus(bridge, lambda: True).ready()
            await server.start(port)
            await _until(lambda: len(producer.sent) >= 1, timeout=8)
            return down, ModbusStatus(bridge, lambda: True).ready()

        return await _poll([dict(FIXTURE_DEVICES[0], port=port)], server, wait)

    _, producer, _, states = asyncio.run(run())
    assert states == (False, True) and producer.sent[0][1]["sensor_1"] == 20.5
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="modbus", reason="refused") >= 1


def test_polling_a_block_the_device_refuses_goes_on_with_the_others(caplog):
    server = _served()

    async def run():
        port = await server.start()
        devices = [dict(FIXTURE_DEVICES[3], port=port), dict(FIXTURE_DEVICES[0], port=port)]

        async def wait(bridge, producer, task):
            await _until(lambda: len(producer.sent) >= 1, timeout=8)
            return ModbusStatus(bridge, lambda: True).ready()

        return await _poll(devices, server, wait)

    with caplog.at_level(logging.WARNING):
        _, producer, _, ready = asyncio.run(run())
    # The server answers, so the bridge is reading it; the refused block is counted.
    assert ready and producer.sent[0][1]["source_id"] == "pump-1"
    assert metrics.BRIDGE_MESSAGES.value(bridge="modbus", outcome="modbus_exception_2") >= 1
    assert "modbus_exception_2 (first: source pump-9)" in caplog.text


def test_polling_does_not_trust_what_a_device_answers():
    """An answer to another request, or one that is too long, ends the connection."""

    async def lying(reader, writer):
        try:
            header = await reader.readexactly(7)
            await reader.readexactly(5)
            transaction, _, _, unit = struct.unpack(">HHHB", header)
            answers.append(1)
            if len(answers) == 1:
                # More registers than asked for.
                pdu = bytes([3, 8]) + struct.pack(">4H", 1, 2, 3, 4) + b"\x00\x00"
            elif len(answers) == 2:
                # A frame longer than Modbus allows.
                writer.write(struct.pack(">HHHB", transaction, 0, 60000, unit))
                await writer.drain()
                return
            else:
                pdu = bytes([3, 8]) + struct.pack(">4H", *_float(20.5), 235, 17)
                writer.write(struct.pack(">HHHB", transaction + 1, 0, len(pdu) + 1, unit) + pdu)
                await writer.drain()
                return
            writer.write(struct.pack(">HHHB", transaction, 0, len(pdu) + 1, unit) + pdu)
            await writer.drain()
        finally:
            writer.close()

    answers: list[int] = []

    async def run():
        server = await asyncio.start_server(lying, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        mapping = parse_mapping(_polling([dict(FIXTURE_DEVICES[0], port=port)]), FIELDS)
        producer = FakeProducer()
        bridge = ModbusBridge(mapping, producer, TOPICS, 65536)
        task = asyncio.create_task(bridge.run())
        await _until(lambda: len(answers) >= 3, timeout=8)
        await asyncio.sleep(0.2)
        ready = bridge.source_ready()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        server.close()
        await server.wait_closed()
        return producer, ready

    producer, ready = asyncio.run(run())
    assert producer.sent == [] and not ready
    assert metrics.BRIDGE_CONNECT_FAILURES.value(bridge="modbus", reason="protocol") >= 3


def test_polling_stops_when_kafka_fails():
    server = _served()

    async def run():
        port = await server.start()

        async def wait(bridge, producer, task):
            await _until(task.done, timeout=8)

        producer = FakeProducer(fail=ConnectionError("Kafka down"))
        return await _poll([dict(FIXTURE_DEVICES[0], port=port)], server, wait, producer=producer)

    _, _, task, _ = asyncio.run(run())
    # Not taken for a device's connection error and retried.
    assert isinstance(task.exception(), modbus.ProduceFailed)


# Status and the command


def test_status_over_http():
    import urllib.error
    import urllib.request

    from protego_cps.status_server import start_status_server

    class Bridge:
        mapping = parse_mapping(_passive(), FIELDS)
        ready = False

        def source_ready(self):
            return self.ready

    def get(path):
        try:
            with urllib.request.urlopen(f"{base}{path}", timeout=5) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    bridge = Bridge()
    server = start_status_server(ModbusStatus(bridge, lambda: True), "127.0.0.1", 0)
    threading.Event().wait(0.05)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert get("/healthz")[0] == 200
        code, body = get("/readyz")
        assert code == 503 and json.loads(body)["checks"] == {
            "zeek_log": False,
            "kafka_producer": True,
        }
        bridge.ready = True
        assert get("/readyz")[0] == 200 and get("/metrics")[0] == 200
    finally:
        server.shutdown()
        server.server_close()


def test_the_command_reports_a_bad_mapping_in_one_line(tmp_path, capsys):
    from protego_cps.bridge import cli

    path = tmp_path / "mapping.json"
    path.write_text(json.dumps({"mode": "polling", "devices": [_device()]}))
    assert cli.main(["modbus", "--mapping", str(path)]) == 2
    error = capsys.readouterr().err.strip()
    assert error.startswith("Configuration error: mapping file ")
    assert "polling_approved_by must name who approved" in error and "\n" not in error
    assert cli.main(["modbus", "--mapping", str(tmp_path / "none.json")]) == 2
    assert "cannot be read" in capsys.readouterr().err


def test_the_command_lists_the_modbus_bridge(capsys):
    from protego_cps.cli.arguments import parse_bridge

    with pytest.raises(SystemExit) as e:
        parse_bridge(["modbus", "--help"])
    assert e.value.code == 0
    text = capsys.readouterr().out
    assert "--mapping FILE" in text and "Zeek log" in text
