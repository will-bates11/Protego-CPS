"""The Modbus bridge resumes the Zeek log where it stopped (issue #150)."""

import asyncio
import json
import logging
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_modbus_bridge import FIELDS, TOPICS, FakeProducer, _device, _until

from protego_cps import metrics
from protego_cps.bridge import log_position, modbus
from protego_cps.bridge.modbus import ModbusBridge
from protego_cps.bridge.modbus_mapping import MappingError, parse_mapping

T0 = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    monkeypatch.setattr(modbus, "FOLLOW_SECONDS", 0.02)


def _line(number, when=None, unit=1):
    when = when or T0 + timedelta(seconds=number)
    return (
        json.dumps(
            {
                "ts": when.timestamp(),
                "uid": f"C{number}",
                "server": "127.0.0.1",
                "server_port": 15020,
                "unit": unit,
                "func": 3,
                "address": 100,
                # sensor_2 carries the line's number.
                "values": [16804, 0, number, 1],
            }
        ).encode()
        + b"\n"
    )


class Site:
    """A Zeek log, a state file, and bridges run on them one after another."""

    def __init__(self, tmp_path):
        self.log = tmp_path / "protego_modbus.log"
        self.log.write_bytes(b"")
        self.state = tmp_path / "state" / "modbus.json"
        self.state.parent.mkdir()
        self.now = T0 + timedelta(minutes=1)

    def write(self, *numbers, **options):
        with open(self.log, "ab") as f:
            f.write(b"".join(_line(n, **options) for n in numbers))

    def run(self, expected, during=None, producer=None, **top):
        """Run a bridge until it has produced `expected` records; the numbers of its lines."""
        data = {
            "mode": "passive",
            "zeek_log": str(self.log),
            "state_file": str(self.state),
            "devices": [_device()],
            **top,
        }
        producer = producer or FakeProducer()
        mapping = parse_mapping(json.dumps(data), FIELDS)

        async def run():
            bridge = ModbusBridge(mapping, producer, TOPICS, 65536, clock=lambda: self.now)
            task = asyncio.create_task(bridge.run())
            await _until(lambda: bridge.log_open or task.done())
            # Whatever is there at the start is read before anything new is written.
            await asyncio.sleep(0.05)
            if during is not None:
                during()
            await _until(lambda: len(producer.sent) >= expected or task.done())
            await asyncio.sleep(0.05)
            task.cancel()
            return (await asyncio.gather(task, return_exceptions=True))[0]

        self.result = asyncio.run(run())
        return [int(record["sensor_2"]) for _, record, _, _ in producer.sent]


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


# The mapping


def _mapping(**top):
    data = {"mode": "passive", "zeek_log": "/zeek/modbus.log", "devices": [_device()], **top}
    return parse_mapping(json.dumps(data), FIELDS)


@pytest.mark.skipif(os.name != "posix", reason="POSIX paths")
def test_the_state_file_is_optional_and_catches_up_an_hour():
    assert _mapping().state_file is None
    mapping = _mapping(state_file="/state/modbus.json")
    assert (mapping.state_file, mapping.catch_up_seconds) == ("/state/modbus.json", 3600.0)
    mapping = _mapping(state_file="/state/modbus.json", catch_up_seconds=60)
    assert mapping.catch_up_seconds == 60.0


@pytest.mark.skipif(os.name != "posix", reason="POSIX paths")
@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"state_file": "state.json"}, "state_file must be an absolute path"),
        ({"state_file": 5}, "state_file must be an absolute path"),
        ({"state_file": "/a\x00b"}, "state_file must be an absolute path"),
        ({"state_file": "/zeek/modbus.log"}, "must not be the Zeek log"),
        ({"state_file": "/zeek/../zeek/modbus.log"}, "must not be the Zeek log"),
        ({"catch_up_seconds": 60}, "needs state_file"),
        ({"state_file": "/s.json", "catch_up_seconds": 0}, "from 1 to 86400"),
        ({"state_file": "/s.json", "catch_up_seconds": 86401}, "from 1 to 86400"),
        ({"state_file": "/s.json", "catch_up_seconds": True}, "must be a number"),
    ],
)
def test_invalid_catch_up_settings_are_refused(change, message):
    with pytest.raises(MappingError, match=message):
        _mapping(**change)


@pytest.mark.parametrize("change", [{"state_file": "/s.json"}, {"catch_up_seconds": 60}])
def test_catch_up_is_for_passive_mode(change):
    data = {"mode": "polling", "polling_approved_by": "A. Operator", "devices": [_device()]}
    with pytest.raises(MappingError, match="passive mode only"):
        parse_mapping(json.dumps({**data, **change}), FIELDS)


# Restarts


def test_lines_logged_while_the_bridge_was_stopped_are_read_once(site, caplog):
    site.write(1, 2)
    # The first start has no position: only new lines, as without a state file.
    with caplog.at_level(logging.INFO):
        assert site.run(1, during=lambda: site.write(3)) == [3]
    assert "No saved position" in caplog.text and "WARNING" not in caplog.text
    site.write(4, 5)
    assert site.run(3, during=lambda: site.write(6)) == [4, 5, 6]
    # Nothing new while it was stopped, and nothing twice.
    assert site.run(1, during=lambda: site.write(7)) == [7]


def test_without_a_state_file_nothing_is_read_again(site):
    site.write(1)
    assert site.run(1, during=lambda: site.write(2), state_file=str(site.state)) == [2]
    site.write(3)
    data = {"mode": "passive", "zeek_log": str(site.log), "devices": [_device()]}
    producer = FakeProducer()

    async def run():
        bridge = ModbusBridge(parse_mapping(json.dumps(data), FIELDS), producer, TOPICS, 65536)
        task = asyncio.create_task(bridge.run())
        await _until(lambda: bridge.log_open)
        await asyncio.sleep(0.1)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    assert producer.sent == []


def test_an_unfinished_line_is_read_whole_after_the_restart(site):
    line = _line(2)

    def half():
        site.write(1)
        with open(site.log, "ab") as f:
            f.write(line[:40])

    assert site.run(1, during=half) == [1]
    with open(site.log, "ab") as f:
        f.write(line[40:])
    assert site.run(1) == [2]


def test_lines_older_than_the_bound_are_skipped_and_counted(site, caplog):
    assert site.run(1, during=lambda: site.write(1)) == [1]
    site.write(2, 3, when=T0)
    # Another device's traffic is nobody's reading: not counted.
    site.write(4, when=T0, unit=9)
    site.write(5, 6, when=T0 + timedelta(minutes=50))
    site.now = T0 + timedelta(minutes=55)
    with caplog.at_level(logging.INFO):
        # A line logged from now on is read whatever its time says.
        numbers = site.run(3, during=lambda: site.write(7, when=T0), catch_up_seconds=600)
    assert numbers == [5, 6, 7]
    assert metrics.BRIDGE_MESSAGES.value(bridge="modbus", outcome="too_old") == 2
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1 and "Skipped 2 reading(s)" in warnings[0] and "600 s" in warnings[0]


def test_a_long_backlog_is_read_in_pieces(site, monkeypatch):
    monkeypatch.setattr(modbus, "READ_BYTES", 300)
    assert site.run(1, during=lambda: site.write(1)) == [1]
    site.write(*range(2, 60))
    assert site.run(58) == list(range(2, 60))
    assert site.run(1, during=lambda: site.write(60)) == [60]


def test_a_log_rotated_while_the_bridge_was_stopped_is_read_from_its_start(site, caplog):
    assert site.run(1, during=lambda: site.write(1)) == [1]
    # Lines 2 and 3 end up in the renamed file, which is not read.
    site.write(2, 3)
    site.log.rename(site.log.with_suffix(".old"))
    # The new file is longer than the position saved for the old one.
    site.write(4, 5, 6)
    with caplog.at_level(logging.WARNING):
        assert site.run(3) == [4, 5, 6]
    assert "was rotated or replaced while the bridge was stopped" in caplog.text


def test_a_rotation_while_running_moves_the_position(site):
    def rotate():
        site.write(1)
        # The reader still holds the file: copy and truncate, as logrotate can.
        site.log.with_suffix(".old").write_bytes(b"")

    assert site.run(1, during=rotate) == [1]
    site.log.write_bytes(b"")
    assert site.run(1, during=lambda: site.write(2)) == [2]
    site.write(3)
    assert site.run(1) == [3]


def test_a_log_that_is_not_there_at_the_start_is_resumed_when_it_appears(site):
    assert site.run(1, during=lambda: site.write(1)) == [1]
    site.write(2)
    away = site.log.with_suffix(".away")
    site.log.rename(away)
    producer = FakeProducer()
    data = {
        "mode": "passive",
        "zeek_log": str(site.log),
        "state_file": str(site.state),
        "devices": [_device()],
    }

    async def run():
        bridge = ModbusBridge(
            parse_mapping(json.dumps(data), FIELDS), producer, TOPICS, 65536, clock=lambda: site.now
        )
        task = asyncio.create_task(bridge.run())
        await asyncio.sleep(0.1)
        assert not bridge.log_open
        away.rename(site.log)
        await _until(lambda: producer.sent)
        await asyncio.sleep(0.05)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    assert [r["sensor_2"] for _, r, _, _ in producer.sent] == [2.0]


# Kafka


def test_a_line_kafka_did_not_take_is_read_again(site):
    class Failing(FakeProducer):
        async def send(self, topic, value, key, timestamp_ms):
            if len(self.sent) == 2:
                raise ConnectionError("broker away")
            return await super().send(topic, value, key, timestamp_ms)

    assert site.run(3, during=lambda: site.write(1, 2, 3, 4), producer=Failing()) == [1, 2]
    assert isinstance(site.result, modbus.ProduceFailed)
    assert site.run(2) == [3, 4]


def test_the_position_is_saved_during_a_long_read(site, monkeypatch):
    # One read of the log can hold minutes of work: a crash must not repeat it all.
    monkeypatch.setattr(modbus, "SAVE_SECONDS", 0.0)
    offsets = []

    class Watching(FakeProducer):
        async def send(self, topic, value, key, timestamp_ms):
            offsets.append(json.loads(site.state.read_text())["offset"])
            return await super().send(topic, value, key, timestamp_ms)

    lines = [len(_line(n)) for n in (1, 2, 3)]
    site.run(3, during=lambda: site.write(1, 2, 3), producer=Watching())
    assert offsets == [0, lines[0], sum(lines[:2])]


def test_a_stop_in_the_middle_of_a_read_repeats_nothing_delivered(site):
    class Stuck(FakeProducer):
        async def send(self, topic, value, key, timestamp_ms):
            if len(self.sent) == 2:
                await asyncio.sleep(60)
            return await super().send(topic, value, key, timestamp_ms)

    assert site.run(2, during=lambda: site.write(1, 2, 3), producer=Stuck()) == [1, 2]
    assert site.run(1) == [3]


# The state file


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{",
        b"[]",
        b"\xff\xfe",
        b"[" * 100_000,
        b'{"version": 1}',
        b'{"version": 2, "log": "LOG", "offset": 0, "before": "HASH"}',
        b'{"version": 1, "log": "LOG", "offset": -1, "before": "HASH"}',
        b'{"version": 1, "log": "LOG", "offset": true, "before": "HASH"}',
        b'{"version": 1, "log": "LOG", "offset": 1e3, "before": "HASH"}',
        b'{"version": 1, "log": "LOG", "offset": 99999999999999999999, "before": "HASH"}',
        b'{"version": 1, "log": "LOG", "offset": 0, "before": 5}',
        b'{"version": 1, "log": 5, "offset": 0, "before": "HASH"}',
    ],
)
def test_an_unusable_state_file_starts_at_the_end_and_says_so(site, caplog, content):
    site.write(1)
    log = json.dumps(str(site.log)).strip('"').encode()
    site.state.write_bytes(content.replace(b"LOG", log).replace(b"HASH", b"0" * 64))
    with caplog.at_level(logging.WARNING):
        assert site.run(1, during=lambda: site.write(2)) == [2]
    warnings = [r.getMessage() for r in caplog.records]
    assert len(warnings) == 1 and "starting at the end of the Zeek log" in warnings[0]
    # It is replaced by a good one.
    site.write(3)
    assert site.run(1) == [3]


def test_a_state_file_that_cannot_be_read_starts_at_the_end(site, caplog):
    site.write(1)
    site.state.mkdir()
    with caplog.at_level(logging.WARNING):
        assert site.run(1, during=lambda: site.write(2)) == [2]
    assert "starting at the end of the Zeek log" in caplog.text


def test_a_state_file_of_another_log_is_not_used(site, caplog):
    assert site.run(1, during=lambda: site.write(1)) == [1]
    site.log = site.log.with_name("other.log")
    site.write(2)
    with caplog.at_level(logging.WARNING):
        assert site.run(1, during=lambda: site.write(3)) == [3]
    assert "another log" in caplog.text


def test_a_state_file_that_cannot_be_written_does_not_stop_the_bridge(site, caplog):
    site.state.parent.rmdir()
    with caplog.at_level(logging.WARNING):
        assert site.run(3, during=lambda: site.write(1, 2, 3)) == [1, 2, 3]
    warnings = [r.getMessage() for r in caplog.records if "Cannot save" in r.getMessage()]
    assert len(warnings) == 1 and str(site.state) in warnings[0]


def test_the_state_file_is_replaced_whole_and_private(site):
    assert site.run(1, during=lambda: site.write(1)) == [1]
    assert [p.name for p in site.state.parent.iterdir()] == ["modbus.json"]
    saved = json.loads(site.state.read_text())
    assert saved["version"] == 1 and saved["offset"] == site.log.stat().st_size
    if os.name == "posix":
        assert site.state.stat().st_mode & 0o777 == 0o600


def test_the_position_is_saved_while_running(site, monkeypatch):
    # A crash runs no clean-up: what was saved before it is what counts.
    monkeypatch.setattr(modbus, "SAVE_SECONDS", 0.0)
    saved = []
    real = log_position.save

    def save(path, position):
        real(path, position)
        saved.append(position.offset)

    monkeypatch.setattr(log_position, "save", save)
    site.run(2, during=lambda: site.write(1, 2))
    assert saved == [0, len(_line(1)), Path(site.log).stat().st_size]
