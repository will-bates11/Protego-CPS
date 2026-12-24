"""Detection checkpoints: a restarted service resumes without duplicating or losing findings."""

import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import synthetic
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.service import CHECKPOINT_SCOPE, DetectionService
from protego_cps.layers import LAYERS
from protego_cps.storage.mock_database import MockStorage

DETECTION = {
    "detector": "deviation",
    "contamination": 0.01,
    "random_state": 0,
}
TUMBLING = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
SLIDING = {**TUMBLING, "mode": "sliding"}
T0 = datetime(2026, 1, 1, 12, 0, 0)


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture(scope="module")
def trained_dir(tmp_path_factory):
    directory = tmp_path_factory.mktemp("models")
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = T0 - timedelta(hours=1)
        train_layer(
            layer, records, DETECTION, model_path=model_path(str(directory), layer), signer=SIGNER
        )
    return directory


def _service(storage, directory, clock, correlation=TUMBLING):
    return DetectionService(storage, str(directory), TRUSTED, correlation, clock=clock)


def _insert(storage, layer, when, scenario=None, seed=1):
    rng = np.random.default_rng(seed)
    if scenario:
        record = synthetic.anomalous_record(layer, scenario, rng)
    else:
        record = synthetic.normal_record(layer, rng)
    record["timestamp"] = when
    storage.insert_records(layer, [record])


def _attack(storage, when):
    for layer in LAYERS:
        _insert(storage, layer, when, synthetic.COORDINATED)


def _straddle(storage, minute):
    boundary = T0 + timedelta(minutes=minute)
    _insert(storage, "network", boundary - timedelta(seconds=5), "traffic_flood")
    _insert(storage, "application", boundary + timedelta(seconds=5), "error_burst")


@pytest.mark.parametrize("correlation", [TUMBLING, SLIDING])
def test_restart_does_not_duplicate_findings(storage, trained_dir, correlation):
    _attack(storage, T0 + timedelta(minutes=10, seconds=5))
    clock = Clock(T0 + timedelta(minutes=20))
    first = _service(storage, trained_dir, clock, correlation).run_until_caught_up()
    assert [f["severity"] for f in first] == ["high"]
    restarted = _service(storage, trained_dir, clock, correlation)
    assert restarted.run_until_caught_up() == []
    assert len(storage.anomalies) == 1
    # New data after the restart is still detected.
    _attack(
        storage,
        T0 + timedelta(minutes=30, seconds=5),
    )
    clock.now = T0 + timedelta(minutes=40)
    assert [f["severity"] for f in restarted.run_until_caught_up()] == ["high"]
    assert len(storage.anomalies) == 2


def test_a_crash_before_storing_loses_nothing(storage, trained_dir, monkeypatch):
    _attack(storage, T0 + timedelta(minutes=10, seconds=5))
    clock = Clock(T0 + timedelta(minutes=20))
    crashing = _service(storage, trained_dir, clock)

    def fail(*args, **kwargs):
        raise ConnectionError("database went away")

    monkeypatch.setattr(storage, "save_cycle", fail)
    with pytest.raises(ConnectionError):
        crashing.run_cycle()
    monkeypatch.undo()
    assert storage.load_checkpoint() is None

    findings = _service(storage, trained_dir, clock).run_until_caught_up()
    assert [f["severity"] for f in findings] == ["high"]
    assert len(storage.anomalies) == 1


def test_windows_open_at_shutdown_keep_their_records(storage, trained_dir):
    # The sensor anomaly is scored before the restart while its window is open...
    _insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=5), "sensor_spike")
    clock = Clock(T0 + timedelta(minutes=10, seconds=30))
    assert _service(storage, trained_dir, clock).run_cycle()[0] == []
    saved = storage.load_checkpoint()
    assert saved["watermarks"]["sensor"] == 1
    # ...and the other layers arrive after it.
    _insert(storage, "network", T0 + timedelta(minutes=10, seconds=40), "traffic_flood")
    _insert(storage, "application", T0 + timedelta(minutes=10, seconds=45), "error_burst")
    clock.now = T0 + timedelta(minutes=20)
    findings = _service(storage, trained_dir, clock).run_until_caught_up()
    assert len(findings) == 1
    assert findings[0]["layers"] == ["sensor", "network", "application"]


def test_sliding_findings_held_back_survive_a_restart(storage, trained_dir):
    _straddle(storage, 11)
    # The pair's first window is final, but later overlapping windows are not,
    # so the finding is held back when the service stops.
    clock = Clock(T0 + timedelta(minutes=12, seconds=20))
    assert _service(storage, trained_dir, clock, SLIDING).run_cycle()[0] == []
    chains = storage.load_checkpoint()["state"]["chains"]
    assert list(chains) == ["unknown"]

    clock.now = T0 + timedelta(minutes=14)
    findings = _service(storage, trained_dir, clock, SLIDING).run_until_caught_up()
    assert [f["correlated"] for f in findings] == [True]
    assert len(storage.anomalies) == 1


def test_changed_window_settings_report_held_findings(storage, trained_dir, caplog):
    _straddle(storage, 11)
    clock = Clock(T0 + timedelta(minutes=12, seconds=20))
    _service(storage, trained_dir, clock, SLIDING).run_cycle()
    with caplog.at_level(logging.WARNING):
        findings, _ = _service(storage, trained_dir, clock, TUMBLING).run_cycle()
    assert "window settings changed" in caplog.text
    assert [f["correlated"] for f in findings] == [True]
    assert len(storage.anomalies) == 1


def test_flush_then_restart_does_not_report_again(storage, trained_dir):
    _attack(storage, T0 + timedelta(minutes=10, seconds=5))
    clock = Clock(T0 + timedelta(minutes=10, seconds=10))
    flushed = _service(storage, trained_dir, clock).run_until_caught_up(flush=True)
    assert len(flushed) == 1
    clock.now = T0 + timedelta(minutes=30)
    assert _service(storage, trained_dir, clock).run_until_caught_up() == []
    assert len(storage.anomalies) == 1


def test_unchanged_checkpoint_is_not_rewritten(storage, trained_dir, monkeypatch):
    _insert(storage, "sensor", T0 + timedelta(minutes=10))
    service = _service(storage, trained_dir, Clock(T0 + timedelta(minutes=20)))
    saves = []
    original = storage.save_cycle

    def counting(*args, **kwargs):
        saves.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(storage, "save_cycle", counting)
    service.run_cycle()
    service.run_cycle()
    service.run_cycle()
    assert len(saves) == 1
    assert storage.load_checkpoint(CHECKPOINT_SCOPE)["watermarks"]["sensor"] == 1


def test_watermarks_never_go_below_training_records(storage, trained_dir, tmp_path):
    # A checkpoint from before a retrain: the new model's training records are skipped.
    for i in range(5):
        _insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=i), seed=i)
    records = storage.fetch_records("sensor")
    storage.save_cycle(
        [], {"watermarks": {"sensor": 2}, "horizon": None, "state": {}}, CHECKPOINT_SCOPE
    )
    directory = tmp_path / "models"
    directory.mkdir()
    for layer in LAYERS:
        rng = np.random.default_rng(1)
        frame = pd.DataFrame(synthetic.normal_records(layer, 300, rng))
        # The retrained sensor model's training data ends at the fourth record.
        frame.insert(0, "id", int(records["id"].iloc[3]) if layer == "sensor" else 0)
        frame["timestamp"] = T0
        train_layer(
            layer, frame, DETECTION, model_path=model_path(str(directory), layer), signer=SIGNER
        )
    service = _service(storage, directory, Clock(T0 + timedelta(minutes=20)))
    service.run_cycle()
    # Trained up to id 4, checkpoint at 2: scoring continues after 4.
    assert service.watermarks["sensor"] == 5


def test_mock_checkpoint_is_a_copy():
    store = MockStorage()
    checkpoint = {"watermarks": {"sensor": 1}, "horizon": None, "state": {"chains": {}}}
    store.save_cycle([], checkpoint)
    loaded = store.load_checkpoint()
    loaded["watermarks"]["sensor"] = 99
    checkpoint["watermarks"]["sensor"] = 98
    assert store.load_checkpoint()["watermarks"]["sensor"] == 1
    assert store.load_checkpoint("other") is None


def test_fetch_max_id(storage):
    for i in range(5):
        _insert(storage, "sensor", T0 + timedelta(seconds=i), seed=i)
    assert storage.fetch_records("sensor", after_id=1, max_id=3)["id"].tolist() == [2, 3]


def test_upgrade_without_checkpoint_resumes_after_stored_findings(storage, trained_dir, caplog):
    # Findings stored by a version without checkpoints.
    _attack(storage, T0 + timedelta(minutes=10, seconds=5))
    clock = Clock(T0 + timedelta(minutes=20))
    _service(storage, trained_dir, clock).run_until_caught_up()
    storage.checkpoints.clear()
    with caplog.at_level(logging.WARNING):
        assert _service(storage, trained_dir, clock).run_until_caught_up() == []
    assert "No detection checkpoint, but findings are stored" in caplog.text
    assert len(storage.anomalies) == 1


def test_a_stored_window_that_is_not_a_time_is_refused(storage):
    # As PostgreSQL refuses to cast it to a timestamp.
    storage.insert_anomalies([{"layer": "sensor", "details": {"window_start": "NaT"}}])
    with pytest.raises(ValueError, match="NaT"):
        storage.detection_progress()


def test_fresh_database_starts_from_training(storage, trained_dir):
    assert storage.detection_progress() == {
        "latest_window_start": None,
        "max_ids": {layer: 0 for layer in LAYERS},
    }
    _attack(storage, T0 + timedelta(minutes=10, seconds=5))
    findings = _service(storage, trained_dir, Clock(T0 + timedelta(minutes=20))).run_cycle()[0]
    assert len(findings) == 1
