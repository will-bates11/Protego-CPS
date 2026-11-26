"""Catching up on stored records does not judge windows on part of their records (issue #50)."""

import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.service import DetectionService
from protego_cps.layers import LAYERS
from protego_cps.storage.mock_database import MockStorage

DETECTION = {
    "detector": "deviation",
    "contamination": 0.01,
    "random_state": 0,
}
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
T0 = datetime(2026, 1, 1, 12, 0, 0)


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


def _backlog(store, minutes=12, attack_at=None, seed=5):
    """One reading per layer per second; optionally coordinated attacks, at
    one second or at each of several."""
    rng = np.random.default_rng(seed)
    attacks = {attack_at} if isinstance(attack_at, int) else set(attack_at or ())
    for layer in LAYERS:
        rows = []
        for i in range(minutes * 60):
            if i in attacks:
                record = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
            else:
                record = synthetic.normal_record(layer, rng)
            record["timestamp"] = T0 + timedelta(minutes=10, seconds=i)
            rows.append(record)
        store.insert_records(layer, rows)


def _findings(store):
    return sorted(
        (
            f["finding_id"],
            tuple(f["layers"]),
            f["revision"],
            tuple((layer, s["count"], s["records"]) for layer, s in f["per_layer"].items()),
        )
        for f in (a["anomaly_details"] for a in store.anomalies)
    )


def _run(trained_dir, max_records, attack_at=None, backlog_max_seconds=600.0):
    store = MockStorage()
    _backlog(store, attack_at=attack_at)
    service = DetectionService(
        store,
        str(trained_dir),
        TRUSTED,
        CORRELATION,
        clock=lambda: T0 + timedelta(hours=2),
        max_records=max_records,
        backlog_max_seconds=backlog_max_seconds,
    )
    service.run_until_caught_up()
    return store, service


@pytest.mark.parametrize("max_records", [60, 13, 7])
def test_small_batches_give_the_same_findings_as_one_batch(trained_dir, max_records):
    # Attacks in four windows, one of them with two anomalous records.
    attacks = (65, 200, 301, 302, 500)
    reference, _ = _run(trained_dir, 10_000, attack_at=attacks)
    batched, _ = _run(trained_dir, max_records, attack_at=attacks)
    assert len(_findings(reference)) >= 4
    assert _findings(batched) == _findings(reference)
    # Every window was judged on all its 60 records, and never revised.
    assert all(f[2] == 1 for f in _findings(batched))
    assert all(records == 60 for f in _findings(batched) for _, _, records in f[3])


def test_closing_by_the_clock_judges_partial_windows(trained_dir):
    # The behaviour this replaces, still used with DETECT_BACKLOG_MAX_SECONDS=0:
    # windows are judged on the few records scored when they close.
    clock_closed, _ = _run(trained_dir, 7, backlog_max_seconds=0)
    partial = [records for f in _findings(clock_closed) for _, _, records in f[3] if records < 60]
    assert partial


def test_backlog_metrics(trained_dir):
    store = MockStorage()
    _backlog(store, minutes=5)
    service = DetectionService(
        store,
        str(trained_dir),
        TRUSTED,
        CORRELATION,
        clock=lambda: T0 + timedelta(hours=2),
        max_records=50,
    )
    service.run_cycle()
    assert all(metrics.DETECTION_BACKLOG.value(layer=layer) == 1 for layer in LAYERS)
    # Held back from the clock (12:00 + 2h) to the records scored (12:10:49).
    assert metrics.DETECTION_LAG.value() > 3600
    service.run_until_caught_up()
    assert all(metrics.DETECTION_BACKLOG.value(layer=layer) == 0 for layer in LAYERS)
    assert metrics.DETECTION_LAG.value() == 0


def test_a_layer_that_catches_up_stops_holding_windows_back(trained_dir):
    store = MockStorage()
    service = DetectionService(
        store,
        str(trained_dir),
        TRUSTED,
        CORRELATION,
        clock=lambda: T0 + timedelta(hours=2),
        max_records=10,
    )
    rng = np.random.default_rng(1)
    for i in range(10):
        record = synthetic.normal_record("sensor", rng)
        record["timestamp"] = T0 + timedelta(minutes=10, seconds=i)
        store.insert_records("sensor", [record])
    service.run_cycle()
    assert service._backlog["sensor"]
    # The next fetch finds nothing: the layer is caught up.
    service.run_cycle()
    assert not service._backlog["sensor"]
    assert service._backlog_since is None


def test_a_lasting_backlog_falls_back_to_the_clock(trained_dir, caplog):
    store = MockStorage()
    _backlog(store, minutes=5)
    now = [0.0]
    service = DetectionService(
        store,
        str(trained_dir),
        TRUSTED,
        CORRELATION,
        clock=lambda: T0 + timedelta(hours=2),
        max_records=50,
        backlog_max_seconds=30,
        monotonic=lambda: now[0],
    )
    service.run_cycle()
    held = service._horizon
    assert held is not None and held < pd.Timestamp(T0 + timedelta(minutes=11))
    # A flood of backdated records, or an overload, keeps the service behind.
    now[0] = 31.0
    with caplog.at_level(logging.WARNING):
        service.run_cycle()
        service.run_cycle()
    assert caplog.text.count("closing windows by the clock again") == 1
    assert service._horizon >= pd.Timestamp(T0 + timedelta(hours=1, minutes=58))
