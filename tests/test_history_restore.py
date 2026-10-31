"""History features continue across a detection service restart (issue #38)."""

import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import synthetic
from protego_cps.detection import service as service_module
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.service import DetectionService, _latest_per_source
from protego_cps.feature_config import DEFAULTS, LayerFeatures
from protego_cps.layers import FIELDS, LAYERS
from protego_cps.storage.mock_database import MockStorage

DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 50,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
T0 = datetime(2026, 1, 1, 12, 0, 0)
HISTORY = LayerFeatures(
    fields=FIELDS["sensor"],
    builtin=True,
    history=(("delta", 0), ("rolling_mean", 8), ("rolling_std", 8)),
)
FEATURES = {**DEFAULTS, "sensor": HISTORY}
HISTORY_COLUMNS = list(HISTORY.history_names())


@pytest.fixture(scope="module")
def trained_dir(tmp_path_factory):
    directory = tmp_path_factory.mktemp("models")
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 600, rng))
        records["timestamp"] = [T0 - timedelta(hours=1, seconds=-i) for i in range(600)]
        records["source_id"] = "pump-1"
        train_layer(
            layer,
            records,
            DETECTION,
            model_path=model_path(str(directory), layer),
            signer=SIGNER,
            features=FEATURES[layer],
        )
    return directory


def _readings(start_second, count, drift_from=None, seed=0):
    """Sensor readings one second apart for two pumps; pump-1 drifts upwards."""
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(count):
        second = start_second + i
        for source in ("pump-1", "pump-2"):
            record = dict(synthetic.normal_record("sensor", rng))
            if source == "pump-1" and drift_from is not None and second >= drift_from:
                offset = 0.2 * (second - drift_from)
                record = {k: v + offset for k, v in record.items()}
            record["timestamp"] = T0 + timedelta(minutes=10, seconds=second)
            record["source_id"] = source
            rows.append(record)
    return rows


class Recorder:
    """Keeps the history features a service computed, by record id (the last value wins)."""

    def __init__(self, service):
        self.values = {}
        original = service._with_history

        def spy(layer, records, group=None):
            enriched = original(layer, records, group)
            if layer == "sensor":
                for record_id, row in zip(
                    enriched["id"], enriched[HISTORY_COLUMNS].values, strict=True
                ):
                    self.values[int(record_id)] = row
            return enriched

        service._with_history = spy


def _service(storage, directory, clock):
    return DetectionService(
        storage,
        str(directory),
        TRUSTED,
        CORRELATION,
        clock=lambda: clock[0],
        max_records=25,
        features=FEATURES,
    )


def _store():
    return MockStorage(fields={layer: f.fields for layer, f in FEATURES.items()})


def test_restart_mid_drift_computes_the_same_history(trained_dir, caplog):
    first = _readings(0, 90, drift_from=60, seed=1)
    second = _readings(90, 60, drift_from=60, seed=2)

    # Uninterrupted.
    clock = [T0 + timedelta(minutes=12)]
    steady_store = _store()
    steady = _service(steady_store, trained_dir, clock)
    steady_values = Recorder(steady).values
    steady_store.insert_records("sensor", first)
    steady.run_until_caught_up()
    steady_store.insert_records("sensor", second)
    clock[0] = T0 + timedelta(minutes=15)
    steady.run_until_caught_up()

    # Restarted between the two parts, with the last minute's window still open.
    clock = [T0 + timedelta(minutes=12)]
    store = _store()
    before = _service(store, trained_dir, clock)
    before_values = Recorder(before).values
    store.insert_records("sensor", first)
    before.run_until_caught_up()
    assert store.load_checkpoint()["horizon"] is not None
    store.insert_records("sensor", second)
    clock[0] = T0 + timedelta(minutes=15)
    after = _service(store, trained_dir, clock)
    after_values = Recorder(after).values
    with caplog.at_level(logging.INFO):
        after.run_until_caught_up()
    assert "Restored history features (sensor: 2 sources, 14 records)" in caplog.text

    combined = {**before_values, **after_values}
    assert combined.keys() == steady_values.keys()
    # Every record's history, including the first ones after the restart and the
    # re-scored records of the open window, matches the uninterrupted run.
    for record_id, values in steady_values.items():
        np.testing.assert_allclose(combined[record_id], values, equal_nan=True)
    first_after = min(set(after_values) - set(before_values))
    assert not np.isnan(after_values[first_after]).any()


def test_without_history_features_nothing_is_restored(trained_dir, caplog):
    store = MockStorage()
    clock = [T0 + timedelta(minutes=12)]
    service = DetectionService(
        store, str(trained_dir), TRUSTED, CORRELATION, clock=lambda: clock[0]
    )
    store.insert_records("sensor", _readings(0, 30))
    # The models were trained with history features, so the default definition
    # does not match them; the point here is only that nothing is fetched.
    service._restored = True
    service.watermarks = {layer: 60 for layer in LAYERS}
    with caplog.at_level(logging.INFO):
        service._rebuild_history(pd.Timestamp(T0 + timedelta(minutes=11)))
    assert service._tails == {}
    assert "Restored history" not in caplog.text


# fetch_latest_per_source (PostgreSQL equivalent in test_postgres_storage)


def _mixed_records():
    rng = np.random.default_rng(3)
    rows = []
    for i in range(60):
        rows.append(
            {
                **synthetic.normal_record("sensor", rng),
                "source_id": f"s{i % 4}",
                # Out-of-order timestamps and ties, as late records produce.
                "timestamp": T0 + timedelta(seconds=(i * 7) % 30),
            }
        )
    return rows


@pytest.mark.parametrize("before", [None, T0 + timedelta(seconds=20)])
def test_latest_per_source_matches_the_in_memory_history(before):
    store = MockStorage()
    store.insert_records("sensor", _mixed_records())
    everything = store.fetch_records("sensor", after_id=5, max_id=50)
    if before is not None:
        everything = everything[everything["timestamp"] < before]
    expected = _latest_per_source(everything, 3)
    actual = store.fetch_latest_per_source("sensor", 3, after_id=5, max_id=50, before=before)
    key = ["source_id", "timestamp", "id"]
    pd.testing.assert_frame_equal(
        actual.sort_values(key).reset_index(drop=True),
        expected.sort_values(key).reset_index(drop=True),
    )
    assert actual.groupby("source_id").size().max() <= 3


def test_latest_per_source_keeps_the_most_recent_sources(monkeypatch):
    store = MockStorage()
    store.insert_records("sensor", _mixed_records())
    frame = store.fetch_latest_per_source("sensor", 2, after_id=0, max_id=60, max_sources=2)
    assert frame["source_id"].nunique() == 2
    everything = store.fetch_records("sensor")
    recent = everything.groupby("source_id")["timestamp"].max().nlargest(2).index
    assert set(frame["source_id"]) == set(recent)
    monkeypatch.setattr(service_module, "MAX_HISTORY_SOURCES", 2)
    assert _latest_per_source(everything, 2)["source_id"].nunique() == 2
