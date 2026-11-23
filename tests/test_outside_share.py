"""Warning about sources that keep running outside the training range (issue #74)."""

from datetime import timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.detection.anomaly_detection import (
    bundle_metadata,
    model_path,
    save_model,
    train_layer,
)
from protego_cps.detection.outside_share import BUCKETS, OutsideShare
from protego_cps.detection.service import DetectionService
from protego_cps.layers import LAYERS

T0 = pd.Timestamp("2026-01-01 00:00:00")
PERIOD = 600.0  # ten minutes, so buckets of 50 seconds


def _feed(tracker, source, seconds, outside, fields=None):
    """Records of one source, one per entry of `seconds` after T0."""
    times = [T0 + timedelta(seconds=s) for s in seconds]
    flags = [bool(o) for o in outside]
    names = fields if fields is not None else [("x",) if o else () for o in flags]
    return tracker.add([source] * len(times), times, flags, names)


def _steady(tracker, source, start, stop, outside_every, step=10):
    """One record every `step` seconds; every `outside_every`-th is outside the range."""
    seconds = list(range(start, stop, step))
    outside = [outside_every and i % outside_every == 0 for i in range(len(seconds))]
    return _feed(tracker, source, seconds, outside)


def test_a_source_is_reported_once_its_share_lasts_a_full_period():
    tracker = OutsideShare(PERIOD, 0.5)
    # Every record outside, but for less than the period: not yet.
    assert _steady(tracker, "plc-1", 0, 500, 1) == []
    changes = _steady(tracker, "plc-1", 500, 700, 1)
    assert [(c.source, c.reported) for c in changes] == [("plc-1", True)]
    assert changes[0].share == 1.0 and changes[0].fields == ("x",)
    assert tracker.reported == 1
    # Reported once, not again while it lasts.
    assert _steady(tracker, "plc-1", 700, 900, 1) == []


def test_too_few_records_are_not_reported():
    tracker = OutsideShare(PERIOD, 0.5, min_records=30)
    # One record a minute: ten in the period, all outside.
    assert _steady(tracker, "plc-1", 0, 1800, 1, step=60) == []
    assert tracker.reported == 0


@pytest.mark.parametrize(("outside_every", "reported"), [(2, True), (3, False)])
def test_the_threshold_is_inclusive(outside_every, reported):
    tracker = OutsideShare(PERIOD, 0.5)
    _steady(tracker, "plc-1", 0, 1200, outside_every)
    assert (tracker.reported == 1) is reported


def test_a_source_clears_below_half_the_threshold():
    tracker = OutsideShare(PERIOD, 0.5)
    _steady(tracker, "plc-1", 0, 700, 1)
    assert tracker.reported == 1
    # 34% outside: below the threshold but above half of it, so still reported.
    assert _steady(tracker, "plc-1", 700, 1400, 3) == []
    assert tracker.reported == 1
    # Back within the range.
    changes = _steady(tracker, "plc-1", 1400, 2100, 0)
    assert [(c.source, c.reported) for c in changes] == [("plc-1", False)]
    assert tracker.reported == 0
    # And reported again if it moves again.
    assert [c.reported for c in _steady(tracker, "plc-1", 2100, 2800, 1)] == [True]


def test_sources_are_independent_and_bounded():
    tracker = OutsideShare(PERIOD, 0.5, max_sources=3)
    for name in ("a", "b", "c"):
        _steady(tracker, name, 0, 700, 1 if name == "a" else 0)
    assert tracker.reported == 1
    # A fourth source evicts the least recently seen one.
    _steady(tracker, "d", 0, 700, 0)
    assert tracker.reported == 0 and "a" not in tracker._sources


def test_records_older_than_the_period_do_not_count():
    tracker = OutsideShare(PERIOD, 0.5)
    _steady(tracker, "plc-1", 1000, 1700, 0)
    # Late records from long ago, all outside: outside the current period.
    assert _steady(tracker, "plc-1", 0, 300, 1) == []
    assert tracker.reported == 0


def test_fields_are_named_most_frequent_first():
    tracker = OutsideShare(PERIOD, 0.5)
    seconds = list(range(0, 700, 10))
    fields = [("flow", "level") if i % 2 else ("flow",) for i in range(len(seconds))]
    (change,) = _feed(tracker, "plc-1", seconds, [True] * len(seconds), fields)
    assert change.fields == ("flow", "level")


def test_reset_and_validation():
    tracker = OutsideShare(PERIOD, 0.5)
    _steady(tracker, "plc-1", 0, 700, 1)
    tracker.reset()
    assert tracker.reported == 0 and tracker._sources == {}
    assert tracker.add([], [], []) == []
    for period, share in ((0, 0.5), (60, 0), (60, 1.5)):
        with pytest.raises(ValueError):
            OutsideShare(period, share)
    assert BUCKETS == 12


# The detection service


def _service(storage, tmp_path, minutes=10.0, with_range=True):
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = T0 - pd.Timedelta(hours=1)
        path = model_path(str(tmp_path), layer)
        bundle = train_layer(layer, records, DETECTION, model_path=path, signer=SIGNER)
        if not with_range:
            metadata = bundle_metadata(bundle)
            del metadata["training_range"]
            save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
    clock = {"now": T0}
    service = DetectionService(
        storage,
        str(tmp_path),
        TRUSTED,
        correlation,
        clock=lambda: clock["now"].to_pydatetime(),
        training_range_warn_minutes=minutes,
    )
    return service, rng, clock


DETECTION = {
    "detector": "deviation",
    "contamination": 0.001,
    "n_estimators": 20,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}


def _store(storage, rng, source, start, stop, shifted, step=10):
    records = []
    for second in range(start, stop, step):
        record = synthetic.normal_records("sensor", 1, rng)[0]
        if shifted:
            record["sensor_3"] *= 10
        record.update(source_id=source, timestamp=(T0 + timedelta(seconds=second)).to_pydatetime())
        records.append(record)
    storage.insert_records("sensor", records)


def test_the_service_warns_once_per_lasting_move_and_notes_its_end(storage, tmp_path, caplog):
    service, rng, clock = _service(storage, tmp_path)
    with caplog.at_level("INFO"):
        # plc-1 runs outside the range for twelve minutes, plc-2 stays normal.
        for start in range(0, 720, 120):
            _store(storage, rng, "plc-1", start, start + 120, shifted=True)
            _store(storage, rng, "plc-2", start, start + 120, shifted=False)
            clock["now"] = T0 + timedelta(seconds=start + 120)
            service.run_cycle()
        assert metrics.SOURCES_OUTSIDE_TRAINING.value(layer="sensor") == 1
        # Then it returns to normal for a full period.
        for start in range(720, 1440, 120):
            _store(storage, rng, "plc-1", start, start + 120, shifted=False)
            clock["now"] = T0 + timedelta(seconds=start + 120)
            service.run_cycle()
    assert metrics.SOURCES_OUTSIDE_TRAINING.value(layer="sensor") == 0
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    lasting = [m for m in warnings if "over the last 10 minutes" in m]
    assert len(lasting) == 1
    assert "sensor source plc-1" in lasting[0] and "(most often sensor_3)" in lasting[0]
    assert not any("plc-2" in m for m in warnings)
    assert any("plc-1 is back within" in r.getMessage() for r in caplog.records)


def test_models_without_a_range_warn_about_nothing(storage, tmp_path, caplog):
    service, rng, clock = _service(storage, tmp_path, with_range=False)
    with caplog.at_level("WARNING"):
        for start in range(0, 720, 120):
            _store(storage, rng, "plc-1", start, start + 120, shifted=True)
            clock["now"] = T0 + timedelta(seconds=start + 120)
            service.run_cycle()
    assert metrics.SOURCES_OUTSIDE_TRAINING.value(layer="sensor") == 0
    assert not any("over the last" in r.getMessage() for r in caplog.records)


def test_many_interleaved_sources_are_counted_as_each_alone():
    """#127: sources are counted in one pass; each must end as if fed alone."""
    rng = np.random.default_rng(0)
    names = [f"s{i}" for i in range(300)]
    together = OutsideShare(PERIOD, 0.5, min_records=3)
    alone = {name: OutsideShare(PERIOD, 0.5, min_records=3) for name in names}
    changes, expected = [], []
    for start in (0, 400, 800, 1200):
        count = 2000
        sources = [str(s) for s in rng.choice(names, count)]
        seconds = start + rng.uniform(0, 400, count)
        times = [T0 + timedelta(seconds=float(s)) for s in seconds]
        # Half the sources run outside the range most of the time.
        outside = [bool(rng.random() < (0.9 if int(s[1:]) % 2 else 0.05)) for s in sources]
        fields = [("x", "y") if o else () for o in outside]
        changes += together.add(sources, times, outside, fields)
        for name in dict.fromkeys(sources):
            rows = [i for i in range(count) if sources[i] == name]
            expected += alone[name].add(
                [name] * len(rows),
                [times[i] for i in rows],
                [outside[i] for i in rows],
                [fields[i] for i in rows],
            )
    # The same changes, in the order the sources first appear in each batch.
    assert changes == expected and len(changes) > 100
    assert {c.source for c in changes if c.reported} == {n for n in names if int(n[1:]) % 2}
    assert together.reported == sum(tracker.reported for tracker in alone.values())


def test_a_flood_of_sources_is_counted_and_forgotten_oldest_first():
    tracker = OutsideShare(PERIOD, 0.5, max_sources=1000)
    count = 20_000
    assert tracker.add([f"flood-{i}" for i in range(count)], [T0] * count, [True] * count) == []
    assert len(tracker._sources) == 1000
    assert next(iter(tracker._sources)) == f"flood-{count - 1000}"
    assert tracker.add([], [], []) == []
