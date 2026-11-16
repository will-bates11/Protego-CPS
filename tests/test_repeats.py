from datetime import timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED
from test_service import CORRELATION, DETECTION, T0, Clock, seed_and_train

from protego_cps import metrics, synthetic
from protego_cps.detection import repeats
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    fit_bundle,
    load_signed_bundle,
    model_path,
    save_bundle,
)
from protego_cps.detection.service import DetectionService
from protego_cps.layers import FIELDS

FIELDS_S = list(FIELDS["sensor"])


def frame(values, source="a", start=0):
    rows = np.asarray(values, dtype=float).reshape(len(values), -1)
    return pd.DataFrame(
        {
            "id": np.arange(start + 1, start + len(rows) + 1),
            "timestamp": [T0 + timedelta(seconds=start + i) for i in range(len(rows))],
            "source_id": source,
            **{f"f{j}": rows[:, j] for j in range(rows.shape[1])},
        }
    )


# Keys and flags


def test_keys_are_equal_exactly_when_the_readings_are():
    f = frame([[1.0, 2.0], [1.0, 2.0], [1.0, 2.0000001], [np.nan, 2.0], [np.nan, 2.0]])
    keys = repeats.record_keys(f, ["f0", "f1"])
    assert keys[0] == keys[1] != keys[2]
    assert keys[3] == keys[4] != keys[0]
    # A field the records lack counts as missing.
    assert (
        repeats.record_keys(f, ["f0", "missing"])[0]
        == repeats.record_keys(frame([[1.0, np.nan]]), ["f0", "f1"])[0]
    )


def test_a_reading_held_steady_is_not_a_repeat_but_a_return_is():
    times = range(5)
    assert repeats.repeat_flags([1, 1, 1, 2, 1], times, 10).tolist() == [False] * 4 + [True]
    # Beyond the lookback it is not compared.
    assert repeats.repeat_flags([1, 2, 3, 1], times[:4], 2).tolist() == [False] * 4
    assert repeats.repeat_flags([1, 2, 3, 1], times[:4], 3).tolist() == [False] * 3 + [True]


def test_a_record_at_its_original_time_is_not_a_repeat():
    # Delivered twice, or a dataset overlapping itself: same event time.
    assert repeats.repeat_flags([1, 2, 1], [5, 6, 5], 10).tolist() == [False] * 3


def test_older_records_are_compared_within_the_long_horizon():
    hour = 3600 * 10**9
    keys, times = [1, 2, 3, 1], [0, 1, 2, 5 * hour]
    assert repeats.repeat_flags(keys, times, 2, long_hours=6).tolist() == [False] * 3 + [True]
    assert not repeats.repeat_flags(keys, times, 2, long_hours=4).any()


def test_readings_are_compared_at_the_resolution_seen_in_training():
    train = frame([[1.25, 10.0], [2.5, 20.0], [3.75, 30.0]] * 40)
    assert repeats.resolution(train, ["f0", "f1"]) == [0.01, 1.0]
    keys = repeats.record_keys(
        frame([[1.25, 10.0], [1.2500001, 10.3], [1.26, 10.0]]), ["f0", "f1"], [0.01, 1.0]
    )
    # Changes below half a step vanish; a whole step does not.
    assert keys[0] == keys[1] != keys[2]


def zero_heavy(n=4000, seed=0):
    """f0 with two decimals and exactly 0 in about 2% of readings; f1 always 0."""
    rng = np.random.default_rng(seed)
    f0 = np.round(rng.normal(50.0, 1.0, n), 2)
    f0[rng.random(n) < 0.02] = 0.0
    return frame(np.column_stack([f0, np.zeros(n)]))


def test_zero_readings_do_not_set_a_fields_resolution():
    train = zero_heavy()
    # Rule 1 (models before #106): the zeros give f0 the finest step.
    assert repeats.resolution(train, ["f0", "f1"], rule=1) == [1e-9, 1e-9]
    # Rule 2: f0's other readings set it; a field always 0 keeps the finest step.
    assert repeats.resolution(train, ["f0", "f1"]) == [0.01, 1e-9]
    assert repeats.RESOLUTION_RULE == 2
    # A field with no reading at all is not rounded, under either rule.
    empty = frame([[np.nan]] * 5)
    assert repeats.resolution(empty, ["f0"], rule=1) == repeats.resolution(empty, ["f0"]) == [0.0]
    with pytest.raises(ValueError):
        repeats.resolution(train, ["f0"], rule=3)


def test_the_resolution_rule_is_saved_with_the_check():
    records = zero_heavy(1000)
    learned = repeats.learn(records, ["f0", "f1"], 50, long_hours=1)
    assert learned["resolution"] == 2 and learned["steps"] == [0.01, 1e-9]
    assert repeats.valid(learned)
    # Rule 1 is saved as before #106, without the key.
    older = repeats.learn(records, ["f0", "f1"], 50, long_hours=1, rule=1)
    assert "resolution" not in older and older["steps"] == [1e-9, 1e-9]
    assert repeats.valid(older)
    assert repeats.valid({k: v for k, v in learned.items() if k != "runs"})


# Learning at training time


def noisy(n, seed=0):
    return np.random.default_rng(seed).normal(size=(n, 2))


def test_sources_whose_readings_never_return_are_judged():
    records = pd.concat(
        [
            frame(noisy(200), "noisy"),
            # Two states, as a valve's: readings return all the time.
            frame([[i % 2, 0.0] for i in range(200)], "valve", start=200),
            frame(noisy(repeats.MIN_RECORDS - 1, 1), "short", start=400),
        ]
    )
    learned = repeats.learn(records, ["f0", "f1"], 50, long_hours=1)
    assert learned["sources"] == ["noisy"]
    assert (learned["lookback"], learned["long_hours"]) == (50, 1)
    assert len(learned["steps"]) == 2
    assert repeats.valid(learned)
    # A model trained before #87 carries only the lookback and the sources.
    assert repeats.valid({"lookback": 50, "sources": ["noisy"]})


def test_judged_sources_are_bounded(monkeypatch):
    monkeypatch.setattr(repeats, "MAX_SOURCES", 2)
    records = pd.concat(
        [frame(noisy(repeats.MIN_RECORDS, i), f"s{i}", start=1000 * i) for i in range(4)]
    )
    assert repeats.learn(records, ["f0", "f1"], 50)["sources"] == ["s2", "s3"]


@pytest.mark.parametrize(
    "saved",
    [
        None,
        [],
        {"lookback": 10},
        {"lookback": 10, "sources": ["a"], "extra": 1},
        {"lookback": 0, "sources": []},
        {"lookback": repeats.MAX_LOOKBACK + 1, "sources": []},
        {"lookback": True, "sources": []},
        {"lookback": 10.0, "sources": []},
        {"lookback": 10, "sources": "a"},
        {"lookback": 10, "sources": [1]},
        {"lookback": 10, "long_hours": 1, "steps": [0.1], "sources": [], "extra": 1},
        {"lookback": 10, "long_hours": -1, "steps": [], "sources": []},
        {"lookback": 10, "long_hours": repeats.MAX_LONG_HOURS + 1, "steps": [], "sources": []},
        {"lookback": 10, "long_hours": 1, "steps": "0.1", "sources": []},
        {"lookback": 10, "long_hours": 1, "steps": [-0.1], "sources": []},
        {"lookback": 10, "long_hours": 1, "steps": [True], "sources": []},
        {"lookback": 10, "long_hours": 1, "sources": []},
        # The resolution rule: only later rules are written, as an int.
        *(
            {"lookback": 10, "long_hours": 1, "steps": [], "sources": [], "resolution": rule}
            for rule in (1, 3, 0, 2.0, True, "2", None, [2])
        ),
        {"lookback": 10, "sources": [], "resolution": 2},
    ],
)
def test_malformed_repeat_checks_are_invalid(saved):
    assert not repeats.valid(saved)


# Detection


def test_tracker_flags_repeats_of_judged_sources_only():
    tracker = repeats.RepeatTracker()
    saved = {"lookback": 10, "sources": ["a"]}
    values = [[1.0, 1.0], [2.0, 2.0], [2.0, 2.0], [1.0, 1.0]]
    flags = tracker.check("sensor", frame(values, "a"), ["f0", "f1"], saved)
    assert flags.tolist() == [False, False, False, True]
    assert not tracker.check("sensor", frame(values, "b"), ["f0", "f1"], saved).any()
    assert not tracker.check("sensor", frame(values, "a"), ["f0", "f1"], None).any()
    # Records of a later batch are compared with the earlier ones, in id order.
    later = frame([[2.0, 2.0], [3.0, 3.0]], "a", start=10).iloc[::-1]
    assert tracker.check("sensor", later, ["f0", "f1"], saved).tolist() == [False, True]
    # Layers are separate.
    assert not tracker.check("network", frame(values[:2], "a"), ["f0", "f1"], saved).any()


def test_tracker_is_bounded():
    tracker = repeats.RepeatTracker(max_sources=2)
    saved = {"lookback": 5, "sources": ["a", "b", "c"]}
    for i, source in enumerate("abc"):
        tracker.check("sensor", frame([[i, i]], source, start=i), ["f0", "f1"], saved)
    assert sorted(tracker._rings["sensor"]) == ["b", "c"]


# Models


def training(rows=300):
    records = pd.DataFrame(synthetic.normal_records("sensor", rows, np.random.default_rng(0)))
    records.insert(0, "id", np.arange(1, rows + 1))
    records["timestamp"] = [T0 - timedelta(seconds=rows - i) for i in range(rows)]
    records["source_id"] = "plc-1"
    return records


def test_models_carry_their_repeat_check(tmp_path):
    bundle = fit_bundle("sensor", training(), DETECTION, repeat_lookback=50)
    assert bundle["repeats"]["sources"] == ["plc-1"]
    assert bundle["repeats"]["lookback"] == 50
    assert bundle["repeats"]["long_hours"] == repeats.DEFAULT_LONG_HOURS
    assert "repeats" not in fit_bundle("sensor", training(), DETECTION, repeat_lookback=0)
    path = model_path(str(tmp_path), "sensor")
    save_bundle(bundle, path, SIGNER)
    assert load_signed_bundle(path, trusted_keys=TRUSTED)["repeats"] == bundle["repeats"]


def test_a_model_with_a_malformed_repeat_check_is_refused(tmp_path):
    bundle = fit_bundle("sensor", training(), DETECTION)
    bundle["repeats"] = {"lookback": -1, "sources": []}
    path = model_path(str(tmp_path), "sensor")
    save_bundle(bundle, path, SIGNER)
    with pytest.raises(ModelMismatchError, match="repeat check"):
        load_signed_bundle(path, trusted_keys=TRUSTED)


# The detection service


def service_at(storage, model_dir, minutes):
    return DetectionService(
        storage,
        model_dir,
        TRUSTED,
        CORRELATION,
        max_records=100_000,
        clock=Clock(T0 + timedelta(minutes=minutes)),
    )


def stream(storage, start, seconds, seed=5):
    """Normal sensor records of the training source, one a second."""
    rng = np.random.default_rng(seed)
    for i in range(seconds):
        record = synthetic.normal_record("sensor", rng)
        record["timestamp"] = T0 + timedelta(seconds=start + i)
        storage.insert_records("sensor", [record])


def copy_of(storage, record_id, when):
    stored = storage.fetch_records("sensor")
    row = stored[stored["id"] == record_id].iloc[0]
    record = {f: float(row[f]) for f in FIELDS_S}
    record["timestamp"] = when
    storage.insert_records("sensor", [record])


def sensor_findings(findings):
    return [f for f in findings if "sensor" in f["layers"]]


def test_service_flags_a_replayed_record(storage, tmp_path, caplog):
    model_dir = str(tmp_path)
    seed_and_train(storage, model_dir)
    stream(storage, 0, 120)
    first = int(storage.fetch_records("sensor")["id"].max()) - 100
    copy_of(storage, first, T0 + timedelta(seconds=150))
    with caplog.at_level("WARNING"):
        findings = service_at(storage, model_dir, 10).run_until_caught_up()
    flagged = [f for f in sensor_findings(findings) if f["per_layer"]["sensor"]["repeated"]]
    assert len(flagged) == 1
    assert flagged[0]["per_layer"]["sensor"]["strong"] is True
    assert flagged[0]["window_start"] == (T0 + timedelta(minutes=2)).isoformat()
    assert metrics.RECORDS_REPEATED.value(layer="sensor") == 1
    assert "repeat earlier records of their source (replayed readings?)" in caplog.text


def test_service_ignores_repeats_outside_the_training_range(storage, tmp_path):
    model_dir = str(tmp_path)
    seed_and_train(storage, model_dir)
    far = {f: 1e6 for f in FIELDS_S}
    stream(storage, 0, 30)
    storage.insert_records("sensor", [{**far, "timestamp": T0 + timedelta(seconds=40)}])
    stream(storage, 41, 10, seed=6)
    storage.insert_records("sensor", [{**far, "timestamp": T0 + timedelta(seconds=55)}])
    service_at(storage, model_dir, 10).run_until_caught_up()
    assert metrics.RECORDS_REPEATED.value(layer="sensor") == 0


def test_service_remembers_recent_records_across_a_restart(storage, tmp_path):
    model_dir = str(tmp_path)
    seed_and_train(storage, model_dir)
    stream(storage, 0, 120)
    service_at(storage, model_dir, 10).run_until_caught_up()
    assert metrics.RECORDS_REPEATED.value(layer="sensor") == 0
    first = int(storage.fetch_records("sensor")["id"].max()) - 100
    copy_of(storage, first, T0 + timedelta(minutes=12))
    service_at(storage, model_dir, 20).run_until_caught_up()
    assert metrics.RECORDS_REPEATED.value(layer="sensor") == 1


def test_tracker_flags_older_and_altered_copies_but_not_duplicates():
    saved = {"lookback": 3, "long_hours": 24, "steps": [0.01, 0.01], "sources": ["a"]}
    rng = np.random.default_rng(3)
    values = np.round(rng.uniform(0, 100, size=(400, 2)), 2)
    tracker = repeats.RepeatTracker()
    history = frame(values, "a")
    tracker.check("sensor", history, ["f0", "f1"], saved)
    # Replays from long ago: each original kept with probability 1/16, so of
    # 400 copies some are caught, none by the last 3 records alone.
    later = frame(values + 0.001, "a", start=1000)
    later["timestamp"] = later["timestamp"] + pd.Timedelta(hours=2)
    flags = tracker.check("sensor", later, ["f0", "f1"], saved)
    expected = repeats.record_keys(frame(values), ["f0", "f1"], [0.01, 0.01]) % 16 == 0
    assert flags.tolist() == expected.tolist() and flags.any()
    # The same records again, at their own times: duplicates, not replays.
    fresh = repeats.RepeatTracker()
    fresh.check("sensor", history, ["f0", "f1"], saved)
    again = history.assign(id=history["id"] + 5000)
    assert not fresh.check("sensor", again, ["f0", "f1"], saved).any()


def test_memories_are_bounded(monkeypatch):
    monkeypatch.setattr(repeats, "MAX_LONG_ENTRIES", 100)
    memory = repeats._Memory(5, 24, 0)
    for i in range(5000):
        memory.add(i * repeats.LONG_SAMPLE, i)
    assert memory.long_size <= 100 and len(memory.long_keys) <= 100
    # Entries older than the horizon go.
    short = repeats._Memory(5, 1, 0)
    hour = 3600 * 10**9
    for i in range(300):
        short.add(i * repeats.LONG_SAMPLE, i * hour // 100)
    assert short.long_times[: short.long_size].min() >= 299 * hour // 100 - hour
