"""Stuck values: a field that holds its value for longer than it ever did in training (#122)."""

import json
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.cli import main
from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings
from protego_cps.detection import stuck
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    load_signed_bundle,
    model_path,
    save_model,
)
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import parse_device_class_file
from protego_cps.feature_config import DEFAULTS, parse_features
from protego_cps.layers import LAYERS

NOW = datetime(2026, 1, 2)
START = pd.Timestamp("2026-01-01")
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}
FIELDS = ["noisy", "level", "parked"]


def _frame(rows, start=START, source="plc-1", seed=0, first_id=1, seconds=1.0):
    """
    A noisy reading that changes with every record, a level in whole percent
    that holds for 20 records at a time, and a valve that never moves.
    """
    rng = np.random.default_rng(seed)
    return pd.DataFrame(
        {
            "id": np.arange(first_id, first_id + rows),
            "timestamp": start + pd.to_timedelta(np.arange(rows) * seconds, unit="s"),
            "source_id": source,
            "noisy": rng.normal(50, 1, rows).round(4),
            "level": np.repeat(rng.permutation(rows // 20 + 1), 20)[:rows].astype(float),
            "parked": 100.0,
        }
    )


# Learning


def test_training_records_the_longest_run_of_each_field_in_records_and_seconds():
    saved = stuck.learn(_frame(1000), FIELDS)
    # The level holds for 20 records, 19 seconds from the first to the last; the
    # valve never moves, so it is not judged.
    assert saved["records"]["plc-1"] == [1, 20, None]
    assert saved["seconds"]["plc-1"] == [0.0, 19.0, None]
    assert saved["records"][stuck.ANY_SOURCE] == [1, 20, None]
    assert stuck.valid(saved, 3)
    # JSON, as the manifest stores it, keeps it valid.
    assert stuck.valid(json.loads(json.dumps(saved)), 3)


def test_each_source_has_its_own_ceilings_and_unseen_sources_the_largest():
    slow = _frame(1000, source="plc-2", seed=1)
    slow["level"] = np.repeat(np.arange(25), 40).astype(float)
    few = _frame(stuck.MIN_RECORDS - 1, source="plc-3", seed=2)
    saved = stuck.learn(pd.concat([_frame(1000), slow, few]), FIELDS)
    assert set(saved["records"]) == {"plc-1", "plc-2", stuck.ANY_SOURCE}
    assert saved["records"]["plc-1"][1] == 20 and saved["records"]["plc-2"][1] == 40
    assert saved["records"][stuck.ANY_SOURCE] == [1, 40, None]
    assert saved["seconds"][stuck.ANY_SOURCE] == [0.0, 39.0, None]
    # A field that never changes in one source is not judged in unseen ones.
    still = _frame(1000, source="plc-4", seed=3)
    still["level"] = 7.0
    saved = stuck.learn(pd.concat([_frame(1000), still]), FIELDS)
    assert saved["records"]["plc-1"][1] == 20 and saved["records"]["plc-4"][1] is None
    assert saved["records"][stuck.ANY_SOURCE][1:] == [None, None]


def test_missing_readings_end_a_run_and_too_few_records_learn_nothing():
    frame = _frame(400)
    frame.loc[::10, "level"] = np.nan
    frame["text"] = "x"
    saved = stuck.learn(frame, ["level", "text", "absent"])
    # Nine records between two missing readings; fields without numbers are not judged.
    assert saved["records"]["plc-1"] == [9, None, None]
    assert stuck.learn(_frame(50), FIELDS) == {"records": {}, "seconds": {}}
    assert stuck.learn(_frame(0), FIELDS) == {"records": {}, "seconds": {}}


def test_the_most_recent_sources_keep_their_own_ceilings(monkeypatch):
    monkeypatch.setattr(stuck, "MAX_LEARNED_SOURCES", 2)
    frames = [
        _frame(200, source=f"plc-{i}", start=START + pd.Timedelta(hours=i), seed=i)
        for i in range(4)
    ]
    saved = stuck.learn(pd.concat(frames), FIELDS)
    assert set(saved["records"]) == {"plc-2", "plc-3", stuck.ANY_SOURCE}


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.pop("seconds"),
        lambda s: s.update(extra=1),
        lambda s: s["records"].update(other=[1, 2, 3]),
        lambda s: s["records"].update({"plc-1": [1, 20]}),
        lambda s: s["records"].update({"plc-1": [1, 20.5, None]}),
        lambda s: s["records"].update({"plc-1": [0, 20, None]}),
        lambda s: s["records"].update({"plc-1": [True, 20, None]}),
        lambda s: s["records"].update({"plc-1": [1, None, None]}),
        lambda s: s["records"].update({"plc-1": "1"}),
        lambda s: s["seconds"].update({"plc-1": [0.0, -1.0, None]}),
        lambda s: s["seconds"].update({"plc-1": [0.0, float("inf"), None]}),
        lambda s: s["seconds"].update({"plc-1": [0.0, "19", None]}),
        lambda s: s.update(records=[]),
    ],
)
def test_a_malformed_check_is_not_valid(change):
    saved = stuck.learn(_frame(1000), FIELDS)
    assert stuck.valid(saved, 3) and not stuck.valid(saved, 2)
    change(saved)
    assert not stuck.valid(saved, 3)
    assert not stuck.valid(None, 3) and not stuck.valid([], 3)


# Following


def _held(frame, field, first, last):
    frame = frame.copy()
    frame.loc[first:last, field] = frame.loc[first, field]
    return frame


def _check(tracker, frame, saved, factor=2.0, excepted=()):
    return tracker.check("sensor", frame, FIELDS, saved, factor, excepted)


def test_a_field_is_stuck_just_above_its_limit_and_not_just_below():
    saved = stuck.learn(_frame(1000), FIELDS)
    later = START + pd.Timedelta(hours=1)
    # The level's longest run in training is 20 records: 40 in a row are within
    # twice that, 41 are not.
    for length, expected in ((40, 0), (41, 1), (60, 20)):
        frame = _frame(400, start=later, seed=3)
        frame["level"] = np.arange(400.0)
        frame = _held(frame, "level", 100, 100 + length - 1)
        flags = _check(stuck.StuckTracker(), frame, saved)
        assert flags[:, 1].sum() == expected, length
        assert not flags[:, [0, 2]].any()
        if expected:
            assert np.flatnonzero(flags[:, 1]).tolist() == list(range(140, 100 + length))


def test_a_field_that_changed_with_every_training_record_needs_the_margin():
    saved = stuck.learn(_frame(1000), FIELDS)
    frame = _frame(200, start=START + pd.Timedelta(hours=1), seed=3)
    # Twice the ceiling of 1 is 2 records; the margin asks for more than 11.
    flags = _check(stuck.StuckTracker(), _held(frame, "noisy", 50, 60), saved)
    assert not flags.any()
    flags = _check(stuck.StuckTracker(), _held(frame, "noisy", 50, 61), saved)
    assert np.flatnonzero(flags[:, 0]).tolist() == [61] and flags.sum() == 1


def test_a_quantised_field_and_a_constant_one_are_not_stuck_in_normal_operation():
    saved = stuck.learn(_frame(1000), FIELDS)
    for seed in range(3, 8):
        frame = _frame(1000, start=START + pd.Timedelta(hours=seed), seed=seed)
        assert not _check(stuck.StuckTracker(), frame, saved).any()


def test_runs_continue_across_batches_and_sources_are_followed_apart():
    saved = stuck.learn(pd.concat([_frame(1000), _frame(1000, source="plc-2", seed=1)]), FIELDS)
    later = START + pd.Timedelta(hours=1)
    frozen = _held(_frame(300, start=later, seed=3), "noisy", 100, 199)
    other = _frame(300, start=later, source="plc-2", seed=4, first_id=1001)
    # Interleaved, as records of several sources arrive.
    mixed = pd.concat([frozen, other]).sort_values(["timestamp", "id"]).reset_index(drop=True)
    whole = _check(stuck.StuckTracker(), mixed, saved)
    tracker = stuck.StuckTracker()
    pieces = np.vstack(
        [_check(tracker, mixed.iloc[i : i + 37], saved) for i in range(0, len(mixed), 37)]
    )
    assert (pieces == whole).all()
    stuck_ids = mixed["id"][whole[:, 0]].tolist()
    assert stuck_ids == list(range(112, 201)) and not whole[:, 1:].any()
    # A source training did not see is judged by the largest ceilings.
    unseen = _held(_frame(300, start=later, source="plc-9", seed=5), "noisy", 100, 199)
    assert _check(stuck.StuckTracker(), unseen, saved)[:, 0].sum() == 89


def test_a_restart_begins_every_run_afresh():
    saved = stuck.learn(_frame(1000), FIELDS)
    frame = _held(_frame(300, start=START + pd.Timedelta(hours=1), seed=3), "noisy", 100, 199)
    tracker = stuck.StuckTracker()
    assert not _check(tracker, frame.iloc[:110], saved).any()
    # The run's first ten records are forgotten: it is reported later, never sooner.
    restarted = stuck.StuckTracker()
    flags = _check(restarted, frame.iloc[110:], saved)
    assert np.flatnonzero(flags[:, 0]).tolist() == list(range(11, 90))


def test_missing_readings_and_records_out_of_time_do_not_make_a_field_stuck():
    saved = stuck.learn(_frame(1000), FIELDS)
    later = START + pd.Timedelta(hours=1)
    frame = _held(_frame(300, start=later, seed=3), "noisy", 100, 199)
    # A missing reading in the middle ends the run; neither half is long enough.
    gap = frame.copy()
    gap.loc[105:195:10, "noisy"] = np.nan
    assert not _check(stuck.StuckTracker(), gap, saved).any()
    # The same record delivered again and again does not extend a run, and
    # neither do records older than the source's latest.
    tracker = stuck.StuckTracker()
    assert not _check(tracker, frame.iloc[:100], saved).any()
    again = pd.concat([frame.iloc[[99]]] * 50, ignore_index=True)
    assert not _check(tracker, again, saved).any()
    assert not _check(tracker, frame.iloc[50:99], saved).any()
    # The stream continues where it was.
    assert _check(tracker, frame.iloc[100:], saved)[:, 0].sum() == 89
    # Without event times, positions order the records.
    untimed = frame.drop(columns="timestamp")
    assert _check(stuck.StuckTracker(), untimed, saved)[:, 0].sum() == 89


def test_a_source_reporting_faster_or_slower_than_in_training():
    saved = stuck.learn(_frame(1000), FIELDS)
    later = START + pd.Timedelta(hours=1)
    # Ten times as fast: 41 equal level readings span 4 seconds, within twice
    # the 19 seconds training saw, so the run has to last longer.
    fast = _frame(600, start=later, seed=3, seconds=0.1)
    fast["level"] = np.arange(600.0)
    assert not _check(stuck.StuckTracker(), _held(fast, "level", 100, 140), saved).any()
    flags = _check(stuck.StuckTracker(), _held(fast, "level", 100, 499), saved)
    assert np.flatnonzero(flags[:, 1]).tolist() == list(range(481, 500))
    # Ten times as slow: 39 seconds pass after four records, but 41 records are needed.
    slow = _frame(600, start=later, seed=3, seconds=10.0)
    slow["level"] = np.arange(600.0)
    flags = _check(stuck.StuckTracker(), _held(slow, "level", 100, 149), saved)
    assert np.flatnonzero(flags[:, 1]).tolist() == list(range(140, 150))


def test_the_factor_excepted_fields_and_models_without_the_check():
    saved = stuck.learn(_frame(1000), FIELDS)
    frame = _held(_frame(300, start=START + pd.Timedelta(hours=1), seed=3), "noisy", 100, 199)
    assert _check(stuck.StuckTracker(), frame, saved, factor=50.0)[:, 0].sum() == 50
    assert not _check(stuck.StuckTracker(), frame, saved, factor=0).any()
    assert not _check(stuck.StuckTracker(), frame, saved, excepted=("noisy",)).any()
    for nothing in (None, {}, {"records": {}, "seconds": {}}):
        assert not _check(stuck.StuckTracker(), frame, nothing).any()
    assert _check(stuck.StuckTracker(), frame.iloc[:0], saved).shape == (0, 3)
    # A model with other fields than the records' model: nothing is judged.
    assert not stuck.StuckTracker().check("sensor", frame, ["noisy"], saved, 2.0).any()


def test_memory_is_bounded_to_the_sources_seen_last():
    saved = stuck.learn(_frame(1000), FIELDS)
    tracker = stuck.StuckTracker(max_sources=3)
    for i in range(6):
        frame = _frame(5, start=START + pd.Timedelta(hours=1), source=f"s-{i}", seed=i)
        _check(tracker, frame, saved)
    assert set(tracker._runs["sensor"]) == {"s-3", "s-4", "s-5"}


# The definition and the setting


def test_fields_can_be_excepted_per_layer_and_device_class():
    sensor = parse_features(json.dumps({"sensor": {"stuck_check": {"except": ["sensor_3"]}}}))[
        "sensor"
    ]
    assert sensor.stuck_except == ("sensor_3",)
    assert sensor.as_dict() == DEFAULTS["sensor"].as_dict()
    assert DEFAULTS["sensor"].stuck_except == ()
    _, class_features = parse_device_class_file(
        json.dumps(
            {
                "boiler": {
                    "sources": ["boiler-*"],
                    "features": {
                        "sensor": {
                            "fields": ["steam", "valve"],
                            "stuck_check": {"except": ["valve", "steam"]},
                        }
                    },
                }
            }
        )
    )
    assert class_features["boiler"]["sensor"].stuck_except == ("steam", "valve")


@pytest.mark.parametrize(
    "check, message",
    [
        ([], 'must be an object with "except"'),
        ({}, 'must be an object with "except"'),
        ({"fields": ["sensor_1"]}, 'must be an object with "except"'),
        ({"except": []}, "non-empty list"),
        ({"except": "sensor_1"}, "non-empty list"),
        ({"except": ["sensor_1", "sensor_1"]}, "each once"),
        ({"except": ["flow"]}, "'flow' is not one of the layer's fields"),
    ],
)
def test_an_invalid_stuck_check_definition_is_refused(check, message):
    with pytest.raises(ValueError, match=message):
        parse_features(json.dumps({"sensor": {"stuck_check": check}}))


def test_the_factor_setting():
    env = {"DB_MOCK": "true"}
    assert load_settings(env).service["stuck_value_factor"] == 0
    assert load_settings({**env, "STUCK_VALUE_FACTOR": "2"}).service["stuck_value_factor"] == 2.0
    assert load_settings({**env, "STUCK_VALUE_FACTOR": "3.5"}).service["stuck_value_factor"] == 3.5
    for bad in ("0.5", "-1", "1001", "nan", "two"):
        with pytest.raises(ConfigError, match="STUCK_VALUE_FACTOR"):
            load_settings({**env, "STUCK_VALUE_FACTOR": bad})


# Training and detection


def _history(storage, end=NOW, rows=200, seed=0):
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
            record["source_id"] = "plc-1"
        storage.insert_records(layer, records)


@pytest.fixture
def models(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    return tmp_path


def _bundle(model_dir, layer="sensor"):
    return load_signed_bundle(model_path(str(model_dir), layer), trusted_keys=TRUSTED)


def _service(storage, model_dir, features=DEFAULTS, **options):
    return DetectionService(
        storage, str(model_dir), TRUSTED, CORRELATION, features=features, **options
    )


def _insert_frozen(storage, count, source="plc-1"):
    """Normal sensor records, one a second, with sensor_2 held at one value."""
    records = synthetic.normal_records("sensor", count, np.random.default_rng(5))
    for i, record in enumerate(records):
        record.update(timestamp=NOW + timedelta(seconds=10 + i), source_id=source)
        record["sensor_2"] = 50.25
    storage.insert_records("sensor", records)


def test_training_signs_the_check_and_a_malformed_one_is_refused(storage, models):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    bundle = _bundle(models)
    records = storage.fetch_records("sensor")
    assert bundle["stuck"] == stuck.learn(records, list(DEFAULTS["sensor"].fields))
    assert bundle["stuck"]["records"]["plc-1"] == [1, 1, 1]
    metadata = bundle_metadata(bundle)
    metadata["stuck"] = {**bundle["stuck"], "records": {"plc-1": [1, 1]}}
    path = model_path(str(models), "sensor")
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match="malformed stuck-value check") as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=DEFAULTS["sensor"])
    assert info.value.reason == "metadata_mismatch"


def test_a_frozen_field_is_a_strong_anomaly(storage, models, caplog):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    detector = _service(storage, models, stuck_factor=2.0)
    assert detector.load_models()
    before = metrics.RECORDS_STUCK.value(layer="sensor")
    _insert_frozen(storage, 15)
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", fetched)
    # The readings changed with every training record: the twelfth equal one is stuck.
    assert scored["stuck"].tolist() == [False] * 11 + [True] * 4
    assert scored["is_anomaly"].tolist()[11:] == [True] * 4
    assert scored["stuck_fields"].tolist() == [()] * 11 + [("sensor_2",)] * 4
    assert detector._score("sensor", fetched.iloc[:0])["stuck"].empty

    # A new service has not followed the records yet.
    detector = _service(storage, models, stuck_factor=2.0)
    assert detector.load_models()
    with caplog.at_level(logging.WARNING):
        findings = detector.run_until_caught_up(flush=True)
    assert metrics.RECORDS_STUCK.value(layer="sensor") - before == 4
    assert "(stuck values?) (fields: sensor_2); sources: plc-1" in caplog.text
    (finding,) = [f for f in findings if f["source_id"] == "plc-1"]
    stats = finding["per_layer"]["sensor"]
    assert stats["stuck"] == 4 and stats["strong"]
    assert stats["outside_range"] == 0 and stats["beyond_limits"] == 0


def test_the_check_is_off_unless_turned_on_and_fields_can_be_excepted(storage, models):
    _history(storage)
    main.train_models(storage, SIGNER, now=NOW)
    _insert_frozen(storage, 15)
    excepted = parse_features(json.dumps({"sensor": {"stuck_check": {"except": ["sensor_2"]}}}))
    for detector in (
        _service(storage, models),
        _service(storage, models, stuck_factor=0),
        _service(storage, models, features=excepted, stuck_factor=2.0),
    ):
        assert detector.load_models()
        fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
        scored = detector._score("sensor", fetched)
        assert not scored["stuck"].any() and set(scored["stuck_fields"]) == {()}
    # A model trained before the check carries none, and nothing is flagged.
    path = model_path(str(models), "sensor")
    bundle = _bundle(models)
    metadata = bundle_metadata(bundle)
    del metadata["stuck"]
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    detector = _service(storage, models, stuck_factor=2.0)
    assert detector.load_models()
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    assert not detector._score("sensor", fetched)["stuck"].any()
