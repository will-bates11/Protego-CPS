"""The cross-check: a field whose readings the other fields do not explain."""

import base64
import json
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, provenance, synthetic
from protego_cps.cli import main
from protego_cps.detection import crosscheck
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    load_signed_bundle,
    model_path,
    save_model,
)
from protego_cps.detection.crosscheck import CrossCheckTracker
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import parse_device_class_file
from protego_cps.feature_config import DEFAULTS, parse_features

NOW = datetime(2026, 1, 2)
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}
FIELDS = ["flow", "level", "pressure", "valve"]
MISSING = float("nan")


def _plant(rows, seed, start=NOW, source="plc-1", seconds=10):
    """
    Readings of one process: a slowly wandering load that the flow, the
    pressure and the valve follow, and a level that follows the flow late.
    """
    rng = np.random.default_rng(seed)
    t = np.arange(rows)
    phase = rng.uniform(0, 2 * np.pi, 2)
    load = np.sin(2 * np.pi * t / 400 + phase[0]) + 0.5 * np.sin(2 * np.pi * t / 90 + phase[1])
    late = np.r_[np.full(5, load[0]), load[:-5]] if rows > 5 else np.full(rows, load[0])

    def noise():
        return rng.normal(0, 0.02, rows)

    return pd.DataFrame(
        {
            "id": np.arange(1, rows + 1),
            "timestamp": [start + timedelta(seconds=seconds * int(i)) for i in t],
            "source_id": source,
            "flow": 50 + 10 * (load + noise()),
            "level": 2 + 0.3 * (late + noise()),
            "pressure": 1000 + 40 * (load + noise()),
            "valve": 60 - 20 * (load + noise()),
        }
    )


@pytest.fixture(scope="module")
def learned():
    return crosscheck.learn(_plant(6000, 0), FIELDS)


def _check(records, saved, tracker=None, **options):
    tracker = tracker or CrossCheckTracker()
    return tracker.check("sensor", records, FIELDS, saved, **options)


# The definition


def _features(check):
    return parse_features(json.dumps({"sensor": {"cross_check": check}}))


def test_the_check_is_off_unless_defined_and_stays_out_of_the_pipeline_definition():
    assert DEFAULTS["sensor"].cross_check is None
    assert parse_features("{}")["sensor"].cross_check is None
    sensor = _features({})["sensor"]
    assert sensor.cross_check == ((), 0.0)
    # The pipeline's definition, and so every model trained without the check, is unchanged.
    assert sensor.as_dict() == DEFAULTS["sensor"].as_dict()
    chosen = _features({"except": ["sensor_3", "sensor_1"], "margin": 1})["sensor"]
    assert chosen.cross_check == (("sensor_1", "sensor_3"), 1.0)


def test_a_device_class_can_define_the_check():
    sensor = {"fields": ["flow", "level"], "cross_check": {}}
    _, features = parse_device_class_file(
        json.dumps({"plc": {"sources": ["plc-*"], "features": {"sensor": sensor}}})
    )
    assert features["plc"]["sensor"].cross_check == ((), 0.0)


@pytest.mark.parametrize(
    "check",
    [
        True,
        [],
        {"other": 1},
        {"margin": -0.1},
        {"margin": 101},
        {"margin": True},
        {"margin": "1"},
        {"except": "sensor_1"},
        {"except": ["unknown"]},
        {"except": ["sensor_1", "sensor_1"]},
        {"except": ["sensor_1", "sensor_2", "sensor_3"]},
    ],
)
def test_an_invalid_definition_is_refused(check):
    with pytest.raises(ValueError, match="cross_check"):
        _features(check)


def test_a_layer_of_one_field_cannot_be_cross_checked():
    with pytest.raises(ValueError, match="at least two fields"):
        parse_features(json.dumps({"sensor": {"fields": ["flow"], "cross_check": {}}}))


# Learning


def test_learning_is_repeatable_and_holds_only_what_a_signed_model_can(learned):
    assert crosscheck.valid(learned, len(FIELDS))
    assert json.loads(json.dumps(learned)) == learned
    shuffled = _plant(6000, 0).sample(frac=1.0, random_state=1)
    assert crosscheck.learn(shuffled, FIELDS) == learned
    assert learned["interval"] == 10.0
    # Ten seconds are one record here, and ten at one record a second.
    assert learned["smooth"] == 1
    assert crosscheck.learn(_plant(3000, 0, seconds=1), FIELDS)["smooth"] == 10


def test_normal_operation_is_not_flagged(learned):
    assert not _check(_plant(6000, 0), learned).any()
    assert _check(_plant(6000, 1), learned).any(axis=1).mean() < 0.001


def test_a_field_is_flagged_when_it_leaves_the_others_within_its_usual_range(learned):
    records = _plant(1000, 2)
    usual = _plant(6000, 0)["pressure"]
    middle = float(usual.median())
    changed = records["pressure"].to_numpy().copy()
    # Where the pressure would be high, it reports its everyday middle value.
    rows = np.flatnonzero(changed > usual.quantile(0.9))
    start = int(rows[rows > 200][0])
    changed[start : start + 10] = middle
    flags = _check(records.assign(pressure=changed), learned)
    assert flags[start, FIELDS.index("pressure")]
    assert not flags[:start].any()


def test_too_few_records_leave_the_check_out(caplog):
    with caplog.at_level(logging.WARNING):
        assert crosscheck.learn(_plant(200, 0), FIELDS) is None
    assert "too few" in caplog.text


def test_many_short_sources_leave_the_check_out(caplog):
    # Plenty of records, but no source has enough before any of them.
    records = pd.concat([_plant(20, i, source=f"plc-{i}") for i in range(100)])
    with caplog.at_level(logging.WARNING):
        assert crosscheck.learn(records, FIELDS) is None
    assert "too few" in caplog.text


def test_a_field_constant_in_training_is_not_judged():
    records = _plant(3000, 0).assign(valve=7.0)
    saved = crosscheck.learn(records, FIELDS)
    assert crosscheck.valid(saved, len(FIELDS))
    assert saved["limits"][FIELDS.index("valve")] is None
    later = _plant(500, 1).assign(valve=700.0)
    assert not _check(later, saved)[:, FIELDS.index("valve")].any()


def test_nothing_to_judge_leaves_the_check_out():
    records = _plant(3000, 0).assign(flow=1.0, level=2.0, pressure=3.0, valve=4.0)
    assert crosscheck.learn(records, FIELDS) is None


def test_sources_are_learned_apart_from_each_other():
    # Two sources interleaved in time: a record's history is its own source's.
    both = pd.concat([_plant(3000, 0), _plant(3000, 1, source="plc-2")])
    saved = crosscheck.learn(both, FIELDS)
    assert saved["interval"] == 10.0
    later = pd.concat([_plant(1000, 2), _plant(1000, 3, source="plc-2")])
    assert _check(later, saved).any(axis=1).mean() < 0.002


def test_unreadable_readings_are_left_out_of_training():
    records = _plant(3000, 0).astype({"flow": object})
    records.loc[100, "flow"] = "n/a"
    records.loc[200, "flow"] = None
    saved = crosscheck.learn(records, FIELDS)
    assert saved == crosscheck.learn(_plant(3000, 0).drop([100, 200]), FIELDS)


# Judging


def _changed(rows=1500, seed=2, at=700):
    """Normal records with the flow reading far off from `at` on, for 20 records."""
    records = _plant(rows, seed)
    records.loc[at : at + 19, "flow"] += 30
    return records


@pytest.mark.parametrize("seconds", [1, 10])
def test_records_are_judged_the_same_however_they_are_split_into_cycles(seconds):
    saved = crosscheck.learn(_plant(6000, 0, seconds=seconds), FIELDS)
    records = pd.concat(
        [_changed().assign(source_id=name) for name in ("plc-1", "plc-2")], ignore_index=True
    )
    records["timestamp"] = [
        NOW + timedelta(seconds=seconds * int(i)) for i in np.tile(np.arange(1500), 2)
    ]
    records = records.sort_values(["timestamp", "source_id"], ignore_index=True)
    records["id"] = np.arange(1, len(records) + 1)
    whole = _check(records, saved)
    assert whole.any()
    tracker, parts = CrossCheckTracker(), []
    for start in range(0, len(records), 37):
        parts.append(_check(records.iloc[start : start + 37], saved, tracker))
    assert (np.concatenate(parts) == whole).all()


def test_records_out_of_order_in_a_batch_are_judged_in_time_order(learned):
    records = _changed()
    order = np.random.default_rng(3).permutation(len(records))
    assert (_check(records.iloc[order], learned) == _check(records, learned)[order]).all()


def test_late_and_repeated_records_change_nothing(learned):
    records = _changed()
    expected = _check(records, learned)
    tracker = CrossCheckTracker()
    first = _check(records.iloc[:750], learned, tracker)
    again = _check(records.iloc[600:700], learned, tracker)
    rest = _check(records.iloc[750:], learned, tracker)
    assert not again.any()
    assert (np.concatenate([first, rest]) == expected).all()


def test_a_record_without_every_reading_is_not_judged_and_not_followed(learned):
    records = _changed()
    expected = _check(records, learned)
    gap = records.iloc[[300]].assign(
        flow=MISSING, id=10_000, timestamp=records["timestamp"][300] + timedelta(seconds=1)
    )
    text = gap.astype(object).assign(flow="n/a", timestamp=gap["timestamp"] + timedelta(seconds=1))
    mixed = pd.concat([records.iloc[:301], gap, text, records.iloc[301:]])
    flags = _check(mixed, learned)
    assert not flags[301:303].any()
    assert (np.delete(flags, [301, 302], axis=0) == expected).all()
    # A frame without one of the fields has no record to judge.
    assert not _check(records.drop(columns="flow"), learned).any()


def test_a_source_is_judged_once_its_earlier_records_are_known(learned):
    odd = _plant(60, 2)
    odd["flow"] += 100
    flags = _check(odd, learned).any(axis=1)
    assert not flags[: max(crosscheck.LAGS)].any()
    assert flags[max(crosscheck.LAGS)]


def test_a_lasting_shift_is_forgiven_and_a_larger_change_is_not(learned):
    records = _plant(4000, 2)
    flow = FIELDS.index("flow")
    records.loc[1000:, "flow"] += 8
    records.loc[3500:3510, "flow"] += 60
    flags = _check(records, learned)[:, flow]
    assert flags[1000:1100].all()
    # Two hours of buckets later the shift is what is usual now.
    assert not flags[2000:3500].any()
    assert flags[3500:3510].all()


def test_extreme_readings_are_flagged_and_do_not_break_what_follows(learned):
    records = _plant(1000, 2)
    records.loc[500, "flow"] = 1e30
    records.loc[501, "flow"] = -1e30
    with np.errstate(over="raise", invalid="raise"):
        flags = _check(records, learned)
    assert flags[500, 0] and flags[501, 0]
    # The last lag of the extreme readings is 30 records back.
    assert not flags[540:].any()


def test_a_margin_widens_the_limits_and_excepted_fields_are_not_judged(learned):
    records = _changed()
    flow = FIELDS.index("flow")
    assert _check(records, learned)[:, flow].any()
    assert not _check(records, learned, margin=100.0).any()
    assert not _check(records, learned, excepted=("flow",))[:, flow].any()


def test_nothing_is_judged_without_a_learned_check_or_records(learned):
    records = _changed()
    assert not _check(records, None).any()
    assert _check(records.iloc[:0], learned).shape == (0, len(FIELDS))


def test_a_new_model_starts_its_own_history_of_shifts(learned):
    records = _plant(2000, 2)
    records.loc[500:, "flow"] += 8
    tracker = CrossCheckTracker()
    before = _check(records.iloc[:1800], learned, tracker)
    assert before[600].any() and not before[1700].any()
    # The same check in another bundle: its errors are in its own limits' units.
    after = _check(records.iloc[1800:], json.loads(json.dumps(learned)), tracker)
    assert after[:50].any()


def test_followed_sources_are_bounded(learned):
    tracker = CrossCheckTracker(max_sources=2)
    for name in ("a", "b", "c"):
        _check(_plant(50, 0, source=name), learned, tracker)
    assert set(tracker._sources["sensor"]) == {"b", "c"}
    # The dropped source starts afresh: not judged until its history is known again.
    odd = _plant(100, 0, source="a").iloc[50:80].assign(flow=500.0)
    assert not _check(odd, learned, tracker).any()


# The saved check


def _weights(saved, change):
    values = np.frombuffer(base64.b64decode(saved["weights"]), dtype="<f8").copy()
    change(values)
    saved["weights"] = base64.b64encode(values.tobytes()).decode("ascii")


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.pop("limits"),
        lambda s: s.update(extra=1),
        lambda s: s.update(lags=[1, 5]),
        lambda s: s.update(lags=[1, 5, 10**9]),
        lambda s: s.update(interval=0.0),
        lambda s: s.update(interval=float("inf")),
        lambda s: s.update(smooth=0),
        lambda s: s.update(smooth=10**6),
        lambda s: s.update(smooth=True),
        lambda s: s.update(smooth=1.0),
        lambda s: s.update(factor=0.0),
        lambda s: s.update(factor=float("nan")),
        lambda s: s.update(factor="2"),
        lambda s: s["center"].pop(),
        lambda s: s["center"].__setitem__(0, None),
        lambda s: s["scale"].__setitem__(0, 0.0),
        lambda s: s["scale"].__setitem__(0, float("nan")),
        lambda s: s["limits"].__setitem__(0, 0.0),
        lambda s: s["limits"].__setitem__(0, True),
        lambda s: s["limits"].append(1.0),
        lambda s: s.update(limits="1111"),
        lambda s: s.update(weights=None),
        lambda s: s.update(weights="not base64 ~"),
        lambda s: s.update(weights=s["weights"][:-8]),
        lambda s: _weights(s, lambda w: w.__setitem__(1, np.nan)),
        lambda s: _weights(s, lambda w: w.__setitem__(1, 1e200)),
    ],
)
def test_a_malformed_check_is_not_valid(learned, change):
    saved = json.loads(json.dumps(learned))
    assert crosscheck.valid(saved, len(FIELDS))
    change(saved)
    assert not crosscheck.valid(saved, len(FIELDS))


def test_other_shapes_are_not_valid(learned):
    assert not crosscheck.valid(None, len(FIELDS))
    assert not crosscheck.valid([], len(FIELDS))
    assert not crosscheck.valid(learned, len(FIELDS) + 1)


def test_the_check_of_the_widest_layer_fits_in_a_manifest():
    fields = [f"tag_{i}" for i in range(128)]
    rng = np.random.default_rng(0)
    values = pd.DataFrame(rng.normal(size=(2000, 128)), columns=fields)
    values["timestamp"] = pd.Timestamp(NOW) + pd.to_timedelta(np.arange(2000) * 10, unit="s")
    saved = crosscheck.learn(values.assign(source_id="plc-1"), fields)
    assert crosscheck.valid(saved, 128)
    assert len(json.dumps(saved)) < 1024 * 1024


# Training and detection


def _records(rows, seed, start, source="plc-1"):
    """Normal sensor records in which sensor_2 copies sensor_1 in other units."""
    rng = np.random.default_rng(seed)
    records = synthetic.normal_records("sensor", rows, rng)
    for i, record in enumerate(records):
        record["timestamp"] = start + timedelta(seconds=10 * i)
        record["source_id"] = source
        record["sensor_2"] = 2 * record["sensor_1"] + 5 + float(rng.normal(0, 0.01))
    return records


ROWS = 1000


@pytest.fixture
def models(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    return tmp_path


def _train(storage, monkeypatch, features, rows=ROWS):
    for layer in ("network", "application"):
        records = synthetic.normal_records(layer, rows, np.random.default_rng(1))
        for i, record in enumerate(records):
            record.update(timestamp=NOW - timedelta(seconds=10 * (rows - i)), source_id="plc-1")
        storage.insert_records(layer, records)
    storage.insert_records("sensor", _records(rows, 0, NOW - timedelta(seconds=10 * rows)))
    monkeypatch.setattr(main, "FEATURES", features)
    main.train_models(storage, SIGNER, now=NOW)


def _bundle(model_dir):
    return load_signed_bundle(model_path(str(model_dir), "sensor"), trusted_keys=TRUSTED)


def _service(storage, model_dir, features):
    detector = DetectionService(
        storage,
        str(model_dir),
        TRUSTED,
        CORRELATION,
        features=features,
        clock=lambda: NOW + timedelta(hours=2),
    )
    assert detector.load_models()
    return detector


def test_training_signs_the_check_and_a_malformed_one_is_refused(storage, models, monkeypatch):
    _train(storage, monkeypatch, _features({}))
    bundle = _bundle(models)
    assert crosscheck.valid(bundle["cross_check"], 3)
    # Learned again from the same records, the check is the same.
    report = provenance.reproduce(storage, bundle, {})
    assert report["status"] == "identical" and report["cross_check_identical"]
    tampered = {**bundle["cross_check"], "factor": -1.0}
    path = model_path(str(models), "sensor")
    metadata = {**bundle_metadata(bundle), "cross_check": tampered}
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match="malformed cross-check") as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=DEFAULTS["sensor"])
    assert info.value.reason == "metadata_mismatch"


def test_a_different_check_is_reported_by_reproduce(storage, models, monkeypatch):
    _train(storage, monkeypatch, _features({}))
    bundle = _bundle(models)
    bundle["cross_check"] = {**bundle["cross_check"], "factor": 19.0}
    report = provenance.reproduce(storage, bundle, {})
    assert report["status"] == "different" and not report["cross_check_identical"]


def test_models_without_the_check_load_and_reproduce_unchanged(storage, models, monkeypatch):
    _train(storage, monkeypatch, parse_features("{}"))
    bundle = _bundle(models)
    assert "cross_check" not in bundle
    report = provenance.reproduce(storage, bundle, {})
    assert report["status"] == "identical" and report["cross_check_identical"]


def _insert(storage, rows=60, odd=(50,)):
    """Later records; those in `odd` report a sensor_2 that is usual, but not for their sensor_1."""
    records = _records(rows, 7, NOW + timedelta(seconds=10))
    for row in odd:
        records[row]["sensor_2"] = _elsewhere(records[row]["sensor_1"])
    storage.insert_records("sensor", records)
    return records


def _elsewhere(first):
    """A sensor_2 within its training range, far from what goes with this sensor_1."""
    copies = np.array([r["sensor_2"] for r in _records(ROWS, 0, NOW)])
    low, high = np.quantile(copies, [0.1, 0.9])
    return float(low if 2 * first + 5 > np.median(copies) else high)


def test_an_unexplained_reading_is_a_strong_anomaly_and_is_named(
    storage, models, monkeypatch, caplog
):
    features = _features({"except": ["sensor_1", "sensor_3"]})
    _train(storage, monkeypatch, features)
    detector = _service(storage, models, features)
    before = metrics.RECORDS_UNEXPLAINED.value(layer="sensor")
    _insert(storage)
    with caplog.at_level(logging.WARNING):
        findings = detector.run_until_caught_up(flush=True)
    assert metrics.RECORDS_UNEXPLAINED.value(layer="sensor") - before == 1
    assert "readings that the other fields do not explain" in caplog.text
    assert "(fields: sensor_2); sources: plc-1" in caplog.text
    stats = [f["per_layer"]["sensor"] for f in findings if "sensor" in f["per_layer"]]
    (flagged,) = [s for s in stats if s["unexplained"]]
    assert flagged["unexplained"] == 1 and flagged["strong"]


def test_scored_records_name_their_unexplained_fields(storage, models, monkeypatch):
    features = _features({"except": ["sensor_1", "sensor_3"]})
    _train(storage, monkeypatch, features)
    detector = _service(storage, models, features)
    _insert(storage)
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", fetched)
    assert np.flatnonzero(scored["unexplained"]).tolist() == [50]
    assert scored["unexplained_fields"].tolist()[50] == ("sensor_2",)
    assert bool(scored["is_anomaly"].tolist()[50])
    empty = detector._score("sensor", fetched.iloc[:0])
    assert empty["unexplained"].empty and "unexplained_fields" in empty


def test_the_definition_in_force_applies(storage, models, monkeypatch):
    _train(storage, monkeypatch, _features({}))
    _insert(storage)
    for features, flagged in (
        (_features({}), True),
        (_features({"margin": 100}), False),
        (_features({"except": ["sensor_1", "sensor_2"]}), False),
        (parse_features("{}"), False),
    ):
        detector = _service(storage, models, features)
        fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
        assert bool(detector._score("sensor", fetched)["unexplained"].tolist()[50]) is flagged


def test_a_model_trained_without_the_check_warns_once_and_flags_nothing(
    storage, models, monkeypatch, caplog
):
    _train(storage, monkeypatch, parse_features("{}"))
    detector = _service(storage, models, _features({}))
    _insert(storage)
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    with caplog.at_level(logging.WARNING):
        scored = detector._score("sensor", fetched)
        detector._score("sensor", fetched)
    assert not scored["unexplained"].any()
    assert caplog.text.count("retrain it for the check to apply") == 1


def test_a_restarted_service_judges_as_one_that_kept_running(storage, models, monkeypatch):
    features = _features({"except": ["sensor_1", "sensor_3"]})
    _train(storage, monkeypatch, features)
    first = _service(storage, models, features)
    _insert(storage)
    first.run_cycle()
    known = first._cross._sources["sensor"]["plc-1"]
    second = _service(storage, models, features)
    second._restore()
    restored = second._cross._sources["sensor"]["plc-1"]
    assert restored.latest == known.latest
    assert (restored.tail == known.tail).all()
    assert [b for b, _ in restored.peaks] == [b for b, _ in known.peaks]
    # A copy that breaks right after the restart is seen at once.
    record = _records(61, 7, NOW + timedelta(seconds=10))[60]
    record["sensor_2"] = _elsewhere(record["sensor_1"])
    storage.insert_records("sensor", [record])
    fetched = storage.fetch_records("sensor", after_id=second.watermarks["sensor"])
    assert second._score("sensor", fetched)["unexplained"].tolist() == [True]
