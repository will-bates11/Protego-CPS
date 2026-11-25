"""Paired fields: two readings of one quantity, flagged when they disagree (#142)."""

import json
import logging
import re
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, provenance, synthetic
from protego_cps.cli import main
from protego_cps.detection import pairs
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    load_signed_bundle,
    manifest_path,
    model_path,
    save_model,
)
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import parse_device_class_file
from protego_cps.feature_config import DEFAULTS, layer_definition, parse_features
from protego_cps.model_signing import ModelIntegrityError

NOW = datetime(2026, 1, 2)
CORRELATION = {"window_seconds": 60, "min_layers": 1, "alpha": "auto"}


def _features(check):
    return parse_features(json.dumps({"sensor": {"pair_check": check}}))


# The definition


def test_a_pair_check_names_pairs_or_a_correlation_and_stays_out_of_the_pipeline_definition():
    sensor = _features({"pairs": [["sensor_1", "sensor_2"]], "margin": 1})["sensor"]
    assert sensor.pair_check == ((("sensor_1", "sensor_2"),), None, 1.0)
    # The pipeline's definition, and so every model trained without the check, is unchanged.
    assert sensor.as_dict() == DEFAULTS["sensor"].as_dict()
    assert _features({"correlation": 0.999})["sensor"].pair_check == ((), 0.999, 0.5)
    both = _features({"pairs": [["sensor_3", "sensor_1"]], "correlation": 1})["sensor"]
    assert both.pair_check == ((("sensor_3", "sensor_1"),), 1.0, 0.5)
    assert DEFAULTS["sensor"].pair_check is None
    assert parse_features("{}")["sensor"].pair_check is None


def test_a_pair_check_for_custom_fields_and_in_device_classes():
    flow = layer_definition(
        "sensor",
        {"fields": ["flow", "flow_copy"], "pair_check": {"pairs": [["flow", "flow_copy"]]}},
    )
    assert flow.pair_check == ((("flow", "flow_copy"),), None, 0.5)
    _, class_features = parse_device_class_file(
        json.dumps(
            {
                "pump": {
                    "sources": ["pump-*"],
                    "features": {
                        "sensor": {"fields": ["a", "b"], "pair_check": {"correlation": 0.95}}
                    },
                }
            }
        )
    )
    assert class_features["pump"]["sensor"].pair_check == ((), 0.95, 0.5)


@pytest.mark.parametrize(
    "check, message",
    [
        ([], "must be an object"),
        ({"pairs": [["sensor_1", "sensor_2"]], "fields": []}, "must be an object"),
        ({}, 'needs "pairs", "correlation" or both'),
        ({"margin": 1}, 'needs "pairs", "correlation" or both'),
        ({"pairs": []}, "list of 1 to 256 pairs"),
        ({"pairs": "sensor_1"}, "list of 1 to 256 pairs"),
        ({"pairs": [["sensor_1", "sensor_2"]] * 257}, "list of 1 to 256 pairs"),
        ({"pairs": [["sensor_1"]]}, "two different field names"),
        ({"pairs": [["sensor_1", "sensor_1"]]}, "two different field names"),
        ({"pairs": [["sensor_1", 2]]}, "two different field names"),
        ({"pairs": [["sensor_1", "flow"]]}, "'flow' is not one of the layer's fields"),
        (
            {"pairs": [["sensor_1", "sensor_2"], ["sensor_2", "sensor_1"]]},
            "lists sensor_2, sensor_1 twice",
        ),
        ({"correlation": 0.5}, "correlation must be a number from 0.9 to 1"),
        ({"correlation": 1.01}, "correlation must be a number from 0.9 to 1"),
        ({"correlation": True}, "correlation must be a number from 0.9 to 1"),
        ({"correlation": "high"}, "correlation must be a number from 0.9 to 1"),
        ({"correlation": 0.99, "margin": -0.1}, "margin must be a number from 0 to 100"),
        ({"correlation": 0.99, "margin": 101}, "margin must be a number from 0 to 100"),
        ({"correlation": 0.99, "margin": False}, "margin must be a number from 0 to 100"),
    ],
)
def test_an_invalid_pair_check_is_refused(check, message):
    with pytest.raises(ValueError, match=message):
        _features(check)


@pytest.mark.parametrize("key", ["correlation", "margin"])
@pytest.mark.parametrize("literal", ["NaN", "Infinity"])
def test_a_non_finite_number_is_refused(key, literal):
    text = '{"sensor": {"pair_check": {"pairs": [["sensor_1", "sensor_2"]], "KEY": VALUE}}}'
    text = text.replace("KEY", key).replace("VALUE", literal)
    with pytest.raises(ValueError):
        parse_features(text)


# Learning


def _frame(rows=400, seed=0):
    """A flow, its copy in other units, a valve that moves against it, and unrelated fields."""
    rng = np.random.default_rng(seed)
    flow = 50 + 10 * np.sin(np.arange(rows) / 20) + rng.normal(0, 0.5, rows)
    return pd.DataFrame(
        {
            "flow": flow,
            "copy": 3.6 * flow + 20 + rng.normal(0, 0.05, rows),
            "valve": 100 - flow + rng.normal(0, 0.05, rows),
            "level": rng.normal(5, 1, rows),
            "pump": (np.arange(rows) % 50 < 25).astype(float),
            "pump_copy": (np.arange(rows) % 50 < 25).astype(float),
            "fixed": 7.0,
        }
    )


FIELDS = ["flow", "copy", "valve", "level", "pump", "pump_copy", "fixed"]


def test_pairs_are_found_by_correlation_strongest_first():
    frame = _frame()
    learned = pairs.learn(frame, FIELDS, (), 0.99)
    assert learned["named"] == [] and learned["correlation"] == 0.99
    found = [pair["fields"] for pair in learned["pairs"]]
    # On/off signals and constants are not paired by correlation, however alike.
    assert sorted(found) == [["copy", "valve"], ["flow", "copy"], ["flow", "valve"]]
    strengths = [abs(pair["correlation"]) for pair in learned["pairs"]]
    assert strengths == sorted(strengths, reverse=True)
    by_name = {tuple(pair["fields"]): pair for pair in learned["pairs"]}
    assert by_name[("flow", "copy")]["sign"] == 1 and by_name[("flow", "valve")]["sign"] == -1
    assert pairs.valid(learned, FIELDS)
    assert pairs.labels(learned) == [f"{a}~{b}" for a, b in found]
    # Nothing correlates perfectly here, and a weaker bound finds no more among these fields.
    assert pairs.learn(frame, FIELDS, (), 1.0)["pairs"] == []
    assert len(pairs.learn(frame, FIELDS, (), 0.9)["pairs"]) == 3


def test_a_pair_records_its_statistics_and_its_largest_training_difference():
    frame = _frame()
    (pair,) = pairs.learn(frame, FIELDS, [["flow", "copy"]])["pairs"]
    a, b = frame["flow"].to_numpy(), frame["copy"].to_numpy()
    assert pair["center"] == [float(a.mean()), float(b.mean())]
    assert pair["scale"] == [float(a.std()), float(b.std())]
    difference = np.abs((a - a.mean()) / a.std() - (b - b.mean()) / b.std())
    assert pair["ceiling"] == float(difference.max())
    assert pair["correlation"] == pytest.approx(np.corrcoef(a, b)[0, 1])


def test_named_pairs_are_learned_whatever_their_correlation_and_come_first():
    frame = _frame()
    learned = pairs.learn(frame, FIELDS, [["level", "flow"], ["pump", "pump_copy"]], 0.99)
    found = [pair["fields"] for pair in learned["pairs"]]
    assert found[:2] == [["level", "flow"], ["pump", "pump_copy"]]
    assert learned["named"] == [["level", "flow"], ["pump", "pump_copy"]]
    assert len(found) == 5
    # A named pair is not listed again when correlation finds it too.
    again = pairs.learn(frame, FIELDS, [["copy", "flow"]], 0.99)
    assert [pair["fields"] for pair in again["pairs"]].count(["flow", "copy"]) == 0
    assert len(again["pairs"]) == 3
    # Identical in training: a ceiling of zero.
    assert learned["pairs"][1]["ceiling"] == 0.0


def test_pairs_that_cannot_be_learned_are_left_out(caplog):
    frame = _frame()
    frame.loc[50:, "level"] = np.nan
    with caplog.at_level(logging.WARNING):
        learned = pairs.learn(frame, FIELDS, [["flow", "fixed"], ["flow", "level"]])
    assert learned["pairs"] == []
    assert "The pair flow, fixed is not checked" in caplog.text
    assert "The pair flow, level is not checked" in caplog.text
    assert pairs.valid(learned, FIELDS)
    # Unreadable readings count as missing.
    text = frame.astype(object)
    text.loc[:, "copy"] = "n/a"
    assert pairs.learn(text, FIELDS, [["flow", "copy"]], 0.9)["pairs"] == [
        pair for pair in pairs.learn(frame, ["flow", "valve"], (), 0.9)["pairs"]
    ]


def test_a_model_keeps_a_bounded_number_of_pairs(monkeypatch):
    monkeypatch.setattr(pairs, "MAX_PAIRS", 2)
    learned = pairs.learn(_frame(), FIELDS, (), 0.9)
    assert len(learned["pairs"]) == 2
    monkeypatch.undo()
    assert pairs.valid(learned, FIELDS)


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.pop("named"),
        lambda s: s.update(extra=1),
        lambda s: s.update(named=[["flow"]]),
        lambda s: s.update(named=[["flow", "other"]]),
        lambda s: s.update(correlation=0.5),
        lambda s: s.update(correlation=float("nan")),
        lambda s: s.update(pairs={}),
        lambda s: s.update(pairs=s["pairs"] * 200),
        lambda s: s["pairs"][0].update(fields=["flow", "flow"]),
        lambda s: s["pairs"][0].update(fields=["flow", "other"]),
        lambda s: s["pairs"][0].update(center=[1.0]),
        lambda s: s["pairs"][0].update(center=[1.0, float("inf")]),
        lambda s: s["pairs"][0].update(scale=[1.0, 0.0]),
        lambda s: s["pairs"][0].update(scale=[1.0, "1"]),
        lambda s: s["pairs"][0].update(sign=0),
        lambda s: s["pairs"][0].update(sign=True),
        lambda s: s["pairs"][0].update(ceiling=-1.0),
        lambda s: s["pairs"][0].update(ceiling=None),
        lambda s: s["pairs"][0].update(correlation=2.0),
        lambda s: s["pairs"][0].pop("ceiling"),
    ],
)
def test_a_malformed_check_is_not_valid(change):
    saved = pairs.learn(_frame(), FIELDS, [["flow", "copy"]], 0.99)
    assert pairs.valid(saved, FIELDS)
    change(saved)
    assert not pairs.valid(saved, FIELDS)


def test_other_shapes_are_not_valid():
    assert not pairs.valid(None, FIELDS)
    assert not pairs.valid([], FIELDS)
    assert pairs.valid({"named": [], "correlation": None, "pairs": []}, FIELDS)


# Judging


def test_a_pair_disagrees_just_above_its_widened_ceiling_and_not_just_below():
    frame = _frame()
    saved = pairs.learn(frame, FIELDS, [["flow", "copy"]])
    (pair,) = saved["pairs"]
    flow = 50.0
    agreed = 3.6 * flow + 20

    def copy_at(distance):
        """The copy's reading whose standardised difference from the flow is `distance`."""
        z = (flow - pair["center"][0]) / pair["scale"][0]
        return pair["center"][1] + (z - distance) * pair["scale"][1]

    limit = pair["ceiling"] * 1.5
    records = pd.DataFrame(
        {
            "flow": flow,
            "copy": [agreed, copy_at(limit * 0.99), copy_at(limit * 1.01), copy_at(-limit * 1.01)],
        }
    )
    assert pairs.disagreeing(records, saved, 0.5)[:, 0].tolist() == [False, False, True, True]
    # A wider margin lets the same readings pass; none flags what training held.
    assert not pairs.disagreeing(records, saved, 1.0).any()
    assert not pairs.disagreeing(frame, saved, 0.0).any()


def test_both_readings_moving_together_do_not_disagree_and_a_reversed_pair_does():
    frame = _frame()
    saved = pairs.learn(frame, FIELDS, [["flow", "copy"], ["flow", "valve"]])
    # Far outside training, but consistent: not this check's business.
    together = pd.DataFrame({"flow": [500.0], "copy": [3.6 * 500 + 20], "valve": [100 - 500.0]})
    assert not pairs.disagreeing(together, saved).any()
    # The valve following the flow instead of opposing it.
    reversed_valve = pd.DataFrame({"flow": [62.0], "copy": [3.6 * 62 + 20], "valve": [62.0]})
    assert pairs.disagreeing(reversed_valve, saved).tolist() == [[False, True]]


def test_a_missing_or_unreadable_side_is_not_judged():
    saved = pairs.learn(_frame(), FIELDS, [["flow", "copy"]])
    records = pd.DataFrame(
        {
            "flow": [50.0, None, 50.0, float("inf"), 50.0],
            "copy": [None, 900.0, "n/a", 900.0, 900.0],
        },
        dtype=object,
    )
    assert pairs.disagreeing(records, saved)[:, 0].tolist() == [False, False, False, False, True]
    # A frame without one of the fields, an empty one, and a model without the check.
    assert not pairs.disagreeing(records[["flow"]], saved).any()
    assert pairs.disagreeing(records.iloc[:0], saved).shape == (0, 1)
    assert pairs.disagreeing(records, None).shape == (5, 0)
    assert pairs.disagreeing(records, {"named": [], "correlation": None, "pairs": []}).shape == (
        5,
        0,
    )


def test_a_pair_identical_in_training_tolerates_the_last_digits_only():
    saved = pairs.learn(_frame(), FIELDS, [["pump", "pump_copy"]])
    records = pd.DataFrame({"pump": [1.0, 1.0, 1.0], "pump_copy": [1.0, 1.0 + 1e-9, 0.0]})
    assert pairs.disagreeing(records, saved)[:, 0].tolist() == [False, False, True]


# Training and detection


def _records(rows, seed, start, source="plc-1"):
    """Normal sensor records in which sensor_2 copies sensor_1 in other units."""
    rng = np.random.default_rng(seed)
    records = synthetic.normal_records("sensor", rows, rng)
    for i, record in enumerate(records):
        record["timestamp"] = start + timedelta(seconds=i)
        record["source_id"] = source
        record["sensor_2"] = 2 * record["sensor_1"] + 5 + float(rng.normal(0, 0.01))
    return records


@pytest.fixture
def models(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    return tmp_path


def _train(storage, monkeypatch, features, rows=300):
    for layer in ("network", "application"):
        records = synthetic.normal_records(layer, rows, np.random.default_rng(1))
        for i, record in enumerate(records):
            record.update(timestamp=NOW - timedelta(seconds=rows - i), source_id="plc-1")
        storage.insert_records(layer, records)
    storage.insert_records("sensor", _records(rows, 0, NOW - timedelta(seconds=rows)))
    monkeypatch.setattr(main, "FEATURES", features)
    main.train_models(storage, SIGNER, now=NOW)


def _bundle(model_dir):
    return load_signed_bundle(model_path(str(model_dir), "sensor"), trusted_keys=TRUSTED)


def _service(storage, model_dir, features):
    return DetectionService(storage, str(model_dir), TRUSTED, CORRELATION, features=features)


NAMED = {"pairs": [["sensor_1", "sensor_2"]]}


def test_training_signs_the_pairs_and_a_malformed_check_is_refused(storage, models, monkeypatch):
    _train(storage, monkeypatch, _features({**NAMED, "correlation": 0.99}))
    bundle = _bundle(models)
    saved = bundle["pairs"]
    assert saved["named"] == [["sensor_1", "sensor_2"]] and saved["correlation"] == 0.99
    assert [pair["fields"] for pair in saved["pairs"]] == [["sensor_1", "sensor_2"]]
    assert saved["pairs"][0]["correlation"] > 0.999
    # Learned again from the same records, the check is the same.
    report = provenance.reproduce(storage, bundle, {})
    assert report["status"] == "identical" and report["pairs_identical"]
    tampered = json.loads(json.dumps(saved))
    tampered["pairs"][0]["ceiling"] = -1
    path = model_path(str(models), "sensor")
    metadata = {**bundle_metadata(bundle), "pairs": tampered}
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError, match="malformed paired-field check") as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=DEFAULTS["sensor"])
    assert info.value.reason == "metadata_mismatch"


def test_a_changed_pair_list_fails_verification(storage, models, monkeypatch):
    _train(storage, monkeypatch, _features(NAMED))
    path = model_path(str(models), "sensor")
    with open(manifest_path(path)) as f:
        text = f.read()
    # Whatever the manifest's layout, name another field in the saved pair.
    changed = re.sub(r'"sensor_1",(\s*)"sensor_2"', r'"sensor_1",\1"sensor_3"', text)
    assert changed != text
    with open(manifest_path(path), "w") as f:
        f.write(changed)
    with pytest.raises(ModelIntegrityError):
        load_signed_bundle(path, trusted_keys=TRUSTED)


def test_a_different_check_is_reported_by_reproduce(storage, models, monkeypatch):
    _train(storage, monkeypatch, _features(NAMED))
    bundle = _bundle(models)
    bundle["pairs"] = json.loads(json.dumps(bundle["pairs"]))
    bundle["pairs"]["pairs"][0]["ceiling"] *= 2
    report = provenance.reproduce(storage, bundle, {})
    assert report["status"] == "different" and not report["pairs_identical"]


def test_models_without_the_check_load_and_reproduce_unchanged(storage, models, monkeypatch):
    _train(storage, monkeypatch, parse_features("{}"))
    bundle = _bundle(models)
    assert "pairs" not in bundle
    report = provenance.reproduce(storage, bundle, {})
    assert report["status"] == "identical" and report["pairs_identical"]


def _insert(storage, changes, rows=6):
    """Later records; `changes` maps a row to the sensor_2 reading it reports instead."""
    records = _records(rows, 7, NOW + timedelta(seconds=10))
    for row, reading in changes.items():
        records[row]["sensor_2"] = reading
    storage.insert_records("sensor", records)
    return records


def test_a_pair_that_disagrees_is_a_strong_anomaly_and_is_named(
    storage, models, monkeypatch, caplog
):
    features = _features(NAMED)
    _train(storage, monkeypatch, features)
    detector = _service(storage, models, features)
    assert detector.load_models()
    before = metrics.RECORDS_DISAGREEING.value(layer="sensor")
    records = _insert(storage, {})
    # Within its usual range, so the reading alone says nothing; only its copy differs.
    usual = sorted(r["sensor_2"] for r in _records(300, 0, NOW))
    odd = {**records[2], "timestamp": NOW + timedelta(seconds=20), "sensor_2": usual[150]}
    storage.insert_records("sensor", [odd])
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    scored = detector._score("sensor", fetched)
    expected = abs(usual[150] - (2 * records[2]["sensor_1"] + 5)) > 1
    assert expected, "the fixture's copy should be far from its own reading"
    assert scored["disagreeing"].tolist() == [False] * 6 + [True]
    assert scored["pair_fields"].tolist()[6] == ("sensor_1~sensor_2",)
    assert bool(scored["is_anomaly"].tolist()[6])

    with caplog.at_level(logging.WARNING):
        findings = detector.run_until_caught_up(flush=True)
    assert metrics.RECORDS_DISAGREEING.value(layer="sensor") - before == 1
    assert "paired fields that disagree" in caplog.text
    assert "(pairs: sensor_1~sensor_2); sources: plc-1" in caplog.text
    (finding,) = [f for f in findings if f["source_id"] == "plc-1"]
    stats = finding["per_layer"]["sensor"]
    assert stats["disagreeing"] == 1 and stats["strong"]
    assert stats["stuck"] == 0 and stats["outside_range"] == 0


def test_the_margin_in_force_applies_and_without_the_definition_nothing_is_flagged(
    storage, models, monkeypatch
):
    _train(storage, monkeypatch, _features(NAMED))
    ceiling = _bundle(models)["pairs"]["pairs"][0]["ceiling"]
    scale = _bundle(models)["pairs"]["pairs"][0]["scale"][1]
    records = _records(1, 9, NOW + timedelta(seconds=30))
    # Twice the ceiling away: beyond a margin of 0.5, within a margin of 3.
    records[0]["sensor_2"] = 2 * records[0]["sensor_1"] + 5 + 2 * ceiling * scale
    storage.insert_records("sensor", records)
    for features, flagged in (
        (_features(NAMED), True),
        (_features({**NAMED, "margin": 3}), False),
        (parse_features("{}"), False),
    ):
        detector = _service(storage, models, features)
        assert detector.load_models()
        fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
        scored = detector._score("sensor", fetched)
        assert scored["disagreeing"].tolist() == [flagged]
        empty = detector._score("sensor", fetched.iloc[:0])
        assert empty["disagreeing"].empty and "pair_fields" in empty


def test_a_model_trained_without_the_check_warns_once_and_flags_nothing(
    storage, models, monkeypatch, caplog
):
    _train(storage, monkeypatch, parse_features("{}"))
    detector = _service(storage, models, _features(NAMED))
    assert detector.load_models()
    _insert(storage, {1: 500.0})
    fetched = storage.fetch_records("sensor", after_id=detector.watermarks["sensor"])
    with caplog.at_level(logging.WARNING):
        scored = detector._score("sensor", fetched)
        detector._score("sensor", fetched)
    assert not scored["disagreeing"].any()
    assert caplog.text.count("retrain it for the check to apply") == 1
