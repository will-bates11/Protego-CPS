"""The report on a first training, which has no model in service to screen with (issue #105)."""

import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import synthetic
from protego_cps.cli import main
from protego_cps.detection import first_training
from protego_cps.detection.anomaly_detection import fit_bundle, load_signed_bundle, model_path
from protego_cps.feature_config import DEFAULTS
from protego_cps.layers import LAYERS

START = datetime(2026, 1, 2)
DETECTION = {
    "detector": "deviation",
    "contamination": 0.0003,
    "n_estimators": 20,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
FEATURES = DEFAULTS["sensor"]


def _source(rng, name, rows=400, attacks=0, start=START):
    """rows sensor records of one source a second apart, attacks spread through them."""
    records = synthetic.normal_records("sensor", rows, rng)
    for i in np.linspace(0, rows - 1, attacks, dtype=int) if attacks else []:
        records[i] = dict(synthetic.anomalous_record("sensor", synthetic.COORDINATED, rng))
    frame = pd.DataFrame(records)
    frame["timestamp"] = [start + timedelta(seconds=i) for i in range(rows)]
    frame["source_id"] = name
    return frame


def _frame(*parts):
    frame = pd.concat(parts, ignore_index=True)
    frame.insert(0, "id", np.arange(1, len(frame) + 1))
    return frame


@pytest.fixture(scope="module")
def pipeline():
    rng = np.random.default_rng(0)
    clean = _frame(*(_source(rng, f"plc-{n}") for n in range(3)))
    return fit_bundle("sensor", clean, DETECTION)["pipeline"]


def _report(frame, pipeline):
    return first_training.report(frame, pipeline, "sensor", FEATURES)


def test_clean_records_raise_nothing(pipeline):
    rng = np.random.default_rng(1)
    result = _report(_frame(*(_source(rng, f"plc-{n}") for n in range(3))), pipeline)
    assert result["records"] == 1200 and result["sources"] == 3
    for part in ("flagged_sources", "gaps", "flat_lines"):
        assert result[part] == {"count": 0, "items": []}


def test_a_source_the_new_model_flags_far_more_often_is_noted(pipeline):
    rng = np.random.default_rng(2)
    frame = _frame(_source(rng, "plc-0"), _source(rng, "plc-1"), _source(rng, "plc-2", attacks=40))
    result = _report(frame, pipeline)
    flagged = result["flagged_sources"]
    assert flagged["count"] == 1
    (item,) = flagged["items"]
    assert item["source"] == "plc-2" and item["records"] == 400
    assert item["flagged"] >= 40 * 0.9
    assert item["share"] >= first_training.FLAGGED_RATIO * item["share_of_the_rest"]


def test_a_single_source_has_nothing_to_be_compared_with(pipeline):
    rng = np.random.default_rng(12)
    result = _report(_frame(_source(rng, "plc-2", attacks=40)), pipeline)
    assert result["flagged_share"] > 0.05
    assert result["flagged_sources"]["count"] == 0


def test_a_few_flags_in_a_small_source_are_not_noted(pipeline):
    """Under MIN_FLAGGED records is too few to tell a source apart, whatever the share."""
    rng = np.random.default_rng(3)
    frame = _frame(_source(rng, "plc-0"), _source(rng, "plc-1", rows=20, attacks=3))
    assert _report(frame, pipeline)["flagged_sources"]["count"] == 0


def test_a_long_gap_is_noted_with_where_it_starts(pipeline):
    rng = np.random.default_rng(4)
    before = _source(rng, "plc-1", rows=200)
    after = _source(rng, "plc-1", rows=200, start=START + timedelta(hours=2))
    frame = _frame(_source(rng, "plc-0"), before, after)
    gaps = _report(frame, pipeline)["gaps"]
    assert gaps["count"] == 1
    (item,) = gaps["items"]
    assert item["source"] == "plc-1"
    assert item["usual_interval_seconds"] == 1.0
    assert item["longest_gap_seconds"] == pytest.approx(7200 - 199)
    assert item["after"] == (START + timedelta(seconds=199)).isoformat()


def test_a_gap_under_the_ratio_is_not_noted(pipeline):
    rng = np.random.default_rng(5)
    gap = timedelta(seconds=first_training.GAP_RATIO - 2 + 199)
    frame = _frame(
        _source(rng, "plc-1", rows=200), _source(rng, "plc-1", rows=200, start=START + gap)
    )
    assert _report(frame, pipeline)["gaps"]["count"] == 0


def test_a_field_held_at_one_value_is_noted(pipeline):
    rng = np.random.default_rng(6)
    stuck = _source(rng, "plc-1")
    stuck.loc[100:249, "sensor_2"] = 41.5
    frame = _frame(_source(rng, "plc-0"), stuck)
    flat = _report(frame, pipeline)["flat_lines"]
    assert flat["count"] == 1
    (item,) = flat["items"]
    assert item == {
        "source": "plc-1",
        "field": "sensor_2",
        "records": 150,
        "share": 0.375,
        "value": 41.5,
        "since": (START + timedelta(seconds=100)).isoformat(),
    }


def test_a_short_or_always_constant_field_is_not_noted(pipeline):
    rng = np.random.default_rng(7)
    short = _source(rng, "plc-1")
    short.loc[0 : first_training.MIN_FLAT - 2, "sensor_1"] = 3.0  # MIN_FLAT - 1 records
    constant = _source(rng, "plc-2")
    constant["sensor_2"] = 7.0  # never moves: a setpoint, not a frozen sensor
    assert _report(_frame(short, constant), pipeline)["flat_lines"]["count"] == 0


def test_missing_values_do_not_count_as_a_flat_line(pipeline):
    rng = np.random.default_rng(8)
    gappy = _source(rng, "plc-1")
    gappy.loc[0:299, "sensor_3"] = np.nan
    result = _report(_frame(gappy), pipeline)
    assert result["flat_lines"]["count"] == 0


def test_lists_are_capped_with_the_full_count(pipeline):
    rng = np.random.default_rng(9)
    parts = []
    for n in range(first_training.MAX_ITEMS + 5):
        parts.append(_source(rng, f"plc-{n:02d}", rows=50))
        parts.append(_source(rng, f"plc-{n:02d}", rows=50, start=START + timedelta(hours=n + 1)))
    gaps = _report(_frame(*parts), pipeline)["gaps"]
    assert gaps["count"] == first_training.MAX_ITEMS + 5
    assert len(gaps["items"]) == first_training.MAX_ITEMS
    # The longest gaps first.
    assert gaps["items"][0]["source"] == f"plc-{first_training.MAX_ITEMS + 4:02d}"


def test_records_without_source_or_time_are_reported_without_those_checks(pipeline):
    rng = np.random.default_rng(10)
    frame = _frame(_source(rng, "plc-1")).drop(columns=["source_id", "timestamp"])
    result = _report(frame, pipeline)
    assert result["sources"] == 1 and result["gaps"]["count"] == 0


def test_log_warns_about_what_was_found_and_is_quiet_otherwise(pipeline, caplog):
    rng = np.random.default_rng(11)
    stuck = _source(rng, "plc-1")
    stuck.loc[0:199, "sensor_1"] = 0.0
    with caplog.at_level(logging.INFO, logger=first_training.logger.name):
        first_training.log("sensor", _report(_frame(stuck), pipeline))
        first_training.log("sensor", _report(_frame(_source(rng, "plc-2")), pipeline))
    warning, info = caplog.records
    assert warning.levelno == logging.WARNING
    assert "plc-1 (sensor_1)" in warning.getMessage()
    assert info.levelno == logging.INFO and "nothing stood out" in info.getMessage()


# protego-cps train


def _history(storage, end, rows=200, seed=0, stuck=False):
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
            record["source_id"] = "plc-1"
            if stuck and layer == "sensor" and i < 150:
                record["sensor_1"] = 12.0
        storage.insert_records(layer, records)


def test_the_first_training_signs_its_report_and_retraining_does_not(
    storage, tmp_path, monkeypatch, caplog
):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    _history(storage, START, stuck=True)
    with caplog.at_level(logging.WARNING):
        main.train_models(storage, SIGNER, now=START)
    first = load_signed_bundle(model_path(str(tmp_path), "sensor"), trusted_keys=TRUSTED)
    report = first["provenance"]["first_training"]
    assert report["flat_lines"]["items"][0]["field"] == "sensor_1"
    assert "sensor: first training" in caplog.text and "sensor_1" in caplog.text
    for layer in LAYERS:
        bundle = load_signed_bundle(model_path(str(tmp_path), layer), trusted_keys=TRUSTED)
        assert "first_training" in bundle["provenance"]

    later = START + timedelta(days=1)
    _history(storage, later, seed=1)
    main.train_models(storage, SIGNER, now=later)
    second = load_signed_bundle(model_path(str(tmp_path), "sensor"), trusted_keys=TRUSTED)
    assert "first_training" not in second["provenance"]
