"""Retraining guarded against attack records in the training data (issue #80)."""

import json
import logging
import os
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signing_helpers import SIGNER, TRUSTED

from protego_cps import provenance, synthetic
from protego_cps.cli import main
from protego_cps.detection import screening
from protego_cps.detection.anomaly_detection import (
    fit_bundle,
    load_signed_bundle,
    model_path,
    train_layer,
)
from protego_cps.feature_config import DEFAULTS, LayerFeatures
from protego_cps.layers import LAYERS
from protego_cps.model_signing import Signer

FIRST = datetime(2026, 1, 2)
SECOND = FIRST + timedelta(days=1)
DETECTION = {
    "detector": "deviation",
    "contamination": 0.0003,
    "random_state": 0,
}


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    path = tmp_path / "models"
    monkeypatch.setattr(main, "MODEL_DIR", str(path))
    return path


def _history(storage, end, rows=200, seed=0, attacks=0):
    """rows records per layer in the minutes before end; the last `attacks` are the attack's."""
    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows - attacks, rng) + [
            dict(synthetic.anomalous_record(layer, synthetic.COORDINATED, rng))
            for _ in range(attacks)
        ]
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
            record["source_id"] = "plc-1"
        storage.insert_records(layer, records)


def _bundle(model_dir, layer="sensor"):
    return load_signed_bundle(model_path(str(model_dir), layer), trusted_keys=TRUSTED)


def _frame(rng, rows=400, attacks=0, layer="sensor"):
    records = synthetic.normal_records(layer, rows - attacks, rng) + [
        dict(synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)) for _ in range(attacks)
    ]
    frame = pd.DataFrame(records)
    frame.insert(0, "id", np.arange(1, len(frame) + 1))
    frame["timestamp"] = [FIRST + timedelta(seconds=i) for i in range(len(frame))]
    frame["source_id"] = "plc-1"
    return frame


# The building blocks


def test_screening_leaves_out_what_the_model_in_service_rates_strong(tmp_path):
    rng = np.random.default_rng(0)
    path = model_path(str(tmp_path), "sensor")
    train_layer("sensor", _frame(rng), DETECTION, model_path=path, signer=SIGNER)
    previous = screening.model_in_service(path, TRUSTED)
    candidates = _frame(rng, attacks=5)
    result = screening.screen(candidates, previous, "sensor", DEFAULTS["sensor"])
    assert result.skipped is None
    # The five attack records, which are the last five ids, and nothing else.
    assert result.excluded_ids == [396, 397, 398, 399, 400]
    assert len(result.kept) == 395


def test_screening_needs_a_comparable_model_in_service(tmp_path):
    rng = np.random.default_rng(0)
    candidates = _frame(rng, attacks=5)
    assert screening.screen(candidates, None, "sensor", DEFAULTS["sensor"]).skipped
    path = model_path(str(tmp_path), "sensor")
    train_layer("sensor", _frame(rng), DETECTION, model_path=path, signer=SIGNER)
    previous = screening.model_in_service(path, TRUSTED)
    other = LayerFeatures(fields=("sensor_1", "sensor_2"))
    result = screening.screen(candidates, previous, "sensor", other)
    assert result.skipped and len(result.kept) == len(candidates)
    result = screening.screen(candidates, previous, "sensor", DEFAULTS["sensor"], "pump")
    assert result.skipped


def test_a_model_signed_with_another_key_is_not_used(tmp_path, caplog):
    path = model_path(str(tmp_path), "sensor")
    other = Signer.from_private_key(Ed25519PrivateKey.generate())
    train_layer(
        "sensor", _frame(np.random.default_rng(0)), DETECTION, model_path=path, signer=other
    )
    with caplog.at_level(logging.WARNING):
        assert screening.model_in_service(path, TRUSTED) is None
    assert "cannot be verified" in caplog.text
    assert screening.model_in_service(str(tmp_path / "missing.skops"), TRUSTED) is None


def test_threshold_rise_compares_two_models_thresholds(tmp_path):
    rng = np.random.default_rng(0)
    clean = fit_bundle("sensor", _frame(rng), DETECTION)
    poisoned = fit_bundle("sensor", _frame(rng, attacks=5), DETECTION)
    # Attack records late in training land in the held-out records that set the threshold.
    assert screening.threshold_rise(clean, poisoned["pipeline"]) > 5
    assert screening.threshold_rise(clean, clean["pipeline"]) == pytest.approx(1.0)
    assert screening.threshold_rise(None, poisoned["pipeline"]) is None


# protego-cps train


def test_retraining_leaves_attack_records_out_and_records_them(storage, model_dir, caplog):
    _history(storage, FIRST)
    main.train_models(storage, SIGNER, now=FIRST)
    first = _bundle(model_dir)
    assert "screened" not in first["provenance"]["data"]

    _history(storage, SECOND, seed=1, attacks=5)
    with caplog.at_level(logging.WARNING):
        main.train_models(storage, SIGNER, now=SECOND)
    second = _bundle(model_dir)
    screened = second["provenance"]["data"]["screened"]
    assert len(screened["excluded_ids"]) == 5
    assert screened["by"]["run_id"] == first["provenance"]["run"]["run_id"]
    assert second["provenance"]["data"]["used"] == 195
    assert "5 of 200 training records are strong anomalies" in caplog.text
    # The threshold stays where it was.
    assert screening.threshold_rise(first, second["pipeline"]) < 2
    # The left-out records are part of the recorded training data.
    check = provenance.check_training_data(storage, second, {})
    assert check.status == "unchanged"
    report = provenance.reproduce(storage, second, {})
    assert report["status"] == "identical"


def test_the_threshold_check_refuses_a_poisoned_model(storage, model_dir):
    _history(storage, FIRST)
    main.train_models(storage, SIGNER, now=FIRST)
    first = _bundle(model_dir)
    files = {p.name: p.read_bytes() for p in model_dir.iterdir()}

    _history(storage, SECOND, seed=1, attacks=5)
    with pytest.raises(main.ThresholdRiseError, match="threshold .* times"):
        main.train_models(storage, SIGNER, now=SECOND, screen=False)
    # Nothing was written.
    assert {p.name: p.read_bytes() for p in model_dir.iterdir()} == files

    main.train_models(storage, SIGNER, now=SECOND, screen=False, accept_threshold_change=True)
    poisoned = _bundle(model_dir)
    assert screening.threshold_rise(first, poisoned["pipeline"]) > 10
    assert "screened" not in poisoned["provenance"]["data"]


def test_a_model_that_could_never_flag_is_refused(storage, model_dir, monkeypatch):
    """#116: such a model looks trained and detects nothing; no option writes it."""
    _history(storage, FIRST)
    main.train_models(storage, SIGNER, now=FIRST)
    files = {p.name: p.read_bytes() for p in model_dir.iterdir()}
    _history(storage, SECOND, seed=1)
    monkeypatch.setattr(main, "never_flags", lambda pipeline: True)
    for options in ({}, {"screen": False, "accept_threshold_change": True}):
        with pytest.raises(main.NeverFlagsError, match="could never flag a record: sensor"):
            main.train_models(storage, SIGNER, now=SECOND, **options)
    assert issubclass(main.NeverFlagsError, main.TrainingDataError)
    # Nothing was written.
    assert {p.name: p.read_bytes() for p in model_dir.iterdir()} == files


def test_the_threshold_limit_is_a_setting(storage, model_dir, monkeypatch):
    _history(storage, FIRST)
    main.train_models(storage, SIGNER, now=FIRST)
    _history(storage, SECOND, seed=1, attacks=5)
    monkeypatch.setitem(main.SERVICE, "train_max_threshold_rise", 1e6)
    main.train_models(storage, SIGNER, now=SECOND, screen=False)
    assert _bundle(model_dir)["provenance"]["data"]["used"] == 200


def test_too_few_records_after_screening_is_an_error(storage, model_dir, monkeypatch):
    _history(storage, FIRST)
    main.train_models(storage, SIGNER, now=FIRST)
    _history(storage, SECOND, seed=1, attacks=5)
    monkeypatch.setitem(main.SERVICE, "train_min_records", 198)
    with pytest.raises(main.TrainingDataError, match="remain after screening"):
        main.train_models(storage, SIGNER, now=SECOND)


@pytest.mark.usefixtures("restore_root_logging")
def test_train_command_options(storage, model_dir, trainer_keys, monkeypatch, capsys, tmp_path):
    calls = []
    monkeypatch.setattr(main, "train_models", lambda *a, **k: calls.append(k) or {})
    assert main.main(["train"]) == 0
    assert main.main(["train", "--no-screen", "--accept-threshold-change"]) == 0
    assert main.main(["train", "--export-training-data", str(tmp_path / "exports")]) == 0
    assert calls == [
        {"screen": True, "accept_threshold_change": False, "export_dir": None},
        {"screen": False, "accept_threshold_change": True, "export_dir": None},
        {"screen": True, "accept_threshold_change": False, "export_dir": str(tmp_path / "exports")},
    ]

    def refuse(*args, **kwargs):
        raise main.ThresholdRiseError("Refusing to replace models")

    monkeypatch.setattr(main, "train_models", refuse)
    assert main.main(["train"]) == 1


@pytest.mark.usefixtures("restore_root_logging")
def test_train_command_refuses_a_model_detection_could_not_read(
    storage, model_dir, trainer_keys, monkeypatch, capsys
):
    """Issue #170: one clear error and exit 1, and nothing written."""
    from protego_cps.detection import anomaly_detection

    def oversized(*args, **kwargs):
        path = model_path(str(model_dir), "sensor")
        monkeypatch.setattr(anomaly_detection, "MAX_MANIFEST_BYTES", 10)
        anomaly_detection.save_model("pipeline", path, signer=main.trainer_signer())

    monkeypatch.setattr(main, "train_models", oversized)
    assert main.main(["train"]) == 1
    printed = capsys.readouterr()
    assert "fewer sources" in printed.out + printed.err
    assert not os.path.exists(model_path(str(model_dir), "sensor"))


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_handles_screened_models(storage, model_dir, trainer_keys, capsys):
    signer = main.trainer_signer()
    _history(storage, FIRST)
    main.train_models(storage, signer, now=FIRST)
    _history(storage, SECOND, seed=1, attacks=5)
    main.train_models(storage, signer, now=SECOND)
    path = model_path(str(model_dir), "sensor")
    assert main.main(["verify-model", path + ".manifest.json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "unchanged"
