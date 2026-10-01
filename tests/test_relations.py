"""Relations between tags: attacks that keep values plausible but break relations (issue #55)."""

from dataclasses import replace

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    save_model,
    train_layer,
)
from protego_cps.feature_config import LayerFeatures, parse_features
from protego_cps.processing.detectors import RelationResiduals
from protego_cps.processing.features import build_pipeline, fit_layer

DETECTION = {
    "detector": "deviation",
    "contamination": 0.001,
    "n_estimators": 20,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
VALUES = LayerFeatures(fields=("valve", "flow", "pressure"))
RELATIONS = replace(VALUES, relations="linear")


def _process(n, seed=0):
    """A valve that wanders, the flow through it, and an unrelated pressure."""
    rng = np.random.default_rng(seed)
    valve = np.zeros(n)
    for t in range(1, n):
        valve[t] = 0.95 * valve[t - 1] + rng.normal(0, 1)
    return pd.DataFrame(
        {
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="s"),
            "source_id": "plc-1",
            "valve": valve + 50,
            "flow": 3 * valve + 20 + rng.normal(0, 0.3, n),
            "pressure": rng.normal(5, 0.5, n),
        }
    )


def _matrix(frame):
    return frame[["valve", "flow", "pressure"]].to_numpy()


def test_relation_errors_are_what_the_other_fields_do_not_explain():
    frame = _process(5000)
    step = RelationResiduals(fields=[0, 1, 2]).fit(_matrix(frame))
    errors = step.transform(_matrix(frame))
    assert errors.shape == (5000, 3)
    # Flow is explained by the valve up to its noise, and the valve by the flow;
    # pressure is related to nothing, so its error is its own deviation.
    assert errors[:, 1].std() == pytest.approx(0.3, abs=0.03)
    assert errors[:, 0].std() == pytest.approx(0.1, abs=0.02)
    assert errors[:, 2].std() == pytest.approx(frame["pressure"].std(), rel=0.02)
    # A change the related tags follow is explained; a broken relation is not.
    moved = _matrix(frame)[:1].copy()
    moved[0, :2] = [60, 3 * 10 + 20]
    held = moved.copy()
    held[0, 1] = 20
    assert np.abs(step.transform(moved)[0, 1]) < 1.5
    assert np.abs(step.transform(held)[0, 1]) > 20


def test_relation_errors_keep_other_columns_and_check_their_input():
    X = np.arange(30, dtype=float).reshape(6, 5) + np.random.default_rng(0).normal(0, 1, (6, 5))
    step = RelationResiduals(fields=[0, 2]).fit(X)
    out = step.transform(X)
    # Errors of the two fields, then columns 1, 3 and 4 unchanged.
    assert out.shape == (6, 5)
    assert (out[:, 2:] == X[:, [1, 3, 4]]).all()
    assert np.isfinite(step.transform(np.where(X > 20, np.nan, X))).all()
    # A constant field neither divides by zero nor explains anything.
    constant = X.copy()
    constant[:, 0] = 7.0
    assert np.isfinite(RelationResiduals(fields=[0, 2]).fit(constant).transform(constant)).all()
    with pytest.raises(ValueError, match="at least one field"):
        RelationResiduals().fit(X)


def test_a_reading_held_in_range_is_seen_only_through_relations():
    train = _process(6000, seed=1)
    probe = _process(600, seed=2)
    # The attack: the flow reading is held at a normal value while the valve
    # opens; the real flow would rise with it.
    attacked = probe.copy()
    rows = slice(300, 400)
    attacked.loc[rows, "valve"] = float(train["valve"].quantile(0.97))
    attacked.loc[rows, "flow"] = float(train["flow"].median())
    flagged = {}
    for name, features in (("values", VALUES), ("relations", RELATIONS)):
        pipeline, calibration = fit_layer("sensor", DETECTION, train, features)
        assert calibration["fp_rate"] < 0.01
        flags = pipeline.predict(attacked) == -1
        flagged[name] = (flags[300:401].mean(), np.delete(flags, range(300, 401)).mean())
    # Every value stays within its training range, so values alone do not notice.
    assert flagged["values"][0] < 0.05
    assert flagged["relations"][0] > 0.9
    assert flagged["relations"][1] < 0.01


def test_relations_in_feature_files():
    text = '{"sensor": {"fields": ["valve", "flow", "pressure"], "relations": "linear"}}'
    features = parse_features(text)["sensor"]
    assert features == RELATIONS
    assert features.as_dict()["relations"] == "linear"
    assert LayerFeatures.from_dict(features.as_dict()) == features
    # Definitions without relations keep their stored form, so existing models match.
    assert "relations" not in VALUES.as_dict()
    assert LayerFeatures.from_dict(VALUES.as_dict()).relations is None
    with pytest.raises(ValueError, match="relations must be linear"):
        parse_features('{"sensor": {"relations": "forecast"}}')
    with pytest.raises(ValueError, match="relations must be linear"):
        parse_features('{"sensor": {"relations": true}}')


def test_built_in_fields_with_derived_and_history_features_keep_them():
    features = parse_features(
        '{"sensor": {"history": [{"type": "rolling_std", "records": 5}], "relations": "linear"}}'
    )["sensor"]
    pipeline = build_pipeline("sensor", DETECTION, features)
    step = pipeline.named_steps["relations"]
    names = list(features.feature_names("sensor"))
    assert [names[i] for i in step.fields] == ["sensor_1", "sensor_2", "sensor_3"]
    assert list(pipeline.named_steps) == ["features", "impute", "relations", "scale", "detector"]
    frame = _process(200).rename(
        columns={"valve": "sensor_1", "flow": "sensor_2", "pressure": "sensor_3"}
    )
    pipeline.fit(frame)
    # Three errors, then the two derived and three history features.
    assert pipeline.named_steps["scale"].n_features_in_ == 8


def test_relation_models_are_signed_loaded_and_checked(tmp_path):
    train = _process(800)
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer(
        "sensor", train, DETECTION, model_path=path, signer=SIGNER, features=RELATIONS
    )
    loaded = load_layer_model("sensor", path, trusted_keys=TRUSTED, features=RELATIONS)
    probe = _process(100, seed=5)
    assert (
        loaded["pipeline"].decision_function(probe) == bundle["pipeline"].decision_function(probe)
    ).all()
    # A pipeline without the relations step under metadata that requires it.
    values = build_pipeline("sensor", DETECTION, VALUES).fit(train)
    save_model(values, path, signer=SIGNER, metadata=bundle_metadata(bundle))
    with pytest.raises(ModelMismatchError) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=RELATIONS)
    assert info.value.reason == "bundle_mismatch"
    # And the reverse: a relations pipeline signed as a values model.
    plain = train_layer("sensor", train, DETECTION, model_path=path, signer=SIGNER, features=VALUES)
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=bundle_metadata(plain))
    with pytest.raises(ModelMismatchError) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=VALUES)
    assert info.value.reason == "bundle_mismatch"


@pytest.mark.parametrize(("features", "step"), [(RELATIONS, "relations"), (VALUES, "scale")])
def test_a_pipeline_fitted_on_another_feature_count_is_rejected(tmp_path, features, step):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer(
        "sensor", _process(300), DETECTION, model_path=path, signer=SIGNER, features=features
    )
    bundle["pipeline"].named_steps[step].n_features_in_ += 1
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=bundle_metadata(bundle))
    with pytest.raises(ModelMismatchError) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=features)
    assert info.value.reason == "bundle_mismatch"
