"""Relations between tags: attacks that keep values plausible but break relations (issue #55)."""

from dataclasses import replace

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.detection.anomaly_detection import (
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    model_path,
    save_model,
    train_layer,
)
from protego_cps.detection.service import DetectionService
from protego_cps.feature_config import DEFAULTS, LayerFeatures, parse_features
from protego_cps.layers import LAYERS
from protego_cps.processing.detectors import (
    CLIP,
    MAX_DECIMALS,
    OUTSIDE_FACTOR,
    RelationResiduals,
    TailScaler,
    reading_steps,
)
from protego_cps.processing.features import (
    add_history,
    build_pipeline,
    fit_layer,
    never_flags,
    score_records,
    threshold_field,
)

DETECTION = {
    "detector": "deviation",
    "contamination": 0.001,
    "random_state": 0,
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


# Reading resolution (issue #58)


def _tight(n, seed=0):
    """The process plus a gauge that the valve predicts almost exactly, varying by under 0.01."""
    frame = _process(n, seed)
    rng = np.random.default_rng(seed + 100)
    frame["gauge"] = 3 + 0.002 * (frame["valve"] - 50) + rng.normal(0, 1e-5, n)
    return frame


TIGHT = LayerFeatures(fields=("valve", "flow", "pressure", "gauge"), relations="linear")


def test_reading_steps():
    values = np.array([3.0, 2.98, 2.974052906, 0.0, 12.5, 54181.0, -0.07])
    expected = [1, 0.01, 10.0**-MAX_DECIMALS, 10.0**-MAX_DECIMALS, 0.1, 1, 0.01]
    assert reading_steps(values) == pytest.approx(expected)


def test_coarser_readings_are_not_mistaken_for_broken_relations():
    train = _tight(6000, seed=1)
    pipeline, _ = fit_layer("sensor", DETECTION, train, TIGHT)
    probe = _tight(600, seed=2)
    rounded = probe.copy()
    fields = list(TIGHT.fields)
    rounded[fields] = rounded[fields].round(2)
    assert (pipeline.predict(probe) == -1).mean() < 0.01
    # Rounding alone moves the gauge by up to 0.005, far beyond its relation
    # error in training; it is not reported.
    assert (pipeline.predict(rounded) == -1).mean() < 0.01
    step = pipeline.named_steps["relations"]
    del step.resolution_
    assert (pipeline.predict(rounded) == -1).mean() > 0.5
    pipeline, _ = fit_layer("sensor", DETECTION, train, TIGHT)
    # A break of a few resolution steps is still reported on rounded readings.
    shifted = rounded.copy()
    shifted.loc[300:399, "gauge"] = (shifted.loc[300:399, "gauge"] + 0.05).round(2)
    assert (pipeline.predict(shifted)[300:400] == -1).mean() > 0.9
    # Relations that lean on the rounded gauge lose sensitivity (see docs/DETECTION.md);
    # without such a field, a held reading is still found on rounded readings.
    plain, _ = fit_layer("sensor", DETECTION, _process(6000, seed=1), RELATIONS)
    held = _process(600, seed=2)
    held.loc[300:399, "valve"] = float(train["valve"].quantile(0.97))
    held.loc[300:399, "flow"] = float(train["flow"].median())
    held[list(RELATIONS.fields)] = held[list(RELATIONS.fields)].round(2)
    assert (plain.predict(held)[300:400] == -1).mean() > 0.9


def test_round_values_of_single_fields_are_taken_as_exact():
    train = _tight(3000, seed=3)
    step = RelationResiduals(fields=[0, 1, 2, 3]).fit(train[list(TIGHT.fields)].to_numpy())
    record = train[list(TIGHT.fields)].to_numpy()[1:6].copy()
    # A setpoint-like round value in one field: the others keep their training
    # resolution, so nothing is discounted.
    record[:, 1] = 25.0
    unbanded = RelationResiduals(fields=[0, 1, 2, 3]).fit(train[list(TIGHT.fields)].to_numpy())
    del unbanded.resolution_
    assert (step.transform(record) == unbanded.transform(record)).all()
    # Exact zeros and states that are 0 or 1 in training are never coarse.
    # (Row 0 starts the synthetic valve at exactly 50.0, a round value.)
    states = np.column_stack([train["valve"], (train["valve"] > 50).astype(float)])[1:]
    fitted = RelationResiduals(fields=[0, 1]).fit(states)
    assert fitted.resolution_[1] == 1.0
    rounding = fitted._rounding(states)
    # States are never coarse; a fine reading lands on a grid 1000 times
    # coarser by chance about once in a thousand, and with the state at 0
    # it is then the record's only non-zero reading.
    assert (rounding[states[:, 1] == 1] == 0).all()
    assert (rounding == 0).all(axis=1).mean() > 0.995


def test_models_fitted_before_resolution_was_recorded_still_transform():
    X = _matrix(_process(500))
    step = RelationResiduals(fields=[0, 1, 2]).fit(X)
    expected = step.transform(np.round(X, 1))
    del step.resolution_
    assert np.isfinite(step.transform(np.round(X, 1))).all()
    assert step.transform(X).shape == expected.shape


def test_coarsely_reported_readings_are_counted_and_reported_once(storage, tmp_path, caplog):
    sensor = replace(DEFAULTS["sensor"], relations="linear")
    features = {**DEFAULTS, "sensor": sensor}
    rng = np.random.default_rng(0)
    start = pd.Timestamp("2026-01-01 12:00")
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = start - pd.Timedelta(hours=1)
        train_layer(
            layer,
            records,
            DETECTION,
            model_path=model_path(str(tmp_path), layer),
            signer=SIGNER,
            features=features[layer],
        )
    fine = synthetic.normal_records("sensor", 20, rng)
    coarse = [
        {**r, **{f: round(r[f], 2) for f in ("sensor_1", "sensor_2", "sensor_3")}}
        for r in synthetic.normal_records("sensor", 30, rng)
    ]
    for i, record in enumerate(fine + coarse):
        record["timestamp"] = (start + pd.Timedelta(seconds=i)).to_pydatetime()
    storage.insert_records("sensor", fine + coarse)
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
    service = DetectionService(
        storage,
        str(tmp_path),
        TRUSTED,
        correlation,
        clock=lambda: start.to_pydatetime(),
        features=features,
    )
    with caplog.at_level("WARNING"):
        service.run_cycle()
        assert metrics.RELATION_ROUNDED.value(layer="sensor") == 30
        storage.insert_records(
            "sensor",
            [{**coarse[0], "timestamp": (start + pd.Timedelta(minutes=5)).to_pydatetime()}],
        )
        service.run_cycle()
    assert metrics.RELATION_ROUNDED.value(layer="sensor") == 31
    warnings = [r for r in caplog.records if "fewer decimals" in r.getMessage()]
    assert len(warnings) == 1 and "30 sensor records" in warnings[0].getMessage()


def test_scores_say_which_records_were_rounded():
    train = _tight(3000, seed=4)
    pipeline, _ = fit_layer("sensor", DETECTION, train, TIGHT)
    probe = _tight(10, seed=5)
    probe.loc[5:, list(TIGHT.fields)] = probe.loc[5:, list(TIGHT.fields)].round(2)
    scored = score_records(pipeline, probe)
    assert scored["rounded"].tolist() == [False] * 5 + [True] * 5
    # One pass through the steps gives what the pipeline's own methods give.
    assert scored["score"].tolist() == pipeline.decision_function(probe).tolist()
    assert scored["is_anomaly"].tolist() == (pipeline.predict(probe) == -1).tolist()
    inputs = pipeline[: list(pipeline.named_steps).index("relations")].transform(probe)
    assert scored["outside"].tolist() == list(
        pipeline.named_steps["relations"].outside_records(inputs)
    )
    values, _ = fit_layer("sensor", DETECTION, train, replace(TIGHT, relations=None))
    assert "rounded" not in score_records(values, probe)


# Dynamics: lag features as predictors (issue #57)

LAGGED = replace(VALUES, relations="linear", history=(("lag", 1), ("lag", 5), ("lag", 30)))


def _tank(n, seed=0):
    """A valve that wanders and a level that follows it with a lag."""
    rng = np.random.default_rng(seed)
    valve = np.zeros(n)
    level = np.zeros(n)
    valve[0] = rng.normal(0, 1)
    for t in range(1, n):
        valve[t] = 0.98 * valve[t - 1] + rng.normal(0, 0.3)
        level[t] = 0.95 * level[t - 1] + 0.2 * valve[t - 1] + rng.normal(0, 0.05)
    return pd.DataFrame(
        {
            "timestamp": pd.date_range("2026-01-01", periods=n, freq="s"),
            "source_id": "plc-1",
            "valve": valve + 50.0001,
            "flow": level + 20.0001,
            "pressure": rng.normal(5, 0.5, n),
        }
    )


def test_lag_features():
    features = parse_features(
        '{"sensor": {"fields": ["a"], "history": [{"type": "lag", "records": 3}]}}'
    )["sensor"]
    assert features.history_names() == ("a_lag_3",) == features.lag_names()
    assert features.history_depth() == 3
    frame = pd.DataFrame(
        {
            "timestamp": pd.date_range("2026-01-01", periods=6, freq="s"),
            "source_id": ["x", "x", "x", "x", "y", "y"],
            "a": [1.0, 2.0, 3.0, 4.0, 10.0, 11.0],
        }
    )
    # Before a source has three earlier records, its earliest value stands in.
    assert add_history(frame, "sensor", features)["a_lag_3"].tolist() == [1, 1, 1, 1, 10, 10]
    with pytest.raises(ValueError, match="lag records must be 1 to 1000"):
        parse_features('{"sensor": {"history": [{"type": "lag", "records": 0}]}}')
    with pytest.raises(ValueError, match='lag needs "records"'):
        parse_features('{"sensor": {"history": [{"type": "lag"}]}}')


def test_lag_features_continue_across_batches():
    """The service scores in batches, keeping each source's last history_depth records."""
    frame = _tank(200)
    whole = add_history(frame, "sensor", LAGGED)
    depth = LAGGED.history_depth()
    batch = add_history(
        pd.concat([frame.iloc[100 - depth : 100], frame.iloc[100:]]), "sensor", LAGGED
    )
    names = list(LAGGED.lag_names())
    assert (batch.iloc[depth:][names].to_numpy() == whole.iloc[100:][names].to_numpy()).all()


def test_relations_with_lags_predict_from_earlier_values():
    frame = add_history(_tank(6000), "sensor", LAGGED)
    names = list(LAGGED.feature_names("sensor"))
    step = RelationResiduals(fields=[0, 1, 2], context=[names.index(n) for n in LAGGED.lag_names()])
    X = frame[names].to_numpy()[30:]
    errors = step.fit(X).transform(X)
    # Only the three fields' errors come out; the lag features are predictors.
    assert errors.shape == (len(X), 3)
    # The level is predicted from the valve's and its own earlier values, so its
    # error is a small fraction of what the valve now explains; without the
    # ridge penalty, which shrinks the strongly related lags, it is the noise.
    same_time = RelationResiduals(fields=[0, 1, 2]).fit(X).transform(X)
    assert errors[:, 1].std() < same_time[:, 1].std() / 10
    exact = RelationResiduals(fields=[0, 1, 2], context=step.context, ridge=0.0)
    assert exact.fit(X).transform(X)[:, 1].std() == pytest.approx(0.05, abs=0.005)


def test_a_level_replayed_from_another_time_is_seen_through_dynamics():
    train = _tank(20000, seed=1)
    probe = _tank(1200, seed=2)
    # The attack: the level reading is replayed from an earlier, normal stretch,
    # so it stays plausible and smooth, but no longer follows the valve.
    attacked = probe.copy()
    attacked.loc[600:899, "flow"] = probe.loc[100:399, "flow"].to_numpy()
    flagged = {}
    for name, features in (("relations", RELATIONS), ("dynamics", LAGGED)):
        pipeline, _ = fit_layer("sensor", DETECTION, train, features)
        flags = pipeline.predict(attacked) == -1
        flagged[name] = (flags[600:900].mean(), np.delete(flags, range(600, 931)).mean())
    assert flagged["dynamics"][0] > 3 * flagged["relations"][0]
    assert flagged["dynamics"][0] > 0.2
    assert flagged["dynamics"][1] < 0.01


def test_lagged_relation_pipelines_equalise_tails():
    pipeline = build_pipeline("sensor", DETECTION, LAGGED)
    assert list(pipeline.named_steps) == [
        "features",
        "impute",
        "relations",
        "scale",
        "equalise",
        "detector",
    ]
    names = list(LAGGED.feature_names("sensor"))
    assert [names[i] for i in pipeline.named_steps["relations"].context] == list(LAGGED.lag_names())
    # Without relations, lag features are ordinary features and nothing is equalised.
    plain = build_pipeline("sensor", DETECTION, replace(LAGGED, relations=None))
    assert "equalise" not in plain.named_steps


def test_tail_scaler():
    X = np.column_stack([np.arange(10001.0), np.zeros(10001), -np.arange(10001.0) * 3])
    step = TailScaler(quantile=0.5).fit(X)
    assert step.reach_ == pytest.approx([5000, 1, 15000])
    assert step.transform(X)[-1] == pytest.approx([2, 0, -2])


def test_lagged_relation_models_are_checked(tmp_path):
    train = _tank(800)
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer(
        "sensor", train, DETECTION, model_path=path, signer=SIGNER, features=LAGGED
    )
    assert load_layer_model("sensor", path, trusted_keys=TRUSTED, features=LAGGED)
    # The same model without its equalising step.
    steps = [(n, s) for n, s in bundle["pipeline"].steps if n != "equalise"]
    from sklearn.pipeline import Pipeline

    save_model(Pipeline(steps), path, signer=SIGNER, metadata=bundle_metadata(bundle))
    with pytest.raises(ModelMismatchError) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=LAGGED)
    assert info.value.reason == "bundle_mismatch"


UNRELATED = LayerFeatures(fields=("valve", "flow", "pressure"))
LINEAR = replace(UNRELATED, relations="linear")
UNCHECKED = replace(LINEAR, relation_envelope=False)


@pytest.mark.parametrize("trained", [UNRELATED, LINEAR, UNCHECKED])
def test_a_model_trained_with_other_relations_is_refused(tmp_path, trained):
    """Issue #171: the old model stayed in use without a word."""
    path = str(tmp_path / "sensor_model.skops")
    train_layer(
        "sensor", _process(400, 1), DETECTION, model_path=path, signer=SIGNER, features=trained
    )
    for configured in (UNRELATED, LINEAR, UNCHECKED):
        if configured == trained:
            assert load_layer_model("sensor", path, trusted_keys=TRUSTED, features=configured)
            continue
        with pytest.raises(ModelMismatchError, match="retrain") as info:
            load_layer_model("sensor", path, trusted_keys=TRUSTED, features=configured)
        assert info.value.reason == "metadata_mismatch"


def test_settings_that_apply_without_retraining_do_not_refuse_the_model(tmp_path):
    """Issue #171: only what the model was fitted with counts."""
    path = str(tmp_path / "sensor_model.skops")
    train_layer(
        "sensor", _process(400, 1), DETECTION, model_path=path, signer=SIGNER, features=LINEAR
    )
    configured = parse_features(
        """{"sensor": {"fields": ["valve", "flow", "pressure"], "relations": "linear",
            "limits": {"valve": {"low": -1000, "high": 1000}},
            "range_alert": {"fields": ["valve"]},
            "stuck_check": {"except": ["flow"]},
            "pair_check": {"pairs": [["valve", "flow"]]}}}"""
    )["sensor"]
    assert configured.limits and configured.range_alert and configured.stuck_except
    assert configured.pair_check
    assert load_layer_model("sensor", path, trusted_keys=TRUSTED, features=configured)


def test_a_malformed_feature_definition_in_a_manifest_is_refused(tmp_path):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer(
        "sensor", _process(400, 1), DETECTION, model_path=path, signer=SIGNER, features=LINEAR
    )
    metadata = {
        k: v
        for k, v in bundle_metadata(bundle).items()
        if k not in ("training_range", "training_extent", "stuck")
    }
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata={**metadata, "features": "linear"})
    with pytest.raises(ModelMismatchError):
        load_layer_model("sensor", path, trusted_keys=TRUSTED, features=LINEAR)


# The training regime (issue #59)


def _plant(n, seed):
    """The process with a pressure that spikes now and then, as plant tags do."""
    frame = _process(n, seed)
    frame["pressure"] = 5 + np.random.default_rng(seed + 50).standard_t(2, n) * 0.5
    return frame


def _new_regime(train, n=600, seed=2, beyond=3.0, offset=30.0):
    """Normal operation in a regime training never saw: the valve runs higher, and
    the flow relates to it differently there."""
    frame = _plant(n, seed)
    rng = np.random.default_rng(seed + 7)
    frame["valve"] = train["valve"].max() + beyond + rng.normal(0, 0.5, n)
    frame["flow"] = 3 * (frame["valve"] - 50) + 20 - offset + rng.normal(0, 0.3, n)
    return frame


def test_a_move_to_an_untrained_regime_is_judged_by_values():
    train = _plant(6000, seed=1)
    moved = _new_regime(train)
    flagged = {}
    for name, features in (
        ("values", VALUES),
        ("relations", RELATIONS),
        ("unchecked", replace(RELATIONS, relation_envelope=False)),
    ):
        pipeline, _ = fit_layer("sensor", DETECTION, train, features)
        flagged[name] = (pipeline.predict(moved) == -1).mean()
    # Relations learned in one regime fail in the other, unless such records
    # are judged as values are.
    assert flagged["unchecked"] > 0.9
    assert flagged["relations"] <= flagged["values"] + 0.05 < 0.1
    # Far outside the regime, values still stand out.
    pipeline, _ = fit_layer("sensor", DETECTION, train, RELATIONS)
    assert (pipeline.predict(_new_regime(train, beyond=60.0)) == -1).mean() > 0.9


def _excused(step, probe, relation):
    """What the rule for records outside the regime leaves of relation errors (#159)."""
    fields = relation.shape[1]
    beyond = np.maximum(step.envelope_low_ - probe, 0) + np.maximum(probe - step.envelope_high_, 0)
    weight = np.abs(step.weights_) * step.spread_[:fields, None] / step.spread_[None, :]
    allowance = np.where(step.keep_relation_, 0.0, OUTSIDE_FACTOR * beyond @ weight.T)
    left = np.sign(relation) * np.maximum(np.abs(relation) - allowance, 0)
    judged = np.where(
        step.keep_relation_, 0.0, (probe[:, :fields] - step.median_) * step.outside_scale_
    )
    return np.where(np.abs(judged) > np.abs(left), judged, left)


def test_an_input_outside_the_regime_excuses_what_it_can_explain():
    train = _matrix(_plant(6000, seed=1))
    step = RelationResiduals(fields=[0, 1, 2]).fit(train)
    unchecked = RelationResiduals(fields=[0, 1, 2], envelope=False).fit(train)
    probe = train[:6].copy()
    # The valve a little, then far, beyond the regime, the flow not following.
    probe[2:4, 0] = step.envelope_high_[0] + 0.2
    probe[4:, 0] = step.envelope_high_[0] + 40.0
    assert step.outside_records(probe).tolist() == [False, False, True, True, True, True]
    errors = step.transform(probe)
    relation = unchecked.transform(probe)
    # Inside the regime, relations judge in full.
    assert errors[:2] == pytest.approx(relation[:2])
    assert errors[2:] == pytest.approx(_excused(step, probe, relation)[2:])
    # A little outside, little is excused: the valve and the flow still disagree.
    assert np.all(np.abs(errors[2:4, :2]) > 0.5 * np.abs(relation[2:4, :2]))
    assert np.all(np.abs(errors[2:4, :2]) < np.abs(relation[2:4, :2]))
    # Far outside, the relation is excused altogether and the valve is judged
    # by its distance from its median, in its interquartile ranges, in
    # relation-error units: never less than a model of values alone would say.
    value = (probe[4:, 0] - step.median_[0]) * step.outside_scale_[0]
    assert errors[4:, 0] == pytest.approx(value)
    assert errors[4:, 1] == pytest.approx((probe[4:, 1] - step.median_[1]) * step.outside_scale_[1])
    assert not unchecked.outside_records(probe).any()
    assert not hasattr(unchecked, "envelope_low_")
    # The regime spans the training values with a tenth of their span to spare.
    span = np.quantile(train[:, 0], 0.9995) - np.quantile(train[:, 0], 0.0005)
    assert step.envelope_high_[0] == pytest.approx(np.quantile(train[:, 0], 0.9995) + span / 10)


def test_one_reading_outside_the_regime_does_not_hide_the_other_fields():
    """#159: a record with any input outside the regime used to be judged by
    values alone, in every field."""
    train = _process(6000, seed=1)
    train["level"] = 2 * train["pressure"] + np.random.default_rng(8).normal(0, 0.05, len(train))
    data = train[["valve", "flow", "pressure", "level"]].to_numpy()
    step = RelationResiduals(fields=[0, 1, 2, 3]).fit(data)
    unchecked = RelationResiduals(fields=[0, 1, 2, 3], envelope=False).fit(data)
    probe = data[:200].copy()
    # The valve and the flow move together a little out of range, as in a new
    # regime; from record 100 on the level stops following the pressure.
    probe[:, 0] = step.envelope_high_[0] + 0.2
    probe[:, 1] = 3 * (probe[:, 0] - 50) + 20
    probe[100:, 3] += 1.0
    assert step.outside_records(probe).all()
    errors = step.transform(probe)
    relation = unchecked.transform(probe)
    # The level keeps its relation error, far above what its value alone says.
    assert errors[100:, 3] == pytest.approx(relation[100:, 3], abs=0.02)
    by_value = (probe[:, 3] - step.median_[3]) * step.outside_scale_[3]
    assert np.all(np.abs(errors[100:, 3]) > 0.4)
    assert np.all(np.abs(errors[100:, 3]) > 3 * np.abs(by_value[100:]))
    assert np.all(np.abs(errors[:100, 3]) < 0.2)


def _parked(n=6000, seed=1):
    """The plant with a pump that runs only while the valve is well open, so it is
    off in most of training (its interquartile range is zero), and a short spell
    late in training, with the pump on, a little beyond anything before it."""
    frame = _plant(n, seed)
    rng = np.random.default_rng(seed + 3)
    frame["pump"] = (frame["valve"] > np.quantile(frame["valve"], 0.8)).astype(float)
    late = np.arange(int(n * 0.85), int(n * 0.85) + 40)
    frame.loc[late, "valve"] = frame["valve"].max() + 2 + rng.normal(0, 0.3, len(late))
    frame.loc[late, "flow"] = 3 * (frame.loc[late, "valve"] - 50) + 20 + rng.normal(0, 0.3, 40)
    frame.loc[late, "pump"] = 1.0
    return frame


PUMP = LayerFeatures(fields=("valve", "flow", "pressure", "pump"), relations="linear")


def test_a_field_parked_at_one_value_does_not_silence_the_model():
    """#116: the pump's usual "on" counted as infinitely far out, so held-out
    records outside the regime set the threshold beyond every possible score."""
    pipeline, _ = fit_layer("sensor", DETECTION, _parked(), PUMP)
    assert not never_flags(pipeline)
    relations = pipeline.named_steps["relations"]
    # The pump keeps its relation error; nothing is scaled beyond use.
    assert relations.keep_relation_.tolist() == [False, False, False, True]
    assert relations.outside_scale_.max() < 10
    probe = _plant(50, 9)
    probe["pump"] = 0.0
    probe.loc[10:20, "flow"] += 15
    flagged = pipeline.predict(probe) == -1
    assert flagged[10:21].all()
    assert not flagged[:10].any()


def test_fields_without_a_spread_keep_their_relation_error_outside_the_regime():
    train = _matrix(_plant(6000, seed=1))
    rng = np.random.default_rng(4)
    # A status at 1 most of the time, at 0 or 2 otherwise, related to the valve.
    status = np.where(train[:, 0] > np.quantile(train[:, 0], 0.85), 2.0, 1.0)
    status[rng.random(len(status)) < 0.05] = 0.0
    constant = np.full(len(train), 7.0)
    data = np.column_stack([train, status, constant])
    step = RelationResiduals(fields=[0, 1, 2, 3, 4]).fit(data)
    unchecked = RelationResiduals(fields=[0, 1, 2, 3, 4], envelope=False).fit(data)
    assert step.keep_relation_.tolist() == [False, False, False, True, True]
    assert np.all(step.outside_scale_ < 10)
    probe = data[:4].copy()
    probe[2:, 0] = step.envelope_high_[0] + 1.0
    probe[2:, 3] = 2.0
    errors = step.transform(probe)
    relation = unchecked.transform(probe)
    # Outside the regime, the valve, flow and pressure are excused what the
    # valve's distance beyond it can explain; the status and the constant
    # field keep their whole relation error, as inside it.
    assert errors[2:] == pytest.approx(_excused(step, probe, relation)[2:])
    assert np.all(np.abs(errors[2:, :2]) < np.abs(relation[2:, :2]))
    assert errors[2:, 3:] == pytest.approx(relation[2:, 3:])
    assert errors[:2] == pytest.approx(relation[:2])


def test_relation_models_fitted_before_116_judge_every_field_by_value():
    train = _matrix(_plant(6000, seed=1))
    step = RelationResiduals(fields=[0, 1, 2]).fit(train)
    probe = train[:4].copy()
    probe[2:, 0] = step.envelope_high_[0] + 1.0
    expected = step.transform(probe)
    del step.keep_relation_
    assert step.transform(probe) == pytest.approx(expected)


def test_a_model_that_can_never_flag_is_reported(caplog):
    """Any other path to a threshold at the clip value is caught too: here a
    held-out spell of readings far beyond every possible score."""
    train = _plant(6000, seed=1)
    train.loc[5500:5520, "pressure"] = 1e12
    with caplog.at_level("WARNING", logger="protego_cps.processing.features"):
        pipeline, _ = fit_layer("sensor", DETECTION, train, VALUES)
    assert pipeline.named_steps["detector"].offset_ <= -CLIP / 10
    assert never_flags(pipeline)
    assert "can never flag a record" in caplog.text
    fine, _ = fit_layer("sensor", DETECTION, _plant(6000, seed=1), VALUES)
    assert not never_flags(fine)


def test_relation_envelope_option():
    unchecked = parse_features(
        '{"sensor": {"fields": ["valve", "flow", "pressure"], "relations": "linear", '
        '"relation_envelope": false}}'
    )["sensor"]
    assert unchecked == replace(RELATIONS, relation_envelope=False)
    assert unchecked.as_dict()["relation_envelope"] is False
    assert LayerFeatures.from_dict(unchecked.as_dict()) == unchecked
    # The default keeps the stored form of earlier definitions.
    assert "relation_envelope" not in RELATIONS.as_dict()
    assert build_pipeline("sensor", DETECTION, unchecked).named_steps["relations"].envelope is False
    with pytest.raises(ValueError, match='relation_envelope needs "relations"'):
        parse_features('{"sensor": {"relation_envelope": false}}')
    with pytest.raises(ValueError, match="relation_envelope must be true or false"):
        parse_features('{"sensor": {"relations": "linear", "relation_envelope": "no"}}')


def test_records_outside_the_regime_are_counted_and_reported_once(storage, tmp_path, caplog):
    sensor = replace(DEFAULTS["sensor"], relations="linear")
    features = {**DEFAULTS, "sensor": sensor}
    rng = np.random.default_rng(0)
    start = pd.Timestamp("2026-01-01 12:00")
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = start - pd.Timedelta(hours=1)
        train_layer(
            layer,
            records,
            DETECTION,
            model_path=model_path(str(tmp_path), layer),
            signer=SIGNER,
            features=features[layer],
        )
    normal = synthetic.normal_records("sensor", 20, rng)
    shifted = [
        {**r, "sensor_1": r["sensor_1"] * 10} for r in synthetic.normal_records("sensor", 15, rng)
    ]
    for i, record in enumerate(normal + shifted):
        record["timestamp"] = (start + pd.Timedelta(seconds=i)).to_pydatetime()
    storage.insert_records("sensor", normal + shifted)
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
    service = DetectionService(
        storage,
        str(tmp_path),
        TRUSTED,
        correlation,
        clock=lambda: start.to_pydatetime(),
        features=features,
    )
    with caplog.at_level("INFO"):
        service.run_cycle()
        assert metrics.RELATION_OUTSIDE.value(layer="sensor") == 15
        storage.insert_records(
            "sensor",
            [{**shifted[0], "timestamp": (start + pd.Timedelta(minutes=5)).to_pydatetime()}],
        )
        service.run_cycle()
    assert metrics.RELATION_OUTSIDE.value(layer="sensor") == 16
    warnings = [r for r in caplog.records if "outside the range" in r.getMessage()]
    assert len(warnings) == 1 and "15 of 35 sensor records" in warnings[0].getMessage()
    # The same records are outside the range every model records (issue #60).
    assert metrics.OUTSIDE_TRAINING.value(layer="sensor") == 16


def test_a_field_that_sets_the_threshold_alone_is_named(caplog):
    """#124: the detector has one threshold for a record's largest feature. A
    field whose held-out records lie far above every other field's sets it for
    all of them, and training says which field that is."""
    train = _process(6000, seed=1)
    spread = float(train["pressure"].std())
    # Only in the held-out last fifth, and more records than the threshold's quantile skips.
    train.loc[5500:5509:3, "pressure"] += 40 * spread
    with caplog.at_level("WARNING", logger="protego_cps.processing.features"):
        pipeline, _ = fit_layer("sensor", DETECTION, train, LAGGED)
    assert "is set by pressure alone" in caplog.text
    assert not never_flags(pipeline)
    held = add_history(train, "sensor", LAGGED).iloc[4800:]
    seen = pipeline[:-1].transform(held)
    found = threshold_field(pipeline, seen, list(LAGGED.fields))
    assert found is not None and found["field"] == "pressure"
    assert found["threshold"] > 2 * found["others"]
    assert found["reach"] >= found["threshold"]
    # Names that do not match the columns are not guessed at.
    unnamed = threshold_field(pipeline, seen, ["valve"])
    assert unnamed is not None and unnamed["field"] == "feature 2"
    # One column cannot be compared with any other.
    assert threshold_field(pipeline, seen[:, :1], ["valve"]) is None


def test_no_field_is_named_when_several_share_the_threshold(caplog):
    train = _process(6000, seed=1)
    with caplog.at_level("WARNING", logger="protego_cps.processing.features"):
        pipeline, _ = fit_layer("sensor", DETECTION, train, LAGGED)
        # Models whose fields are not equalised: a heavier tail there is ordinary.
        values, _ = fit_layer("sensor", DETECTION, train, VALUES)
        fit_layer("sensor", DETECTION, train, RELATIONS)
    assert "alone" not in caplog.text
    held = add_history(train, "sensor", LAGGED).iloc[4800:]
    assert threshold_field(pipeline, pipeline[:-1].transform(held), list(LAGGED.fields)) is None
    assert threshold_field(values, values[:-1].transform(held), list(VALUES.fields)) is None
