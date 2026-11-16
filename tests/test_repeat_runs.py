"""Runs: replays of repetitive sources, and copies altered beyond the resolution (#88)."""

import numpy as np
import pandas as pd
import pytest

from protego_cps.detection import repeats
from protego_cps.detection.repeats import (
    MAX_CEILING,
    RUN_MARGIN,
    RepeatTracker,
    exceeds,
    learn,
    run_ceilings,
    valid,
)

FIELDS = ["a", "b"]
START = pd.Timestamp("2026-01-01")


def series(values, source="s", start=0):
    frame = pd.DataFrame(values, columns=FIELDS)
    frame["timestamp"] = START + pd.to_timedelta(np.arange(start, start + len(frame)), unit="s")
    frame["source_id"] = source
    frame["id"] = np.arange(start + 1, start + len(frame) + 1)
    return frame


def valve(n, rng):
    """A discrete source: two states that change now and then, so records repeat."""
    state = np.zeros((n, 2))
    current = np.array([0.0, 1.0])
    for i in range(n):
        if rng.random() < 0.2:
            current = rng.integers(0, 3, size=2).astype(float)
        state[i] = current
    return state


def noisy(n, rng):
    return np.round(rng.normal([50.0, 5.0], [1.0, 0.5], size=(n, 2)), 4)


def follow(saved, *frames):
    tracker = RepeatTracker()
    return [tracker.check("sensor", f, FIELDS, saved) for f in frames]


def replay(frame, start, length, offset, moved=0.0, rng=None):
    """Replace `length` records from `start` by those `offset` earlier, moved by up to `moved`."""
    out = frame.copy()
    copy = out.iloc[start - offset : start - offset + length][FIELDS].to_numpy()
    if moved:
        copy = copy + rng.choice((-1, 1), size=copy.shape) * moved
    out.iloc[start : start + length, out.columns.get_indexer(FIELDS)] = copy
    return out


# Learning


def test_learning_records_ceilings_per_source():
    rng = np.random.default_rng(0)
    train = pd.concat(
        [series(valve(2000, rng), "valve"), series(noisy(2000, rng), "noisy")],
        ignore_index=True,
    )
    saved = learn(train, FIELDS, 600, 24, 4)
    assert saved["sources"] == ["noisy"]  # the valve repeats single records
    ceilings = saved["runs"]["ceilings"]
    assert saved["runs"]["tolerance"] == 4
    # Readings of the noisy source never come back, exactly or within 4 steps.
    assert ceilings["noisy"] == [0, 0]
    assert 0 < ceilings["valve"][0] <= MAX_CEILING
    assert valid(saved)
    assert "runs" not in learn(train, FIELDS, 600, 24, None)


def test_a_source_whose_runs_score_too_high_is_not_run_judged():
    # A period of 7 records repeats forever: every run grows without limit.
    pattern = np.array([[i % 7, (i * 3) % 7] for i in range(2000)], dtype=float)
    saved = learn(series(pattern), FIELDS, 600, 24, 0)
    assert "s" not in saved["runs"]["ceilings"]


def test_steady_readings_do_not_score():
    rows = np.zeros((500, 2))
    times = np.arange(500, dtype=np.int64)
    assert run_ceilings(rows, times, 100, 0) == (0, 0)


def test_records_at_the_same_time_never_match():
    rows = np.repeat(np.arange(200, dtype=float)[:, None], 2, axis=1)
    rows = np.vstack([rows, rows])
    same = np.concatenate([np.arange(200), np.arange(200)]).astype(np.int64)
    assert run_ceilings(rows, same, 300, 0) == (0, 0)
    later = np.arange(400, dtype=np.int64)
    assert run_ceilings(rows, later, 300, 0)[0] == 200


def test_the_margin_above_the_ceiling():
    # More than twice the ceiling, and at least RUN_MARGIN more.
    assert not exceeds(2, 0) and exceeds(3, 0)
    assert not exceeds(3, 1) and exceeds(4, 1)
    assert not exceeds(6, 3) and exceeds(7, 3)
    assert not exceeds(20, 10) and exceeds(21, 10)
    assert not exceeds(100, None)
    assert RUN_MARGIN == 2


@pytest.mark.parametrize(
    "runs",
    [
        {"tolerance": 4},
        {"tolerance": -1, "ceilings": {}},
        {"tolerance": True, "ceilings": {}},
        {"tolerance": 4, "ceilings": {"s": [1]}},
        {"tolerance": 4, "ceilings": {"s": [1, MAX_CEILING + 1]}},
        {"tolerance": 4, "ceilings": {"s": ["1", 2]}},
        {"tolerance": 4, "ceilings": [1, 2]},
        {"tolerance": 4, "ceilings": {}, "extra": 1},
    ],
)
def test_malformed_runs_are_refused(runs):
    saved = {"lookback": 600, "long_hours": 24, "steps": [0.001, 0.001], "sources": []}
    assert valid({**saved, "runs": {"tolerance": 4, "ceilings": {"s": [1, None]}}})
    assert not valid({**saved, "runs": runs})


def test_models_without_runs_stay_valid_and_flag_as_before():
    rng = np.random.default_rng(1)
    train = series(noisy(1000, rng))
    saved = learn(train, FIELDS, 600, 24, None)
    assert valid(saved)
    test = replay(series(noisy(1000, rng), start=5000), 700, 100, 400)
    (flags,) = follow(saved, test)
    assert flags[700:800].all()


# Detection


@pytest.fixture(scope="module")
def trained():
    """A model per kind of source, so each learns the resolution of its own readings."""
    rng = np.random.default_rng(2)
    valves = learn(series(valve(3000, rng), "valve"), FIELDS, 600, 24, 4)
    noisy_model = learn(series(noisy(3000, rng), "noisy"), FIELDS, 600, 24, 4)
    assert noisy_model["steps"] == [0.0001, 0.0001]
    return {"valve": valves, "noisy": noisy_model}


def test_a_replayed_repetitive_source_is_flagged(trained):
    rng = np.random.default_rng(3)
    normal = series(valve(3000, rng), "valve", start=10_000)
    (flags,) = follow(trained["valve"], normal)
    assert not flags.any()
    (flags,) = follow(trained["valve"], replay(normal, 2000, 300, 450))
    # Flagged once the copy has more changes than training ever repeated.
    assert flags[2000:2300].any() and not flags[:2000].any()
    # The single-record rule leaves this source out, so the run check is what flags it.
    assert "valve" not in trained["valve"]["sources"]


@pytest.mark.parametrize("moved", [0.0001, 0.0002, 0.0003])
def test_copies_moved_by_a_few_steps_are_flagged(trained, moved):
    rng = np.random.default_rng(4)
    normal = series(noisy(3000, rng), "noisy", start=10_000)
    (flags,) = follow(trained["noisy"], normal)
    assert not flags.any()
    (flags,) = follow(trained["noisy"], replay(normal, 2000, 100, 300, moved, rng))
    assert flags[2000:2100].sum() >= 90


def test_copies_moved_beyond_the_tolerance_are_not(trained):
    rng = np.random.default_rng(5)
    normal = series(noisy(3000, rng), "noisy", start=10_000)
    (flags,) = follow(trained["noisy"], replay(normal, 2000, 100, 300, 0.0006, rng))
    assert not flags[2000:2100].any()


def test_runs_continue_across_batches(trained):
    rng = np.random.default_rng(6)
    replayed = replay(series(valve(3000, rng), "valve", start=10_000), 2000, 300, 450)
    whole = follow(trained["valve"], replayed)[0]
    parts = np.concatenate(
        follow(trained["valve"], *[replayed.iloc[i : i + 37] for i in range(0, 3000, 37)])
    )
    assert (whole == parts).all()


def test_the_run_memory_is_bounded(trained):
    tracker = RepeatTracker(run_max_sources=3)
    rng = np.random.default_rng(7)
    for i in range(6):
        frame = series(noisy(50, rng), f"s{i}")
        tracker.check(
            "sensor",
            frame,
            FIELDS,
            {**trained["noisy"], "runs": {"tolerance": 4, "ceilings": {f"s{i}": [0, 0]}}},
        )
    assert sorted(tracker._runs["sensor"]) == ["s3", "s4", "s5"]


def test_a_tolerance_of_zero_matches_exactly(trained):
    rng = np.random.default_rng(8)
    noisy_model = trained["noisy"]
    exact = {**noisy_model, "runs": {"tolerance": 0, "ceilings": noisy_model["runs"]["ceilings"]}}
    normal = series(noisy(3000, rng), "noisy", start=10_000)
    (flags,) = follow(exact, replay(normal, 2000, 100, 300, 0.0002, rng))
    assert not flags[2000:2100].any()


def test_learned_again_identically():
    rng = np.random.default_rng(9)
    train = pd.concat(
        [series(valve(1000, rng), "valve"), series(noisy(1000, rng), "noisy")],
        ignore_index=True,
    )
    assert learn(train, FIELDS, 300, 24, 4) == learn(
        train.sample(frac=1.0, random_state=1), FIELDS, 300, 24, 4
    )


def test_copies_of_a_field_often_at_zero_are_matched_at_its_resolution():
    # A flow that is often exactly 0 (a pump often off), with two decimals otherwise.
    rng = np.random.default_rng(11)

    def readings(n):
        values = noisy(n, rng)
        values[rng.random(n) < 0.03, 0] = 0.0
        return values

    train = series(readings(3000), "pump")
    test = series(readings(3000), "pump", start=10_000)
    copy = replay(test, 2000, 100, 300, 0.0001, rng)
    old = learn(train, FIELDS, 600, 24, 4, rule=1)
    new = learn(train, FIELDS, 600, 24, 4)
    # Rule 1: the zeros set the flow's step to 1e-9, so a copy moved by one
    # real step is a new reading and the run check misses it (#106).
    assert old["steps"][0] == 1e-9 and new["steps"] == [0.0001, 0.0001]
    (missed,) = follow(old, copy)
    assert not missed[2000:2100].any()
    (normal,) = follow(new, test)
    (flags,) = follow(new, copy)
    assert not normal.any() and flags[2000:2100].sum() >= 90


def test_records_without_steps_or_fields_judge_no_runs(trained):
    no_steps = {**trained["valve"], "steps": []}
    rng = np.random.default_rng(10)
    normal = series(valve(2000, rng), "valve")
    (flags,) = follow(no_steps, replay(normal, 1500, 300, 450))
    assert not flags.any()
    assert repeats.DEFAULT_TOLERANCE == 4
