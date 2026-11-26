"""eTaPR against values from the reference implementation (issue #79)."""

import numpy as np
import pytest

from protego_cps.evaluation.etapr import etapr, ranges


def _stream(length, runs):
    flags = np.zeros(length, dtype=bool)
    for first, last in runs:
        flags[first : last + 1] = True
    return flags


# Computed with https://github.com/saurf4ng/eTaPR (22.6.1), evaluate_w_streams:
# (length, anomalies, predictions, theta_p, theta_r, delta,
#  (eTaP, eTaR, f1, eTaR_d, eTaP_d)).
REFERENCE = {
    "exact": (100, [(10, 29)], [(10, 29)], 0.5, 0.1, 0.0, (1.0, 1.0, 1.0, 1.0, 1.0)),
    "half_covered": (
        100,
        [(10, 29)],
        [(20, 29)],
        0.5,
        0.1,
        0.0,
        (1.0, 0.75, 0.8571428571428571, 1.0, 1.0),
    ),
    # Overlapping 1 of its 40 records, the prediction earns the anomaly nothing.
    "grazing_pruned": (100, [(10, 29)], [(29, 68)], 0.5, 0.1, 0.0, (0.0, 0.0, 0.0, 0.0, 0.0)),
    "short_false_alarms": (
        200,
        [(50, 99)],
        [(50, 99), (120, 120), (140, 140), (160, 160), (180, 180)],
        0.5,
        0.1,
        0.0,
        (0.6386979044864147, 1.0, 0.7795187907884576, 1.0, 0.6386979044864147),
    ),
    # The same four false records as one alarm cost less than as four.
    "one_long_false_alarm": (
        200,
        [(50, 99)],
        [(50, 99), (120, 123)],
        0.5,
        0.1,
        0.0,
        (0.7795187907884576, 1.0, 0.8761006569007046, 1.0, 0.7795187907884576),
    ),
    "missed_anomaly": (
        200,
        [(10, 19), (100, 139)],
        [(100, 139)],
        0.5,
        0.1,
        0.0,
        (1.0, 0.5, 0.6666666666666666, 0.5, 1.0),
    ),
    "lagging_delta": (
        200,
        [(50, 99)],
        [(90, 109)],
        0.5,
        0.1,
        0.4,
        (0.9727986880460693, 0.6891194752184278, 0.806747932861711, 1.0, 1.0),
    ),
    "lagging_no_delta": (
        200,
        [(50, 99)],
        [(90, 109)],
        0.5,
        0.1,
        0.0,
        (0.75, 0.6, 0.6666666666666665, 1.0, 1.0),
    ),
}


@pytest.mark.parametrize("name", sorted(REFERENCE))
def test_matches_the_reference_implementation(name):
    length, anomalies, predictions, theta_p, theta_r, delta, expected = REFERENCE[name]
    result = etapr(
        _stream(length, anomalies), _stream(length, predictions), theta_p, theta_r, delta
    )
    got = (result.precision, result.recall, result.f1, result.detected, result.correct)
    assert got == pytest.approx(expected, abs=1e-12)
    assert result.anomalies == len(anomalies) and result.predictions == len(predictions)


def test_ranges_are_runs_of_true_including_at_the_ends():
    flags = [True, True, False, True, False, False, True]
    assert ranges(flags).tolist() == [[0, 1], [3, 3], [6, 6]]
    assert ranges([]).shape == (0, 2)
    assert ranges([False, False]).shape == (0, 2)


def test_nothing_to_score_is_zero():
    none = np.zeros(50, dtype=bool)
    some = _stream(50, [(5, 9)])
    for labels, predicted in ((none, some), (some, none), (none, none)):
        result = etapr(labels, predicted)
        assert (result.precision, result.recall, result.f1) == (0.0, 0.0, 0.0)


def test_invalid_input_is_refused():
    flags = np.zeros(10, dtype=bool)
    with pytest.raises(ValueError):
        etapr(flags, np.zeros(9, dtype=bool))
    for theta_p, theta_r, delta in ((1.5, 0.1, 0.0), (0.5, -0.1, 0.0), (0.5, 0.1, 2.0)):
        with pytest.raises(ValueError):
            etapr(flags, flags, theta_p, theta_r, delta)


def test_scattered_flags_do_not_detect_an_attack():
    # One record in a hundred flagged at random covers each attack by 1%, below theta_r.
    rng = np.random.default_rng(0)
    labels = np.zeros(86_400, dtype=bool)
    for start in range(1_000, 80_000, 4_000):
        labels[start : start + 300] = True
    result = etapr(labels, rng.random(86_400) < 0.01)
    assert result.recall == 0.0 and result.precision == 0.0


def test_a_test_set_the_size_of_hai_is_scored():
    # Five days of one-second records, 50 attacks with half detected, 1% noise.
    rng = np.random.default_rng(0)
    labels = np.zeros(432_000, dtype=bool)
    predicted = rng.random(432_000) < 0.01
    for i, start in enumerate(range(5_000, 430_000, 8_500)):
        labels[start : start + 300] = True
        if i % 2 == 0:
            predicted[start + 60 : start + 300] = True
    result = etapr(labels, predicted)
    assert result.anomalies == 50
    assert result.detected == pytest.approx(0.5)
    assert 0 < result.precision < 1
