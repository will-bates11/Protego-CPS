"""Declared invariants (issue #158): the expression language and the check."""

import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from protego_cps.evaluation import invariants
from protego_cps.evaluation.invariants import NUMBER, TRUTH, InvariantError

FIELDS = ["level", "pump", "flow", "inlet", "outlet"]
START = pd.Timestamp("2026-01-01 00:00:00")
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "invariants"


def frame(source="a", **columns):
    rows = len(next(iter(columns.values())))
    return pd.DataFrame(
        {
            "timestamp": pd.date_range(START, periods=rows, freq="s"),
            "source_id": source,
            **{name: np.asarray(values, dtype=float) for name, values in columns.items()},
        }
    )


def one(entry):
    return invariants.parse({"invariants": [{"name": "x", **entry}]}, FIELDS)


def broken(entry, records, training=None):
    parsed = one(entry)
    learned = invariants.learn(records if training is None else training, parsed)
    return invariants.broken(records, parsed, learned)[:, 0].tolist()


# the language


@pytest.mark.parametrize(
    "text",
    [
        "__import__('os').system('id')",
        "level.real",
        "level[0]",
        "open('x')",
        "(lambda: 1)()",
        "[level for level in (1, 2)]",
        "level if pump else flow",
        "'text'",
        "True",
        "1j",
        "level @ flow",
        "level // 2",
        "level % 2",
        "level << 2",
        "~level",
        "level is flow",
        "level in (1, 2)",
        "abs(level, flow)",
        "abs(x=level)",
        "min(level)",
        "exec(level)",
        "prev.level(flow)",
        "prev(level, 0)",
        "prev(level, 1.5)",
        "prev(level, -2)",
        "prev(level, flow)",
        "prev(level, 10001)",
        "prev(level, 2, 3)",
        "delta(level, True)",
        "mean(level)",
        "mean(level, 0)",
        "mean(level, 1 + 1)",
        "unknown + 1",
        "level ** flow",
        "level ** 9",
        "level ** -1",
        "1e999",
        "level +",
        "",
        "   ",
        "level; flow",
        "level := 1",
        "f'{level}'",
        "(" * 300 + "level" + ")" * 300,
    ],
)
def test_everything_outside_the_language_is_refused(text):
    with pytest.raises(InvariantError):
        invariants.compile_expression(text, FIELDS, NUMBER)


def test_an_expression_is_bounded_in_length_and_size():
    with pytest.raises(InvariantError, match="at most"):
        invariants.compile_expression("level + " * 80 + "1", FIELDS, NUMBER)
    with pytest.raises(InvariantError, match="too large"):
        invariants.compile_expression("+".join(["1"] * 150), FIELDS, NUMBER)


def test_a_non_string_expression_is_refused():
    for text in (None, 3, ["level"], {"a": 1}):
        with pytest.raises(InvariantError, match="non-empty string"):
            invariants.compile_expression(text, FIELDS, NUMBER)


def test_numbers_and_conditions_are_told_apart():
    assert invariants.compile_expression("level - flow", FIELDS, NUMBER).fields == (
        "flow",
        "level",
    )
    assert invariants.compile_expression("0 < level <= 5 and not pump == 1", FIELDS, TRUTH)
    for text, kind in (
        ("level > 1", NUMBER),
        ("level + 1", TRUTH),
        ("(level > 1) + 1", NUMBER),
        ("level and flow", TRUTH),
        ("not level", TRUTH),
        ("abs(level > 1)", NUMBER),
        ("(level > 1) > 0", TRUTH),
    ):
        with pytest.raises(InvariantError):
            invariants.compile_expression(text, FIELDS, kind)


# the file


@pytest.mark.parametrize(
    "data, message",
    [
        ([], "one key"),
        ({"invariants": [], "other": 1}, "one key"),
        ({"invariants": []}, "1 to"),
        ({"invariants": "x"}, "1 to"),
        ({"invariants": [1]}, "must be an object"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "extra": 1}]}, "unknown keys: extra"),
        ({"invariants": [{"holds": "pump == 1"}]}, "name must be"),
        ({"invariants": [{"name": "1a", "holds": "pump == 1"}]}, "name must be"),
        ({"invariants": [{"name": "a b", "holds": "pump == 1"}]}, "name must be"),
        ({"invariants": [{"name": "a"}]}, "exactly one of"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "residual": "flow"}]}, "exactly one"),
        ({"invariants": [{"name": "a", "holds": "flow"}]}, "must be a condition"),
        ({"invariants": [{"name": "a", "residual": "flow > 1"}]}, "must be a number"),
        ({"invariants": [{"name": "a", "when": "flow", "holds": "pump == 1"}]}, "condition"),
        ({"invariants": [{"name": "a", "holds": "nope == 1"}]}, "'nope' is not a field"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "tolerance": 1}]}, "go with residual"),
        ({"invariants": [{"name": "a", "residual": "flow", "tolerance": 0}]}, "positive number"),
        ({"invariants": [{"name": "a", "residual": "flow", "tolerance": "1"}]}, "positive number"),
        ({"invariants": [{"name": "a", "residual": "flow", "tolerance": True}]}, "positive number"),
        (
            {"invariants": [{"name": "a", "residual": "flow", "tolerance": 1, "margin": 1}]},
            "learned tolerance",
        ),
        ({"invariants": [{"name": "a", "residual": "flow", "margin": -1}]}, "margin must be"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "for": 0}]}, "for must be"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "for": 1.5}]}, "for must be"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "for": True}]}, "for must be"),
        ({"invariants": [{"name": "a", "holds": "pump == 1", "description": 3}]}, "description"),
        (
            {
                "invariants": [
                    {"name": "a", "holds": "pump == 1"},
                    {"name": "a", "holds": "pump == 0"},
                ]
            },
            "defined twice",
        ),
    ],
)
def test_a_malformed_file_is_refused_naming_what_is_wrong(data, message):
    with pytest.raises(InvariantError, match=message):
        invariants.parse(data, FIELDS)


def test_too_many_invariants_are_refused():
    entries = [
        {"name": f"i{k}", "holds": "pump == 1"} for k in range(invariants.MAX_INVARIANTS + 1)
    ]
    with pytest.raises(InvariantError, match="1 to"):
        invariants.parse({"invariants": entries}, FIELDS)


def test_the_example_files_are_valid():
    files = sorted(EXAMPLES.glob("*.json"))
    assert [f.name for f in files] == [
        "batadal.json",
        "hai-20.07.json",
        "hai-21.03.json",
        "hai-22.04.json",
        "hai-23.05.json",
        "intaset.json",
        "tep.json",
    ]
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        text = " ".join(
            entry.get(key, "")
            for entry in data["invariants"]
            for key in ("when", "holds", "residual")
        )
        names = set(re.findall(r"[a-z_][a-z0-9_]*", text)) - set(invariants._FUNCTIONS)
        names -= {"and", "or", "not", "e"}
        parsed = invariants.parse(data, sorted(names))
        assert len(parsed) == len(data["invariants"])
        assert all(entry.get("description") for entry in data["invariants"])


# the check


def test_a_condition_is_judged_only_where_it_applies():
    records = frame(level=[1, 5, 5, 1, 5], pump=[1, 1, 0, 0, 0])
    entry = {"when": "level < 2", "holds": "pump == 1"}
    assert broken(entry, records) == [False, False, False, True, False]


def test_a_record_lacking_a_reading_is_not_judged():
    records = frame(level=[1, np.nan, 1, 1], pump=[0, 0, np.nan, np.inf])
    assert broken({"when": "level < 2", "holds": "pump == 1"}, records) == [
        True,
        False,
        False,
        False,
    ]
    # Negation does not turn "cannot tell" into "broken".
    assert broken({"holds": "not pump == 0"}, records) == [True, True, False, False]
    assert broken({"holds": "not (level < 2 and pump == 0)"}, records) == [
        True,
        False,
        False,
        False,
    ]
    # A field the records do not carry at all.
    assert broken({"holds": "flow == 0"}, records) == [False] * 4


def test_a_value_that_is_not_finite_is_not_judged():
    records = frame(level=[4, 4, 4], flow=[0, 2, 1])
    assert broken({"residual": "level / flow - 2", "tolerance": 0.5}, records) == [
        False,
        False,
        True,
    ]
    records = frame(level=[-4, 4, 9], flow=[0, 0, 0])
    assert broken({"residual": "level ** 0.5 - 2", "tolerance": 0.5}, records) == [
        False,
        False,
        True,
    ]


def test_arithmetic_and_functions():
    records = frame(level=[1, 2, 4, 8], flow=[3, 3, 3, 3], pump=[0, 1, 0, 1])
    cases = {
        "level * 2 - flow / 3 + 1": [2, 4, 8, 16],
        "-level + +flow": [2, 1, -1, -5],
        "level ** 2": [1, 4, 16, 64],
        "abs(level - flow)": [2, 1, 1, 5],
        "min(level, flow)": [1, 2, 3, 3],
        "max(level, flow, 5)": [5, 5, 5, 8],
        "(level + flow) * pump": [0, 5, 0, 11],
    }
    for text, expected in cases.items():
        got = [
            # Broken exactly where the value differs from the expected one.
            broken({"residual": f"({text}) - ({value})", "tolerance": 1e-9}, records)[k]
            for k, value in enumerate(expected)
        ]
        assert got == [False] * 4, text
    assert broken({"holds": "1 < level <= 4"}, records) == [True, False, False, True]
    assert broken({"holds": "level == 1 or level != 4 and pump == 1"}, records) == [
        False,
        False,
        True,
        False,
    ]


def test_prev_and_delta_stay_within_a_source():
    a = frame("a", level=[1, 2, 4])
    b = frame("b", level=[10, 10, 13])
    # Interleaved and out of time order: the check sorts for itself.
    records = pd.concat([b, a]).iloc[[5, 0, 3, 2, 4, 1]].reset_index(drop=True)
    flags = broken({"residual": "delta(level)", "tolerance": 1.5}, records)
    by_row = {
        (row.source_id, row.level): flag
        for row, flag in zip(records.itertuples(), flags, strict=True)
    }
    assert by_row == {
        ("a", 1.0): False,
        ("a", 2.0): False,
        ("a", 4.0): True,
        ("b", 10.0): False,
        ("b", 13.0): True,
    }
    # The first record of a source has no previous one: not judged.
    assert broken({"holds": "prev(level) > 100"}, a) == [False, True, True]


def test_earlier_readings_and_means_span_several_records_of_one_source():
    a = frame("a", level=[1, 2, 4, 8, 16])
    b = frame("b", level=[100, 100, 100, 100, 100])
    records = pd.concat([b, a]).iloc[::-1].reset_index(drop=True)
    nan = float("nan")
    cases = {
        "prev(level, 2)": [nan, nan, 1, 2, 4],
        "delta(level, 3)": [nan, nan, nan, 7, 14],
        "mean(level, 2)": [nan, 1.5, 3, 6, 12],
        "mean(prev(level), 2)": [nan, nan, 1.5, 3, 6],
        "delta(mean(level, 2), 2)": [nan, nan, nan, 4.5, 9],
        "prev(level, 1) - prev(level)": [nan, 0, 0, 0, 0],
        "mean(level, 1) - level": [0, 0, 0, 0, 0],
        # Longer than any source's records: never judged.
        "mean(level, 6)": [nan] * 5,
        "prev(level, 10000)": [nan] * 5,
    }
    for text, expected in cases.items():
        # Shifted far from zero: broken wherever the value exists.
        flags = broken({"residual": f"({text}) + 1e6", "tolerance": 1}, records)
        judged = [not np.isnan(value) for value in expected]
        assert [f for f, s in zip(flags, records["source_id"], strict=True) if s == "a"][
            ::-1
        ] == judged, text
        for k, value in enumerate(expected):
            if judged[k]:
                right = broken({"residual": f"({text}) - ({value})", "tolerance": 1e-9}, a)
                assert not right[k], text


def test_a_mean_over_a_missing_reading_is_not_judged():
    records = frame(level=[1, 2, float("nan"), 4, 5, 6])
    flags = broken({"residual": "mean(level, 2) + 100", "tolerance": 1}, records)
    assert flags == [False, True, False, False, True, True]


def test_an_invariant_is_reported_once_it_has_been_broken_long_enough():
    pump = [1, 0, 0, 1, 0, 0, 0, 0, 1, 0]
    records = frame(pump=pump)
    assert broken({"holds": "pump == 1", "for": 3}, records) == [
        False,
        False,
        False,
        False,
        False,
        False,
        True,
        True,
        False,
        False,
    ]
    # A run does not continue into another source.
    two = pd.concat([frame("a", pump=[0, 0]), frame("b", pump=[0, 0, 0])]).reset_index(drop=True)
    assert broken({"holds": "pump == 1", "for": 3}, two) == [False, False, False, False, True]


def test_a_tolerance_is_learned_from_training_records():
    rng = np.random.default_rng(0)
    inlet = rng.uniform(5, 10, 500)
    training = frame(inlet=inlet, outlet=inlet + rng.uniform(-0.2, 0.2, 500))
    parsed = one({"residual": "inlet - outlet", "margin": 0.5})
    learned = invariants.learn(training, parsed)["x"]
    largest = float(np.abs(training["inlet"] - training["outlet"]).max())
    assert learned["tolerance"] == pytest.approx(largest * 1.5)
    assert learned["judged"] == 500 and learned["broken"] == 0
    records = frame(inlet=[6, 6, 6], outlet=[6.1, 6 + largest * 1.4, 6 - largest * 1.6])
    assert invariants.broken(records, parsed, {"x": learned})[:, 0].tolist() == [
        False,
        False,
        True,
    ]


def test_a_learned_tolerance_ignores_what_did_not_last():
    # A valve lags its command: a large difference for two records at each move.
    command = np.repeat([10.0, 50.0, 20.0, 60.0], 100)
    position = np.concatenate([command[:2], command[:-2]]) + 0.1
    training = frame(inlet=command, outlet=position)
    brief = invariants.learn(training, one({"residual": "inlet - outlet"}))["x"]
    lasting = invariants.learn(training, one({"residual": "inlet - outlet", "for": 5}))["x"]
    assert brief["tolerance"] == pytest.approx(39.9 * 1.25)
    assert lasting["tolerance"] == pytest.approx(0.1 * 1.25)
    assert brief["broken"] == lasting["broken"] == 0
    # A valve that stops following is found only with the tighter tolerance.
    stuck = frame(inlet=[30.0] * 10, outlet=[25.0] * 10)
    parsed = one({"residual": "inlet - outlet", "for": 5})
    assert (
        invariants.broken(stuck, parsed, {"x": lasting})[:, 0].tolist() == [False] * 4 + [True] * 6
    )
    assert not invariants.broken(stuck, one({"residual": "inlet - outlet"}), {"x": brief}).any()


def test_a_tolerance_is_not_learned_from_too_few_records(caplog):
    training = frame(inlet=[1.0] * 50, outlet=[1.0] * 50)
    parsed = one({"residual": "inlet - outlet"})
    learned = invariants.learn(training, parsed)
    assert learned["x"] == {"tolerance": None, "judged": 50, "broken": 0}
    assert "is not checked" in caplog.text
    assert not invariants.broken(frame(inlet=[1.0], outlet=[99.0]), parsed, learned).any()


def test_training_records_that_break_a_declared_invariant_are_counted():
    training = frame(level=[1, 1, 5, 1], pump=[1, 0, 0, 0], flow=[0, 3, 0, 0])
    parsed = invariants.parse(
        {
            "invariants": [
                {"name": "rule", "when": "level < 2", "holds": "pump == 1"},
                {"name": "balance", "residual": "flow", "tolerance": 1},
                {"name": "never", "when": "level > 100", "holds": "pump == 1"},
            ]
        },
        FIELDS,
    )
    assert invariants.learn(training, parsed) == {
        "rule": {"tolerance": None, "judged": 3, "broken": 2},
        "balance": {"tolerance": 1.0, "judged": 4, "broken": 1},
        "never": {"tolerance": None, "judged": 0, "broken": 0},
    }


def test_no_records_or_no_invariants():
    parsed = one({"holds": "pump == 1"})
    empty = frame(pump=[])
    assert invariants.broken(empty, parsed, {}).shape == (0, 1)
    assert invariants.learn(empty, parsed) == {"x": {"tolerance": None, "judged": 0, "broken": 0}}
    assert invariants.broken(frame(pump=[0]), [], {}).shape == (1, 0)
