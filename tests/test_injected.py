"""Injected manipulations on a site's own attack-free records (#120)."""

import json

import numpy as np
import pandas as pd
import pytest

from protego_cps import synthetic
from protego_cps.cli import main
from protego_cps.evaluation import injected
from protego_cps.layers import FIELDS, LAYERS

START = pd.Timestamp("2026-01-01")
WINDOW = 60


def _frame(rows, source="plc-1", seed=0, start=START, seconds=5.0):
    """A smooth flow, a noisy pressure and a valve with three states."""
    rng = np.random.default_rng(seed)
    t = np.arange(rows)
    return pd.DataFrame(
        {
            "timestamp": start + pd.to_timedelta(t * seconds, unit="s"),
            "source_id": source,
            "flow": (10 + np.sin(t / 50) + rng.normal(0, 0.05, rows)).round(4),
            "pressure": rng.normal(3, 0.2, rows).round(4),
            "valve": rng.integers(0, 3, rows).astype(float),
        }
    )


def _fields(layer, source):
    return ("flow", "pressure", "valve")


def _split(frame, share=0.7):
    cut = injected.split_time({"sensor": frame}, share)
    stamps = pd.to_datetime(frame["timestamp"])
    return frame[stamps < cut], frame[stamps >= cut].reset_index(drop=True)


def test_the_split_is_in_time_over_every_layer():
    early = _frame(100)
    late = _frame(100, start=START + pd.Timedelta(hours=1))
    cut = injected.split_time(
        {"sensor": early, "network": late, "application": early.iloc[:0]}, 0.5
    )
    first, last = early["timestamp"].min(), late["timestamp"].max()
    assert cut == first + (last - first) * 0.5
    with pytest.raises(ValueError, match="no records"):
        injected.split_time({"sensor": early.iloc[:0]}, 0.5)


def test_only_fields_with_many_distinct_training_readings_are_manipulated():
    train = _frame(2000)
    train["constant"] = 1.0
    train["text"] = "x"
    found = injected.field_statistics(
        train, ["flow", "pressure", "valve", "constant", "text", "no"]
    )
    assert set(found) == {"flow", "pressure"}
    spread, low, high = found["pressure"]
    assert spread == pytest.approx(train["pressure"].std(ddof=0))
    assert (low, high) == (train["pressure"].min(), train["pressure"].max())


def test_events_do_not_overlap_and_leave_untouched_records_between_them():
    train, test = _split(_frame(20_000))
    other = _frame(20_000, source="plc-2", seed=1)
    _, other_test = _split(other)
    frames = {"sensor": pd.concat([test, other_test], ignore_index=True), "network": test}
    changed, events, attacked = injected.inject(
        {"sensor": train, "network": train}, frames, _fields, WINDOW, seed=3
    )
    assert len(events) > 10
    length = pd.Timedelta(seconds=injected.EVENT_WINDOWS * WINDOW)
    ordered = sorted(events, key=lambda e: e.start)
    assert ordered == events
    for event, following in zip(ordered, ordered[1:], strict=False):
        assert event.end - event.start == length
        assert following.start >= event.end + length
    # The four types take turns, on more than one layer and source.
    assert [e.type for e in events[:4]] == list(injected.TYPES)
    assert {e.layer for e in events} == {"sensor", "network"}
    assert {e.source_id for e in events if e.layer == "sensor"} == {"plc-1", "plc-2"}
    assert {e.field for e in events} <= {"flow", "pressure"}
    # Each event changed records of its own source only, within its time.
    for layer, frame in frames.items():
        stamps = pd.to_datetime(frame["timestamp"])
        expected = np.zeros(len(frame), dtype=bool)
        for event in events:
            if event.layer == layer:
                rows = (
                    (frame["source_id"] == event.source_id)
                    & (stamps >= event.start)
                    & (stamps < event.end)
                ).to_numpy()
                assert rows.sum() == event.records
                expected |= rows
        assert (attacked[layer] == expected).all()
        same = (
            changed[layer][["flow", "pressure", "valve"]] == frame[["flow", "pressure", "valve"]]
        ).all(axis=1)
        assert same[~expected].all()
        # The records given are not changed themselves.
        assert not frame["flow"].equals(changed[layer]["flow"]) or not expected.any()


def test_each_type_has_its_shape():
    train, test = _split(_frame(20_000))
    changed, events, _ = injected.inject({"sensor": train}, {"sensor": test}, _fields, WINDOW, 3)
    stamps = pd.to_datetime(test["timestamp"])
    seen = set()
    for event in events:
        rows = ((stamps >= event.start) & (stamps < event.end)).to_numpy()
        before = test.loc[rows, event.field].to_numpy()
        after = changed["sensor"].loc[rows, event.field].to_numpy()
        spread = float(train[event.field].std(ddof=0))
        seen.add(event.type)
        if event.type == "freeze":
            assert (after == before[0]).all()
        elif event.type == "bias":
            shift = after - before
            assert np.allclose(np.abs(shift), injected.BIAS_SD * spread)
            assert len(set(np.sign(shift))) == 1
            assert event.effect_sd == pytest.approx(injected.BIAS_SD, abs=1e-3)
        elif event.type == "ramp":
            shift = np.abs(after - before)
            assert shift[0] == 0 and shift[-1] == pytest.approx(injected.RAMP_SD * spread)
            assert (np.diff(shift) > 0).all()
        else:
            first = int(np.flatnonzero(rows)[0])
            count = int(rows.sum())
            earlier = test[event.field].to_numpy()[first - 3 * count : first - 2 * count]
            assert (after == earlier).all()
        low, high = train[event.field].min(), train[event.field].max()
        assert event.outside_training == bool(((after < low) | (after > high)).any())
    assert seen == set(injected.TYPES)


def test_the_same_seed_gives_the_same_events_and_another_seed_others():
    train, test = _split(_frame(20_000))

    def run(seed):
        return injected.inject({"sensor": train}, {"sensor": test}, _fields, WINDOW, seed)[1]

    assert run(5) == run(5)
    assert run(5) != run(6)
    assert len(injected.inject({"sensor": train}, {"sensor": test}, _fields, WINDOW, 5, 4)[1]) == 4


def test_nothing_is_injected_without_room_or_usable_fields():
    train, test = _split(_frame(20_000))
    # Too few records for one event with room before it.
    short = test.iloc[:100]
    assert injected.inject({"sensor": train}, {"sensor": short}, _fields, WINDOW, 1)[1] == []
    # No field with enough distinct readings.
    only_valve = lambda layer, source: ("valve",)  # noqa: E731
    changed, events, attacked = injected.inject(
        {"sensor": train}, {"sensor": test}, only_valve, WINDOW, 1
    )
    assert events == [] and not attacked["sensor"].any()
    assert changed["sensor"].equals(test)
    assert injected.inject({}, {"sensor": test.iloc[:0]}, _fields, WINDOW, 1)[1] == []


def _finding(source, start, severity="low"):
    start = pd.Timestamp(start)
    return {
        "source_id": source,
        "window_start": start.isoformat(),
        "window_end": (start + pd.Timedelta(seconds=WINDOW)).isoformat(),
        "severity": severity,
    }


def test_the_outcome_counts_detections_per_type_and_false_alarms():
    def event(kind, source, minute, outside=False):
        start = START + pd.Timedelta(minutes=minute)
        return injected.Event(
            kind, "sensor", source, "flow", start, start + pd.Timedelta(minutes=5), 60, 2.0, outside
        )

    events = [
        event("freeze", "plc-1", 10),
        event("bias", "plc-1", 30, outside=True),
        event("ramp", "plc-2", 50),
        event("replay", "plc-1", 70),
    ]
    findings = [
        # During the first event, and in the window after the second.
        _finding("plc-1", START + pd.Timedelta(minutes=12)),
        _finding("plc-1", START + pd.Timedelta(minutes=35), "high"),
        # Another source during the third event: not a detection, a false alarm.
        _finding("plc-1", START + pd.Timedelta(minutes=52)),
        _finding("plc-1", START + pd.Timedelta(minutes=53)),
        # Two windows after the fourth event ended: too late.
        _finding("plc-1", START + pd.Timedelta(minutes=77)),
    ]
    result = injected.outcome(
        findings,
        events,
        WINDOW,
        alerted=lambda f: f["severity"] == "high",
        episodes=lambda false: len({pd.Timestamp(f["window_start"]).floor("10min") for f in false}),
    )
    assert result["events"] == 4 and result["detected"] == 2 and result["alerted"] == 1
    assert result["share_detected"] == 0.5
    assert result["by_type"]["freeze"] == {
        "events": 1,
        "detected": 1,
        "alerted": 0,
        "share_detected": 1.0,
    }
    assert result["by_type"]["bias"]["alerted"] == 1
    assert result["by_type"]["ramp"]["detected"] == 0
    assert result["by_type"]["replay"]["detected"] == 0
    assert result["events_outside_training"] == 1
    assert result["detected_outside_training"] == {"events": 1, "detected": 1}
    assert result["detected_within_training"] == {"events": 3, "detected": 1}
    assert result["false_alarms"] == 3 and result["false_alarm_episodes"] == 2
    assert result["false_alarms_alerted"] == 0
    empty = injected.outcome([], [], WINDOW, lambda f: True, len)
    assert empty["share_detected"] is None and empty["by_type"]["bias"]["share_detected"] is None


def test_the_share_of_untouched_records_outside_the_training_range():
    train = pd.DataFrame({"flow": [1.0, 2.0, 3.0], "pressure": [0.0, 0.0, 1.0]})
    test = pd.DataFrame(
        {"flow": [2.0, 3.5, 0.5, 9.0, np.nan], "pressure": [0.5, 0.5, 0.5, 0.5, 2.0]}
    )
    attacked = {"sensor": np.array([False, False, False, True, False])}
    share = injected.clean_outside_training(
        {"sensor": train}, {"sensor": test}, attacked, {"sensor": ["flow", "pressure", "valve"]}
    )
    # Of the four untouched records, three have a reading outside what training saw.
    assert share == 0.75
    assert injected.clean_outside_training({}, {}, {}, {}) is None


# The run


def _plant(rows=6000, seed=0):
    rng = np.random.default_rng(seed)
    frames = {}
    for layer in LAYERS:
        frame = pd.DataFrame(synthetic.normal_records(layer, rows, rng))
        frame["timestamp"] = START + pd.to_timedelta(np.arange(rows) * 5, unit="s")
        frame["source_id"] = "plc-1"
        frames[layer] = frame
    return frames


def test_a_run_on_the_synthetic_plant_trains_on_the_earlier_part_only(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path))
    frames = _plant()
    before = {layer: frame.copy() for layer, frame in frames.items()}
    seen = {}
    train_models = main.train_models

    def spy(storage, signer, **options):
        seen["records"] = {layer: storage.fetch_records(layer) for layer in LAYERS}
        seen["options"] = options
        return train_models(storage, signer, **options)

    monkeypatch.setattr(main, "train_models", spy)
    report = main.run_injected(frames, seed=1)
    # The records given are untouched, and nothing was written to MODEL_DIR.
    for layer in LAYERS:
        assert frames[layer].equals(before[layer])
    assert list(tmp_path.iterdir()) == []
    # Training saw exactly the records before the split, unmanipulated.
    split = pd.Timestamp(report["split"])
    for layer in LAYERS:
        trained = seen["records"][layer]
        expected = before[layer][before[layer]["timestamp"] < split]
        assert len(trained) == len(expected) == report["records"][layer]["train"]
        for field in FIELDS[layer]:
            assert (trained[field].to_numpy() == expected[field].to_numpy()).all()
        assert report["records"][layer]["test"] == len(before[layer]) - len(expected)
    assert seen["options"]["screen"] is False
    assert seen["options"]["now"] == split.to_pydatetime()
    assert report["events"] == len(report["injected"]) > 4
    assert {e["type"] for e in report["injected"]} == set(injected.TYPES)
    assert all(pd.Timestamp(e["start"]) >= split for e in report["injected"])
    assert 0 < report["detected"] <= report["events"]
    assert sum(t["events"] for t in report["by_type"].values()) == report["events"]
    assert report["false_alarm_episodes"] <= report["false_alarms"]
    assert report["clean_outside_training"] < 0.05
    assert report["parameters"]["seed"] == 1 and report["parameters"]["train_share"] == 0.7
    assert report["parameters"]["inject_layers"] == list(LAYERS)
    assert "do not predict" in report["notes"][0]
    json.dumps(report)
    # The same seed gives the same report; one layer can be chosen.
    assert main.run_injected(frames, seed=1)["injected"] == report["injected"]
    sensor_only = main.run_injected(frames, seed=1, inject_layers=["sensor"])
    assert {e["layer"] for e in sensor_only["injected"]} == {"sensor"}


def test_too_few_training_records_are_reported(monkeypatch, capsys, tmp_path):
    frames = _plant(rows=60)
    with pytest.raises(main.TrainingDataError):
        main.run_injected(frames)
    paths = {}
    for layer, frame in frames.items():
        paths[layer] = tmp_path / f"{layer}.csv"
        frame.to_csv(paths[layer], index=False)
    arguments = ["evaluate", "--injected"]
    for layer in LAYERS:
        arguments += ["--records", f"{layer}={paths[layer]}"]
    assert main.main(arguments) == main.EXIT_CONFIG
    assert "Injected evaluation:" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_the_command_reads_records_from_csv_files(tmp_path, capsys):
    arguments = [
        "evaluate",
        "--injected",
        "--seed",
        "2",
        "--train-share",
        "0.6",
        "--layer",
        "sensor",
    ]
    for layer, frame in _plant().items():
        path = tmp_path / f"{layer}.csv"
        # Columns in another order, with one the layer does not have.
        frame.assign(extra=1)[[*reversed(frame.columns), "extra"]].to_csv(path, index=False)
        arguments += ["--records", f"{layer}={path}"]
    assert main.main(arguments) == main.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["parameters"]["train_share"] == 0.6 and report["parameters"]["seed"] == 2
    assert report["parameters"]["inject_layers"] == ["sensor"]
    assert report["events"] > 4 and {e["layer"] for e in report["injected"]} == {"sensor"}


@pytest.mark.usefixtures("restore_root_logging")
def test_the_command_reads_the_training_window_from_the_database(storage, monkeypatch, capsys):
    now = main._utcnow().replace(microsecond=0)
    for layer, frame in _plant().items():
        rows = frame.drop(columns="timestamp").to_dict("records")
        for i, row in enumerate(rows):
            row["timestamp"] = now - pd.Timedelta(seconds=5 * (len(rows) - i))
        storage.insert_records(layer, rows)
    monkeypatch.setattr(main, "get_storage", lambda: storage)
    stored = {layer: len(storage.fetch_records(layer)) for layer in LAYERS}
    assert main.main(["evaluate", "--injected"]) == main.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["events"] > 4
    assert {layer: sum(counts.values()) for layer, counts in report["records"].items()} == stored
    # The site's store is only read.
    assert {layer: len(storage.fetch_records(layer)) for layer in LAYERS} == stored


def test_without_records_there_is_nothing_to_evaluate(storage, monkeypatch, capsys):
    monkeypatch.setattr(main, "get_storage", lambda: storage)
    assert main.main(["evaluate", "--injected"]) == main.EXIT_CONFIG
    assert "there are no records to evaluate on" in capsys.readouterr().err


def test_csv_records_are_validated(tmp_path, monkeypatch):
    fields = FIELDS["sensor"]
    good = _plant(rows=50)["sensor"]
    path = tmp_path / "sensor.csv"

    def read():
        return main.read_records_csv("sensor", str(path), fields)

    with pytest.raises(ValueError, match="cannot be read"):
        read()
    good.drop(columns="sensor_2").to_csv(path, index=False)
    with pytest.raises(ValueError, match=r"lacks the sensor column\(s\) sensor_2"):
        read()
    good.drop(columns="timestamp").to_csv(path, index=False)
    with pytest.raises(ValueError, match="timestamp"):
        read()
    path.write_bytes(b"\xff\xfe\x00 not, a\n csv \x00")
    with pytest.raises(ValueError, match="not a readable CSV|lacks"):
        read()
    # Records without a time or a numeric reading are left out; times become naive UTC.
    messy = good.copy().astype({"sensor_1": object, "timestamp": object})
    messy.loc[0, "sensor_1"] = "high"
    messy.loc[1, "timestamp"] = "yesterday"
    messy.loc[2, "sensor_3"] = np.inf
    messy.loc[3, "timestamp"] = "2026-01-01T02:00:00+02:00"
    messy.drop(columns="source_id").to_csv(path, index=False)
    records = read()
    assert len(records) == 47 and set(records["source_id"]) == {"unknown"}
    assert records["timestamp"].min() == pd.Timestamp("2026-01-01T00:00:00")
    assert records["timestamp"].is_monotonic_increasing
    messy.iloc[:3].to_csv(path, index=False)
    with pytest.raises(ValueError, match="no record with a time and every sensor field"):
        read()
    good.to_csv(path, index=False)
    monkeypatch.setattr(main, "INJECTED_MAX_RECORDS", 49)
    with pytest.raises(ValueError, match="more than 49 records"):
        read()
    monkeypatch.setattr(main, "INJECTED_MAX_CSV_BYTES", 10)
    with pytest.raises(ValueError, match="larger than 10 bytes"):
        read()


@pytest.mark.parametrize(
    "arguments, message",
    [
        (["--injected", "--dataset", "hai"], "Use only one of"),
        (["--records", "sensor=x.csv"], "need --injected"),
        (["--train-share", "0.5"], "need --injected"),
        (["--layer", "sensor"], "need --injected"),
        (["--injected", "--records", "plant=x.csv"], "LAYER=FILE"),
        (["--injected", "--records", "sensor"], "LAYER=FILE"),
        (["--injected", "--records", "sensor=a.csv", "--records", "sensor=b.csv"], "LAYER=FILE"),
    ],
)
def test_misplaced_options_are_refused(arguments, message, capsys, tmp_path):
    (tmp_path / "a.csv").write_text("timestamp\n")
    assert main.main(["evaluate", *arguments]) == main.EXIT_CONFIG
    assert message in capsys.readouterr().err


def test_the_train_share_must_be_a_share(capsys):
    for value in ("0", "1", "0.99", "half"):
        with pytest.raises(SystemExit):
            main.main(["evaluate", "--injected", "--train-share", value])
    assert "0.1 to 0.95" in capsys.readouterr().err
