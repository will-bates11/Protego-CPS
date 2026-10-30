import json
from datetime import timedelta

import pandas as pd
import pytest
from signing_helpers import TRUSTED
from test_service import CORRELATION, T0, Clock, insert, seed_and_train

from protego_cps import metrics
from protego_cps.detection.alerts import build_alert
from protego_cps.detection.service import SILENCE_LEARN_WINDOWS, DetectionService
from protego_cps.detection.silence import LEARN_RECORDS_BUCKETS, SilenceTracker
from protego_cps.findings import merge_findings
from protego_cps.layers import LAYERS

B0 = pd.Timestamp("2026-01-01 00:00:00")
MINUTE = pd.Timedelta(minutes=1)


def bucket(i):
    return B0 + i * MINUTE


def presence(spec):
    """{layer: {source: buckets}} -> {layer: {bucket: sources}}."""
    present = {}
    for layer, by_source in spec.items():
        for source, buckets in by_source.items():
            for i in buckets:
                present.setdefault(layer, {}).setdefault(bucket(i), set()).add(source)
    return present


def tracker(min_buckets=2, learn=20):
    return SilenceTracker(60, min_buckets, learn)


def run(t, spec, until=None):
    return t.update(presence(spec), None if until is None else bucket(until))


# The tracker


def test_a_layer_gone_quiet_is_reported_after_the_threshold():
    t = tracker()
    everything = range(40)
    gap = [i for i in everything if not 30 <= i < 33]
    started, ended = run(t, {"sensor": {"a": gap, "b": everything}, "network": {"a": everything}})
    assert [(s.layer, s.source, s.start, s.detected) for s in started] == [
        ("sensor", "a", bucket(30), bucket(31))
    ]
    assert [(s.source, s.end) for s in ended] == [("a", bucket(33))]
    assert t.silent("sensor") == 0
    assert t.silent_layers("a", bucket(32), bucket(33)) == ["sensor"]
    assert t.silent_layers("a", bucket(33), bucket(34)) == []
    assert t.silent_layers("b", bucket(30), bucket(33)) == []


@pytest.mark.parametrize(("min_buckets", "reported"), [(1, True), (2, False)])
def test_a_single_quiet_bucket_needs_a_threshold_of_one(min_buckets, reported):
    t = tracker(min_buckets=min_buckets)
    everything = range(40)
    gap = [i for i in everything if i != 30]
    started, _ = run(t, {"sensor": {"a": gap, "b": everything}})
    assert bool(started) is reported


def test_a_source_that_normally_skips_buckets_is_judged_by_its_own_gaps():
    t = tracker(learn=20)
    everything = range(80)
    # Reports every third bucket: runs of two quiet buckets, learned, so the
    # threshold is four.
    sparse = [i for i in everything if i % 3 == 0]
    started, _ = run(t, {"sensor": {"a": sparse, "b": everything}})
    assert started == []
    t = tracker(learn=20)
    sparse = [i for i in everything if i % 3 == 0 and not 45 <= i < 75]
    started, _ = run(t, {"sensor": {"a": sparse, "b": everything}})
    assert [(s.start, s.detected) for s in started] == [(bucket(43), bucket(46))]


def test_no_record_anywhere_is_not_a_silence():
    t = tracker()
    common = [i for i in range(60) if not 30 <= i < 40]
    started, _ = run(t, {"sensor": {"a": common, "b": common}, "network": {"a": common}})
    assert started == []


def test_a_source_that_stops_entirely_is_silent_in_every_layer_it_used():
    t = tracker()
    everything = range(40)
    stops = range(30)
    started, ended = run(
        t,
        {
            "sensor": {"a": stops, "b": everything},
            "network": {"a": stops, "b": everything},
            # Used by no other source: nothing shows the layer delivered records.
            "application": {"a": stops},
        },
    )
    assert sorted(s.layer for s in started) == ["network", "sensor"]
    assert ended == []
    assert t.silent("sensor") == t.silent("network") == 1
    assert t.silent_layers("a", bucket(35), bucket(36)) == ["sensor", "network"]


def test_a_source_is_learned_before_it_is_judged():
    t = tracker(learn=20)
    everything = range(40)
    # Quiet before it has reported for 20 buckets.
    started, _ = run(t, {"sensor": {"a": [*range(10), *range(14, 40)], "b": everything}})
    assert started == []
    t = tracker(learn=2)
    # Spanning enough buckets, but with records in too few of them.
    few = [*range(LEARN_RECORDS_BUCKETS - 2), *range(LEARN_RECORDS_BUCKETS + 3, 40)]
    started, _ = run(t, {"sensor": {"a": few, "b": everything}})
    assert started == []


def test_learning_stops_so_silences_cannot_raise_the_threshold():
    t = tracker(min_buckets=3, learn=20)
    everything = range(100)
    # Learned with no gaps: threshold 3. A later gap of two is below it; had
    # it been learned, the threshold would be four and the gap of three at
    # 50 not reported.
    reports = [i for i in everything if i not in (40, 41, 50, 51, 52)]
    started, _ = run(t, {"sensor": {"a": reports, "b": everything}})
    assert [s.start for s in started] == [bucket(50)]


def test_only_closed_buckets_are_followed_and_each_once():
    t = tracker()
    everything = range(40)
    gap = [i for i in everything if not 30 <= i < 33]
    spec = {"sensor": {"a": gap, "b": everything}}
    assert run(t, spec, until=30) == ([], [])
    started, _ = run(t, spec, until=31)
    assert len(started) == 1
    started, ended = run(t, spec)
    assert started == [] and len(ended) == 1


def test_sources_followed_are_bounded():
    t = SilenceTracker(60, 2, 20, max_sources=3)
    run(t, {"sensor": {s: [i] for i, s in enumerate("abcde")}})
    assert sorted(t._sources["sensor"]) == ["c", "d", "e"]


def test_threshold_must_be_positive():
    with pytest.raises(ValueError, match="min_buckets"):
        SilenceTracker(60, 0, 20)


# Findings


def finding(layers=(), silent=(), severity="low"):
    return {
        "source_id": "a",
        "window_start": "2026-01-01T00:00:00",
        "window_end": "2026-01-01T00:01:00",
        "layers": list(layers),
        "layer_count": len(layers),
        "correlated": False,
        "severity": severity,
        "per_layer": {
            layer: {"count": 1, "p_value": 0.001, "strong": False, "record_ids": [1]}
            for layer in layers
        },
        "silent_layers": list(silent),
        "revision": 1,
        "alert_revision": 1,
    }


def test_silent_layers_count_towards_severity_when_merged():
    stored = finding(layers=["sensor"])
    merged = merge_findings(stored, finding(silent=["network"]), 2, "now")
    assert merged["layers"] == ["sensor"]
    assert merged["silent_layers"] == ["network"]
    assert merged["severity"] == "medium"
    assert merged["correlated"] is False
    # Raising the severity makes the revision one to alert on.
    assert merged["alert_revision"] == merged["revision"] == 2
    assert merge_findings(merged, finding(silent=["network"]), 2, "now") is None


def test_findings_stored_before_silences_merge_unchanged():
    stored = finding(layers=["sensor"])
    del stored["silent_layers"]
    new = finding(layers=["sensor"])
    del new["silent_layers"]
    assert merge_findings(stored, new, 2, "now") is None


def test_alerts_carry_silent_layers():
    assert build_alert(finding(silent=["network"]))["silent_layers"] == ["network"]


# The detection service


@pytest.fixture
def trained(storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    return str(tmp_path)


def stream(storage, minutes, skip=lambda layer, source, minute: False, first=0):
    """Two sources, each sending in every layer twice a minute."""
    start = T0 + timedelta(seconds=5)
    for minute in range(first, minutes):
        for source in ("a", "b"):
            for layer in LAYERS:
                if skip(layer, source, minute):
                    continue
                for half in (0, 30):
                    when = start + timedelta(minutes=minute, seconds=half)
                    insert(storage, layer, when, seed=minute * 7 + half, source_id=source)


def run_service(storage, model_dir, minutes, silence_windows=2, correlation=CORRELATION):
    clock = Clock(T0 + timedelta(minutes=minutes + 5))
    service = DetectionService(
        storage,
        model_dir,
        TRUSTED,
        correlation,
        max_records=100_000,
        clock=clock,
        silence_windows=silence_windows,
    )
    return service.run_until_caught_up()


def silences(findings):
    return [(f["source_id"], f["window_start"], f["silent_layers"]) for f in findings]


def test_service_reports_a_layer_gone_quiet(storage, trained, caplog):
    minutes = SILENCE_LEARN_WINDOWS + 10
    quiet = range(SILENCE_LEARN_WINDOWS + 2, SILENCE_LEARN_WINDOWS + 5)
    stream(
        storage,
        minutes,
        lambda layer, source, m: (layer, source) == ("network", "a") and m in quiet,
    )
    with caplog.at_level("WARNING"):
        findings = run_service(storage, trained, minutes)
    reported = [f for f in findings if f["silent_layers"]]
    first = (T0 + timedelta(minutes=quiet[0])).isoformat()
    assert ("a", first, ["network"]) in silences(reported)
    assert {f["source_id"] for f in reported} == {"a"}
    assert all(f["severity"] in ("low", "medium") for f in reported)
    assert all("silent_layers" in f for f in findings)
    assert "Source a has sent nothing in the network layer" in caplog.text
    assert metrics.SOURCE_SILENCES.value(layer="network") == 1
    # Over: the source sends again.
    assert metrics.SOURCES_SILENT.value(layer="network") == 0


def test_service_reports_a_source_that_stops_entirely_as_high(storage, trained):
    minutes = SILENCE_LEARN_WINDOWS + 10
    stop = SILENCE_LEARN_WINDOWS + 2
    stream(storage, minutes, lambda layer, source, m: source == "a" and m >= stop)
    findings = run_service(storage, trained, minutes)
    reported = [f for f in findings if f["source_id"] == "a" and f["silent_layers"]]
    assert reported and all(f["silent_layers"] == list(LAYERS) for f in reported)
    assert all(f["severity"] == "high" for f in reported)
    assert metrics.SOURCES_SILENT.value(layer="sensor") == 1


@pytest.mark.parametrize("silence_windows", [2, 0])
def test_service_reports_no_silence_without_evidence_or_when_off(storage, trained, silence_windows):
    minutes = SILENCE_LEARN_WINDOWS + 10
    stop = SILENCE_LEARN_WINDOWS + 2
    if silence_windows:
        # Everything stops: nothing says the pipeline delivered records.
        stream(storage, minutes, lambda layer, source, m: m >= stop)
    else:
        stream(storage, minutes, lambda layer, source, m: source == "a" and m >= stop)
    findings = run_service(storage, trained, minutes, silence_windows)
    assert all(f["silent_layers"] == [] for f in findings)


# Saving and restoring (#86)


def gone_quiet():
    t = tracker()
    everything = range(40)
    stops = range(31)
    run(t, {"sensor": {"a": stops, "b": everything}, "network": {"a": everything}})
    return t


def test_state_round_trips_through_json():
    t = gone_quiet()
    assert t.silent("sensor") == 1
    restored = tracker()
    assert restored.restore(json.loads(json.dumps(t.state())))
    assert restored.silent("sensor") == 1
    assert restored.state() == t.state()
    assert restored.silent_layers("a", bucket(35), bucket(36)) == ["sensor"]
    # Buckets already followed are not followed again; later ones continue.
    started, ended = run(restored, {"sensor": {"a": range(42), "b": range(42)}})
    assert started == []
    assert [(s.start, s.end) for s in ended] == [(bucket(31), bucket(40))]


def test_restored_sources_are_judged_without_learning_again():
    t = tracker(learn=20)
    run(t, {"sensor": {"a": range(30), "b": range(30)}})
    restored = tracker(learn=20)
    assert restored.restore(t.state())
    started, _ = run(restored, {"sensor": {"a": [30, 33, 34], "b": range(30, 35)}})
    assert [(s.start, s.detected) for s in started] == [(bucket(31), bucket(32))]


def test_state_saved_with_another_bucket_length_is_not_used(caplog):
    t = gone_quiet()
    other = SilenceTracker(30, 2, 20)
    with caplog.at_level("WARNING"):
        assert not other.restore(t.state())
    assert "every source is learned again" in caplog.text
    assert other.silent("sensor") == 0


def malformed():
    good = gone_quiet().state()

    def changed(edit):
        state = json.loads(json.dumps(good))
        edit(state)
        return state

    entry = ("layers", "sensor", "a")

    def set_entry(key, value):
        def edit(state):
            state[entry[0]][entry[1]][entry[2]][key] = value

        return edit

    return [
        None,
        [],
        "state",
        changed(lambda s: s.update(version=2)),
        changed(lambda s: s.pop("layers")),
        changed(lambda s: s.update(layers=[])),
        changed(lambda s: s.update(done="yesterday")),
        changed(lambda s: s["layers"].update(sensor=[1, 2])),
        changed(lambda s: s["layers"]["sensor"].update(a=[1, 2])),
        changed(set_entry("first", "2026-01-01")),
        changed(set_entry("buckets", -1)),
        changed(set_entry("run", True)),
        changed(set_entry("learned", "yes")),
        changed(set_entry("silence", [1, 2])),
        changed(set_entry("silence", {"start": 1})),
        changed(set_entry("history", "none")),
        changed(set_entry("last", 10**30)),
        changed(lambda s: s["layers"]["sensor"]["a"].pop("longest")),
    ]


@pytest.mark.parametrize("state", malformed())
def test_malformed_state_starts_afresh(state, caplog):
    t = tracker()
    with caplog.at_level("WARNING"):
        assert not t.restore(state)
    assert "starting afresh" in caplog.text or "learned again" in caplog.text
    assert t.state()["layers"] == {}


def test_restored_state_is_bounded():
    t = SilenceTracker(60, 2, 20, max_sources=10)
    run(t, {"sensor": {s: [i] for i, s in enumerate("abcdefghij")}})
    small = SilenceTracker(60, 2, 20, max_sources=3)
    assert small.restore(t.state())
    assert sorted(small.state()["layers"]["sensor"]) == ["h", "i", "j"]


def test_service_keeps_a_silence_across_a_restart(storage, trained, caplog):
    before = SILENCE_LEARN_WINDOWS + 10
    stop = SILENCE_LEARN_WINDOWS + 2
    quiet = lambda layer, source, m: source == "a" and m >= stop  # noqa: E731
    stream(storage, before, quiet)
    run_service(storage, trained, before)
    assert metrics.SOURCES_SILENT.value(layer="sensor") == 1
    stream(storage, before + 10, quiet, first=before)
    with caplog.at_level("INFO"):
        run_service(storage, trained, before + 10)
    assert "Resumed silence tracking" in caplog.text
    # Still silent, and not reported a second time.
    assert metrics.SOURCES_SILENT.value(layer="sensor") == 1
    assert metrics.SOURCE_SILENCES.value(layer="sensor") == 1


def test_service_judges_learned_sources_right_after_a_restart(storage, trained):
    before = SILENCE_LEARN_WINDOWS + 5
    stream(storage, before)
    run_service(storage, trained, before)
    quiet = range(before + 2, before + 5)
    stream(
        storage,
        before + 10,
        lambda layer, source, m: (layer, source) == ("network", "a") and m in quiet,
        first=before,
    )
    findings = run_service(storage, trained, before + 10)
    first = (T0 + timedelta(minutes=quiet[0])).isoformat()
    assert ("a", first, ["network"]) in silences(f for f in findings if f["silent_layers"])


def test_service_learns_again_after_the_windows_change(storage, trained, caplog):
    before = SILENCE_LEARN_WINDOWS + 5
    stream(storage, before)
    run_service(storage, trained, before)
    stream(storage, before + 10, first=before)
    with caplog.at_level("WARNING"):
        run_service(
            storage, trained, before + 10, correlation={**CORRELATION, "window_seconds": 120}
        )
    assert "every source is learned again" in caplog.text
