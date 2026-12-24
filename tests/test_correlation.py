import json
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest

from protego_cps.detection.correlation import (
    MAX_RECORD_IDS,
    FindingLinker,
    correlate,
    window_findings,
)
from protego_cps.findings import finding_id, merge_findings

T0 = datetime(2026, 1, 1, 12, 0, 0)


def scored(*rows):
    """rows: (seconds after T0, is_anomaly, score[, id])"""
    records = []
    for i, row in enumerate(rows, start=1):
        offset, flag, score = row[:3]
        records.append(
            {
                "id": row[3] if len(row) > 3 else i,
                "timestamp": T0 + timedelta(seconds=offset),
                "score": score,
                "is_anomaly": flag,
            }
        )
    return pd.DataFrame(records, columns=["id", "timestamp", "score", "is_anomaly"])


def test_all_three_layers_in_one_window_is_high_severity():
    findings = correlate(
        {
            "sensor": scored((5, True, -0.2, 11)),
            "network": scored((20, True, -0.4, 21), (25, True, -0.1, 22)),
            "application": scored((59, True, -0.3, 31)),
        }
    )
    assert len(findings) == 1
    f = findings[0]
    assert f["window_start"] == "2026-01-01T12:00:00"
    assert f["window_end"] == "2026-01-01T12:01:00"
    assert f["layers"] == ["sensor", "network", "application"]
    assert f["correlated"] is True
    assert f["severity"] == "high"
    assert f["per_layer"]["network"] == {
        "count": 2,
        "records": 2,
        "min_score": -0.4,
        "p_value": None,
        "strong": False,
        "repeated": 0,
        "beyond_limits": 0,
        "outside_range": 0,
        "stuck": 0,
        "disagreeing": 0,
        "unexplained": 0,
        "record_ids": [21, 22],
    }


def test_layers_in_different_windows_do_not_correlate():
    findings = correlate(
        {
            "sensor": scored((10, True, -0.2)),
            "network": scored((70, True, -0.2)),
        }
    )
    assert [f["layers"] for f in findings] == [["sensor"], ["network"]]
    assert all(not f["correlated"] and f["severity"] == "low" for f in findings)


def test_two_layers_is_medium_and_correlated():
    findings = correlate(
        {"sensor": scored((1, True, -0.1)), "application": scored((2, True, -0.1))}
    )
    assert findings[0]["severity"] == "medium"
    assert findings[0]["correlated"] is True


def test_unequal_layer_lengths_and_normal_records():
    findings = correlate(
        {
            "sensor": scored((1, False, 0.1), (2, False, 0.2), (3, True, -0.1)),
            "network": scored((4, True, -0.1)),
            "application": scored(*[(s, False, 0.3) for s in range(50)]),
        }
    )
    assert len(findings) == 1
    assert findings[0]["layers"] == ["sensor", "network"]


def test_no_anomalies_and_empty_layers():
    assert correlate({"sensor": scored((1, False, 0.1)), "network": scored()}) == []
    assert correlate({}) == []


def test_window_length_and_min_layers_are_configurable():
    layers = {"sensor": scored((10, True, -0.1)), "network": scored((100, True, -0.1))}
    assert len(correlate(layers, window_seconds=300)) == 1
    assert correlate(layers, window_seconds=300)[0]["correlated"] is True
    assert correlate(layers, window_seconds=300, min_layers=3)[0]["correlated"] is False
    assert all(f["correlated"] for f in correlate(layers, min_layers=1))


def test_window_boundaries_are_epoch_aligned():
    findings = correlate({"sensor": scored((59.999, True, -0.1), (60, True, -0.1))})
    assert [f["window_start"] for f in findings] == ["2026-01-01T12:00:00", "2026-01-01T12:01:00"]


def test_record_ids_are_capped_but_count_is_exact():
    rows = [(0, True, -0.1, i) for i in range(MAX_RECORD_IDS + 50)]
    f = correlate({"sensor": scored(*rows)})[0]
    assert f["per_layer"]["sensor"]["count"] == MAX_RECORD_IDS + 50
    assert len(f["per_layer"]["sensor"]["record_ids"]) == MAX_RECORD_IDS


def test_findings_are_json_serializable():
    import json

    json.dumps(correlate({"sensor": scored((1, True, -0.1)), "network": scored((1, True, -0.2))}))


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"window_seconds": 0}, "window_seconds"),
        ({"min_layers": 0}, "min_layers"),
        ({"min_layers": 4}, "min_layers"),
    ],
)
def test_invalid_arguments(kwargs, message):
    with pytest.raises(ValueError, match=message):
        correlate({}, **kwargs)


def test_unknown_layer_rejected():
    with pytest.raises(ValueError, match="Unknown layer"):
        correlate({"physical": scored((1, True, -0.1))})


# Calibrated, volume-aware correlation

CAL = {"fp_rate": 0.01, "strong_threshold": -0.5}


def busy_window(anomalies, total=60, anomaly_score=-0.05):
    """`total` records in one window, the first `anomalies` of them anomalous."""
    rows = [(i * 0.5, i < anomalies, anomaly_score if i < anomalies else 0.2) for i in range(total)]
    return scored(*rows)


def test_one_weak_anomaly_in_a_busy_window_is_not_significant():
    findings = correlate(
        {"sensor": busy_window(1), "network": busy_window(1)},
        calibration={"sensor": CAL, "network": CAL},
    )
    assert findings == []


def test_many_anomalies_in_a_window_are_significant():
    findings = correlate(
        {"sensor": busy_window(6), "network": busy_window(6)},
        calibration={"sensor": CAL, "network": CAL},
    )
    assert findings[0]["correlated"] is True
    stats = findings[0]["per_layer"]["sensor"]
    assert stats["count"] == 6 and stats["records"] == 60
    assert stats["p_value"] < 0.001
    assert stats["strong"] is False


def test_single_strong_anomaly_is_significant():
    findings = correlate(
        {"sensor": busy_window(1, anomaly_score=-0.9), "network": busy_window(0)},
        calibration={"sensor": CAL, "network": CAL},
    )
    assert findings[0]["layers"] == ["sensor"]
    assert findings[0]["per_layer"]["sensor"]["strong"] is True


def test_same_anomaly_count_is_significant_in_a_quiet_window():
    # Two anomalies among 3 records is unusual; among 60 it is not.
    quiet = correlate({"sensor": busy_window(2, total=3)}, calibration={"sensor": CAL})
    busy = correlate({"sensor": busy_window(2, total=60)}, calibration={"sensor": CAL})
    assert len(quiet) == 1 and busy == []


def test_explicit_totals_override_frame_counts():
    anomalies_only = scored((1, True, -0.05), (2, True, -0.05))
    small = correlate({"sensor": anomalies_only}, calibration={"sensor": CAL})
    large = correlate(
        {"sensor": anomalies_only},
        calibration={"sensor": CAL},
        totals={"sensor": {("unknown", pd.Timestamp(T0)): 500}},
    )
    assert len(small) == 1 and large == []


def test_alpha_controls_sensitivity():
    layers = {"sensor": busy_window(3)}
    assert correlate(layers, calibration={"sensor": CAL}, alpha=0.05)
    assert correlate(layers, calibration={"sensor": CAL}, alpha=0.001) == []


# Per-source correlation


def with_source(frame, source):
    frame = frame.copy()
    frame["source_id"] = source
    return frame


def test_findings_carry_source_id_and_default_to_unknown():
    findings = correlate({"sensor": scored((1, True, -0.1))})
    assert findings[0]["source_id"] == "unknown"


def test_same_source_correlates_across_layers():
    findings = correlate(
        {
            "sensor": with_source(scored((1, True, -0.1)), "plc-7"),
            "network": with_source(scored((2, True, -0.1)), "plc-7"),
        }
    )
    assert [(f["source_id"], f["layers"]) for f in findings] == [("plc-7", ["sensor", "network"])]
    assert findings[0]["correlated"] is True


def test_different_sources_do_not_correlate():
    findings = correlate(
        {
            "sensor": with_source(scored((1, True, -0.1)), "plc-7"),
            "network": with_source(scored((2, True, -0.1)), "plc-9"),
        }
    )
    assert sorted((f["source_id"], f["layers"]) for f in findings) == [
        ("plc-7", ["sensor"]),
        ("plc-9", ["network"]),
    ]
    assert not any(f["correlated"] for f in findings)


def test_record_counts_are_per_source():
    # Two anomalies among plc-7's 3 records are significant even though the
    # window holds 60 records in total across sources.
    busy = with_source(busy_window(0, total=57), "plc-9")
    quiet = with_source(busy_window(2, total=3), "plc-7")
    frame = pd.concat([busy, quiet], ignore_index=True)
    findings = correlate({"sensor": frame}, calibration={"sensor": CAL})
    assert [f["source_id"] for f in findings] == ["plc-7"]


# Linking findings across windows (#81)


def test_layers_in_nearby_windows_are_linked_with_a_lookback():
    layers = {"sensor": scored((10, True, -0.2)), "network": scored((130, True, -0.2))}
    findings = correlate(layers, lookback_windows=2)
    first, second = findings
    assert first["layers"] == ["sensor"] and "linked_layers" not in first
    assert second["layers"] == ["network"]
    assert second["linked_layers"] == ["sensor"]
    assert second["linked_findings"] == [
        finding_id("unknown", first["window_start"], first["window_end"], "tumbling")
    ]
    assert second["correlated"] is True
    assert second["severity"] == "medium"
    # Too far apart for one window back.
    assert all(not f["correlated"] for f in correlate(layers, lookback_windows=1))


def test_links_are_per_source_and_never_add_a_layer_twice():
    def frame(rows, source):
        return scored(*rows).assign(source_id=source)

    findings = correlate(
        {
            "sensor": pd.concat(
                [frame([(10, True, -0.2)], "a"), frame([(70, True, -0.2, 2)], "a")]
            ),
            "network": frame([(70, True, -0.2)], "b"),
        },
        lookback_windows=2,
    )
    by_source = {(f["source_id"], f["window_start"]): f for f in findings}
    assert not by_source[("b", "2026-01-01T12:01:00")]["correlated"]
    # The same layer in a nearby window links nothing.
    assert "linked_layers" not in by_source[("a", "2026-01-01T12:01:00")]


def test_linker_links_late_findings_to_later_ones_and_keeps_bounded_state():
    linker = FindingLinker(60, 2, 2)

    def finding(minute, layers, source="a"):
        start = T0 + timedelta(minutes=minute)
        return {
            "source_id": source,
            "window_start": start.isoformat(),
            "window_end": (start + timedelta(minutes=1)).isoformat(),
            "layers": layers,
            "correlated": False,
            "severity": "low",
        }

    linker.link([finding(5, ["network"])])
    # A late finding for an earlier window links forward.
    late = linker.link([finding(4, ["sensor"])])[0]
    assert late["linked_layers"] == ["network"] and late["correlated"]
    # Findings more than the lookback behind the latest are dropped.
    linker.link([finding(20, ["application"], source="b")])
    assert set(linker.state()["recent"]) == {"b"}
    bounded = FindingLinker(60, 2, 2, max_sources=2)
    bounded.link([finding(1, ["sensor"], s) for s in "abc"])
    assert len(bounded.state()["recent"]) == 2


def test_linker_state_restores_and_rejects_others():
    linker = FindingLinker(60, 2, 2)
    linker.link(
        [
            {
                "source_id": "a",
                "window_start": T0.isoformat(),
                "window_end": (T0 + timedelta(minutes=1)).isoformat(),
                "layers": ["sensor"],
                "correlated": False,
                "severity": "low",
            }
        ]
    )
    saved = json.loads(json.dumps(linker.state()))
    restored = FindingLinker(60, 2, 2)
    assert restored.restore(saved) and restored.state() == linker.state()
    assert not FindingLinker(60, 3, 2).restore(saved)
    for bad in (
        None,
        {"lookback": 2},
        {"lookback": 2, "recent": []},
        {"lookback": 2, "recent": {"a": "x"}},
        {"lookback": 2, "recent": {"a": [["t", "u"]]}},
        {"lookback": 2, "recent": {"a": [[T0.isoformat(), "u", ["bogus"]]]}},
        {"lookback": 2, "recent": {"a": [["not a time", "u", ["sensor"]]]}},
    ):
        assert not FindingLinker(60, 2, 2).restore(bad)


def test_merging_keeps_links():
    stored = {
        "layers": ["network"],
        "per_layer": {"network": {"count": 1, "strong": True, "record_ids": [1]}},
        "correlated": False,
        "severity": "low",
        "revision": 1,
    }
    new = {**stored, "linked_layers": ["sensor"], "linked_findings": ["x"]}
    merged = merge_findings(stored, new, 2, "now")
    assert merged["linked_layers"] == ["sensor"] and merged["linked_findings"] == ["x"]
    assert merged["correlated"] is True and merged["severity"] == "medium"
    assert merge_findings(merged, new, 2, "now") is None


def test_a_finding_without_significant_layers_is_not_linked():
    linker = FindingLinker(60, 2, 2)
    attack = {
        "source_id": "a",
        "window_start": T0.isoformat(),
        "window_end": (T0 + timedelta(minutes=1)).isoformat(),
        "layers": ["sensor", "network"],
        "correlated": True,
        "severity": "medium",
    }
    silence = {
        **attack,
        "window_start": (T0 + timedelta(minutes=1)).isoformat(),
        "window_end": (T0 + timedelta(minutes=2)).isoformat(),
        "layers": [],
        "correlated": False,
        "severity": "low",
        "silent_layers": ["application"],
    }
    linked = linker.link([attack, silence])[1]
    assert "linked_layers" not in linked and linked["correlated"] is False


@pytest.mark.parametrize("hop", [None, 15])
def test_many_sources_are_judged_as_each_alone(hop):
    """#127: buckets are summed in one pass; each source must be judged as on its own."""
    calibration = {
        layer: {"fp_rate": 0.01, "strong_threshold": -2.5}
        for layer in ("sensor", "network", "application")
    }

    def frame(seed):
        count = 3000
        rng = np.random.default_rng(seed)
        return pd.DataFrame(
            {
                "id": rng.permutation(count) + 1,
                "timestamp": [T0 + timedelta(seconds=float(s)) for s in rng.uniform(0, 240, count)],
                "score": np.where(rng.random(count) < 0.02, np.nan, rng.normal(0, 1, count)),
                "is_anomaly": rng.random(count) < 0.15,
                "repeated": rng.random(count) < 0.01,
                "beyond_limits": rng.random(count) < 0.01,
                "source_id": rng.choice([f"s{i}" for i in range(200)], count),
            }
        )

    layers = {"sensor": frame(1), "network": frame(2), "application": frame(3)}
    options = {"min_layers": 1, "calibration": calibration, "hop_seconds": hop}
    together = window_findings(layers, **options)
    alone = []
    for source in sorted({s for f in layers.values() for s in f["source_id"]}):
        alone += window_findings(
            {layer: f[f["source_id"] == source] for layer, f in layers.items()}, **options
        )

    def order(finding):
        return finding["window_start"], finding["source_id"]

    # NaN scores aside, which never compare equal.
    assert json.dumps(sorted(together, key=order)) == json.dumps(sorted(alone, key=order))
    assert len(together) > 200
    # Record ids stay bounded, in the frame's order within a window.
    for finding in together:
        for stats in finding["per_layer"].values():
            assert 0 < len(stats["record_ids"]) <= MAX_RECORD_IDS
    if hop is not None:
        return
    sensor = layers["sensor"]
    first = next(f for f in together if "sensor" in f["per_layer"])
    rows = sensor[
        (sensor["source_id"] == first["source_id"])
        & sensor["is_anomaly"]
        & (sensor["timestamp"] >= pd.Timestamp(first["window_start"]))
        & (sensor["timestamp"] < pd.Timestamp(first["window_end"]))
    ]
    assert first["per_layer"]["sensor"]["record_ids"] == rows["id"].tolist()[:MAX_RECORD_IDS]
