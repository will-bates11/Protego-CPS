from datetime import datetime, timedelta

import pandas as pd
import pytest

from protego_cps.detection.correlation import MAX_RECORD_IDS, correlate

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
