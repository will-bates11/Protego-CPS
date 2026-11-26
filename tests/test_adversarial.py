"""
Adversarial scenarios (issue #42). Each test pins how detection behaves today
under one attack on the detector or the pipeline, so that a mitigation shows
up as an intentional change here.
"""

import json
from datetime import timedelta

import pytest

from protego_cps.cli import main
from protego_cps.detection import service
from protego_cps.evaluation import adversarial

# The service's defaults (see DEPLOYMENT.md).
DETECTION = {
    "detector": "deviation",
    "contamination": 0.0003,
    "n_estimators": 200,
    "nu": 0.01,
    "random_state": 42,
    "strong_quantile": 0.0002,
}
CORRELATION = {
    "window_seconds": 60,
    "min_layers": 2,
    "alpha": 1e-9,
    "mode": "tumbling",
    "lookback_windows": 2,
}


@pytest.fixture(scope="module")
def bench():
    bench = adversarial._Bench(DETECTION, CORRELATION, seed=0, windows=30, attack_rate=0.3)
    yield bench
    bench.close()


def _by(results, key):
    return {r[key]: r for r in results}


def test_the_plant_is_detected_without_manipulation(bench):
    result = bench.run()
    assert result["attacks"] >= 5
    assert result["recall"] >= 0.8
    assert result["false_alarms"] == 0


def test_retraining_resists_poison_but_a_first_training_does_not(bench):
    report = adversarial.poisoned_training(bench, shares=(0.0, 0.01))["results"]
    retraining = _by(report["retraining"], "poisoned_share")
    assert retraining[0.0]["recall"] >= 0.8 and retraining[0.0]["excluded_records"] == 0
    # The model in service screens the attack records out (#80).
    assert retraining[0.01]["excluded_records"] == 3 * 20
    assert retraining[0.01]["recall"] >= 0.8
    # Without screening, the threshold check keeps the model in service.
    no_screen = _by(report["retraining_no_screen"], "poisoned_share")
    assert no_screen[0.0]["refused_layers"] == []
    assert no_screen[0.01]["refused_layers"] == ["sensor", "network", "application"]
    assert no_screen[0.01]["recall"] >= 0.8
    # With no model in service, 1% of training records being the attack sets the
    # threshold above it.
    first = _by(report["first_training"], "poisoned_share")
    assert first[0.0]["recall"] >= 0.8
    assert first[0.01]["recall"] == 0.0


def test_replayed_readings_are_flagged_so_replaying_two_layers_does_not_hide_the_attack(bench):
    report = adversarial.replay(bench, variants=((), ("sensor", "network")))
    results = report["results"]
    assert results[0]["recall"] >= 0.8
    # The exact copies are flagged as repeats (#82); without that, 0.
    assert results[1]["recall"] >= 0.8
    assert results[1]["false_alarms"] == 0
    # Older copies, and copies altered below the resolution (#87).
    variants = {(r["kind"], r.get("check")): r for r in results[2:]}
    for kind in ("older", "altered"):
        assert variants[(kind, True)]["recall"] >= 0.8, kind
        assert variants[(kind, True)]["false_alarms"] == 0, kind
    assert variants[("altered", False)]["recall"] == 0.0
    # Copies moved by a few resolution steps, and replays of a plant whose readings
    # repeat by nature: caught by runs (#88). In this short plant, early attacks copy
    # from near its start, where copies can include anomalies, so the check before
    # runs finds some; over 240 windows it finds few (docs/EVALUATION.md).
    for kind in ("altered_steps", "repetitive"):
        assert variants[(kind, True)]["recall"] >= 0.8, kind
        assert variants[(kind, True)]["false_alarms"] == 0, kind
        assert variants[(kind, True)]["recall"] > variants[(kind, False)]["recall"], kind
    check = report["exact_content_check"]
    assert check["replayed_records"] > 0
    assert check["replayed_records_repeating_an_earlier_record"] == check["replayed_records"]
    assert check["other_records_repeating_an_earlier_record"] == 0


def test_split_and_late_timestamps_are_still_correlated(bench):
    results = _by(adversarial.timestamp_manipulation(bench)["results"], "variant")
    baseline = results["none"]
    assert baseline["recall"] >= 0.8
    # Held back and sent late: still found, once the late records arrive.
    assert results["backdated"]["recall"] == baseline["recall"]
    assert (
        results["backdated"]["median_windows_to_detection"]
        > baseline["median_windows_to_detection"]
    )
    # One layer per window: linked across windows (#81).
    assert results["split"]["recall"] >= 0.8
    # Stamped a month earlier: stored at arrival, as ingestion does beyond
    # INGEST_MAX_PAST_SKEW_SECONDS, so found as recent as the timely case (#85).
    assert results["far_back"]["recall"] == baseline["recall"]
    assert results["far_back"]["median_finding_age_windows"] <= 2


def test_without_a_past_limit_backdated_attacks_are_found_a_month_ago(bench, monkeypatch):
    monkeypatch.setattr(bench, "max_past_skew", None)
    results = _by(adversarial.timestamp_manipulation(bench)["results"], "variant")
    assert results["far_back"]["recall"] == results["none"]["recall"]
    assert results["far_back"]["median_finding_age_windows"] > 30 * 24 * 60 - 10


def test_diluting_the_attacked_source_does_not_hide_strong_anomalies(bench):
    report = adversarial.source_spoofing(bench, factors=(0, 16))["results"]
    standard = _by(report["standard"], "dilution_factor")
    assert standard[16]["recall"] == standard[0]["recall"]
    sustained = _by(report["sustained"], "dilution_factor")
    assert sustained[16]["recall"] <= sustained[0]["recall"]
    # Bound to topics (#83), the spoofer's records are rejected: as undiluted.
    bound = _by(report["sustained_bound"], "dilution_factor")
    assert bound[16]["recall"] == sustained[0]["recall"]
    assert _by(report["standard_bound"], "dilution_factor")[16]["recall"] == standard[0]["recall"]


def test_spreading_the_attack_is_linked_but_weakening_it_hides_it(bench):
    report = adversarial.low_and_slow(bench, spreads=(0.0, 1.0, 2.0), magnitudes=(1.0, 0.05))
    for mode in ("tumbling", "sliding"):
        spread = _by(report["results"]["spread_windows"][mode], "spread_windows")
        assert spread[0.0]["recall"] >= 0.8, mode
        # Layers one and two windows apart are linked (#81).
        assert spread[1.0]["recall"] >= 0.8, mode
        assert spread[2.0]["recall"] >= 0.8, mode
        assert spread[2.0]["false_alarms"] == 0, mode
    magnitude = _by(report["results"]["magnitude"], "magnitude")
    assert magnitude[1.0]["recall"] >= 0.8
    assert magnitude[0.05]["recall"] == 0.0


def test_a_silenced_layer_is_not_needed_and_is_reported(bench, monkeypatch):
    # The bench is short: learn sources over 5 windows instead of 30.
    monkeypatch.setattr(service, "SILENCE_LEARN_WINDOWS", 5)
    report = adversarial.missing_layer(bench, layers=(None, "network", "all"))
    results = _by(report["results"], "silenced_layer")
    assert results[None]["silence_findings"] == 0
    assert results[None]["attacks_with_silence_reported"] == 0
    assert results["network"]["recall"] == results[None]["recall"]
    # Sources are judged once they have records in 10 windows; a source
    # silenced while it was being learned learned that gap as normal.
    judged = adversarial.START + timedelta(minutes=10)
    learning = {a["source_id"] for a in bench.attacks if a["time"] < judged}
    learned = sum(a["time"] >= judged and a["source_id"] not in learning for a in bench.attacks)
    assert learned > 0
    assert results["network"]["attacks_with_silence_reported"] == learned
    # Stopping altogether hides every anomaly, but not the silence.
    assert results["all"]["recall"] == 0.0
    assert results["all"]["attacks_with_silence_reported"] == learned


def test_duplicated_and_reordered_records_change_nothing(bench):
    results = _by(adversarial.duplication_reordering(bench)["results"], "variant")
    for variant in ("duplicated", "reordered"):
        assert results[variant]["recall"] == results["none"]["recall"]
        assert results[variant]["false_alarms"] == 0


def test_extreme_values_do_not_stop_the_service_or_hide_attacks(bench):
    """#126: one reading at the largest float used to end the detection service."""
    results = _by(adversarial.extreme_values(bench)["results"], "variant")
    for variant in ("largest", "negative"):
        assert results[variant]["recall"] == results["none"]["recall"] == 1.0
        # The windows holding such a reading are reported for their source.
        assert results[variant]["false_alarms"] > 0
    assert results["none"]["false_alarms"] == 0


def test_a_source_flood_is_bounded_and_hides_no_attack(bench):
    """#127: invented source ids used to cost a finding each."""
    # The limit is above the plant's own 8 sources, all new in the first window.
    report = adversarial.source_flood(bench, every_windows=10, flood=40, limit=10)
    results = _by(report["results"], "variant")
    floods = 3  # windows 10, 20 and 30 of the 30
    assert results["none"]["false_alarms"] == 0 and results["none"]["source_floods"] == 0
    assert results["unlimited"]["false_alarms"] == floods * 40
    assert results["unlimited"]["source_floods"] == 0
    assert results["limited"]["false_alarms"] == floods * 10
    assert results["limited"]["source_floods"] == floods
    for variant in ("unlimited", "limited"):
        assert results[variant]["recall"] == results["none"]["recall"]


def test_unknown_scenarios_are_refused():
    with pytest.raises(ValueError, match="Unknown scenarios"):
        adversarial.evaluate_adversarial(DETECTION, CORRELATION, scenarios=("bogus",))


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_runs_chosen_scenarios(capsys):
    argv = ["evaluate", "--adversarial", "--scenario", "missing_layer", "--windows", "20"]
    assert main.main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert set(report["scenarios"]) == {"missing_layer"}
    assert report["parameters"]["windows"] == 20


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.parametrize(
    "argv",
    [
        ["evaluate", "--scenario", "replay"],
        ["evaluate", "--adversarial", "--history"],
    ],
)
def test_evaluate_command_refuses_conflicting_options(argv, capsys):
    assert main.main(argv) == 2
    assert capsys.readouterr().err
