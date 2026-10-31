"""The detection service links a source's findings across nearby windows (#81)."""

from datetime import timedelta

from signing_helpers import TRUSTED
from test_service import CORRELATION, T0, Clock, insert, seed_and_train

from protego_cps.detection.service import DetectionService

LINKED = {**CORRELATION, "lookback_windows": 2}


def service(storage, model_dir, minutes, correlation=LINKED):
    return DetectionService(
        storage,
        model_dir,
        TRUSTED,
        correlation,
        max_records=100_000,
        clock=Clock(T0 + timedelta(minutes=minutes)),
    )


def spread(storage, layer, minute):
    insert(
        storage,
        layer,
        T0 + timedelta(minutes=minute, seconds=10),
        anomalous=True,
        source_id="plc-1",
    )


def of_plc(findings):
    return [f for f in findings if f["source_id"] == "plc-1"]


def test_a_spread_attack_is_correlated(storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    spread(storage, "sensor", 1)
    spread(storage, "network", 3)
    findings = of_plc(service(storage, str(tmp_path), 10).run_until_caught_up())
    late = [f for f in findings if f["layers"] == ["network"]][0]
    assert late["linked_layers"] == ["sensor"]
    assert late["correlated"] is True and late["severity"] == "medium"
    early = [f for f in findings if f["layers"] == ["sensor"]][0]
    assert late["linked_findings"] == [early["finding_id"]]
    assert early["linked_layers"] == [] and early["correlated"] is False


def test_without_a_lookback_nothing_is_linked(storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    spread(storage, "sensor", 1)
    spread(storage, "network", 3)
    findings = of_plc(service(storage, str(tmp_path), 10, CORRELATION).run_until_caught_up())
    assert not any(f["correlated"] for f in findings)


def test_links_survive_a_restart(storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    spread(storage, "sensor", 1)
    service(storage, str(tmp_path), 3).run_until_caught_up()
    spread(storage, "network", 3)
    findings = of_plc(service(storage, str(tmp_path), 10).run_until_caught_up())
    late = [f for f in findings if f["layers"] == ["network"]][0]
    assert late["linked_layers"] == ["sensor"] and late["correlated"]
