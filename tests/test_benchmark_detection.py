"""The detection throughput benchmark script stays runnable (issue #41)."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_detection.py"
_spec = importlib.util.spec_from_file_location("benchmark_detection", SCRIPT)
assert _spec is not None and _spec.loader is not None
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


@pytest.mark.parametrize(
    "mode, history, classes",
    [("tumbling", False, False), ("sliding", False, False), ("tumbling", True, True)],
)
def test_a_small_case_measures_the_service(mode, history, classes):
    result = benchmark.run_case(4, 5, 3, mode, history, classes)
    assert result["storage"] == "memory" and result["mode"] == mode
    assert result["records_per_second_per_layer"] > 0
    assert result["records_per_second_all_layers"] == pytest.approx(
        3 * result["records_per_second_per_layer"], rel=1e-3
    )
    assert 0 < result["median_cycle_seconds"] <= result["max_cycle_seconds"]


def test_unknown_variants_are_refused(capsys):
    with pytest.raises(SystemExit) as exit_info:
        benchmark.main(["--variants", "base,turbo"])
    assert exit_info.value.code == 2
    assert "unknown variants: turbo" in capsys.readouterr().err


def test_a_small_case_measures_sharded_detection():
    result = benchmark.run_case(4, 5, 3, "tumbling", False, False, sharded=True)
    assert result["sharded"] is True and result["records_per_second_per_layer"] > 0


def test_a_flood_of_new_sources_is_measured(capsys):
    """#127: what source ids never seen before cost when they arrive at once."""
    normal = benchmark.run_flood(4, 50, False)
    assert normal["new_sources"] == 50 and normal["findings"] == 0
    assert normal["flood_window_seconds"] > 0 and len(normal["next_windows_seconds"]) == 2
    assert normal["records_not_judged"] == 0
    assert normal["flood_detection_added_resident_mb"] is None or (
        normal["flood_detection_added_resident_mb"] >= 0
    )
    anomalous = benchmark.run_flood(4, 50, True)
    # Each new source is found once, anomalous in all three layers.
    assert anomalous["findings"] == 50
    # With a limit, only that many are judged; the flood is one more finding.
    limited = benchmark.run_flood(4, 50, True, max_new_sources=10)
    assert limited["findings"] == 10 + 1 and limited["records_not_judged"] == 3 * 40
    assert benchmark.run_flood(4, 50, True, max_new_sources=0)["findings"] == 50
    with pytest.raises(SystemExit) as exit_info:
        benchmark.main(["--flood", "0"])
    assert exit_info.value.code == 2
    assert "--flood must be at least 1" in capsys.readouterr().err
