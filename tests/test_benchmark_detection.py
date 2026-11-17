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
