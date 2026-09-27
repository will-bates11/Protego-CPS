import asyncio
import importlib
import os
import subprocess
import sys
import tomllib
from importlib.metadata import entry_points
from pathlib import Path

import pytest
from aiokafka.errors import KafkaConnectionError

from protego_cps.cli import generate_test_data, health_check, main, validate_setup

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_declared_entry_points_resolve():
    declared = tomllib.loads(PYPROJECT.read_text())["project"]["scripts"]
    assert set(declared) == {
        "protego-cps",
        "protego-cps-health",
        "protego-cps-validate",
        "protego-cps-generate",
    }
    for target in declared.values():
        module_name, func_name = target.split(":")
        assert callable(getattr(importlib.import_module(module_name), func_name))


def test_entry_points_installed():
    installed = {ep.name for ep in entry_points(group="console_scripts")}
    assert {"protego-cps", "protego-cps-generate"} <= installed


@pytest.fixture
def runtime_dirs(tmp_path, monkeypatch):
    """Point model and log locations at a temporary directory."""
    model_dir = tmp_path / "models"
    log_file = tmp_path / "logs" / "app.log"
    monkeypatch.setattr(health_check, "MODEL_DIR", str(model_dir))
    monkeypatch.setitem(health_check.LOGGING, "log_file", str(log_file))
    monkeypatch.setattr(main, "MODEL_DIR", str(model_dir))
    monkeypatch.chdir(tmp_path)
    return model_dir, log_file


# launcher


def _run_command(function_name, **env):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("DB_", "KAFKA_", "MODEL_"))}
    clean.update(env)
    code = f"import sys; from protego_cps.cli import launcher; sys.exit(launcher.{function_name}())"
    return subprocess.run(
        [sys.executable, "-c", code], env=clean, capture_output=True, text=True, timeout=60
    )


@pytest.mark.parametrize("function_name", ["pipeline", "health", "generate"])
def test_launcher_reports_configuration_errors(function_name):
    result = _run_command(function_name, DB_PASSWORD="secure_password")
    assert result.returncode == 2
    assert result.stderr.strip() == (
        "Configuration error: DB_PASSWORD is set to a placeholder value; choose a real password"
    )
    assert "secure_password" not in result.stderr


def test_launcher_runs_command_with_valid_configuration(tmp_path):
    (tmp_path / "models").mkdir()
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from protego_cps.cli import launcher; sys.exit(launcher.health())",
        ],
        env={**os.environ, "DB_MOCK": "true", "LOG_FILE": ""},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# health check


def test_health_check_passes_with_directories(runtime_dirs):
    model_dir, log_file = runtime_dirs
    model_dir.mkdir()
    log_file.parent.mkdir()
    assert health_check.main() == 0


def test_health_check_fails_without_model_dir(runtime_dirs):
    _, log_file = runtime_dirs
    log_file.parent.mkdir()
    assert health_check.main() == 1


def test_health_check_fails_without_log_dir(runtime_dirs):
    model_dir, _ = runtime_dirs
    model_dir.mkdir()
    assert health_check.main() == 1


def test_health_check_log_dir_not_required_when_file_logging_disabled(runtime_dirs, monkeypatch):
    model_dir, _ = runtime_dirs
    model_dir.mkdir()
    monkeypatch.setitem(health_check.LOGGING, "log_file", "")
    assert health_check.main() == 0


# validate setup


def test_validate_setup_creates_runtime_directories(tmp_path, monkeypatch, capsys):
    from protego_cps.config import settings

    monkeypatch.setitem(settings.LOGGING, "log_file", "logs/app.log")
    monkeypatch.chdir(tmp_path)
    assert validate_setup.main() == 0
    assert (tmp_path / "models").is_dir()
    assert (tmp_path / "logs").is_dir()
    assert "ALL CHECKS PASSED" in capsys.readouterr().out


def test_validate_setup_reports_unwritable_directory(tmp_path, monkeypatch):
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(validate_setup, "_runtime_dirs", lambda: [str(blocker / "models")])
    assert validate_setup.main() == 1


# data generator


def test_generator_payloads_match_schema():
    sensor = asyncio.run(generate_test_data.generate_sensor_data())
    network = asyncio.run(generate_test_data.generate_network_data())
    app = asyncio.run(generate_test_data.generate_application_data())
    assert set(sensor) == {"sensor_1", "sensor_2", "sensor_3"}
    assert set(network) == {"traffic_1", "traffic_2", "traffic_3"}
    assert set(app) == {"log_1", "log_2"}


@pytest.mark.usefixtures("restore_root_logging")
def test_generator_returns_error_code_when_kafka_unavailable(monkeypatch):
    async def fail():
        raise KafkaConnectionError("unreachable")

    monkeypatch.setattr(generate_test_data, "send_test_data", fail)
    assert generate_test_data.main() == 1


@pytest.mark.usefixtures("restore_root_logging")
def test_generator_exits_cleanly_on_interrupt(monkeypatch):
    async def interrupt():
        raise KeyboardInterrupt

    monkeypatch.setattr(generate_test_data, "send_test_data", interrupt)
    assert generate_test_data.main() == 0


# pipeline


@pytest.mark.usefixtures("restore_root_logging")
def test_run_rejects_invalid_log_level(monkeypatch, capsys):
    monkeypatch.setitem(main.LOGGING, "log_level", "loud")
    assert main.run() == 1
    assert "Invalid LOG_LEVEL" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_run_requires_signing_key(monkeypatch, capsys):
    monkeypatch.setattr(main, "MODEL_SIGNING_KEY", None)
    assert main.run() == 2
    assert "MODEL_SIGNING_KEY" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_pipeline_runs_in_mock_mode(runtime_dirs, monkeypatch):
    model_dir, log_file = runtime_dirs
    monkeypatch.setitem(main.DATABASE, "mock", True)
    monkeypatch.setitem(main.LOGGING, "log_file", str(log_file))

    async def idle():
        await asyncio.Event().wait()

    for name in ("ingest_sensor_data", "ingest_network_data", "ingest_application_data"):
        monkeypatch.setattr(main, name, idle)

    real_sleep = asyncio.sleep

    async def no_wait(_delay):
        await real_sleep(0)

    monkeypatch.setattr(main.asyncio, "sleep", no_wait)

    assert main.run() == 0
    for name in ("sensor_model.pkl", "network_model.pkl", "application_model.pkl"):
        assert (model_dir / name).exists()
        assert (model_dir / f"{name}.manifest.json").exists()
    assert "CPS Detection Pipeline Completed Successfully" in log_file.read_text()
