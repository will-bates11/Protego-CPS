import asyncio
import importlib
import os
import signal
import subprocess
import sys
import tomllib
from datetime import UTC, datetime, timedelta
from importlib.metadata import entry_points
from pathlib import Path

import pytest
from aiokafka.errors import KafkaConnectionError
from signing_helpers import SIGNER, TRUSTED

from protego_cps.cli import generate_test_data, health_check, main, validate_setup

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_declared_entry_points_resolve():
    declared = tomllib.loads(PYPROJECT.read_text())["project"]["scripts"]
    assert set(declared) == {
        "protego-cps",
        "protego-cps-health",
        "protego-cps-validate",
        "protego-cps-generate",
        "protego-cps-bridge",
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
    argv = {"health": ["--skip-kafka"], "pipeline": ["migrate"]}.get(function_name, [])
    return _launch_in_subprocess(function_name, argv, clean)


def _launch_in_subprocess(function_name, argv, env, cwd=None):
    """Run a console script's launcher function in a fresh interpreter, with this argv."""
    code = (
        f"import sys; sys.argv = ['x', *{argv!r}]; from protego_cps.cli import launcher; "
        f"sys.exit(launcher.{function_name}())"
    )
    return subprocess.run(
        [sys.executable, "-c", code], env=env, cwd=cwd, capture_output=True, text=True, timeout=60
    )


def _empty_environment():
    """No configuration at all: only what the interpreter needs to run."""
    return {k: os.environ[k] for k in ("PATH", "HOME", "SYSTEMROOT") if k in os.environ}


COMMANDS = (
    "detect",
    "ingest",
    "train",
    "verify-model",
    "migrate",
    "roles",
    "prune",
    "findings",
    "incidents",
    "demo",
    "evaluate",
    "keygen",
    "models",
)


@pytest.mark.parametrize(
    ("function_name", "argv"),
    [
        ("pipeline", ["--help"]),
        *(("pipeline", [command, "--help"]) for command in COMMANDS),
        ("pipeline", ["models", "convert", "--help"]),
        ("health", ["--help"]),
        ("generate", ["--help"]),
        ("validate", ["--help"]),
    ],
)
def test_help_needs_no_configuration(function_name, argv):
    # #94: before, every --help failed with a configuration error.
    result = _launch_in_subprocess(function_name, argv, _empty_environment())
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("usage:") and result.stderr == ""


ENTRY_POINTS = {
    "pipeline": "protego-cps",
    "health": "protego-cps-health",
    "generate": "protego-cps-generate",
    "validate": "protego-cps-validate",
    "bridge": "protego-cps-bridge",
}


@pytest.mark.parametrize("function_name", sorted(ENTRY_POINTS))
def test_every_entry_point_prints_its_version_without_configuration(function_name):
    """Issue #135."""
    from importlib.metadata import version

    result = _launch_in_subprocess(function_name, ["--version"], _empty_environment())
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"{ENTRY_POINTS[function_name]} {version('protego-cps')}"
    assert result.stderr == ""


def test_the_version_names_the_build_commit_when_known():
    from protego_cps.cli import arguments

    env = {**_empty_environment(), "PROTEGO_BUILD_COMMIT": "0123ABCD"}
    result = _launch_in_subprocess("pipeline", ["--version"], env)
    assert result.stdout.strip().endswith("(commit 0123abcd)")
    # Something that is not a commit id is left out, not printed.
    env["PROTEGO_BUILD_COMMIT"] = "not a commit; rm -rf"
    result = _launch_in_subprocess("pipeline", ["--version"], env)
    assert "commit" not in result.stdout and result.returncode == 0
    assert arguments.version_text("x").startswith("x ")


@pytest.mark.parametrize("rounds", ["0", "-1", "-5", "many"])
def test_the_generator_refuses_rounds_that_send_nothing(rounds):
    result = _launch_in_subprocess("generate", ["--rounds", rounds], _empty_environment())
    assert result.returncode == 2
    assert "--rounds" in result.stderr and "Traceback" not in result.stderr


@pytest.mark.parametrize(
    "argv",
    [*([command] for command in COMMANDS), ["models", "convert"]],
)
def test_the_help_of_every_subcommand_says_what_it_does(argv):
    result = _launch_in_subprocess("pipeline", [*argv, "--help"], _empty_environment())
    lines = result.stdout.splitlines()
    usage_end = next(n for n, line in enumerate(lines) if not line.strip())
    rest = [line for line in lines[usage_end:] if line.strip()]
    # A description comes before the options (or the positional arguments).
    assert rest and not rest[0].startswith(("options:", "positional arguments:")), result.stdout


def test_prune_help_says_what_is_deleted_and_how_it_exits():
    result = _launch_in_subprocess("pipeline", ["prune", "--help"], _empty_environment())
    text = " ".join(result.stdout.split())
    assert "records of every layer" in text and "cannot be recovered" in text
    assert "4 database unreachable" in text and "RETENTION_DAYS" in text


@pytest.mark.parametrize("command", ["findings", "incidents"])
def test_the_read_only_commands_say_when_they_read_an_empty_mock_store(command, capsys):
    assert main.main([command]) == 0
    captured = capsys.readouterr()
    assert "DB_MOCK=true: reading an empty in-memory store" in captured.err
    assert "DB_MOCK" not in captured.out


def test_the_help_tests_cover_every_command():
    assert set(COMMANDS) == set(main.COMMANDS)


@pytest.mark.parametrize("command", ["verify-model", "train"])
def test_help_lists_the_database_exit_status(command):
    result = _launch_in_subprocess("pipeline", [command, "--help"], _empty_environment())
    assert "4 database unreachable" in " ".join(result.stdout.split())


def test_scenario_choices_are_the_evaluations_scenarios():
    from protego_cps.cli import arguments
    from protego_cps.detection import adversarial

    assert arguments.SCENARIOS is adversarial.SCENARIOS


def test_argument_errors_need_no_configuration():
    result = _launch_in_subprocess("pipeline", ["nosuch"], _empty_environment())
    assert result.returncode == 2 and "invalid choice: 'nosuch'" in result.stderr
    assert "Configuration error" not in result.stderr


def test_keygen_needs_no_configuration(tmp_path):
    result = _launch_in_subprocess(
        "pipeline", ["keygen", "--out", str(tmp_path / "keys")], _empty_environment()
    )
    assert result.returncode == 0, result.stderr
    private = tmp_path / "keys" / "model_signing_key.pem"
    assert private.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "keys" / "model_signing_key.pub.pem").exists()
    # Its own errors are still one line and exit 2.
    again = _launch_in_subprocess(
        "pipeline",
        ["keygen", "--out", str(tmp_path / "k2"), "--passphrase-file", str(tmp_path / "none")],
        _empty_environment(),
    )
    assert again.returncode == 2
    assert again.stderr.strip().startswith("Configuration error: Cannot read the passphrase file")


@pytest.mark.parametrize("argv", [["migrate"], ["detect"], ["verify-model", "model.skops"]])
def test_commands_that_use_the_configuration_still_require_it(argv):
    result = _launch_in_subprocess("pipeline", argv, _empty_environment())
    assert result.returncode == 2
    assert result.stderr.strip() == (
        "Configuration error: DB_PASSWORD (or DB_PASSWORD_FILE) is required when DB_MOCK is false"
    )


def test_the_launcher_loads_no_configuration():
    code = (
        "import sys; import protego_cps.cli.launcher; "
        "sys.exit('protego_cps.config.settings' in sys.modules)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], env=_empty_environment(), capture_output=True, timeout=60
    )
    assert result.returncode == 0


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
            "import sys; sys.argv = ['x', '--skip-kafka']; "
            "from protego_cps.cli import launcher; sys.exit(launcher.health())",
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
    assert health_check.main(["--skip-kafka"]) == 0


def test_health_check_fails_without_model_dir(runtime_dirs):
    _, log_file = runtime_dirs
    log_file.parent.mkdir()
    assert health_check.main(["--skip-kafka"]) == 1


def test_health_check_fails_without_log_dir(runtime_dirs):
    model_dir, _ = runtime_dirs
    model_dir.mkdir()
    assert health_check.main(["--skip-kafka"]) == 1


def test_health_check_log_dir_not_required_when_file_logging_disabled(runtime_dirs, monkeypatch):
    model_dir, _ = runtime_dirs
    model_dir.mkdir()
    monkeypatch.setitem(health_check.LOGGING, "log_file", "")
    assert health_check.main(["--skip-kafka"]) == 0


# validate setup


def test_validate_setup_creates_runtime_directories(tmp_path, monkeypatch, capsys):
    from protego_cps.config import settings

    monkeypatch.setitem(settings.LOGGING, "log_file", "logs/app.log")
    monkeypatch.chdir(tmp_path)
    assert validate_setup.main([]) == 0
    assert (tmp_path / "models").is_dir()
    assert (tmp_path / "logs").is_dir()
    assert "ALL CHECKS PASSED" in capsys.readouterr().out


def test_validate_setup_reports_unwritable_directory(tmp_path, monkeypatch):
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(validate_setup, "_runtime_dirs", lambda: [str(blocker / "models")])
    assert validate_setup.main([]) == 1


# validate setup: model keys (#96)


def run_validate(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    status = validate_setup.main([])
    return status, capsys.readouterr().out


def test_validate_says_which_commands_would_refuse_without_keys(tmp_path, monkeypatch, capsys):
    status, out = run_validate(tmp_path, monkeypatch, capsys)
    # An unset key is this host's role, not a failure; but nothing claims detect is ready.
    assert status == 0
    assert "protego-cps detect: would refuse to start: MODEL_TRUSTED_KEYS_FILE is required" in out
    assert "protego-cps train: would refuse to start: MODEL_SIGNING_KEY_FILE is required" in out
    assert "MODEL_DIR holds no models yet" in out
    assert "Ready to run" not in out


@pytest.mark.usefixtures("detector_keys")
def test_validate_reports_detect_ready_with_trusted_keys(tmp_path, monkeypatch, capsys):
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "sensor_model.skops").write_bytes(b"")
    status, out = run_validate(tmp_path, monkeypatch, capsys)
    assert status == 0
    assert "MODEL_TRUSTED_KEYS_FILE holds 1 public key(s)" in out
    assert "protego-cps detect: would start" in out
    assert "MODEL_DIR holds 1 model file(s)" in out


@pytest.mark.usefixtures("trainer_keys")
def test_validate_reports_train_ready_with_a_signing_key(tmp_path, monkeypatch, capsys):
    status, out = run_validate(tmp_path, monkeypatch, capsys)
    assert status == 0
    assert "protego-cps train: would start" in out
    assert "protego-cps detect: would refuse to start" in out


@pytest.mark.usefixtures("trainer_keys", "detector_keys")
def test_validate_reports_that_detect_refuses_a_signing_key(tmp_path, monkeypatch, capsys):
    status, out = run_validate(tmp_path, monkeypatch, capsys)
    assert status == 0
    assert "protego-cps train: would start" in out
    assert "protego-cps detect: would refuse to start: MODEL_SIGNING_KEY_FILE is set" in out


@pytest.mark.parametrize("broken", ["missing", "directory", "empty", "garbage", "private"])
def test_validate_fails_on_an_unusable_trusted_keys_file(
    tmp_path, monkeypatch, capsys, key_files, broken
):
    from protego_cps.cli import main as cli

    path = tmp_path / "trusted.pem"
    if broken == "directory":
        path.mkdir()
    elif broken == "empty":
        path.write_bytes(b"")
    elif broken == "garbage":
        path.write_bytes(b"not a key\n")
    elif broken == "private":
        path.write_bytes(key_files.private.read_bytes())
    monkeypatch.setitem(cli.MODEL_KEYS, "trusted_keys_file", str(path))
    status, out = run_validate(tmp_path, monkeypatch, capsys)
    assert status == 1
    assert "error: " in out and "MODEL_TRUSTED_KEYS_FILE" in out
    assert "ALL CHECKS PASSED" not in out
    # Key material is never printed.
    assert "PRIVATE KEY" not in out and "MC4CAQ" not in out


@pytest.mark.parametrize("broken", ["missing", "permissive", "public"])
def test_validate_fails_on_an_unusable_signing_key(
    tmp_path, monkeypatch, capsys, key_files, broken
):
    from protego_cps.cli import main as cli

    path = tmp_path / "signing.pem"
    if broken == "permissive":
        path.write_bytes(key_files.private.read_bytes())
        path.chmod(0o644)
    elif broken == "public":
        path.write_bytes(key_files.public_pem)
        path.chmod(0o600)
    monkeypatch.setitem(cli.MODEL_KEYS, "signing_key_file", str(path))
    status, out = run_validate(tmp_path, monkeypatch, capsys)
    assert status == 1
    assert "error: " in out and "MODEL_SIGNING_KEY_FILE" in out
    assert "PRIVATE KEY" not in out


def test_validate_help_lists_its_exit_status(capsys):
    with pytest.raises(SystemExit) as exit_info:
        validate_setup.main(["--help"])
    assert exit_info.value.code == 0
    assert "Exit status: 0" in capsys.readouterr().out


# data generator


def test_generator_rounds_are_valid_consumer_input():
    import json

    import numpy as np

    from protego_cps.ingestion.consumer import parse_message

    rng = np.random.default_rng(0)
    for _ in range(200):
        for layer, payload in generate_test_data.build_round(rng, anomaly_rate=0.5).items():
            raw = json.dumps(payload).encode()
            assert parse_message(layer, raw, 65536)


def test_generator_anomaly_rate_zero_sends_only_normal():
    import numpy as np

    rng = np.random.default_rng(1)
    rounds = [generate_test_data.build_round(rng, 0.0) for _ in range(100)]
    assert {p["scenario"] for r in rounds for p in r.values()} == {"normal"}


def test_generator_injects_anomalies_at_rate_one():
    import numpy as np

    from protego_cps import synthetic

    rng = np.random.default_rng(2)
    rounds = [generate_test_data.build_round(rng, 1.0) for _ in range(100)]
    for r in rounds:
        assert any(p["scenario"] != "normal" for p in r.values())
    assert any(all(p["scenario"] == synthetic.COORDINATED for p in r.values()) for r in rounds)


def test_send_test_data_publishes_to_layer_topics(monkeypatch):
    sent = []

    class FakeProducer:
        async def start(self):
            pass

        async def send(self, topic, value):
            sent.append((topic, value))

        async def flush(self):
            pass

        async def stop(self):
            pass

    monkeypatch.setattr(generate_test_data, "create_producer", FakeProducer)
    asyncio.run(generate_test_data.send_test_data(interval=0.001, seed=0, rounds=2))
    assert [t for t, _ in sent] == ["sensor_data", "network_data", "app_data"] * 2


@pytest.mark.parametrize(
    "argv", [["--anomaly-rate", "1.5"], ["--anomaly-rate", "-0.1"], ["--interval", "0"]]
)
def test_generator_rejects_invalid_arguments(argv):
    with pytest.raises(SystemExit):
        generate_test_data.parse_args(argv)


@pytest.mark.usefixtures("restore_root_logging")
def test_generator_returns_error_code_when_kafka_unavailable(monkeypatch):
    async def fail(*_args):
        raise KafkaConnectionError("unreachable")

    monkeypatch.setattr(generate_test_data, "send_test_data", fail)
    assert generate_test_data.main([]) == 1


@pytest.mark.usefixtures("restore_root_logging")
def test_generator_exits_cleanly_on_interrupt(monkeypatch):
    async def interrupt(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(generate_test_data, "send_test_data", interrupt)
    assert generate_test_data.main([]) == 0


# protego-cps commands


def _normal_history(storage, end, rows=200, seed=0):
    import numpy as np

    from protego_cps import synthetic
    from protego_cps.layers import LAYERS

    rng = np.random.default_rng(seed)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = end - timedelta(minutes=rows - i)
        storage.insert_records(layer, records)


def test_parse_args_requires_command():
    with pytest.raises(SystemExit) as info:
        main.parse_args([])
    assert info.value.code == 2


@pytest.mark.usefixtures("restore_root_logging")
def test_invalid_log_level_is_a_configuration_error(monkeypatch, capsys):
    monkeypatch.setitem(main.LOGGING, "log_level", "loud")
    assert main.main(["evaluate", "--windows", "5"]) == 2
    assert "Invalid LOG_LEVEL" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.parametrize(
    "command, setting",
    [
        (["train"], "MODEL_SIGNING_KEY_FILE"),
        (["models", "convert"], "MODEL_SIGNING_KEY_FILE"),
        (["detect"], "MODEL_TRUSTED_KEYS_FILE"),
    ],
)
def test_model_commands_require_their_keys(capsys, command, setting):
    assert main.main(command) == 2
    assert setting in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_prints_report_without_signing_key(monkeypatch, capsys):
    import json

    assert main.main(["evaluate", "--windows", "20"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert set(report["layers"]) == {"sensor", "network", "application"}


def test_train_models_writes_signed_models(runtime_dirs, storage):
    model_dir, _ = runtime_dirs
    now = datetime(2026, 1, 2)
    _normal_history(storage, now)
    bundles = main.train_models(storage, SIGNER, now=now)
    assert set(bundles) == {"sensor", "network", "application"}
    for layer in bundles:
        assert (model_dir / f"{layer}_model.skops").exists()
        assert (model_dir / f"{layer}_model.skops.manifest.json").exists()
        assert bundles[layer]["train_rows"] == 200


def test_train_models_uses_only_the_training_window(runtime_dirs, storage, monkeypatch):
    now = datetime(2026, 1, 2)
    monkeypatch.setitem(main.SERVICE, "train_window_hours", 1.0)
    _normal_history(storage, now, rows=200)
    bundles = main.train_models(storage, SIGNER, now=now)
    # Records are one minute apart, so a one-hour window holds 60 of them.
    assert bundles["sensor"]["train_rows"] == 60


def test_train_refuses_when_a_layer_lacks_data(runtime_dirs, storage):
    model_dir, _ = runtime_dirs
    now = datetime(2026, 1, 2)
    _normal_history(storage, now, rows=200)
    storage.clear()
    _normal_history(storage, now, rows=10)
    with pytest.raises(main.TrainingDataError, match="need 50"):
        main.train_models(storage, SIGNER, now=now)
    # Nothing is written when any layer is short.
    assert not model_dir.exists() or not list(model_dir.iterdir())


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.usefixtures("trainer_keys")
def test_train_command_exit_codes(runtime_dirs, storage):
    assert main.main(["train"]) == 1
    _normal_history(storage, datetime.now(UTC).replace(tzinfo=None))
    assert main.main(["train"]) == 0


@pytest.mark.usefixtures("restore_root_logging")
def test_demo_detects_injected_coordinated_attacks(runtime_dirs, capsys):
    import json

    assert main.main(["demo", "--seed", "0"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["coordinated_injected"] > 0
    assert summary["coordinated_detected"] == summary["coordinated_injected"]


@pytest.mark.usefixtures("restore_root_logging")
def test_demo_refuses_outside_mock_mode(runtime_dirs, monkeypatch):
    monkeypatch.setitem(main.DATABASE, "mock", False)
    assert main.main(["demo"]) == 2


def test_detect_forever_stops_when_a_task_fails(storage):
    class FailingService:
        def run_cycle(self):
            raise RuntimeError("database down")

    with pytest.raises(ExceptionGroup) as info:
        asyncio.run(main.detect_forever(storage, ingest=False, service=FailingService()))
    assert isinstance(info.value.exceptions[0], RuntimeError)


def test_detect_forever_runs_cycles_until_cancelled(storage, monkeypatch):
    monkeypatch.setitem(main.SERVICE, "detect_interval_seconds", 0.01)
    calls = []

    class CountingService:
        def run_cycle(self):
            calls.append(1)
            return [], False

    async def run_briefly():
        task = asyncio.create_task(
            main.detect_forever(storage, ingest=False, service=CountingService())
        )
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run_briefly())
    assert len(calls) >= 3


@pytest.mark.usefixtures("restore_root_logging")
def test_run_detect_exit_codes(storage, monkeypatch):
    async def fail(*_args, **_kwargs):
        raise ExceptionGroup("tasks failed", [RuntimeError("boom")])

    monkeypatch.setattr(main, "detect_forever", fail)
    assert asyncio.run(main._run_detect(False, TRUSTED)) == 1

    async def cancelled(*_args, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(main, "detect_forever", cancelled)
    assert asyncio.run(main._run_detect(False, TRUSTED)) == 0


# ingest


def test_ingest_parses_layers():
    assert main.parse_args(["ingest"]).layer is None
    args = main.parse_args(["ingest", "--layer", "sensor", "--layer", "network"])
    assert args.layer == ["sensor", "network"]
    with pytest.raises(SystemExit) as info:
        main.parse_args(["ingest", "--layer", "plc"])
    assert info.value.code == 2


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["ingest"], ("sensor", "network", "application")),
        (
            ["ingest", "--layer", "network", "--layer", "sensor", "--layer", "network"],
            ("network", "sensor"),
        ),
    ],
)
def test_ingest_runs_selected_layers_without_signing_key(monkeypatch, argv, expected):
    monkeypatch.setitem(main.STATUS, "port", 0)
    seen = []

    async def cancelled(_storage, layers):
        seen.append(layers)
        raise asyncio.CancelledError

    monkeypatch.setattr(main, "ingest_forever", cancelled)
    assert main.main(argv) == 0
    assert seen == [expected]


@pytest.mark.usefixtures("restore_root_logging")
def test_run_ingest_exit_codes(monkeypatch):
    monkeypatch.setitem(main.STATUS, "port", 0)

    async def fail(*_args, **_kwargs):
        raise ExceptionGroup("tasks failed", [KafkaConnectionError("unreachable")])

    monkeypatch.setattr(main, "ingest_forever", fail)
    assert asyncio.run(main._run_ingest(("sensor",))) == 1

    async def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "ingest_forever", interrupted)
    assert main.main(["ingest"]) == 0


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_ingest_stops_cleanly_on_sigterm(monkeypatch):
    monkeypatch.setitem(main.STATUS, "port", 0)
    stopped = []

    async def forever(_storage, _layers):
        loop = asyncio.get_running_loop()
        loop.call_later(0.05, os.kill, os.getpid(), signal.SIGTERM)
        try:
            await asyncio.Event().wait()
        finally:
            stopped.append(True)

    monkeypatch.setattr(main, "ingest_forever", forever)
    assert main.main(["ingest"]) == 0
    assert stopped == [True]


def test_ingest_forever_consumes_only_selected_layers(storage, monkeypatch):
    topics = []

    class OneShotConsumer:
        def __init__(self, topic):
            topics.append(topic)

        async def start(self):
            pass

        async def stop(self):
            pass

        async def commit(self):
            pass

        async def getmany(self, timeout_ms, max_records):
            raise asyncio.CancelledError

    from protego_cps import kafka_client

    monkeypatch.setattr(kafka_client, "create_consumer", OneShotConsumer)
    # Each consumer ends as if cancelled, which ends the task group.
    asyncio.run(main.ingest_forever(storage, ("sensor", "application")))
    assert sorted(topics) == ["app_data", "sensor_data"]


def test_ingest_forever_stops_when_a_consumer_fails(storage, monkeypatch):
    class Unreachable:
        def __init__(self, topic):
            pass

        async def start(self):
            raise KafkaConnectionError("unreachable")

        async def stop(self):
            pass

    from protego_cps import kafka_client

    monkeypatch.setattr(kafka_client, "create_consumer", Unreachable)
    with pytest.raises(ExceptionGroup) as info:
        asyncio.run(main.ingest_forever(storage, ("sensor",)))
    assert isinstance(info.value.exceptions[0], KafkaConnectionError)


@pytest.mark.parametrize("layer", ["sensor", "network", "application"])
def test_layer_ingestion_module_reports_configuration_errors(layer):
    module = f"protego_cps.ingestion.ingest_{layer}_data"
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("DB_", "KAFKA_", "MODEL_"))}
    clean["DB_PASSWORD"] = "secure_password"
    result = subprocess.run(
        [sys.executable, "-m", module], env=clean, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 2
    assert result.stderr.strip() == (
        "Configuration error: DB_PASSWORD is set to a placeholder value; choose a real password"
    )


# migrate and prune


class RecordingStorage:
    def __init__(self, inner):
        self.inner = inner
        self.migrations = 0
        self.deleted_before = []

    def migrate(self):
        self.migrations += 1
        return []

    def delete_before(self, cutoff):
        self.deleted_before.append(cutoff)
        return self.inner.delete_before(cutoff)

    def __getattr__(self, name):
        return getattr(self.inner, name)


@pytest.fixture
def recording_storage(storage, monkeypatch):
    from protego_cps import storage as storage_module

    recording = RecordingStorage(storage)
    storage_module.set_storage(recording)
    return recording


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_train_applies_migrations_when_enabled(runtime_dirs, recording_storage, monkeypatch):
    monkeypatch.setitem(main.DATABASE, "auto_migrate", True)
    main.main(["train"])
    assert recording_storage.migrations == 1


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_train_skips_migrations_when_disabled(runtime_dirs, recording_storage, monkeypatch):
    monkeypatch.setitem(main.DATABASE, "auto_migrate", False)
    main.main(["train"])
    assert recording_storage.migrations == 0


@pytest.mark.usefixtures("restore_root_logging")
def test_migrate_command(recording_storage, monkeypatch):
    monkeypatch.setitem(main.DATABASE, "mock", False)
    assert main.main(["migrate"]) == 0
    assert recording_storage.migrations == 1


@pytest.mark.usefixtures("restore_root_logging")
def test_prune_command(recording_storage):
    old = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=10)
    recording_storage.insert_records("application", [{"timestamp": old, "log_1": 1, "log_2": 2}])
    recording_storage.insert_records("application", [{"log_1": 1, "log_2": 2}])
    assert main.main(["prune", "--days", "7"]) == 0
    assert recording_storage.count("application") == 1


@pytest.mark.usefixtures("restore_root_logging")
def test_prune_requires_days(recording_storage, monkeypatch):
    monkeypatch.setitem(main.SERVICE, "retention_days", 0.0)
    assert main.main(["prune"]) == 2
    monkeypatch.setitem(main.SERVICE, "retention_days", 30.0)
    assert main.main(["prune"]) == 0
    assert len(recording_storage.deleted_before) == 1


def test_prune_argument_must_be_positive():
    with pytest.raises(SystemExit):
        main.parse_args(["prune", "--days", "0"])


def test_detection_loop_prunes_when_retention_is_set(recording_storage, monkeypatch):
    monkeypatch.setitem(main.SERVICE, "detect_interval_seconds", 0.01)
    monkeypatch.setitem(main.SERVICE, "retention_days", 30.0)

    class IdleService:
        def run_cycle(self):
            return [], False

    async def run_briefly():
        task = asyncio.create_task(
            main.detect_forever(recording_storage, ingest=False, service=IdleService())
        )
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run_briefly())
    # Pruning runs at most once an hour.
    assert len(recording_storage.deleted_before) == 1


def test_generator_tags_sources():
    import numpy as np

    messages = generate_test_data.build_round(np.random.default_rng(0), 0.0, "device-2")
    assert {m["source_id"] for m in messages.values()} == {"device-2"}
    untagged = generate_test_data.build_round(np.random.default_rng(0), 0.0)
    assert not any("source_id" in m for m in untagged.values())


def test_generator_sends_every_layer_per_source(monkeypatch):
    sent = []

    class FakeProducer:
        async def start(self):
            pass

        async def send(self, topic, value):
            sent.append((topic, value["source_id"]))

        async def flush(self):
            pass

        async def stop(self):
            pass

    monkeypatch.setattr(generate_test_data, "create_producer", FakeProducer)
    asyncio.run(generate_test_data.send_test_data(interval=0.001, seed=0, rounds=1, sources=2))
    assert sorted(sent) == sorted(
        (topic, f"device-{i}")
        for i in (1, 2)
        for topic in ("sensor_data", "network_data", "app_data")
    )


@pytest.mark.usefixtures("restore_root_logging", "detector_keys")
def test_detect_runs_without_signal_handler_support(storage, monkeypatch):
    # Windows event loops raise NotImplementedError for add_signal_handler.
    def unsupported(self, *args):
        raise NotImplementedError

    unix_loop = getattr(asyncio, "unix_events", None)
    if unix_loop is not None:
        monkeypatch.setattr(unix_loop._UnixSelectorEventLoop, "add_signal_handler", unsupported)
    monkeypatch.setitem(main.STATUS, "port", 0)

    async def cancelled(*_args, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(main, "detect_forever", cancelled)
    assert main.main(["detect", "--no-ingest"]) == 0


@pytest.mark.usefixtures("restore_root_logging", "detector_keys")
def test_detect_handles_keyboard_interrupt(storage, monkeypatch):
    monkeypatch.setitem(main.STATUS, "port", 0)

    async def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "detect_forever", interrupted)
    assert main.main(["detect", "--no-ingest"]) == 0
