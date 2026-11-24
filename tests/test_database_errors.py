"""One-shot commands report an unreachable database in one line, exit 4 (#77)."""

import socket

import pytest
from test_provenance import model_dir, trained  # noqa: F401 (fixtures)

from protego_cps.cli import main
from protego_cps.config import settings
from protego_cps.config.settings import load_settings
from protego_cps.detection.anomaly_detection import model_path
from protego_cps.storage import set_storage

PASSWORD = "pw-that-must-never-print-9f3a"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def unreachable(monkeypatch):
    """Point the CLI at a PostgreSQL server that is not there."""
    port = free_port()
    for key, value in {
        "mock": False,
        "host": "127.0.0.1",
        "port": port,
        "user": "protego",
        "password": PASSWORD,
        "db_name": "cps_data",
    }.items():
        monkeypatch.setitem(settings.DATABASE, key, value)
    set_storage(None)
    yield port
    set_storage(None)


def assert_one_line(capsys, port):
    captured = capsys.readouterr()
    lines = captured.err.strip().splitlines()
    # One error line, the last: earlier lines are the command's ordinary log.
    errors = [line for line in lines if "error" in line.lower()]
    assert errors == lines[-1:], captured.err
    assert lines[-1].startswith("Database error: cannot use the database 'cps_data'")
    assert f"127.0.0.1:{port}" in lines[-1]
    assert "Traceback" not in captured.err
    assert PASSWORD not in captured.err + captured.out


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.parametrize("argv", [["migrate"], ["prune", "--days", "7"], ["roles"]])
def test_one_shot_commands_report_an_unreachable_database(argv, unreachable, capsys):
    assert main.main(argv) == main.EXIT_DATABASE == 4
    assert_one_line(capsys, unreachable)


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_train_reports_an_unreachable_database(unreachable, capsys):
    assert main.main(["train"]) == 4
    assert_one_line(capsys, unreachable)


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.parametrize("extra", [[], ["--reproduce"]])
def test_checking_a_model_tells_an_unreachable_database_apart(
    trained,  # noqa: F811
    extra,
    monkeypatch,
    capsys,
):
    path = model_path(str(trained), "sensor")
    port = free_port()
    for key, value in {
        "mock": False,
        "host": "127.0.0.1",
        "port": port,
        "password": PASSWORD,
    }.items():
        monkeypatch.setitem(settings.DATABASE, key, value)
    set_storage(None)
    argv = ["train", "--reproduce", path] if extra else ["verify-model", path]
    # Distinct from 0 (unchanged), 1 (changed or invalid) and 3 (cannot check).
    assert main.main(argv) == 4
    assert_one_line(capsys, port)
    set_storage(None)


def test_a_password_from_a_file_is_never_printed(tmp_path, monkeypatch):
    secret = tmp_path / "db_password"
    secret.write_text(PASSWORD + "\n")
    loaded = load_settings({"DB_PASSWORD_FILE": str(secret)})
    assert loaded.database["password"] == PASSWORD
    for key, value in loaded.database.items():
        monkeypatch.setitem(settings.DATABASE, key, value)
    # Should a driver ever echo the password, it is removed; only the first line is kept.
    error = Exception(f'connection failed: password "{PASSWORD}" was rejected\nsecond line')
    message = main._database_error(error)
    assert PASSWORD not in message and "***" in message
    assert "second line" not in message


@pytest.mark.usefixtures("restore_root_logging")
def test_programming_errors_keep_their_tracebacks(monkeypatch):
    def broken(args):
        raise KeyError("a bug")

    monkeypatch.setitem(main.COMMANDS, "migrate", broken)
    with pytest.raises(KeyError):
        main.main(["migrate"])


@pytest.mark.usefixtures("restore_root_logging", "detector_keys")
@pytest.mark.parametrize(
    "argv, name",
    [(["ingest"], "Ingestion service"), (["detect"], "Detection service")],
)
def test_services_report_an_unreachable_database_at_start(argv, name, unreachable, capsys):
    """Issue #128: one line and exit 1 for the supervisor, as when it is lost while running."""
    assert main.main(argv) == main.EXIT_FAILURE == 1
    captured = capsys.readouterr()
    errors = [line for line in captured.err.splitlines() if "ERROR" in line]
    assert len(errors) == 1, captured.err
    assert f"{name} could not start: cannot use the database 'cps_data'" in errors[0]
    assert f"127.0.0.1:{unreachable} as 'protego'" in errors[0]
    assert "Traceback" not in captured.err
    assert PASSWORD not in captured.err + captured.out
