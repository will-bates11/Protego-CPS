import logging
import logging.handlers

import pytest

from protego_cps.logging_setup import configure_logging

pytestmark = pytest.mark.usefixtures("restore_root_logging")


def test_stderr_only_when_no_log_file():
    configure_logging("INFO", None)
    root = logging.getLogger()
    assert root.level == logging.INFO
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0], logging.StreamHandler)


def test_empty_log_file_disables_file_handler():
    configure_logging("INFO", "")
    assert not any(isinstance(h, logging.FileHandler) for h in logging.getLogger().handlers)


def test_creates_missing_log_directory(tmp_path):
    log_file = tmp_path / "nested" / "dir" / "app.log"
    configure_logging("DEBUG", str(log_file))

    logging.getLogger("protego_cps.test").info("hello")
    for handler in logging.getLogger().handlers:
        handler.flush()

    assert log_file.exists()
    content = log_file.read_text()
    assert "INFO protego_cps.test: hello" in content
    file_handlers = [
        h
        for h in logging.getLogger().handlers
        if isinstance(h, logging.handlers.RotatingFileHandler)
    ]
    assert len(file_handlers) == 1
    assert file_handlers[0].maxBytes > 0


def test_log_file_in_current_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    configure_logging("INFO", "app.log")
    assert (tmp_path / "app.log").exists()


def test_writes_to_stderr(capsys):
    configure_logging("WARNING", None)
    logging.getLogger("protego_cps.test").warning("visible")
    logging.getLogger("protego_cps.test").info("hidden")
    err = capsys.readouterr().err
    assert "WARNING protego_cps.test: visible" in err
    assert "hidden" not in err


@pytest.mark.parametrize("level", ["debug", " Info ", "WARNING"])
def test_level_names_are_case_insensitive(level):
    configure_logging(level, None)
    assert logging.getLogger().level == logging.getLevelNamesMapping()[level.strip().upper()]


@pytest.mark.parametrize("level", ["loud", "", "10x"])
def test_invalid_level_rejected(level):
    with pytest.raises(ValueError, match="Invalid LOG_LEVEL"):
        configure_logging(level, None)


def test_reconfiguring_replaces_handlers(tmp_path):
    configure_logging("INFO", str(tmp_path / "a.log"))
    configure_logging("INFO", None)
    assert len(logging.getLogger().handlers) == 1


def _own_handlers():
    return [
        handler
        for name in ("", "protego_cps")
        for handler in logging.getLogger(name).handlers
        if not type(handler).__module__.startswith("_pytest")
    ]


def test_a_test_that_configures_logging():
    """The first half of the test below: leaves handlers for the fixture to remove."""
    configure_logging("DEBUG", None)
    logging.getLogger("protego_cps").addHandler(logging.NullHandler())
    assert len(_own_handlers()) == 2


def test_the_next_test_finds_no_handler_left_by_it(capsys):
    """
    Issue #149: every test gets the loggers as they were before the previous
    one, so no handler is left writing to a stream pytest has closed.
    """
    assert _own_handlers() == []
    logging.getLogger("protego_cps.test").error("after a test that configured logging")
    assert "Logging error" not in capsys.readouterr().err
