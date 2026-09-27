import importlib
import logging

import pytest

from protego_cps.config import settings
from protego_cps.storage.mock_database import mock_db


def _clear_mock_db():
    for store in (
        mock_db.sensor_data,
        mock_db.network_data,
        mock_db.application_data,
        mock_db.anomalies,
    ):
        store.clear()


@pytest.fixture(autouse=True)
def clean_mock_db():
    """Give every test an empty in-memory store."""
    _clear_mock_db()
    yield
    _clear_mock_db()


@pytest.fixture
def reload_settings(monkeypatch):
    """
    Reload the settings module under a modified environment.

    Settings are read at import time, so each call applies the given
    environment and re-executes the module. The original module state is
    restored afterwards so other tests see the defaults.
    """
    managed = [
        "DB_HOST",
        "DB_PORT",
        "DB_USER",
        "DB_PASSWORD",
        "DB_NAME",
        "DB_MOCK",
        "KAFKA_BOOTSTRAP_SERVERS",
        "KAFKA_TOPIC_SENSOR",
        "KAFKA_TOPIC_NETWORK",
        "KAFKA_TOPIC_APP",
        "LOG_FILE",
        "LOG_LEVEL",
        "MODEL_DIR",
    ]

    def _reload(**env):
        for name in managed:
            monkeypatch.delenv(name, raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return importlib.reload(settings)

    yield _reload
    monkeypatch.undo()
    importlib.reload(settings)


@pytest.fixture
def restore_root_logging():
    """Restore the root logger after tests that reconfigure logging."""
    root = logging.getLogger()
    handlers = root.handlers[:]
    level = root.level
    yield
    for handler in root.handlers[:]:
        if handler not in handlers:
            handler.close()
    root.handlers[:] = handlers
    root.setLevel(level)
