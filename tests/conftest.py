import logging
import os

import pytest

# Settings are validated when first imported, so the test environment must be
# in place before any protego_cps module loads. Tests that exercise parsing
# call load_settings() with their own mapping instead.
os.environ["DB_MOCK"] = "true"
os.environ["MODEL_SIGNING_KEY"] = "test-signing-key-0123456789abcdef"
os.environ["LOG_FILE"] = ""

from protego_cps.storage.mock_database import mock_db  # noqa: E402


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
