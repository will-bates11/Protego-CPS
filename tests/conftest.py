import logging
import os

import pytest

# Settings are validated when first imported, so the test environment must be
# in place before any protego_cps module loads. Tests that exercise parsing
# call load_settings() with their own mapping instead.
os.environ["DB_MOCK"] = "true"
os.environ["MODEL_SIGNING_KEY"] = "test-signing-key-0123456789abcdef"
os.environ["LOG_FILE"] = ""

from protego_cps import metrics  # noqa: E402
from protego_cps.storage import set_storage  # noqa: E402
from protego_cps.storage.mock_database import MockStorage  # noqa: E402


@pytest.fixture(autouse=True)
def reset_metrics():
    metrics.reset()
    yield
    metrics.reset()


@pytest.fixture(autouse=True)
def storage():
    """Give every test its own empty in-memory store as the shared backend."""
    store = MockStorage(max_rows=10_000)
    set_storage(store)
    yield store
    set_storage(None)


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
