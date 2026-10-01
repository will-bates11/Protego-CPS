import logging
import os
from types import SimpleNamespace

import pytest

# Settings are validated when first imported, so the test environment must be
# in place before any protego_cps module loads. Tests that exercise parsing
# call load_settings() with their own mapping instead.
os.environ["DB_MOCK"] = "true"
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


@pytest.fixture
def key_files(tmp_path):
    """A model signing key pair on disk: private key (0600) and trusted keys file."""
    from protego_cps.model_signing import generate_key_pair

    private_pem, public_pem, key_id = generate_key_pair()
    directory = tmp_path / "keys"
    directory.mkdir()
    private = directory / "model_signing_key.pem"
    private.write_bytes(private_pem)
    private.chmod(0o600)
    trusted = directory / "trusted_keys.pem"
    trusted.write_bytes(public_pem)
    return SimpleNamespace(private=private, trusted=trusted, key_id=key_id, public_pem=public_pem)


@pytest.fixture
def trainer_keys(key_files, monkeypatch):
    """Configure the CLI as the trainer: MODEL_SIGNING_KEY_FILE only."""
    from protego_cps.cli import main

    monkeypatch.setitem(main.MODEL_KEYS, "signing_key_file", str(key_files.private))
    return key_files


@pytest.fixture
def detector_keys(key_files, monkeypatch):
    """Configure the CLI as the detection service: MODEL_TRUSTED_KEYS_FILE only."""
    from protego_cps.cli import main

    monkeypatch.setitem(main.MODEL_KEYS, "trusted_keys_file", str(key_files.trusted))
    return key_files


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """With TEST_NO_SKIPS set (as `make test` does), a skipped test fails the run."""
    outcome = yield
    report = outcome.get_result()
    if os.environ.get("TEST_NO_SKIPS") and report.skipped and not hasattr(report, "wasxfail"):
        reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else report.longrepr
        report.outcome = "failed"
        report.longrepr = f"Skipped, but TEST_NO_SKIPS is set: {reason}"
