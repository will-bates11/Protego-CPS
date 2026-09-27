"""
Storage backends for layer records and detection results.

Both backends implement the same methods: insert_records, fetch_records,
insert_anomalies, count and close. get_storage() returns the process-wide
backend selected by DB_MOCK.
"""

import threading

_lock = threading.Lock()
_storage = None


def create_storage(database=None, ingestion=None):
    """Create a new backend from settings (defaults to the process configuration)."""
    from protego_cps.config.settings import DATABASE, INGESTION

    database = DATABASE if database is None else database
    ingestion = INGESTION if ingestion is None else ingestion
    if database["mock"]:
        from protego_cps.storage.mock_database import MockStorage

        return MockStorage(max_rows=ingestion["mock_max_rows"])

    from protego_cps.storage.postgres import PostgresStorage

    return PostgresStorage(database)


def get_storage():
    """Return the shared backend, creating it on first use."""
    global _storage
    with _lock:
        if _storage is None:
            _storage = create_storage()
        return _storage


def set_storage(storage):
    """Replace the shared backend (used by tests and the demo command)."""
    global _storage
    with _lock:
        _storage = storage
