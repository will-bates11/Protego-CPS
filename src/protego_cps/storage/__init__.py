"""
Storage backends for layer records and detection results.

Both backends implement the same methods (see Storage), including the
detection checkpoint: save_cycle stores a cycle's findings and the checkpoint
in one transaction, and load_checkpoint reads it back. get_storage() returns the process-wide
backend selected by DB_MOCK.
"""

import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any, Protocol

import pandas as pd

from protego_cps.findings import StoredFinding

# Kafka coordinates stored with each record; a record already stored with the
# same coordinates is not stored again.
KAFKA_COLUMNS = ("kafka_topic", "kafka_partition", "kafka_offset", "kafka_timestamp")


class LeaseLost(Exception):
    """A shard's lease is held by another detection instance now (see detection.leases)."""


# merge(stored finding, new finding) -> merged finding, or None if unchanged.
MergeFunction = Callable[[dict[str, Any], dict[str, Any]], dict[str, Any] | None]


class Storage(Protocol):
    """The interface both storage backends implement."""

    def insert_records(self, layer: str, records: Iterable[Mapping[str, Any]]) -> int: ...

    def fetch_records(
        self,
        layer: str,
        since: datetime | None = None,
        until: datetime | None = None,
        after_id: int | None = None,
        limit: int | None = None,
        max_id: int | None = None,
        shard: int | None = None,
    ) -> pd.DataFrame: ...

    def fetch_latest_per_source(
        self,
        layer: str,
        depth: int,
        after_id: int,
        max_id: int,
        before: datetime | None = None,
        max_sources: int | None = None,
        shard: int | None = None,
    ) -> pd.DataFrame: ...

    def insert_anomalies(self, anomalies: Iterable[Mapping[str, Any]]) -> None: ...

    def save_cycle(
        self,
        anomalies: Iterable[Mapping[str, Any]],
        checkpoint: Mapping[str, Any],
        scope: str = "default",
        merge: MergeFunction | None = None,
        incident_gap_seconds: float | None = None,
        fence: tuple[int, int | None] | None = None,
    ) -> list[StoredFinding]: ...

    def load_checkpoint(self, scope: str = "default") -> dict[str, Any] | None: ...

    def checkpoint_times(self) -> dict[str, datetime]: ...

    def list_incidents(self, source_id: str | None = None) -> list[dict[str, Any]]: ...

    def recent_findings(
        self,
        limit: int,
        since: datetime | None = None,
        severities: Sequence[str] | None = None,
        source_id: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def recent_incidents(
        self,
        limit: int,
        since: datetime | None = None,
        severities: Sequence[str] | None = None,
        source_id: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def incident_alerts(self, incident_id: str) -> list[dict[str, Any]]: ...

    def detection_progress(self) -> dict[str, Any]: ...

    def max_record_ids(self) -> dict[str, int]: ...

    def active_buckets(
        self, layer: str, after: datetime, until: datetime, hop_seconds: float
    ) -> set[datetime]: ...

    # Leases of sharded detection (see protego_cps.detection.leases).

    def join_detection(self, owner: str, lease_seconds: float) -> int: ...

    def renew_leases(
        self, owner: str, held: Mapping[int, int], lease_seconds: float
    ) -> set[int]: ...

    def claim_leases(self, owner: str, count: int, lease_seconds: float) -> dict[int, int]: ...

    def release_leases(self, owner: str, held: Mapping[int, int]) -> None: ...

    def leave_detection(self, owner: str) -> None: ...

    def unowned_shards(self, longer_than_seconds: float) -> int: ...

    def pending_alerts(
        self, exporter: str, severities: Iterable[str], limit: int = 100
    ) -> list[dict[str, Any]]: ...

    def mark_alert_delivered(
        self, exporter: str, finding_id: str, revision: int, status: str = "published"
    ) -> None: ...

    def expire_alerts(self, exporter: str, severities: Iterable[str], before: datetime) -> int: ...

    def alert_backlog(
        self, exporter: str, severities: Iterable[str]
    ) -> tuple[int, datetime | None]: ...

    def delete_before(self, cutoff: datetime) -> int: ...

    def migrate(self) -> list[str]: ...

    def count(self, layer: str) -> int: ...

    def close(self) -> None: ...


_lock = threading.Lock()
_storage: Storage | None = None


def create_storage(
    database: dict[str, Any] | None = None, ingestion: dict[str, Any] | None = None
) -> Storage:
    """Create a new backend from settings (defaults to the process configuration)."""
    from protego_cps.config.settings import CLASS_FEATURES, DATABASE, FEATURES, INGESTION
    from protego_cps.feature_config import stored_fields

    database = DATABASE if database is None else database
    ingestion = INGESTION if ingestion is None else ingestion
    # Device classes with their own fields store and read those too.
    fields = stored_fields(FEATURES, CLASS_FEATURES)
    if database["mock"]:
        from protego_cps.storage.mock_database import MockStorage

        return MockStorage(max_rows=ingestion["mock_max_rows"], fields=fields)

    from protego_cps.storage.postgres import PostgresStorage

    return PostgresStorage(database, fields=fields)


def get_storage() -> Storage:
    """Return the shared backend, creating it on first use."""
    global _storage
    with _lock:
        if _storage is None:
            _storage = create_storage()
        return _storage


def set_storage(storage: Storage | None) -> None:
    """Replace the shared backend (used by tests and the demo command)."""
    global _storage
    with _lock:
        _storage = storage
