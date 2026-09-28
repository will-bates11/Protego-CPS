"""
In-memory storage for development and tests (DB_MOCK=true).

Data lives only in the current process and is lost on exit. Each layer
keeps at most MOCK_MAX_ROWS records; the oldest are dropped first so a
long-running process cannot grow without bound.
"""

import itertools
import json
import threading
from collections import deque
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

import pandas as pd

from protego_cps.layers import DEFAULT_SOURCE_ID, FIELDS, check_layer


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


class MockStorage:
    def __init__(self, max_rows=100_000, fields=None):
        """
        :param fields: Mapping of layer to its measurement field names (defaults to
            the built-in fields).
        """
        self.max_rows = max_rows
        self.fields = {layer: tuple(names) for layer, names in (fields or FIELDS).items()}
        self._lock = threading.Lock()
        self._ids = {layer: itertools.count(1) for layer in FIELDS}
        self._rows: dict[str, deque[dict[str, Any]]] = {
            layer: deque(maxlen=max_rows) for layer in FIELDS
        }
        self._anomaly_ids = itertools.count(1)
        self.anomalies: deque[dict[str, Any]] = deque(maxlen=max_rows)
        self.checkpoints: dict[str, dict[str, Any]] = {}

    def insert_records(self, layer: str, records: Iterable[Mapping[str, Any]]) -> None:
        """
        Store validated records for a layer.
        :param records: Dicts with the layer's fields and optional naive UTC
            "timestamp" and "source_id".
        """
        check_layer(layer)
        with self._lock:
            for record in records:
                row = {
                    "id": next(self._ids[layer]),
                    "timestamp": record.get("timestamp") or _utcnow(),
                    "source_id": record.get("source_id") or DEFAULT_SOURCE_ID,
                }
                row["measurements"] = {
                    name: float(record[name]) for name in self.fields[layer] if name in record
                }
                self._rows[layer].append(row)

    def fetch_records(
        self,
        layer: str,
        since: datetime | None = None,
        until: datetime | None = None,
        after_id: int | None = None,
        limit: int | None = None,
        max_id: int | None = None,
    ) -> pd.DataFrame:
        """
        Return a layer's records ordered by id.
        :param since: Include records with timestamp >= since.
        :param until: Include records with timestamp < until.
        :param after_id: Include records with id > after_id.
        :param max_id: Include records with id <= max_id.
        :param limit: Maximum number of rows.
        """
        check_layer(layer)
        with self._lock:
            rows = [
                r
                for r in self._rows[layer]
                if (since is None or r["timestamp"] >= since)
                and (until is None or r["timestamp"] < until)
                and (after_id is None or r["id"] > after_id)
                and (max_id is None or r["id"] <= max_id)
            ]
        if limit is not None:
            rows = rows[:limit]
        fields = self.fields[layer]
        return pd.DataFrame(
            [
                (
                    r["id"],
                    r["timestamp"],
                    r["source_id"],
                    *(r["measurements"].get(name, float("nan")) for name in fields),
                )
                for r in rows
            ],
            columns=["id", "timestamp", "source_id", *fields],
        ).astype({name: float for name in fields})

    def insert_anomalies(self, anomalies: Iterable[Mapping[str, Any]]) -> None:
        """
        Store detection results.
        :param anomalies: Dicts with "layer" and "details" (JSON-serializable).
        """
        with self._lock:
            self._append_anomalies(anomalies)

    def _append_anomalies(self, anomalies):
        for anomaly in anomalies:
            self.anomalies.append(
                {
                    "id": next(self._anomaly_ids),
                    "timestamp": _utcnow(),
                    "anomaly_layer": anomaly["layer"],
                    "anomaly_details": anomaly["details"],
                }
            )

    def save_cycle(
        self,
        anomalies: Iterable[Mapping[str, Any]],
        checkpoint: Mapping[str, Any],
        scope: str = "default",
    ) -> None:
        """Store findings and the detection checkpoint together (see PostgresStorage)."""
        # Round-trip through JSON, as the database does, so callers cannot keep
        # references into stored state and non-serializable values fail here too.
        saved = json.loads(json.dumps(dict(checkpoint)))
        with self._lock:
            self._append_anomalies(anomalies)
            self.checkpoints[scope] = saved

    def detection_progress(self) -> dict[str, Any]:
        """See PostgresStorage.detection_progress."""
        with self._lock:
            starts = [
                pd.Timestamp(a["anomaly_details"]["window_start"])
                for a in self.anomalies
                if isinstance(a["anomaly_details"], dict)
                and a["anomaly_details"].get("window_start")
            ]
            return {
                "latest_window_start": max(starts).isoformat() if starts else None,
                "max_ids": {
                    layer: max((r["id"] for r in rows), default=0)
                    for layer, rows in self._rows.items()
                },
            }

    def load_checkpoint(self, scope: str = "default") -> dict[str, Any] | None:
        with self._lock:
            saved = self.checkpoints.get(scope)
            return None if saved is None else json.loads(json.dumps(saved))

    def delete_before(self, cutoff: datetime) -> int:
        """
        Delete records and anomalies older than cutoff (naive UTC).
        :return: Number of rows deleted.
        """
        deleted = 0
        with self._lock:
            for layer, rows in self._rows.items():
                kept = [r for r in rows if r["timestamp"] >= cutoff]
                deleted += len(rows) - len(kept)
                self._rows[layer] = deque(kept, maxlen=self.max_rows)
            kept = [a for a in self.anomalies if a["timestamp"] >= cutoff]
            deleted += len(self.anomalies) - len(kept)
            self.anomalies = deque(kept, maxlen=self.max_rows)
        return deleted

    def migrate(self) -> list[str]:
        """Nothing to migrate in memory. :return: Empty list of applied migrations."""
        return []

    def count(self, layer: str) -> int:
        check_layer(layer)
        with self._lock:
            return len(self._rows[layer])

    def clear(self) -> None:
        with self._lock:
            for rows in self._rows.values():
                rows.clear()
            self.anomalies.clear()

    def close(self) -> None:
        pass
