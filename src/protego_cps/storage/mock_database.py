"""
In-memory storage for development and tests (DB_MOCK=true).

Data lives only in the current process and is lost on exit. Each layer
keeps at most MOCK_MAX_ROWS records; the oldest are dropped first so a
long-running process cannot grow without bound.
"""

import itertools
import threading
from collections import deque
from datetime import UTC, datetime

import pandas as pd

from protego_cps.layers import FIELDS, check_layer


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


class MockStorage:
    def __init__(self, max_rows=100_000):
        self.max_rows = max_rows
        self._lock = threading.Lock()
        self._ids = {layer: itertools.count(1) for layer in FIELDS}
        self._rows = {layer: deque(maxlen=max_rows) for layer in FIELDS}
        self._anomaly_ids = itertools.count(1)
        self.anomalies = deque(maxlen=max_rows)

    def insert_records(self, layer, records):
        """
        Store validated records for a layer.
        :param records: Dicts with the layer's fields and an optional naive UTC "timestamp".
        """
        check_layer(layer)
        with self._lock:
            for record in records:
                row = {
                    "id": next(self._ids[layer]),
                    "timestamp": record.get("timestamp") or _utcnow(),
                }
                for name in FIELDS[layer]:
                    row[name] = float(record[name])
                self._rows[layer].append(row)

    def fetch_records(self, layer, since=None, until=None, after_id=None, limit=None):
        """
        Return a layer's records ordered by id.
        :param since: Include records with timestamp >= since.
        :param until: Include records with timestamp < until.
        :param after_id: Include records with id > after_id.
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
            ]
        if limit is not None:
            rows = rows[:limit]
        return pd.DataFrame(rows, columns=["id", "timestamp", *FIELDS[layer]])

    def insert_anomalies(self, anomalies):
        """
        Store detection results.
        :param anomalies: Dicts with "layer" and "details" (JSON-serializable).
        """
        with self._lock:
            for anomaly in anomalies:
                self.anomalies.append(
                    {
                        "id": next(self._anomaly_ids),
                        "timestamp": _utcnow(),
                        "anomaly_layer": anomaly["layer"],
                        "anomaly_details": anomaly["details"],
                    }
                )

    def count(self, layer):
        check_layer(layer)
        with self._lock:
            return len(self._rows[layer])

    def clear(self):
        with self._lock:
            for rows in self._rows.values():
                rows.clear()
            self.anomalies.clear()

    def close(self):
        pass
