"""
Continuous detection over stored records.

Each cycle scores the records stored since the previous cycle, correlates
anomalies across layers and stores the findings. Detection never scores the
records a model was trained on: the per-layer watermark starts after the
model's last training record id.

Correlation windows can span cycles, so anomalous records wait in a buffer
until their window has closed (window end plus a grace period of one window,
by wall-clock time) and are only then turned into findings. Anomalies that
arrive after their window was emitted form a separate finding for that window.
"""

import logging
import os
from datetime import UTC, datetime, timedelta

import pandas as pd

from protego_cps.detection.anomaly_detection import (
    ModelIntegrityError,
    ModelMismatchError,
    load_layer_model,
    manifest_path,
    model_path,
)
from protego_cps.detection.correlation import correlate
from protego_cps.layers import LAYERS
from protego_cps.processing.features import score_records

logger = logging.getLogger(__name__)


def _utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


class DetectionService:
    def __init__(
        self,
        storage,
        model_dir,
        signing_key,
        correlation,
        max_records=10000,
        clock=_utcnow,
    ):
        self.storage = storage
        self.model_dir = model_dir
        self.signing_key = signing_key
        self.window_seconds = correlation["window_seconds"]
        self.min_layers = correlation["min_layers"]
        self.max_records = max_records
        self.clock = clock
        self.bundles = {}
        self._model_mtimes = {}
        self.watermarks = {layer: 0 for layer in LAYERS}
        self._pending = {layer: [] for layer in LAYERS}
        self._waiting_logged = False

    # Models

    def load_models(self):
        """
        Load any model whose manifest changed since it was last loaded.

        A model that fails verification or does not match its layer is not
        used. A previously verified model for that layer stays in use, so a
        tampered or half-written replacement never replaces a good model.
        :return: True when every layer has a model.
        """
        for layer in LAYERS:
            path = model_path(self.model_dir, layer)
            try:
                mtime = os.stat(manifest_path(path)).st_mtime_ns
            except FileNotFoundError:
                continue
            if self._model_mtimes.get(layer) == mtime:
                continue
            self._model_mtimes[layer] = mtime
            try:
                bundle = load_layer_model(layer, path, signing_key=self.signing_key)
            except (FileNotFoundError, ModelIntegrityError, ModelMismatchError) as e:
                logger.error("Not using %s model: %s", layer, e)
                continue
            self.bundles[layer] = bundle
            # Never score records the model was trained on.
            trained_until = bundle.get("train_last_id") or 0
            self.watermarks[layer] = max(self.watermarks[layer], trained_until)
            logger.info(
                "Loaded %s model trained at %s on %s records",
                layer,
                bundle.get("trained_at"),
                bundle.get("train_rows"),
            )
        ready = all(layer in self.bundles for layer in LAYERS)
        if not ready and not self._waiting_logged:
            missing = [layer for layer in LAYERS if layer not in self.bundles]
            logger.warning(
                "Waiting for models (%s); run `protego-cps train`. Ingestion continues.",
                ", ".join(missing),
            )
            self._waiting_logged = True
        if ready:
            self._waiting_logged = False
        return ready

    # Detection

    def _score_new_records(self):
        """Score records past each watermark. :return: True if any layer hit the batch limit."""
        more = False
        for layer in LAYERS:
            records = self.storage.fetch_records(
                layer, after_id=self.watermarks[layer], limit=self.max_records
            )
            if records.empty:
                continue
            self.watermarks[layer] = int(records["id"].max())
            more = more or len(records) >= self.max_records
            scored = score_records(self.bundles[layer]["pipeline"], records)
            anomalies = scored[scored["is_anomaly"]]
            if not anomalies.empty:
                self._pending[layer].append(anomalies)
        return more

    def _closed_findings(self, flush):
        pending = {
            layer: pd.concat(frames, ignore_index=True)
            for layer, frames in self._pending.items()
            if frames
        }
        if not pending:
            return []
        findings = correlate(pending, self.window_seconds, self.min_layers)
        if flush:
            closed = findings
        else:
            cutoff = self.clock() - timedelta(seconds=self.window_seconds)
            closed = [f for f in findings if pd.Timestamp(f["window_end"]) <= cutoff]
        closed_starts = {pd.Timestamp(f["window_start"]) for f in closed}
        window = pd.Timedelta(seconds=self.window_seconds)
        for layer, frame in pending.items():
            starts = pd.to_datetime(frame["timestamp"]).dt.floor(window)
            remaining = frame[~starts.isin(closed_starts)]
            self._pending[layer] = [remaining] if not remaining.empty else []
        return closed

    def _emit(self, findings):
        if not findings:
            return findings
        self.storage.insert_anomalies(
            [{"layer": ",".join(f["layers"]), "details": f} for f in findings]
        )
        for f in findings:
            log = logger.warning if f["correlated"] else logger.info
            log(
                "%s finding in window %s: layers=%s",
                f["severity"].upper(),
                f["window_start"],
                ",".join(f["layers"]),
            )
        return findings

    def run_cycle(self):
        """
        Run one detection cycle: score new records and emit findings for closed windows.
        :return: (findings stored this cycle, whether more records are waiting).
        """
        if not self.load_models():
            return [], False
        more = self._score_new_records()
        return self._emit(self._closed_findings(flush=False)), more

    def run_until_caught_up(self, flush=False):
        """
        Run cycles until no layer has more waiting records.
        :param flush: Afterwards, also emit findings for windows that are still open
            (used for batch runs such as the demo, not by the service).
        :return: All findings stored.
        """
        findings = []
        while True:
            batch, more = self.run_cycle()
            findings.extend(batch)
            if not more:
                break
        if flush and self.bundles:
            findings.extend(self._emit(self._closed_findings(flush=True)))
        return findings
