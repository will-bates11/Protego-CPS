"""
Detection shared by several instances through leases on shards (issue #41).

Sources are divided into SHARDS shards (see protego_cps.detection.shards).
Each instance holds leases on some of them, in cps_data.detection_leases, and
runs one DetectionService per shard it holds, reading only that shard's
records and keeping that shard's checkpoint. Every instance can start and
stop at any time:

- A heartbeat thread renews the instance's leases every third of
  DETECT_LEASE_SECONDS, records that it runs (cps_data.detection_instances)
  and claims shards whose leases expired or were released, up to its fair
  share: the shards divided by the instances running.
- An instance holding more than its fair share (because another started)
  releases the excess after its current cycle; others claim them.
- An instance that stops releases its shards and leaves. One that dies or
  hangs stops renewing; its leases expire and others claim them, resuming
  each shard from its checkpoint, so nothing is lost and windows evaluated
  again merge into the stored findings (see protego_cps.findings).
- Every claim raises the shard's fencing value, and an instance stores a
  shard's findings and checkpoint only while the lease still carries the
  value it claimed with (see the storage's save_cycle). An instance that
  paused past its lease therefore cannot write over the one that took the
  shard over: its write fails with LeaseLost, and it drops the shard.

Work that is not per source runs on the instance holding LEAD_SHARD: the
whole-layer feed watch (in that shard's service), the alert exporters and
pruning old data.
"""

import logging
import math
import os
import secrets
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import pandas as pd

from protego_cps import metrics
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.service import CHECKPOINT_SCOPE
from protego_cps.detection.shards import LEAD_SHARD, SHARDS
from protego_cps.layers import LAYERS
from protego_cps.logging_setup import shard_context
from protego_cps.storage import LeaseLost

logger = logging.getLogger(__name__)

# Buckets checked for other shards' records in one call; older ones are not.
MAX_ACTIVITY_BUCKETS = 10_000

# How the instance combines its shards' gauges (see DetectionService._gauge).
_GAUGES: dict[str, tuple[Any, Callable[[list[float]], float]]] = {
    metrics.SOURCES_SILENT.name: (metrics.SOURCES_SILENT, sum),
    metrics.SOURCES_OUTSIDE_TRAINING.name: (metrics.SOURCES_OUTSIDE_TRAINING, sum),
    metrics.DETECTION_BACKLOG.name: (metrics.DETECTION_BACKLOG, max),
    metrics.FEED_LOST.name: (metrics.FEED_LOST, max),
    metrics.SOURCE_FLOOD.name: (metrics.SOURCE_FLOOD, max),
    metrics.DETECTION_LAG.name: (metrics.DETECTION_LAG, max),
}


def instance_name() -> str:
    """A name for this instance, unique among those running: host, process and a random part."""
    return f"{socket.gethostname()}-{os.getpid()}-{secrets.token_hex(4)}"


class BucketActivity:
    """
    Which correlation buckets hold records of any shard, per layer.

    A shard's silence tracking needs this (see DetectionService._with_silences);
    the shards of an instance share one, so each bucket is looked up once.
    """

    def __init__(self, storage, hop_seconds: float):
        self.storage = storage
        self.hop = pd.Timedelta(seconds=hop_seconds)
        self._known: dict[str, dict[pd.Timestamp, bool]] = {layer: {} for layer in LAYERS}
        self._lock = threading.Lock()

    def __call__(self, after: pd.Timestamp, until: pd.Timestamp) -> dict[str, set[pd.Timestamp]]:
        """:return: Per layer, the buckets after `after` up to `until` with records."""
        after, until = pd.Timestamp(after).floor(self.hop), pd.Timestamp(until).floor(self.hop)
        if until - after > MAX_ACTIVITY_BUCKETS * self.hop:
            after = until - MAX_ACTIVITY_BUCKETS * self.hop
        wanted = list(pd.date_range(after + self.hop, until, freq=self.hop))
        result: dict[str, set[pd.Timestamp]] = {}
        with self._lock:
            for layer in LAYERS:
                known = self._known[layer]
                missing = [b for b in wanted if b not in known]
                if missing:
                    found = {
                        pd.Timestamp(b)
                        for b in self.storage.active_buckets(
                            layer,
                            (missing[0] - self.hop).to_pydatetime(),
                            missing[-1].to_pydatetime(),
                            self.hop.total_seconds(),
                        )
                    }
                    for bucket in missing:
                        known[bucket] = bucket in found
                result[layer] = {b for b in wanted if known[b]}
                # Keep what shards behind this one may still ask for.
                if len(known) > 4 * MAX_ACTIVITY_BUCKETS:
                    oldest = sorted(known)[: len(known) - 2 * MAX_ACTIVITY_BUCKETS]
                    for bucket in oldest:
                        del known[bucket]
        return result


class StartRefused(Exception):
    """Sharded detection must not start (see refuse_beside_single_service)."""


def refuse_beside_single_service(storage, wait_seconds: float, sleep=time.sleep) -> None:
    """
    Refuse to start sharded detection while a single detection service of an
    earlier version still runs (issue #110).

    That version knows nothing of leases: beside sharded instances, it would
    detect every source again and deliver every alert a second time. It saves
    its checkpoint ("default") every cycle, so on the first sharded start (no
    shard has a checkpoint yet), watch that checkpoint for `wait_seconds`. A
    service that has stopped, or a database it never ran on, passes; once any
    shard has a checkpoint, nothing is checked.
    :raises StartRefused: The single service's checkpoint is still being saved.
    """
    times = storage.checkpoint_times()
    if CHECKPOINT_SCOPE not in times or any(s.startswith("shard-") for s in times):
        return
    logger.info(
        "First start of sharded detection: checking for %.0fs that no detection service "
        "of an earlier version is still running",
        wait_seconds,
    )
    sleep(wait_seconds)
    after = storage.checkpoint_times()
    if any(s.startswith("shard-") for s in after):
        return  # another sharded instance passed the check meanwhile
    if after.get(CHECKPOINT_SCOPE) != times[CHECKPOINT_SCOPE]:
        raise StartRefused(
            "a detection service of an earlier version is still running against this "
            "database (its checkpoint was saved again while waiting); stop it first, since "
            "it would detect every source and deliver every alert a second time "
            "(see DEPLOYMENT.md, Several detection instances)"
        )


def fair_share(instances: int) -> int:
    """The number of shards each of `instances` running instances detects at most."""
    return math.ceil(SHARDS / max(instances, 1))


class ShardedDetection:
    """
    Detection of the shards this instance holds leases on.

    :param make_service: make_service(models, shard, fencing, activity) returns
        the DetectionService for a shard.
    :param models: The ModelSet the services share.
    :param lease_seconds: DETECT_LEASE_SECONDS.
    """

    def __init__(
        self,
        storage,
        make_service: Callable[..., Any],
        models: ModelSet,
        hop_seconds: float,
        lease_seconds: float = 30.0,
        owner: str | None = None,
    ):
        self.storage = storage
        self.make_service = make_service
        self.models = models
        self.lease_seconds = float(lease_seconds)
        self.owner = owner or instance_name()
        self.activity = BucketActivity(storage, hop_seconds)
        # shard -> fencing value, of the leases held; shared with the heartbeat.
        self._held: dict[int, int] = {}
        self._fair = SHARDS
        self._lock = threading.Lock()
        self.services: dict[int, Any] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # Leases

    def held(self) -> dict[int, int]:
        with self._lock:
            return dict(self._held)

    def leads(self) -> bool:
        """Whether this instance holds LEAD_SHARD, and so runs the work not per source."""
        with self._lock:
            return LEAD_SHARD in self._held

    def renew(self) -> None:
        """
        One heartbeat: record that this instance runs, renew its leases and
        claim shards up to its fair share.
        """
        live = max(self.storage.join_detection(self.owner, self.lease_seconds), 1)
        held = self.held()
        kept = self.storage.renew_leases(self.owner, held, self.lease_seconds)
        fair = fair_share(live)
        claimed = self.storage.claim_leases(self.owner, fair - len(kept), self.lease_seconds)
        lost = sorted(set(held) - kept)
        with self._lock:
            for shard in lost:
                if self._held.get(shard) == held[shard]:
                    del self._held[shard]
            self._held.update(claimed)
            self._fair = fair
            owned = len(self._held)
        if lost:
            metrics.LEASES_LOST.inc(len(lost))
            logger.warning(
                "Lost the leases of shards %s to another instance (renewed too late)", lost
            )
        if claimed:
            logger.info(
                "Claimed shards %s (fair share %d of %d, %d instances running)",
                sorted(claimed),
                fair,
                SHARDS,
                live,
            )
        unowned = self.storage.unowned_shards(2 * self.lease_seconds)
        metrics.SHARDS_OWNED.set(owned)
        metrics.UNOWNED_SHARDS.set(unowned)
        metrics.DETECTION_INSTANCES.set(live)
        metrics.LAST_LEASE_RENEWAL.set(time.time())

    def _heartbeat(self) -> None:
        interval = self.lease_seconds / 3
        while not self._stop.wait(interval):
            try:
                self.renew()
            except Exception as e:
                # The next heartbeat retries; if they keep failing, the leases
                # expire and this instance's writes are refused (LeaseLost).
                metrics.LEASE_FAILURES.inc()
                logger.warning("Could not renew detection leases: %s: %s", type(e).__name__, e)

    def start(self) -> None:
        """Claim this instance's first shards, then keep renewing in a background thread."""
        self.renew()
        self._thread = threading.Thread(
            target=self._heartbeat, name="detection-leases", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop renewing, release the leases held and leave, so others take over at once."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.lease_seconds)
        held = self.held()
        try:
            self.storage.release_leases(self.owner, held)
            self.storage.leave_detection(self.owner)
        except Exception as e:
            logger.warning(
                "Could not release detection leases (%s: %s); others take over when they expire",
                type(e).__name__,
                e,
            )
            return
        with self._lock:
            self._held.clear()
        metrics.SHARDS_OWNED.set(0)
        if held:
            logger.info("Released shards %s", sorted(held))

    # Detection

    def run_cycle(self) -> tuple[list[dict[str, Any]], bool]:
        """
        One detection cycle over every shard held.
        :return: (findings to report, whether more records are waiting), as
            DetectionService.run_cycle.
        """
        held = self.held()
        for shard in list(self.services):
            if held.get(shard) != self.services[shard].fencing:
                # Lost, or claimed again after expiring: its state may be stale.
                del self.services[shard]
        started = []
        for shard, fencing in sorted(held.items()):
            if shard not in self.services:
                self.services[shard] = self.make_service(self.models, shard, fencing, self.activity)
                started.append(shard)
        findings: list[dict[str, Any]] = []
        more = False
        for shard in sorted(self.services):
            service = self.services[shard]
            try:
                # Every line the shard's detection logs names the shard.
                with shard_context(shard):
                    batch, waiting = service.run_cycle()
            except LeaseLost:
                self._drop(shard, service.fencing)
                continue
            findings.extend(batch)
            more = more or waiting
        self._report_started(started)
        self._release_excess()
        self._report_gauges()
        return findings, more

    def _report_started(self, started: list[int]) -> None:
        """
        One line for the shards this instance began to detect in this cycle,
        naming only those that had something to resume; each shard's own lines
        about resuming are at DEBUG.
        """
        if not started:
            return
        resumed = {
            shard: self.services[shard].resumed
            for shard in started
            if shard in self.services and self.services[shard].resumed
        }
        notable = []
        for shard, found in sorted(resumed.items()):
            parts = []
            if found.get("silent"):
                parts.append(f"{found['silent']} source layer(s) silent")
            if found.get("rescored"):
                parts.append(f"{found['rescored']} records of open windows scored again")
            if parts:
                notable.append(f"shard {shard} ({', '.join(parts)})")
        logger.info(
            "Detecting %d more shard(s): %s; %d resumed from a checkpoint%s",
            len(started),
            ", ".join(str(s) for s in started),
            len(resumed),
            ": " + "; ".join(notable) if notable else "",
        )

    def _drop(self, shard: int, fencing: int) -> None:
        del self.services[shard]
        with self._lock:
            if self._held.get(shard) == fencing:
                del self._held[shard]
        metrics.LEASES_LOST.inc()
        logger.warning(
            "Shard %d is detected by another instance now (this one paused past its "
            "lease); its findings of this cycle were not stored and are left to that instance",
            shard,
        )

    def _release_excess(self) -> None:
        """Release the shards beyond the fair share, now that their cycle is done."""
        with self._lock:
            excess = len(self._held) - self._fair
            if excess <= 0:
                return
            released = {s: self._held[s] for s in sorted(self._held, reverse=True)[:excess]}
        self.storage.release_leases(self.owner, released)
        with self._lock:
            for shard in released:
                self._held.pop(shard, None)
            metrics.SHARDS_OWNED.set(len(self._held))
        for shard in released:
            self.services.pop(shard, None)
        logger.info("Released shards %s for other instances to detect", sorted(released))

    def _report_gauges(self) -> None:
        """Report the gauges the shards' services noted, combined over them."""
        values: dict[str, dict[tuple[tuple[str, Any], ...], list[float]]] = {}
        for service in self.services.values():
            for (name, labels), value in service.gauges.items():
                values.setdefault(name, {}).setdefault(labels, []).append(value)
        for name, (metric, combine) in _GAUGES.items():
            if metric.labels:
                for layer in LAYERS:
                    found = values.get(name, {}).get((("layer", layer),), [])
                    metric.set(combine(found) if found else 0, layer=layer)
            else:
                found = values.get(name, {}).get((), [])
                metric.set(combine(found) if found else 0)
