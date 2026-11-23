"""
Detection throughput benchmark (issue #41).

Measures how many records per second the detection service scores and
correlates, so that scaling decisions rest on numbers. It drives the real
DetectionService: models are trained and signed on synthetic plant data, then
each window's records are stored and the service catches up, as it does in
production every DETECT_INTERVAL_SECONDS. Only the service's catch-up is
timed (fetching, history, scoring, correlation, storing findings), not
storing the records, which ingestion does.

Usage (from the repository, with the development install):

    DB_MOCK=true python scripts/benchmark_detection.py [--quick] [--postgres]

--postgres stores records and findings in PostgreSQL (TEST_DB_HOST,
TEST_DB_PORT, TEST_DB_USER, TEST_DB_PASSWORD, TEST_DB_NAME; the cps_data
schema is dropped and recreated) instead of in memory. --sharded runs one
instance of sharded detection, as `protego-cps detect` does (a service per
shard, see protego_cps.detection.leases), instead of one service for every
source. --flood N measures instead what N source ids never seen before cost
when they arrive in one window, each with one record per layer, normal and
then anomalous (issue #127), with --max-new-sources of them judged
(DETECT_MAX_NEW_SOURCES, default 1000; 0 judges all). Prints one JSON object
per case.
"""

import argparse
import itertools
import json
import os
import resource
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protego_cps import metrics, synthetic
from protego_cps.detection.anomaly_detection import fit_bundle, model_path, save_bundle
from protego_cps.detection.correlation import hop_seconds
from protego_cps.detection.leases import ShardedDetection
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.service import DetectionService
from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import DEFAULTS, LayerFeatures
from protego_cps.layers import FIELDS, LAYERS
from protego_cps.model_signing import Signer, TrustedKeys
from protego_cps.storage.mock_database import MockStorage

START = datetime(2026, 1, 1)
TRAIN_RECORDS = 4000
DETECTION = {
    "detector": "deviation",
    "contamination": 0.0003,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
HISTORY = {
    layer: LayerFeatures(
        fields=FIELDS[layer],
        builtin=True,
        history=(("delta", 0), ("rolling_mean", 20), ("rolling_std", 20)),
    )
    for layer in LAYERS
}
CLASSES = {"pump": ("pump-*",), "valve": ("valve-*",)}


def _sources(count, classes):
    if not classes:
        return [f"plc-{i}" for i in range(count)]
    return [f"{('pump', 'valve')[i % 2]}-{i}" for i in range(count)]


def _train(model_dir, signer, features, classes, rng):
    """Sign a shared model per layer, and with classes one per class as well."""
    for layer in LAYERS:
        names = [None, *CLASSES] if classes else [None]
        for device_class in names:
            frame = pd.DataFrame(synthetic.normal_records(layer, TRAIN_RECORDS, rng))
            frame.insert(0, "id", -np.arange(len(frame), 0, -1))
            frame["timestamp"] = [
                START - timedelta(hours=2) + timedelta(seconds=i) for i in range(len(frame))
            ]
            frame["source_id"] = "train"
            bundle = fit_bundle(
                layer, frame, DETECTION, device_class=device_class, features=features[layer]
            )
            save_bundle(bundle, model_path(model_dir, layer, device_class), signer)


def _storage(postgres):
    if not postgres:
        return MockStorage(max_rows=10_000_000)
    import psycopg2

    from protego_cps.storage.postgres import PostgresStorage

    database = {
        "host": os.environ["TEST_DB_HOST"],
        "port": int(os.environ.get("TEST_DB_PORT", "5432")),
        "user": os.environ.get("TEST_DB_USER", "cps_user"),
        "password": os.environ["TEST_DB_PASSWORD"],
        "db_name": os.environ.get("TEST_DB_NAME", "cps_data"),
        "mock": False,
    }
    conn = psycopg2.connect(
        host=database["host"],
        port=database["port"],
        user=database["user"],
        password=database["password"],
        dbname=database["db_name"],
    )
    with conn, conn.cursor() as cur:
        cur.execute("DROP SCHEMA IF EXISTS cps_data CASCADE")
    conn.close()
    store = PostgresStorage(database)
    store.migrate()
    return store


def _detection(
    storage, model_dir, signer, correlation, clock, classes, features, sharded, max_new_sources=0
):
    options = {
        "clock": clock,
        "device_classes": CLASSES if classes else None,
        "features": features,
        "max_new_sources": max_new_sources,
    }
    trusted = TrustedKeys.of(signer.public_key())
    if not sharded:
        return DetectionService(storage, model_dir, trusted, correlation, **options)
    models = ModelSet(model_dir, trusted, DeviceClassifier(options.pop("device_classes")), features)
    options.pop("features")

    def make(models, shard, fencing, activity):
        return DetectionService(
            storage,
            model_dir,
            trusted,
            correlation,
            models=models,
            shard=shard,
            fencing=fencing,
            activity=activity,
            **options,
        )

    detection = ShardedDetection(storage, make, models, hop_seconds(correlation))
    detection.renew()
    return detection


def run_case(
    sources, per_window, windows, mode, history, classes, postgres=False, seed=0, sharded=False
):
    """
    One benchmark case: `sources` sources each sending `per_window` records per
    layer in each of `windows` 60-second windows.
    :return: Throughput and timing, as a dict.
    """
    rng = np.random.default_rng(seed)
    features = HISTORY if history else DEFAULTS
    signer = Signer.from_private_key(Ed25519PrivateKey.generate())
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": 1e-9, "mode": mode}
    with tempfile.TemporaryDirectory() as model_dir:
        _train(model_dir, signer, features, classes, rng)
        storage = _storage(postgres)
        clock = {"now": START}
        service = _detection(
            storage,
            model_dir,
            signer,
            correlation,
            lambda: clock["now"],
            classes,
            features,
            sharded,
        )
        names = _sources(sources, classes)
        step = timedelta(seconds=60 / per_window)
        busy, cycles, scored = 0.0, [], 0
        for w in range(windows):
            window_start = START + timedelta(seconds=60 * w)
            for layer in LAYERS:
                rows = synthetic.normal_records(layer, sources * per_window, rng)
                for i, row in enumerate(rows):
                    row["source_id"] = names[i % sources]
                    row["timestamp"] = window_start + step * (i // sources)
                storage.insert_records(layer, rows)
            clock["now"] = window_start + timedelta(seconds=61)
            began = time.perf_counter()
            while service.run_cycle()[1]:
                pass
            elapsed = time.perf_counter() - began
            # The first window also loads models and builds state; reported apart.
            if w > 0:
                busy += elapsed
                cycles.append(elapsed)
                scored += sources * per_window
        if postgres:
            storage.close()
    per_layer = scored / busy if busy else None
    return {
        "sources": sources,
        "records_per_source_per_window": per_window,
        "windows": windows,
        "mode": mode,
        "history": history,
        "device_classes": classes,
        "storage": "postgres" if postgres else "memory",
        "sharded": sharded,
        "records_per_second_per_layer": round(per_layer, 1) if per_layer else None,
        "records_per_second_all_layers": round(3 * per_layer, 1) if per_layer else None,
        "median_cycle_seconds": round(float(np.median(cycles)), 4) if cycles else None,
        "max_cycle_seconds": round(max(cycles), 4) if cycles else None,
        "peak_resident_mb_so_far": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
    }


def _resident_mb():
    """This process's resident memory now, in MB; None where /proc is not available."""
    try:
        with open("/proc/self/statm") as f:
            pages = int(f.read().split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return pages * os.sysconf("SC_PAGE_SIZE") / 1e6


class _MemoryWatch:
    """Samples resident memory while a block runs: how much it added at its peak."""

    def __init__(self, interval=0.02):
        self.interval = interval
        self.added_mb = None

    def __enter__(self):
        self._start = _resident_mb()
        self._peak = self._start
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)
        if self._start is not None:
            self._thread.start()
        return self

    def _sample(self):
        while not self._stop.wait(self.interval):
            now = _resident_mb()
            if now is not None:
                self._peak = max(self._peak, now)

    def __exit__(self, *exc):
        self._stop.set()
        if self._start is None:
            return
        self._thread.join()
        now = _resident_mb()
        self._peak = max(self._peak, now if now is not None else self._peak)
        self.added_mb = round(self._peak - self._start)


def run_flood(
    sources, flood, anomalous, postgres=False, seed=0, sharded=False, max_new_sources=1000
):
    """
    `sources` sources send 6 records per layer in each of 8 windows; the
    fourth also holds one record per layer of each of `flood` new sources.
    :param max_new_sources: DETECT_MAX_NEW_SOURCES; 0 judges every source.
    :return: How long detection took to catch up after the windows before the
        flood (median), the flood's and each of the two after it, and the
        resident memory detection added at its peak while passing the flood
        (the records themselves are stored before it is measured), as a dict.
    """
    rng = np.random.default_rng(seed)
    signer = Signer.from_private_key(Ed25519PrivateKey.generate())
    correlation = {"window_seconds": 60, "min_layers": 2, "alpha": 1e-9, "mode": "tumbling"}
    with tempfile.TemporaryDirectory() as model_dir:
        _train(model_dir, signer, DEFAULTS, False, rng)
        storage = _storage(postgres)
        clock = {"now": START}
        service = _detection(
            storage,
            model_dir,
            signer,
            correlation,
            lambda: clock["now"],
            False,
            DEFAULTS,
            sharded,
            max_new_sources,
        )
        names = _sources(sources, False)
        seconds, found = [], []
        flood_memory = None
        held: list[list[dict]] = []
        refused = sum(metrics.SOURCE_FLOOD_RECORDS.value(layer=layer) for layer in LAYERS)
        for w in range(8):
            window_start = START + timedelta(seconds=60 * w)
            for layer in LAYERS:
                rows = synthetic.normal_records(layer, sources * 6, rng)
                for i, row in enumerate(rows):
                    row["source_id"] = names[i % sources]
                    row["timestamp"] = window_start + timedelta(seconds=10 * (i // sources))
                if w == 3:
                    extra = (
                        [
                            dict(synthetic.anomalous_record(layer, synthetic.COORDINATED, rng))
                            for _ in range(flood)
                        ]
                        if anomalous
                        else synthetic.normal_records(layer, flood, rng)
                    )
                    for i, row in enumerate(extra):
                        row["source_id"] = f"flood-{i}"
                        row["timestamp"] = window_start + timedelta(seconds=30)
                    rows = rows + extra
                storage.insert_records(layer, rows)
                # Kept until detection has run: memory freed here would be
                # reused by it and hide what it allocates.
                held.append(rows)
            clock["now"] = window_start + timedelta(seconds=61)
            with _MemoryWatch() as memory:
                began = time.perf_counter()
                count = 0
                more = True
                while more:
                    findings, more = service.run_cycle()
                    count += len(findings)
                seconds.append(time.perf_counter() - began)
            found.append(count)
            held.clear()
            if w == 3:
                flood_memory = memory.added_mb
        if postgres:
            storage.close()
    return {
        "sources": sources,
        "new_sources": flood,
        "flood_detection_added_resident_mb": flood_memory,
        "max_new_sources": max_new_sources,
        "records_not_judged": int(
            sum(metrics.SOURCE_FLOOD_RECORDS.value(layer=layer) for layer in LAYERS) - refused
        ),
        "anomalous": anomalous,
        "storage": "postgres" if postgres else "memory",
        "sharded": sharded,
        "usual_seconds": round(float(np.median(seconds[1:3])), 3),
        "flood_window_seconds": round(seconds[3], 3),
        "next_windows_seconds": [round(s, 3) for s in seconds[4:6]],
        "findings": sum(found),
        "peak_resident_mb_so_far": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
    }


def cases(quick):
    if quick:
        yield {"sources": 10, "per_window": 5, "windows": 4}
        return
    for sources, per_window in [(10, 60), (100, 12), (100, 60), (1000, 5), (1000, 12), (3000, 5)]:
        yield {"sources": sources, "per_window": per_window, "windows": 12}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    parser.add_argument("--quick", action="store_true", help="one small case per variant")
    parser.add_argument("--postgres", action="store_true", help="store in PostgreSQL")
    parser.add_argument("--sharded", action="store_true", help="one instance of sharded detection")
    parser.add_argument(
        "--variants",
        default="base,sliding,history,classes",
        help="comma-separated: base, sliding, history, classes (default: all)",
    )
    parser.add_argument(
        "--flood",
        type=int,
        metavar="N",
        help="measure N new source ids arriving in one window instead (see above)",
    )
    parser.add_argument(
        "--max-new-sources",
        type=int,
        default=1000,
        metavar="N",
        help="with --flood: DETECT_MAX_NEW_SOURCES, 0 to judge every source (default: 1000)",
    )
    args = parser.parse_args(argv)
    if args.flood is not None:
        if args.flood < 1:
            parser.error("--flood must be at least 1")
        if args.max_new_sources < 0:
            parser.error("--max-new-sources must not be negative")
        for anomalous in (False, True):
            result = run_flood(
                20,
                args.flood,
                anomalous,
                postgres=args.postgres,
                sharded=args.sharded,
                max_new_sources=args.max_new_sources,
            )
            print(json.dumps(result), flush=True)
        return 0
    variants = {
        "base": ("tumbling", False, False),
        "sliding": ("sliding", False, False),
        "history": ("tumbling", True, False),
        "classes": ("tumbling", False, True),
    }
    chosen = [v.strip() for v in args.variants.split(",") if v.strip()]
    unknown = [v for v in chosen if v not in variants]
    if unknown:
        parser.error(f"unknown variants: {', '.join(unknown)}")
    for case, variant in itertools.product(list(cases(args.quick)), chosen):
        mode, history, classes = variants[variant]
        result = run_case(
            case["sources"],
            case["per_window"],
            case["windows"],
            mode,
            history,
            classes,
            postgres=args.postgres,
            sharded=args.sharded,
        )
        print(json.dumps({"variant": variant, **result}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
