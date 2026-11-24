"""
Detection shared by several instances through leases on shards (issue #41).

The same records, detected by one service or by three instances that start,
rebalance, fail and pause, give the same findings: none lost, none
duplicated. Integration tests repeat this with PostgreSQL.
"""

import logging
import os
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import pytest
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, synthetic
from protego_cps.detection import service as service_module
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.correlation import hop_seconds
from protego_cps.detection.leases import (
    BucketActivity,
    ShardedDetection,
    StartRefused,
    fair_share,
    refuse_beside_single_service,
)
from protego_cps.detection.model_set import ModelSet
from protego_cps.detection.service import CHECKPOINT_SCOPE, FROM_FINDINGS, DetectionService
from protego_cps.detection.shards import (
    LEAD_SHARD,
    SHARDS,
    checkpoint_scope,
    shard_of,
    split_checkpoint,
)
from protego_cps.layers import LAYERS
from protego_cps.storage import LeaseLost
from protego_cps.storage.mock_database import MockStorage

DETECTION = {
    "detector": "deviation",
    "contamination": 0.01,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
TUMBLING = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}
SLIDING = {**TUMBLING, "mode": "sliding"}
T0 = datetime(2026, 1, 1, 12, 0, 0)
# Instances renew once per STEP here, a third of the lease as in service.
LEASE = 90.0
STEP = timedelta(seconds=30)
# Sources in different shards; QUIET is alone in its shard, so only other
# shards' records show that its silence is not an outage.
SOURCES = [f"plc-{i}" for i in range(9)]
QUIET = "plc-quiet"
ATTACKED = {"plc-1": 6, "plc-4": 9}  # source -> minute of a coordinated attack
# Sources are learned for LEARN_WINDOWS before their silences are judged.
LEARN_WINDOWS = 8
SILENT_MINUTES = range(13, 17)
FEED_GAP_MINUTES = range(19, 22)  # nothing at all arrives
MINUTES = 25


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def short_learning(monkeypatch):
    monkeypatch.setattr(service_module, "SILENCE_LEARN_WINDOWS", LEARN_WINDOWS)


@pytest.fixture(scope="module")
def trained_dir(tmp_path_factory):
    directory = tmp_path_factory.mktemp("models")
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = pd.DataFrame(synthetic.normal_records(layer, 2000, rng))
        records["timestamp"] = T0 - timedelta(hours=1)
        train_layer(
            layer, records, DETECTION, model_path=model_path(str(directory), layer), signer=SIGNER
        )
    return directory


def _plant():
    """Records of every source, every 10 seconds, with attacks, a silence and a feed gap."""
    rng = np.random.default_rng(7)
    rows = []
    for second in range(0, MINUTES * 60, 10):
        when = T0 + timedelta(seconds=second)
        minute = second // 60
        if minute in FEED_GAP_MINUTES:
            continue
        for source in [*SOURCES, QUIET]:
            if source == QUIET and minute in SILENT_MINUTES:
                continue
            attacked = ATTACKED.get(source) == minute and second % 60 < 30
            for layer in LAYERS:
                if attacked:
                    record = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
                else:
                    record = synthetic.normal_record(layer, rng)
                rows.append((when, layer, {**record, "source_id": source, "timestamp": when}))
    return rows


PLANT = _plant()


def _store_until(storage, now, stored):
    """Store the records stamped before now that are not stored yet. :return: Count stored."""
    while stored < len(PLANT) and PLANT[stored][0] < now:
        when = PLANT[stored][0]
        batch = {layer: [] for layer in LAYERS}
        while stored < len(PLANT) and PLANT[stored][0] == when:
            batch[PLANT[stored][1]].append(PLANT[stored][2])
            stored += 1
        for layer, records in batch.items():
            storage.insert_records(layer, records)
    return stored


def _service(storage, directory, clock, correlation, **shared):
    return DetectionService(
        storage,
        str(directory),
        TRUSTED,
        correlation,
        clock=clock,
        silence_windows=2,
        feed_loss_windows=2,
        **shared,
    )


def _instance(storage, directory, clock, correlation, name, lease=LEASE):
    def make(models, shard, fencing, activity):
        return _service(
            storage,
            directory,
            clock,
            correlation,
            models=models,
            shard=shard,
            fencing=fencing,
            activity=activity,
        )

    return ShardedDetection(
        storage,
        make,
        ModelSet(str(directory), TRUSTED),
        hop_seconds=hop_seconds(correlation),
        lease_seconds=lease,
        owner=name,
    )


def _summary(storage):
    """What was detected, without when or by whom."""
    return sorted(
        (
            a["anomaly_details"]["finding_id"],
            a["anomaly_details"].get("kind"),
            tuple(a["anomaly_details"]["layers"]),
            a["anomaly_details"]["severity"],
            a["anomaly_details"]["correlated"],
            tuple(a["anomaly_details"].get("silent_layers") or ()),
            a["anomaly_details"].get("revision"),
        )
        for a in storage.anomalies
    )


def _single_run(directory, correlation):
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0)
    service = _service(storage, directory, clock, correlation)
    stored = 0
    while clock.now <= T0 + timedelta(minutes=MINUTES + 3):
        stored = _store_until(storage, clock.now, stored)
        service.run_cycle()
        clock.now += STEP
    return storage


def _check_plant(summary):
    """The single service found what the plant holds, so equality below means something."""
    kinds = {row[1] for row in summary}
    assert {"anomaly", "feed_lost", "feed_restored"} <= kinds
    assert any(row[4] for row in summary), "a correlated finding"
    assert any(row[5] for row in summary), "a finding with a silent layer"


def test_the_quiet_source_is_alone_in_its_shard():
    assert shard_of(QUIET) not in {shard_of(s) for s in SOURCES}
    assert len({shard_of(s) for s in SOURCES}) > 3


@pytest.mark.parametrize("correlation", [TUMBLING, SLIDING])
def test_three_instances_find_what_one_service_finds(trained_dir, correlation):
    single = _summary(_single_run(trained_dir, correlation))
    _check_plant(single)

    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0)
    storage.lease_clock = clock
    instances = [_instance(storage, trained_dir, clock, correlation, f"i{n}") for n in range(3)]
    stored = 0
    step = 0
    while clock.now <= T0 + timedelta(minutes=MINUTES + 3):
        stored = _store_until(storage, clock.now, stored)
        # Instances start one after another: the first detects everything,
        # then hands shards over as the others join.
        for n, instance in enumerate(instances):
            if step >= 4 * n:
                instance.renew()
                instance.run_cycle()
        clock.now += STEP
        step += 1
    held = [set(i.held()) for i in instances]
    assert all(len(h) <= fair_share(3) for h in held)
    assert set().union(*held) == set(range(SHARDS))
    assert sum(len(h) for h in held) == SHARDS
    assert _summary(storage) == single
    # Every source's findings came from the instance holding its shard then:
    # each shard keeps one checkpoint, and none was written by two holders.
    assert all(checkpoint_scope(s) in storage.checkpoints for s in range(SHARDS))


def test_a_dead_instance_is_taken_over_without_loss(trained_dir):
    single = _summary(_single_run(trained_dir, TUMBLING))
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0)
    storage.lease_clock = clock
    instances = [_instance(storage, trained_dir, clock, TUMBLING, f"i{n}") for n in range(3)]
    for instance in instances:
        instance.renew()
    for _ in range(3):
        for instance in instances:
            instance.run_cycle()
            instance.renew()
    stored = 0
    dead_at = T0 + timedelta(minutes=8)
    taken_over = None
    while clock.now <= T0 + timedelta(minutes=MINUTES + 3):
        stored = _store_until(storage, clock.now, stored)
        for n, instance in enumerate(instances):
            if n == 0 and clock.now >= dead_at:
                continue  # killed: neither renews nor releases
            instance.renew()
            instance.run_cycle()
        if clock.now == dead_at:
            assert instances[0].held(), "the instance that dies held shards"
        survivors = len(instances[1].held()) + len(instances[2].held())
        if taken_over is None and clock.now >= dead_at and survivors == SHARDS:
            taken_over = clock.now
        clock.now += STEP
    # Within the lease period (plus one heartbeat), every shard has a live holder.
    assert taken_over is not None and taken_over - dead_at <= timedelta(seconds=LEASE) + STEP
    assert _summary(storage) == single


def test_a_paused_instance_cannot_write_after_losing_its_shard(trained_dir):
    storage = MockStorage()
    clock = Clock(T0)
    storage.lease_clock = clock
    paused = _instance(storage, trained_dir, clock, TUMBLING, "paused")
    paused.renew()
    paused.run_cycle()
    service = paused.services[LEAD_SHARD]
    # The instance stops (a long GC pause, a frozen VM) past its lease.
    clock.now += timedelta(seconds=LEASE + 1)
    other = _instance(storage, trained_dir, clock, TUMBLING, "other")
    other.renew()
    assert LEAD_SHARD in other.held()
    before = storage.load_checkpoint(checkpoint_scope(LEAD_SHARD))
    # Waking, the paused instance finishes its cycle: its write is refused.
    assert _store_until(storage, T0 + timedelta(seconds=LEASE), 0)
    with pytest.raises(LeaseLost):
        service.run_cycle()
    assert storage.load_checkpoint(checkpoint_scope(LEAD_SHARD)) == before
    # The instance learns it lost its shards, drops them and stores nothing for them.
    paused.renew()
    paused.run_cycle()
    assert paused.held() == {} and paused.services == {}
    assert storage.load_checkpoint(checkpoint_scope(LEAD_SHARD)) == before
    assert metrics.LEASES_LOST.value() >= 1


def test_leases_fence_writes_in_memory():
    storage = MockStorage()
    clock = Clock(T0)
    storage.lease_clock = clock
    assert storage.join_detection("a", LEASE) == 1
    held = storage.claim_leases("a", 2, LEASE)
    assert held == {0: 1, 1: 1}
    checkpoint = {"watermarks": {}, "horizon": None, "state": {}}
    storage.save_cycle([], checkpoint, "shard-0", fence=(0, 1))
    # Nobody else can claim a held shard; an expired one is claimed with a new value.
    assert storage.claim_leases("b", SHARDS, LEASE) == {s: 1 for s in range(2, SHARDS)}
    clock.now += timedelta(seconds=LEASE)
    assert storage.claim_leases("b", 1, LEASE) == {0: 2}
    with pytest.raises(LeaseLost):
        storage.save_cycle([], checkpoint, "shard-0", fence=(0, 1))
    with pytest.raises(LeaseLost):
        storage.save_cycle([], checkpoint, "shard-0", fence=(0, None))
    assert storage.renew_leases("a", held, LEASE) == {1}
    assert storage.renew_leases("b", {s: 1 for s in range(2, SHARDS)}, LEASE) == set(
        range(2, SHARDS)
    )
    storage.release_leases("a", {1: 1})
    assert storage.claim_leases("b", 5, LEASE) == {1: 2}
    # Every shard is held; once nobody renews, after two lease periods none is.
    assert storage.unowned_shards(2 * LEASE) == 0
    clock.now += timedelta(seconds=3 * LEASE + 1)
    assert storage.unowned_shards(2 * LEASE) == SHARDS
    storage.leave_detection("a")
    assert storage.join_detection("b", LEASE) == 1


def test_an_instance_stopping_hands_its_shards_over_at_once(trained_dir):
    storage = MockStorage()
    clock = Clock(T0)
    storage.lease_clock = clock
    first = _instance(storage, trained_dir, clock, TUMBLING, "first")
    second = _instance(storage, trained_dir, clock, TUMBLING, "second")
    first.renew()
    second.renew()
    first.renew()  # sees two instances running
    first.run_cycle()  # and releases the excess after its cycle
    second.renew()
    assert len(first.held()) == len(second.held()) == SHARDS // 2
    first.stop()
    assert first.held() == {} and "first" not in storage.instances
    second.renew()
    assert len(second.held()) == SHARDS
    assert second.leads()


def test_unowned_shards_are_reported(trained_dir):
    storage = MockStorage()
    clock = Clock(T0)
    storage.lease_clock = clock
    instance = _instance(storage, trained_dir, clock, TUMBLING, "only")
    instance.renew()
    assert metrics.UNOWNED_SHARDS.value() == 0
    assert metrics.SHARDS_OWNED.value() == SHARDS
    assert metrics.DETECTION_INSTANCES.value() == 1
    # The instance hangs: after two lease periods, the shards count as unowned.
    clock.now += timedelta(seconds=3 * LEASE + 1)
    watcher = _instance(storage, trained_dir, clock, TUMBLING, "watcher")
    storage.join_detection("watcher", LEASE)
    assert storage.unowned_shards(2 * LEASE) == SHARDS
    watcher.renew()
    assert metrics.UNOWNED_SHARDS.value() == 0 and len(watcher.held()) == SHARDS


def test_shard_of_is_stable_and_spread():
    # Fixed values: a change would move sources and their state between shards.
    assert [shard_of(s) for s in ("plc-1", "unknown", "pump-17")] == [5, 2, shard_of("pump-17")]
    assert shard_of(None) == shard_of("unknown")
    counts = np.bincount([shard_of(f"device-{i}") for i in range(1600)], minlength=SHARDS)
    assert counts.min() > 50 and counts.max() < 160


def test_split_checkpoint_gives_each_shard_its_sources():
    a, b = "plc-1", next(s for s in SOURCES if shard_of(s) != shard_of("plc-1"))
    saved = {
        "watermarks": {"sensor": 7},
        "horizon": "2026-01-01T12:00:00",
        "state": {
            "window_seconds": 60,
            "hop_seconds": 60,
            "chains": {a: [{"x": 1}], b: [{"x": 2}]},
            "silence": {"version": 1, "layers": {"sensor": {a: {}, b: {}}}},
            "linked": {"lookback": 1, "recent": {a: [], b: []}},
            "feed": {"version": 1},
        },
    }
    part = split_checkpoint(saved, shard_of(a))
    assert part["watermarks"] == {"sensor": 7} and part["horizon"] == saved["horizon"]
    assert part["state"]["chains"] == {a: [{"x": 1}]}
    assert part["state"]["silence"]["layers"] == {"sensor": {a: {}}}
    assert part["state"]["linked"]["recent"] == {a: []}
    assert ("feed" in part["state"]) == (shard_of(a) == LEAD_SHARD)
    assert "feed" in split_checkpoint(saved, LEAD_SHARD)["state"]
    # Malformed parts pass unchanged, for restoring to report.
    odd = split_checkpoint({"state": {"chains": "junk", "silence": 3}}, 1)
    assert odd["state"] == {"chains": "junk", "silence": 3} and odd["watermarks"] == {}


def test_sharded_detection_continues_from_a_single_service(trained_dir):
    """Upgrading: the shards resume from the single service's checkpoint, without repeats."""
    single = _summary(_single_run(trained_dir, TUMBLING))
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0)
    storage.lease_clock = clock
    service = _service(storage, trained_dir, clock, TUMBLING)
    stored = 0
    switch = T0 + timedelta(minutes=11)
    while clock.now < switch:
        stored = _store_until(storage, clock.now, stored)
        service.run_cycle()
        clock.now += STEP
    assert CHECKPOINT_SCOPE in storage.checkpoints
    instances = [_instance(storage, trained_dir, clock, TUMBLING, f"i{n}") for n in range(2)]
    while clock.now <= T0 + timedelta(minutes=MINUTES + 3):
        stored = _store_until(storage, clock.now, stored)
        for instance in instances:
            instance.renew()
            instance.run_cycle()
        clock.now += STEP
    assert _summary(storage) == single


FALLBACK_WARNING = "No detection checkpoint"
BACKLOG_END = T0 + timedelta(minutes=MINUTES + 3)


def _backlog_run(detection, clock, cycles=3):
    """Detect a backlog that is stored already, a few cycles apart."""
    for _ in range(cycles):
        while True:
            if isinstance(detection, ShardedDetection):
                detection.renew()
            if not detection.run_cycle()[1]:
                break
        clock.now += STEP


def _single_backlog(directory):
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(BACKLOG_END)
    _store_until(storage, clock.now, 0)
    _backlog_run(_service(storage, directory, clock, TUMBLING), clock)
    return storage


def _shards_with_findings(summary_source):
    return {
        shard_of(a["anomaly_details"]["source_id"])
        for a in summary_source
        if a["anomaly_details"].get("kind") == "anomaly"
    }


def test_a_first_sharded_start_scores_the_backlog_of_every_shard(trained_dir, caplog):
    """Issue #138: a finding one shard stores must not make the next shards skip theirs."""
    single = _single_backlog(trained_dir)
    assert len(_shards_with_findings(single.anomalies)) > 1
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(BACKLOG_END)
    storage.lease_clock = clock
    _store_until(storage, clock.now, 0)
    with caplog.at_level(logging.WARNING):
        _backlog_run(_instance(storage, trained_dir, clock, TUMBLING, "i0"), clock)
    assert _summary(storage) == _summary(single)
    assert FALLBACK_WARNING not in caplog.text
    assert not any(FROM_FINDINGS in c["state"] for c in storage.checkpoints.values())


def test_a_second_instance_starting_later_scores_its_shards_from_training(trained_dir, caplog):
    """A shard first claimed after other shards stored findings still starts at training."""
    single = _single_backlog(trained_dir)
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(BACKLOG_END)
    storage.lease_clock = clock
    _store_until(storage, clock.now, 0)
    first = _instance(storage, trained_dir, clock, TUMBLING, "i0")
    first.renew()
    first.run_cycle()
    # Its checkpoints are lost for half the shards, as if never detected.
    for shard in range(0, SHARDS, 2):
        del storage.checkpoints[checkpoint_scope(shard)]
        del storage.checkpoint_saved[checkpoint_scope(shard)]
    with caplog.at_level(logging.WARNING):
        _backlog_run(_instance(storage, trained_dir, clock, TUMBLING, "i1"), clock)
        _backlog_run(first, clock)
    assert FALLBACK_WARNING not in caplog.text
    assert {row[0] for row in _summary(storage)} == {row[0] for row in _summary(single)}


def test_a_first_sharded_start_after_a_version_without_checkpoints_does_not_repeat(
    trained_dir, caplog
):
    """Findings stored and no checkpoint at all: every shard resumes after them."""
    storage = _single_backlog(trained_dir)
    before = _summary(storage)
    storage.checkpoints.clear()
    storage.checkpoint_saved.clear()
    scored = metrics.RECORDS_SCORED.value(layer="sensor")
    clock = Clock(BACKLOG_END + 3 * STEP)
    storage.lease_clock = clock
    instance = _instance(storage, trained_dir, clock, TUMBLING, "i0")
    with caplog.at_level(logging.WARNING):
        instance.renew()
        found, _ = instance.run_cycle()
    assert found == [] and _summary(storage) == before
    assert metrics.RECORDS_SCORED.value(layer="sensor") == scored
    assert caplog.text.count("but findings are stored") == 1
    assert caplog.text.count("resuming after the findings stored") == SHARDS - 1
    starts = [
        storage.checkpoints[checkpoint_scope(s)]["state"][FROM_FINDINGS] for s in range(SHARDS)
    ]
    assert all(start == starts[0] for start in starts)
    assert starts[0]["watermarks"] == storage.max_record_ids()

    # A second instance, started after new findings were stored, begins there too.
    rng = np.random.default_rng(3)
    when = clock.now + timedelta(seconds=5)
    for layer in LAYERS:
        record = synthetic.anomalous_record(layer, synthetic.COORDINATED, rng)
        storage.insert_records(layer, [{**record, "source_id": "plc-1", "timestamp": when}])
    clock.now += timedelta(minutes=3)
    instance.renew()
    assert len(instance.run_cycle()[0]) == 1
    for shard in range(SHARDS):
        if shard != shard_of("plc-1"):
            del storage.checkpoints[checkpoint_scope(shard)]
            del storage.checkpoint_saved[checkpoint_scope(shard)]
    instance.stop()
    other = _instance(storage, trained_dir, clock, TUMBLING, "i1")
    other.renew()
    assert other.run_cycle()[0] == []
    assert metrics.RECORDS_SCORED.value(layer="sensor") == scored + 1
    assert len(storage.anomalies) == len(before) + 1


def test_a_malformed_start_after_findings_is_ignored():
    assert service_module._from_findings(None) is None
    assert service_module._from_findings({"watermarks": {"sensor": "x"}}) is None
    assert (
        service_module._from_findings(
            {"watermarks": [], "horizon": "2026-01-01", "window_seconds": 60, "hop_seconds": 60}
        )
        is None
    )
    start = {
        "watermarks": {"sensor": 4},
        "horizon": "2026-01-01T00:00:00",
        "window_seconds": 60,
        "hop_seconds": 60,
    }
    assert service_module._from_findings(start) == start


def test_bucket_activity_asks_once_per_bucket():
    calls = []

    class Recording(MockStorage):
        def active_buckets(self, layer, after, until, hop_seconds):
            calls.append((layer, after, until))
            return super().active_buckets(layer, after, until, hop_seconds)

    storage = Recording()
    storage.insert_records("sensor", [{"timestamp": T0 + timedelta(seconds=70), "sensor_1": 1.0}])
    activity = BucketActivity(storage, 60)
    first = activity(pd.Timestamp(T0), pd.Timestamp(T0 + timedelta(minutes=3)))
    assert first["sensor"] == {pd.Timestamp(T0 + timedelta(minutes=1))}
    assert first["network"] == set()
    assert len(calls) == len(LAYERS)
    activity(pd.Timestamp(T0), pd.Timestamp(T0 + timedelta(minutes=3)))
    assert len(calls) == len(LAYERS)
    activity(pd.Timestamp(T0), pd.Timestamp(T0 + timedelta(minutes=4)))
    assert len(calls) == 2 * len(LAYERS)
    assert calls[-1][1:] == (T0 + timedelta(minutes=3), T0 + timedelta(minutes=4))


# PostgreSQL


def _postgres():
    from protego_cps.storage.postgres import PostgresStorage

    database = {
        "host": os.environ["TEST_DB_HOST"],
        "port": int(os.environ.get("TEST_DB_PORT", "5432")),
        "user": os.environ.get("TEST_DB_USER", "cps_user"),
        "password": os.environ["TEST_DB_PASSWORD"],
        "db_name": os.environ.get("TEST_DB_NAME", "cps_data"),
        "mock": False,
    }
    return PostgresStorage(database)


@pytest.fixture
def postgres():
    if not os.environ.get("TEST_DB_HOST"):
        pytest.skip("TEST_DB_HOST not set; run `make test`")
    admin = _postgres()
    admin._run(lambda cur: cur.execute("DROP SCHEMA IF EXISTS cps_data CASCADE"))
    admin.migrate()
    stores = [admin, _postgres(), _postgres()]
    yield stores
    for store in stores:
        store.close()


def _postgres_summary(storage):
    def rows(cur):
        cur.execute("SELECT anomaly_details FROM cps_data.anomalies")
        return [{"anomaly_details": row[0]} for row in cur.fetchall()]

    class View:
        anomalies = storage._run(rows)

    return _summary(View)


@pytest.mark.integration
def test_three_instances_on_postgres_find_what_one_service_finds(trained_dir, postgres):
    single = _summary(_single_run(trained_dir, TUMBLING))
    clock = Clock(T0)
    # Each instance has its own connections, as separate processes would.
    instances = [
        _instance(store, trained_dir, clock, TUMBLING, f"pg{n}") for n, store in enumerate(postgres)
    ]
    stored = 0
    step = 0
    while clock.now <= T0 + timedelta(minutes=MINUTES + 3):
        stored = _store_until(postgres[0], clock.now, stored)
        for n, instance in enumerate(instances):
            if step >= 3 * n:
                instance.renew()
                instance.run_cycle()
        clock.now += STEP
        step += 1
    assert sum(len(i.held()) for i in instances) == SHARDS
    assert _postgres_summary(postgres[0]) == single


@pytest.mark.integration
def test_a_first_sharded_start_on_postgres_scores_the_backlog_of_every_shard(
    trained_dir, postgres, caplog
):
    single = _single_backlog(trained_dir)
    clock = Clock(BACKLOG_END)
    _store_until(postgres[0], clock.now, 0)
    with caplog.at_level(logging.WARNING):
        _backlog_run(_instance(postgres[0], trained_dir, clock, TUMBLING, "pg0"), clock)
    assert _postgres_summary(postgres[0]) == _summary(single)
    assert FALLBACK_WARNING not in caplog.text


@pytest.mark.integration
def test_a_dead_instance_is_taken_over_on_postgres(trained_dir, postgres):
    """As in memory, but with the database's clock: the lease runs out in real time."""
    import time

    lease = 6.0
    single = _summary(_single_run(trained_dir, TUMBLING))
    clock = Clock(T0)
    instances = [
        _instance(store, trained_dir, clock, TUMBLING, f"pg{n}", lease)
        for n, store in enumerate(postgres)
    ]
    for instance in instances:
        instance.renew()
    for instance in instances:
        instance.renew()
        instance.run_cycle()
    stored = 0
    dead_at = T0 + timedelta(minutes=8)
    died = taken_over = None
    lost: dict[int, int] = {}
    while clock.now <= T0 + timedelta(minutes=MINUTES + 3):
        stored = _store_until(postgres[0], clock.now, stored)
        if clock.now == dead_at:
            # Killed: neither renews nor releases. Its leases run out by the
            # database's clock while the others keep going.
            lost = instances[0].held()
            assert lost, "the instance that dies held shards"
            died = time.monotonic()
        for n, instance in enumerate(instances):
            if n == 0 and clock.now >= dead_at:
                continue
            instance.renew()
            instance.run_cycle()
        survivors = {**instances[1].held(), **instances[2].held()}
        if died is not None and taken_over is None:
            if len(survivors) == SHARDS:
                taken_over = time.monotonic() - died
            elif time.monotonic() - died < lease:
                # The lease has not run out yet: let time pass, not the plant.
                time.sleep(0.5)
                continue
        clock.now += STEP
    assert taken_over is not None and taken_over <= lease + 3.0
    # Each of its shards was claimed again, with a higher fencing value.
    for shard, fencing in lost.items():
        assert survivors[shard] > fencing
    assert _postgres_summary(postgres[0]) == single


@pytest.mark.integration
def test_postgres_fencing_and_handover(trained_dir, postgres):
    # Lease times are the database's: wait for real expiry with a short lease.
    import time

    store, other_store, _ = postgres
    assert store.join_detection("a", 1.0) == 1
    held = store.claim_leases("a", 1, 1.0)
    assert list(held) == [0]
    checkpoint = {"watermarks": {"sensor": 3}, "horizon": None, "state": {}}
    store.save_cycle([], checkpoint, "shard-0", fence=(0, held[0]))
    assert other_store.claim_leases("b", 1, 1.0) == {1: 1}
    time.sleep(1.2)
    assert other_store.unowned_shards(0.1) == SHARDS
    taken = other_store.claim_leases("b", 1, 30.0)
    assert taken == {0: held[0] + 1}
    with pytest.raises(LeaseLost):
        store.save_cycle([], {**checkpoint, "watermarks": {"sensor": 9}}, "shard-0", fence=(0, 1))
    assert store.load_checkpoint("shard-0")["watermarks"] == {"sensor": 3}
    assert store.renew_leases("a", held, 1.0) == set()
    # While a write holds the lease row, the shard cannot be claimed.
    other_store.release_leases("b", taken)
    lock = store._pool.getconn()
    try:
        with lock.cursor() as cur:
            cur.execute("SELECT fencing FROM cps_data.detection_leases WHERE shard = 0 FOR SHARE")
            assert other_store.claim_leases("c", 1, 30.0) == {1: 2}
        lock.rollback()
    finally:
        store._pool.putconn(lock)
    assert other_store.claim_leases("c", 1, 30.0) == {0: held[0] + 2}
    # The records of one shard, through its index.
    store.insert_records(
        "sensor",
        [
            {"sensor_1": 1.0, "source_id": source, "timestamp": T0}
            for source in ("plc-1", "plc-2", "plc-3")
        ],
    )
    for source in ("plc-1", "plc-2", "plc-3"):
        records = store.fetch_records("sensor", shard=shard_of(source))
        assert source in set(records["source_id"])
        assert {shard_of(s) for s in records["source_id"]} == {shard_of(source)}
    ids = store.max_record_ids()
    assert ids["sensor"] >= 3 and ids["network"] == 0
    found = store.active_buckets("sensor", T0 - timedelta(minutes=2), T0 + timedelta(minutes=2), 60)
    assert found == {T0}


@pytest.mark.integration
def test_postgres_shard_function_matches_python(postgres):
    names = ["plc-1", "unknown", "", "é-ü", "pump-17", "x" * 300, "a b\tc"]

    def shards(cur):
        cur.execute("SELECT s, cps_data.source_shard(s) FROM unnest(%s::text[]) s", [names])
        return dict(cur.fetchall())

    assert postgres[0]._run(shards) == {name: shard_of(name) for name in names}


# Upgrading from a single detection service (issue #110)


def test_sharded_detection_refuses_to_start_beside_a_running_single_service():
    storage = MockStorage()
    storage.checkpoint_saved[CHECKPOINT_SCOPE] = T0

    def still_running(seconds):
        # The earlier version saves its checkpoint again while we wait.
        storage.checkpoint_saved[CHECKPOINT_SCOPE] = T0 + timedelta(seconds=seconds)

    with pytest.raises(StartRefused, match="earlier version is still running"):
        refuse_beside_single_service(storage, 65, sleep=still_running)


def test_sharded_detection_starts_once_the_single_service_stopped():
    storage = MockStorage()
    storage.checkpoint_saved[CHECKPOINT_SCOPE] = T0
    waited = []
    refuse_beside_single_service(storage, 65, sleep=waited.append)
    assert waited == [65]


def test_the_check_is_skipped_when_it_cannot_apply():
    def never(seconds):
        raise AssertionError("must not wait")

    # A new database, or one sharded detection already runs on.
    refuse_beside_single_service(MockStorage(), 65, sleep=never)
    storage = MockStorage()
    storage.checkpoint_saved[CHECKPOINT_SCOPE] = T0
    storage.checkpoint_saved[checkpoint_scope(3)] = T0
    refuse_beside_single_service(storage, 65, sleep=never)


def test_an_instance_passing_the_check_meanwhile_lets_the_others_start():
    storage = MockStorage()
    storage.checkpoint_saved[CHECKPOINT_SCOPE] = T0

    def another_instance_started(seconds):
        # Another sharded instance passed and saved its first shard, which
        # also leaves the old checkpoint row as it was; nothing is refused.
        storage.checkpoint_saved[checkpoint_scope(0)] = T0 + timedelta(seconds=1)

    refuse_beside_single_service(storage, 65, sleep=another_instance_started)


@pytest.mark.integration
def test_checkpoint_times_on_postgres(postgres):
    store = postgres[0]
    assert store.checkpoint_times() == {}
    store.save_cycle([], {"watermarks": {}, "horizon": None, "state": {}}, CHECKPOINT_SCOPE)
    first = store.checkpoint_times()[CHECKPOINT_SCOPE]
    store.save_cycle([], {"watermarks": {"sensor": 1}, "horizon": None, "state": {}}, "default")
    assert store.checkpoint_times()[CHECKPOINT_SCOPE] >= first


# Log lines (issue #134)


def _resume_messages(caplog, level):
    names = ("Resumed from checkpoint", "Resumed silence", "Restored replay", "Restored history")
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == level and r.getMessage().startswith(names)
    ]


def test_an_instance_resuming_its_shards_logs_one_summary_not_a_line_per_shard(trained_dir, caplog):
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0)
    storage.lease_clock = clock
    first = _instance(storage, trained_dir, clock, TUMBLING, "i0")
    stored = 0
    # Up to the minute in which the quiet source is silent.
    while clock.now <= T0 + timedelta(minutes=SILENT_MINUTES[-1]):
        stored = _store_until(storage, clock.now, stored)
        first.renew()
        first.run_cycle()
        clock.now += STEP
    first.stop()
    second = _instance(storage, trained_dir, clock, TUMBLING, "i1")
    # Whatever the first instance logged, at whatever level other tests left.
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        second.renew()
        second.run_cycle()
    summaries = [r.getMessage() for r in caplog.records if "more shard(s)" in r.getMessage()]
    assert len(summaries) == 1
    assert summaries[0].startswith(f"Detecting {SHARDS} more shard(s): 0, 1, 2")
    assert f"{SHARDS} resumed from a checkpoint" in summaries[0]
    # The shard with the silent source is named; the empty ones are not.
    assert f"shard {shard_of(QUIET)} (" in summaries[0] and "silent" in summaries[0]
    empty = next(s for s in range(SHARDS) if s not in {shard_of(x) for x in [*SOURCES, QUIET]})
    assert f"shard {empty} (" not in summaries[0]
    # Each shard's own lines about resuming are there at DEBUG, and none at INFO.
    assert _resume_messages(caplog, logging.INFO) == []
    assert len(_resume_messages(caplog, logging.DEBUG)) >= SHARDS
    # A later cycle starts no shard and says nothing more.
    caplog.clear()
    with caplog.at_level(logging.INFO):
        second.renew()
        second.run_cycle()
    assert not any("more shard(s)" in r.getMessage() for r in caplog.records)


def test_a_single_service_still_logs_its_resume_lines_at_info(trained_dir, caplog):
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0 + timedelta(minutes=5))
    _store_until(storage, clock.now, 0)
    _service(storage, trained_dir, clock, TUMBLING).run_cycle()
    with caplog.at_level(logging.INFO):
        _service(storage, trained_dir, clock, TUMBLING).run_cycle()
    assert any(
        m.startswith("Resumed from checkpoint") for m in _resume_messages(caplog, logging.INFO)
    )


def test_lines_logged_while_a_shard_is_detected_name_the_shard(trained_dir):
    import io

    from protego_cps.logging_setup import LOG_FORMAT, ShardFormatter, shard_context

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(ShardFormatter(LOG_FORMAT))
    log = logging.getLogger("protego_cps.detection.service")
    log.addHandler(handler)
    try:
        log.warning("outside any shard")
        with shard_context(7):
            log.warning("Source %s is silent", "plc-1")
        log.warning("after")
    finally:
        log.removeHandler(handler)
    lines = stream.getvalue().splitlines()
    assert lines[0].endswith("outside any shard")
    assert lines[1].endswith("Source plc-1 is silent [shard 7]")
    assert lines[2].endswith("after")

    # The instance sets it around each shard's cycle.
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0 + timedelta(minutes=8))
    storage.lease_clock = clock
    _store_until(storage, clock.now, 0)
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(ShardFormatter("%(message)s"))
    handler.setLevel(logging.INFO)
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    try:
        instance = _instance(storage, trained_dir, clock, TUMBLING, "i0")
        instance.renew()
        instance.run_cycle()
    finally:
        log.removeHandler(handler)
        log.setLevel(logging.NOTSET)
    findings = [line for line in stream.getvalue().splitlines() if " finding " in line]
    # The attack on plc-1 in minute 6 is the one finding so far.
    assert len(findings) == 1, stream.getvalue()
    assert findings[0].endswith(f"[shard {shard_of('plc-1')}]")


def test_readings_outside_the_training_range_are_noted_once_per_instance(trained_dir, caplog):
    storage = MockStorage(max_rows=1_000_000)
    clock = Clock(T0 + timedelta(minutes=4))
    storage.lease_clock = clock
    rng = np.random.default_rng(5)
    when = T0 + timedelta(minutes=1)
    for source in SOURCES:
        record = synthetic.normal_record("sensor", rng)
        record = {
            key: (value * 50 if key.startswith("sensor_") else value)
            for key, value in record.items()
        }
        storage.insert_records("sensor", [{**record, "source_id": source, "timestamp": when}])
    with caplog.at_level(logging.INFO):
        instance = _instance(storage, trained_dir, clock, TUMBLING, "i0")
        instance.renew()
        instance.run_cycle()
    notes = [
        r for r in caplog.records if "outside the range the model was trained on" in r.getMessage()
    ]
    assert len({shard_of(s) for s in SOURCES}) > 3 and len(notes) == 1
