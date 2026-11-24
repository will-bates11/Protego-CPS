import os
from datetime import datetime, timedelta

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signing_helpers import SIGNER, TRUSTED

from protego_cps import synthetic
from protego_cps.detection.anomaly_detection import model_path, train_layer
from protego_cps.detection.service import DetectionService
from protego_cps.layers import LAYERS
from protego_cps.model_signing import Signer, TrustedKeys

DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 100,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto"}
T0 = datetime(2026, 1, 1, 12, 0, 0)


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock(T0 + timedelta(hours=2))


@pytest.fixture
def service(storage, tmp_path, clock):
    return DetectionService(
        storage, str(tmp_path), TRUSTED, CORRELATION, max_records=1000, clock=clock
    )


def seed_and_train(storage, model_dir, rows=300, run_id=None):
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, rows, rng)
        for i, record in enumerate(records):
            record["timestamp"] = T0 - timedelta(seconds=rows - i)
        storage.insert_records(layer, records)
    for layer in LAYERS:
        train_layer(
            layer,
            storage.fetch_records(layer),
            DETECTION,
            model_path=model_path(model_dir, layer),
            signer=SIGNER,
            provenance=None if run_id is None else {"run": {"run_id": run_id}},
        )


def insert(storage, layer, when, anomalous=False, scenario=None, seed=1, source_id=None):
    rng = np.random.default_rng(seed)
    if anomalous:
        record = synthetic.anomalous_record(layer, scenario or synthetic.COORDINATED, rng)
    else:
        record = synthetic.normal_record(layer, rng)
    record["timestamp"] = when
    if source_id:
        record["source_id"] = source_id
    storage.insert_records(layer, [record])


def test_waits_for_models_and_logs_once(service, caplog):
    with caplog.at_level("WARNING"):
        assert service.run_cycle() == ([], False)
        assert service.run_cycle() == ([], False)
    assert caplog.text.count("Waiting for models") == 1


def test_training_records_are_never_scored(service, storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    service.load_models()
    assert service.watermarks == {layer: 300 for layer in LAYERS}
    findings, _ = service.run_cycle()
    assert findings == []


def test_findings_wait_until_the_window_closes(service, storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    when = T0 + timedelta(minutes=10, seconds=5)
    for layer in LAYERS:
        insert(storage, layer, when, anomalous=True)

    clock.now = when + timedelta(seconds=30)
    assert service.run_cycle()[0] == []

    # Closed once the window end plus one window of grace has passed.
    clock.now = T0 + timedelta(minutes=12, seconds=1)
    findings, _ = service.run_cycle()
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["window_start"] == "2026-01-01T12:10:00"
    stored = list(storage.anomalies)
    assert stored[0]["anomaly_layer"] == "sensor,network,application"
    assert stored[0]["anomaly_details"]["correlated"] is True


def test_window_spanning_cycles_is_correlated(service, storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    clock.now = T0 + timedelta(minutes=10, seconds=20)
    insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=10), anomalous=True)
    service.run_cycle()
    insert(storage, "network", T0 + timedelta(minutes=10, seconds=40), anomalous=True)
    clock.now = T0 + timedelta(minutes=13)
    findings, _ = service.run_cycle()
    assert [f["layers"] for f in findings] == [["sensor", "network"]]


def test_late_anomaly_revises_the_window_finding(service, storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=10), anomalous=True)
    clock.now = T0 + timedelta(minutes=13)
    [first] = service.run_cycle()[0]
    assert first["layers"] == ["sensor"] and first["revision"] == 1
    # A late anomaly in another layer of the same window revises that finding.
    insert(storage, "network", T0 + timedelta(minutes=10, seconds=50), anomalous=True)
    [revised] = service.run_cycle()[0]
    assert revised["finding_id"] == first["finding_id"]
    assert revised["layers"] == ["sensor", "network"]
    assert revised["revision"] == 2 and revised["correlated"] and revised["severity"] == "medium"
    assert len(storage.anomalies) == 1
    # Another late anomaly in a layer already significant adds evidence but
    # does not raise severity, so it is stored without being reported.
    insert(storage, "network", T0 + timedelta(minutes=10, seconds=55), anomalous=True, seed=7)
    assert service.run_cycle()[0] == []
    stored = storage.anomalies[0]["anomaly_details"]
    assert len(stored["per_layer"]["network"]["record_ids"]) == 2


def test_normal_records_rarely_correlate(service, storage, tmp_path, clock):
    # One record per layer per window; false positives in two layers of the
    # same window should be rare. Dense windows raise that rate (issue #31).
    seed_and_train(storage, str(tmp_path))
    for i in range(30):
        for j, layer in enumerate(LAYERS):
            # Independent draws per layer; a shared seed would make the layers'
            # noise identical and their false positives coincide.
            when = T0 + timedelta(minutes=10 + i, seconds=5)
            insert(storage, layer, when, seed=1000 + 3 * i + j)
    clock.now = T0 + timedelta(hours=1)
    findings, _ = service.run_cycle()
    assert sum(f["correlated"] for f in findings) <= 1


def test_batches_until_caught_up(storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    small = DetectionService(
        storage, str(tmp_path), TRUSTED, CORRELATION, max_records=7, clock=clock
    )
    for i in range(20):
        insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=i), seed=i)
    _, more = small.run_cycle()
    assert more is True
    small.run_until_caught_up()
    assert small.watermarks["sensor"] == 320


def test_flush_emits_open_windows(service, storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    insert(storage, "sensor", clock.now, anomalous=True)
    assert service.run_until_caught_up() == []
    assert len(service.run_until_caught_up(flush=True)) == 1


def test_retrained_model_is_reloaded_and_advances_watermark(service, storage, tmp_path):
    seed_and_train(storage, str(tmp_path))
    service.load_models()
    first = service.bundles["sensor"]["trained_at"]
    for i in range(100):
        insert(storage, "sensor", T0 + timedelta(minutes=5, seconds=i), seed=i)
    train_layer(
        "sensor",
        storage.fetch_records("sensor"),
        DETECTION,
        model_path=model_path(str(tmp_path), "sensor"),
        signer=SIGNER,
    )
    path = model_path(str(tmp_path), "sensor") + ".manifest.json"
    os.utime(path, ns=(1, os.stat(path).st_mtime_ns + 1_000_000))
    service.load_models()
    assert service.bundles["sensor"]["trained_at"] >= first
    assert service.watermarks["sensor"] == 400


def test_tampered_replacement_keeps_verified_model(service, storage, tmp_path, caplog):
    seed_and_train(storage, str(tmp_path))
    service.load_models()
    good = service.bundles["sensor"]
    path = model_path(str(tmp_path), "sensor")
    with open(path, "ab") as f:
        f.write(b"tampered")
    manifest = path + ".manifest.json"
    os.utime(manifest, ns=(1, os.stat(manifest).st_mtime_ns + 1_000_000))
    with caplog.at_level("ERROR"):
        assert service.load_models() is True
    assert service.bundles["sensor"] is good
    assert "Not using sensor model" in caplog.text


@pytest.mark.parametrize(
    "suffix, reason", [("", "unreadable_model"), (".manifest.json", "unreadable_manifest")]
)
def test_a_model_the_service_cannot_read_is_waited_for(
    storage, tmp_path, clock, caplog, suffix, reason
):
    """Issue #128: not a reason to exit; used once it can be read, without a restart."""
    from protego_cps import metrics
    from protego_cps.status_server import ServiceStatus

    seed_and_train(storage, str(tmp_path))
    path = model_path(str(tmp_path), "sensor") + suffix
    aside = path + ".aside"
    # A directory in the file's place cannot be read by any user, root included.
    os.rename(path, aside)
    os.mkdir(path)
    service = DetectionService(storage, str(tmp_path), TRUSTED, CORRELATION, clock=clock)
    with caplog.at_level("ERROR"):
        assert service.load_models() is False
        assert service.run_cycle() == ([], False)
        assert service.load_models() is False
    errors = [r.getMessage() for r in caplog.records if "Not using sensor model" in r.getMessage()]
    assert len(errors) == 1 and "Unreadable" in errors[0]
    assert model_path(str(tmp_path), "sensor") in errors[0]
    assert metrics.MODEL_REJECTED.value(layer="sensor", reason=reason) == 1
    checks = ServiceStatus(30, ingest=False).checks()
    assert checks["model_sensor"] is False and checks["model_network"] is True
    assert "network" in service.bundles
    # Readable again, the manifest unchanged: loaded on the next cycle.
    os.rmdir(path)
    os.rename(aside, path)
    assert service.load_models() is True
    assert ServiceStatus(30, ingest=False).checks()["model_sensor"] is True


def _alter(path, keep_stat=False):
    """Change one byte of a file in place. :return: The original bytes."""
    stat = os.stat(path)
    with open(path, "rb") as f:
        original = f.read()
    with open(path, "wb") as f:
        f.write(original[:-1] + bytes([original[-1] ^ 1]))
    if keep_stat:
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    return original


@pytest.mark.parametrize("keep_stat", [False, True])
def test_a_model_file_altered_in_place_is_reported_and_the_model_kept(
    service, storage, tmp_path, caplog, keep_stat
):
    """Issue #129: noticed while running, not only as a missing model after a restart."""
    from protego_cps import metrics
    from protego_cps.detection import model_set
    from protego_cps.status_server import ServiceStatus

    seed_and_train(storage, str(tmp_path))
    now = [1000.0]
    service.models._monotonic = lambda: now[0]
    assert service.load_models() is True
    verified = service.bundles["sensor"]
    path = model_path(str(tmp_path), "sensor")
    original = _alter(path, keep_stat)
    status = ServiceStatus(30, ingest=False)

    def reports():
        return [
            r.getMessage() for r in caplog.records if "signed manifest it was" in r.getMessage()
        ]

    with caplog.at_level("INFO"):
        if keep_stat:
            # Same size and modification time: found by the periodic check only.
            service.load_models()
            now[0] += model_set.ALTERED_GRACE_SECONDS + 1
            service.load_models()
            assert reports() == []
            now[0] += model_set.VERIFY_INTERVAL_SECONDS
        # First seen: the manifest may be about to follow, as when training writes.
        service.load_models()
        assert reports() == [] and status.models_altered() == []
        now[0] += model_set.ALTERED_GRACE_SECONDS + 1
        assert service.load_models() is True
        assert len(reports()) == 1 and "no longer matches" in reports()[0] and path in reports()[0]
        assert metrics.MODEL_REJECTED.value(layer="sensor", reason="model_hash") == 1
        assert metrics.MODEL_FILE_ALTERED.value(layer="sensor") == 1
        assert status.models_altered() == ["sensor"]
        assert status.checks()["model_sensor"] is True
        # The verified model stays in use.
        assert service.bundles["sensor"] is verified
        # Repeated at a low rate, counted once.
        service.load_models()
        now[0] += model_set.ALTERED_LOG_SECONDS + 1
        service.load_models()
        assert len(reports()) == 2 and "still does not match" in reports()[1]
        assert metrics.MODEL_REJECTED.value(layer="sensor", reason="model_hash") == 1
        # Restored: the state clears.
        with open(path, "wb") as f:
            f.write(original)
        now[0] += model_set.VERIFY_INTERVAL_SECONDS
        service.load_models()
    assert "matches its signed manifest again" in caplog.text
    assert metrics.MODEL_FILE_ALTERED.value(layer="sensor") == 0
    assert status.models_altered() == []
    assert service.bundles["sensor"] is verified


def test_retraining_is_not_taken_for_an_altered_model_file(service, storage, tmp_path, caplog):
    from protego_cps import metrics
    from protego_cps.detection import model_set

    seed_and_train(storage, str(tmp_path))
    now = [1000.0]
    service.models._monotonic = lambda: now[0]
    service.load_models()
    # Training has written the model file; its manifest follows.
    path = model_path(str(tmp_path), "sensor")
    manifest = path + ".manifest.json"
    with open(manifest, "rb") as f:
        old_manifest = f.read()
    seed_and_train(storage, str(tmp_path))
    with open(manifest, "rb") as f:
        new_manifest = f.read()
    with open(manifest, "wb") as f:
        f.write(old_manifest)
    os.utime(manifest, ns=(1, service.models._files[("sensor", None)]["manifest_mtime"]))
    with caplog.at_level("ERROR"):
        service.load_models()
        with open(manifest, "wb") as f:
            f.write(new_manifest)
        now[0] += model_set.ALTERED_GRACE_SECONDS + 1
        assert service.load_models() is True
        now[0] += model_set.ALTERED_GRACE_SECONDS + 1
        service.load_models()
    assert "signed manifest it was" not in caplog.text
    assert metrics.MODEL_FILE_ALTERED.value(layer="sensor") == 0
    assert metrics.MODEL_REJECTED.value(layer="sensor", reason="model_hash") == 0


def test_model_with_wrong_key_is_not_used(storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    stranger = TrustedKeys.of(Ed25519PrivateKey.generate().public_key())
    other = DetectionService(storage, str(tmp_path), stranger, CORRELATION, clock=clock)
    assert other.load_models() is False
    assert other.bundles == {}


def test_busy_windows_log_a_warning_once(service, storage, tmp_path, clock, caplog):
    seed_and_train(storage, str(tmp_path))
    for i in range(130):
        insert(storage, "sensor", T0 + timedelta(minutes=10, seconds=i * 0.4), seed=5000 + i)
    with caplog.at_level("WARNING"):
        service.run_cycle()
        service.run_cycle()
    assert caplog.text.count("Consider a shorter CORRELATION_WINDOW_SECONDS") == 1


def test_findings_are_per_source(service, storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path))
    when = T0 + timedelta(minutes=10, seconds=5)
    # A coordinated attack on plc-1, and a lone network anomaly on plc-2.
    for layer in LAYERS:
        insert(storage, layer, when, anomalous=True, source_id="plc-1")
    insert(storage, "network", when, anomalous=True, source_id="plc-2", seed=7)
    clock.now = T0 + timedelta(minutes=13)
    findings, _ = service.run_cycle()
    by_source = {f["source_id"]: f for f in findings}
    assert by_source["plc-1"]["severity"] == "high"
    assert by_source["plc-2"]["layers"] == ["network"]
    assert by_source["plc-2"]["correlated"] is False
    assert {a["anomaly_details"]["source_id"] for a in storage.anomalies} == {"plc-1", "plc-2"}


def test_findings_record_model_versions_and_metrics(service, storage, tmp_path, clock):
    from protego_cps import metrics

    seed_and_train(storage, str(tmp_path))
    for layer in LAYERS:
        insert(storage, layer, T0 + timedelta(minutes=10, seconds=5), anomalous=True)
    clock.now = T0 + timedelta(minutes=13)
    findings, _ = service.run_cycle()
    finding = findings[0]
    assert finding["detected_at"] == clock.now.isoformat()
    assert set(finding["model_versions"]) == set(finding["layers"])
    # Models trained without provenance have no run.
    assert finding["model_runs"] == dict.fromkeys(finding["layers"])
    assert metrics.MODEL_LOADED.value(layer="sensor", key_id=SIGNER.key_id) == 1
    assert metrics.MODEL_TRAINED.value(layer="sensor") > 0
    assert metrics.RECORDS_SCORED.value(layer="sensor") == 1
    assert metrics.FINDINGS.value(severity="high", correlated="true") == 1


def test_rejected_model_is_counted(storage, tmp_path, clock):
    from protego_cps import metrics

    seed_and_train(storage, str(tmp_path))
    stranger = Signer.from_private_key(Ed25519PrivateKey.generate())
    trusted = TrustedKeys.of(stranger.public_key())
    other = DetectionService(storage, str(tmp_path), trusted, CORRELATION, clock=clock)
    other.load_models()
    assert metrics.MODEL_REJECTED.value(layer="sensor", reason="untrusted_key") == 1


def test_findings_record_the_training_run_of_each_model(service, storage, tmp_path, clock):
    seed_and_train(storage, str(tmp_path), run_id="a" * 32)
    for layer in LAYERS:
        insert(storage, layer, T0 + timedelta(minutes=10, seconds=5), anomalous=True)
    clock.now = T0 + timedelta(minutes=13)
    findings, _ = service.run_cycle()
    assert findings[0]["model_runs"] == dict.fromkeys(LAYERS, "a" * 32)
    stored = next(iter(storage.anomalies))["anomaly_details"]
    assert stored["model_runs"] == findings[0]["model_runs"]
