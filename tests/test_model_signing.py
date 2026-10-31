"""Ed25519 model signing, key roles, rotation, revocation and conversion (issues #39, #48)."""

import base64
import hashlib
import hmac
import io
import json
import logging
import os
import pickle
from datetime import datetime, timedelta

import joblib
import numpy as np
import pandas as pd
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signing_helpers import SIGNER, TRUSTED

from protego_cps import metrics, model_format, synthetic
from protego_cps.cli import main
from protego_cps.config.errors import ConfigError
from protego_cps.detection import anomaly_detection
from protego_cps.detection.anomaly_detection import (
    ModelIntegrityError,
    ModelMismatchError,
    bundle_metadata,
    load_layer_model,
    load_model,
    manifest_path,
    model_path,
    remove_model,
    save_model,
    train_layer,
)
from protego_cps.detection.service import DetectionService
from protego_cps.layers import LAYERS
from protego_cps.model_signing import (
    MANIFEST_DOMAIN,
    Signer,
    TrustedKeys,
    canonical_json,
    generate_key_pair,
    key_id,
    load_signer,
    parse_trusted_keys,
)
from protego_cps.processing.features import FEATURE_NAMES, build_pipeline
from protego_cps.storage.mock_database import MockStorage


def _signer():
    return Signer.from_private_key(Ed25519PrivateKey.generate())


def _pem(public_key):
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


TINY_DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 5,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
PROBE = pd.DataFrame(synthetic.normal_records("sensor", 60, np.random.default_rng(3)))
# A small fitted sensor pipeline, as the trainer saves it.
TINY = build_pipeline("sensor", TINY_DETECTION).fit(PROBE)


def _scores(pipeline):
    return pipeline.decision_function(PROBE)


@pytest.fixture
def signed_model(tmp_path):
    path = tmp_path / "model.skops"
    save_model(TINY, str(path), signer=SIGNER, metadata={"layer": "sensor"})
    return path


def _manifest(path):
    return json.loads(open(manifest_path(str(path))).read())


def _write_manifest(path, manifest):
    with open(manifest_path(str(path)), "w") as f:
        json.dump(manifest, f)


def _reason(path, trusted=TRUSTED):
    with pytest.raises(ModelIntegrityError) as info:
        load_model(str(path), trusted_keys=trusted)
    return info.value.reason


class _Exploit:
    """Pickle payload that would record execution if it were ever unpickled."""

    executed = False

    def __reduce__(self):
        return (_mark_executed, ())


def _mark_executed():
    _Exploit.executed = True
    return "pwned"


# canonical encoding


def test_canonical_json_is_sorted_compact_utf8():
    assert canonical_json({"b": 1, "a": ["x", None, True], "c": "é"}) == (
        '{"a":["x",null,true],"b":1,"c":"é"}'.encode()
    )


@pytest.mark.parametrize(
    "value",
    [{"a": 0.5}, {"a": [1, 2.0]}, {"a": {"b": float("nan")}}, {"a": b"x"}, {"a": (1, 2)}],
)
def test_canonical_json_rejects_floats_and_non_json(value):
    with pytest.raises(ValueError):
        canonical_json(value)


def test_key_id_is_truncated_sha256_of_the_raw_public_key():
    raw = SIGNER.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    assert SIGNER.key_id == hashlib.sha256(raw).digest()[:16].hex()
    assert key_id(SIGNER.public_key()) == SIGNER.key_id


def test_signature_covers_domain_and_canonical_fields(signed_model):
    manifest = _manifest(signed_model)
    fields = {k: v for k, v in manifest.items() if k != "signature"}
    SIGNER.public_key().verify(
        base64.b64decode(manifest["signature"]), MANIFEST_DOMAIN + b"\n" + canonical_json(fields)
    )


def test_field_order_and_whitespace_do_not_affect_verification(signed_model):
    manifest = _manifest(signed_model)
    reordered = dict(reversed(list(manifest.items())))
    with open(manifest_path(str(signed_model)), "w") as f:
        f.write(json.dumps(reordered, indent=7, separators=(" ,  ", " :\n")))
    assert (_scores(load_model(str(signed_model), trusted_keys=TRUSTED)) == _scores(TINY)).all()


def test_floats_in_signed_fields_are_rejected(signed_model, tmp_path):
    # Floats in metadata are written as strings; a bare float breaks the signature.
    path = tmp_path / "m.skops"
    save_model(TINY, str(path), signer=SIGNER, metadata={"contamination": 0.01})
    assert _manifest(path)["bundle"] == {"contamination": {"$float": "0.01"}}
    manifest = _manifest(signed_model)
    manifest["bundle"]["train_rows"] = 200.0
    _write_manifest(signed_model, manifest)
    assert _reason(signed_model) == "bad_signature"


# manifest v2


def test_manifest_v2_contents(signed_model):
    manifest = _manifest(signed_model)
    assert manifest["version"] == 2 and manifest["algorithm"] == "Ed25519"
    assert manifest["key_id"] == SIGNER.key_id
    assert manifest["model_file"] == "model.skops"
    assert manifest["model_sha256"] == hashlib.sha256(signed_model.read_bytes()).hexdigest()
    assert manifest["bundle"] == {"layer": "sensor"}
    assert len(base64.b64decode(manifest["signature"])) == 64
    private = SIGNER.private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    assert private.hex() not in json.dumps(manifest)
    assert base64.b64encode(private).decode() not in json.dumps(manifest)


def test_save_requires_a_signer(tmp_path):
    with pytest.raises(ModelIntegrityError, match="MODEL_SIGNING_KEY_FILE"):
        save_model(TINY, str(tmp_path / "m.skops"), signer=None)


def test_load_model_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError, match="train the model first"):
        load_model(str(tmp_path / "missing.skops"), trusted_keys=TRUSTED)


def test_missing_manifest_rejected(signed_model):
    os.remove(manifest_path(str(signed_model)))
    assert _reason(signed_model) == "missing_manifest"


def test_untrusted_key_rejected(signed_model):
    assert _reason(signed_model, TrustedKeys.of(_signer().public_key())) == "untrusted_key"


def test_key_id_claiming_a_trusted_key_with_another_signature_is_rejected(tmp_path):
    # An attacker signs with their own key but names the trusted key's id.
    path = tmp_path / "model.skops"
    attacker = Signer(_signer().private_key, SIGNER.key_id)
    save_model(TINY, str(path), signer=attacker)
    assert _reason(path) == "bad_signature"


def test_replaced_model_is_never_unpickled(signed_model):
    _Exploit.executed = False
    signed_model.write_bytes(pickle.dumps(_Exploit()))
    assert _reason(signed_model) == "model_hash"
    assert _Exploit.executed is False


def test_single_flipped_byte_rejected(signed_model):
    data = bytearray(signed_model.read_bytes())
    data[len(data) // 2] ^= 0x01
    signed_model.write_bytes(bytes(data))
    assert _reason(signed_model) == "model_hash"


@pytest.mark.parametrize(
    "field, value",
    [
        ("model_sha256", "0" * 64),
        ("bundle", {"layer": "network"}),
        ("model_file", "other.pkl"),
        ("sklearn_version", "0.0.1"),
        ("extra", "added"),
    ],
)
def test_tampered_manifest_field_rejected(signed_model, field, value):
    manifest = _manifest(signed_model)
    manifest[field] = value
    _write_manifest(signed_model, manifest)
    assert _reason(signed_model) == "bad_signature"


def test_renamed_model_rejected(tmp_path):
    save_model("sensor", str(tmp_path / "sensor_model.skops"), signer=SIGNER)
    save_model("network", str(tmp_path / "network_model.skops"), signer=SIGNER)
    # Swap both files and manifests between layers.
    for suffix in ("", ".manifest.json"):
        a = tmp_path / f"sensor_model.skops{suffix}"
        b = tmp_path / f"network_model.skops{suffix}"
        a_bytes, b_bytes = a.read_bytes(), b.read_bytes()
        a.write_bytes(b_bytes)
        b.write_bytes(a_bytes)
    assert _reason(tmp_path / "sensor_model.skops") == "renamed"


def test_v1_manifest_rejected_with_upgrade_instructions(signed_model):
    _write_v1(signed_model, b"s" * 32)
    with pytest.raises(ModelIntegrityError, match="models convert") as info:
        load_model(str(signed_model), trusted_keys=TRUSTED)
    assert info.value.reason == "v1_manifest"


@pytest.mark.parametrize(
    "manifest, reason",
    [
        (b"not json", "unreadable_manifest"),
        (b"[" * 100_000, "unreadable_manifest"),
        (b"[]", "unsupported_manifest"),
        (b'{"version": 3, "algorithm": "Ed25519"}', "unsupported_manifest"),
        (b'{"version": 2, "algorithm": "HMAC-SHA256"}', "unsupported_manifest"),
    ],
)
def test_malformed_manifest_rejected(signed_model, manifest, reason):
    with open(manifest_path(str(signed_model)), "wb") as f:
        f.write(manifest)
    assert _reason(signed_model) == reason


@pytest.mark.parametrize("signature", [5, None, "not base64!", "AAAA", base64.b64encode(b"x" * 63)])
def test_malformed_signature_rejected(signed_model, signature):
    manifest = _manifest(signed_model)
    manifest["signature"] = signature.decode() if isinstance(signature, bytes) else signature
    _write_manifest(signed_model, manifest)
    assert _reason(signed_model) == "bad_signature"


def test_deeply_nested_signed_field_is_rejected(signed_model):
    manifest = _manifest(signed_model)
    raw = json.dumps(manifest)[:-1] + ', "deep": ' + "[" * 5000 + "]" * 5000 + "}"
    with open(manifest_path(str(signed_model)), "w") as f:
        f.write(raw)
    assert _reason(signed_model) in {"bad_signature", "unreadable_manifest"}


def test_oversized_model_rejected(signed_model, monkeypatch):
    monkeypatch.setattr(anomaly_detection, "MAX_MODEL_BYTES", 10)
    assert _reason(signed_model) == "size_limit"


def test_oversized_manifest_rejected(signed_model, monkeypatch):
    monkeypatch.setattr(anomaly_detection, "MAX_MANIFEST_BYTES", 10)
    assert _reason(signed_model) == "unreadable_manifest"


def test_scikit_learn_version_mismatch_warns(tmp_path, monkeypatch, caplog):
    path = tmp_path / "model.skops"
    with monkeypatch.context() as patch:
        patch.setattr(anomaly_detection.sklearn, "__version__", "0.0.1")
        save_model(TINY, str(path), signer=SIGNER)
    with caplog.at_level("WARNING"):
        load_model(str(path), trusted_keys=TRUSTED)
    assert "trained with scikit-learn '0.0.1'" in caplog.text


def test_failed_save_leaves_no_temp_files(tmp_path, monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(anomaly_detection.os, "replace", fail)
    with pytest.raises(OSError, match="disk full"):
        save_model(TINY, str(tmp_path / "m.skops"), signer=SIGNER)
    assert list(tmp_path.iterdir()) == []


# bundle metadata, checked before unpickling


@pytest.fixture
def records():
    rng = np.random.default_rng(0)
    frame = pd.DataFrame(synthetic.normal_records("sensor", 200, rng))
    frame["id"] = np.arange(1, 201)
    frame["timestamp"] = pd.date_range("2026-01-01", periods=200, freq="min")
    return frame


DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 50,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}


def test_trained_bundle_metadata_is_signed(tmp_path, records):
    path = model_path(str(tmp_path), "sensor")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    manifest = _manifest(path)
    assert manifest["bundle"] == model_format.encode_floats(bundle_metadata(bundle))
    assert manifest["bundle"]["feature_names"] == list(FEATURE_NAMES["sensor"])
    assert load_layer_model("sensor", path, trusted_keys=TRUSTED)["key_id"] == SIGNER.key_id


@pytest.mark.parametrize(
    "metadata, kwargs, match",
    [
        ({"layer": "network"}, {}, "holds a network model, not sensor"),
        ({"device_class": "pump"}, {}, "device class 'pump'"),
        ({"feature_names": ["x"]}, {}, "trained on features"),
        ({"format": 1}, {}, "not a current model bundle"),
        ({}, {"device_class": "boiler"}, "not 'boiler'"),
    ],
)
def test_signed_metadata_mismatch_rejected_without_building(
    tmp_path, metadata, kwargs, match, monkeypatch
):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer("sensor", PROBE, TINY_DETECTION, model_path=path, signer=SIGNER)
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=bundle_metadata(bundle) | metadata)

    def never(*args, **kwargs):
        raise AssertionError("the pipeline was built")

    monkeypatch.setattr(model_format.sio, "loads", never)
    with pytest.raises(ModelMismatchError, match=match) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED, **kwargs)
    assert info.value.reason == "metadata_mismatch"


def test_pipeline_disagreeing_with_its_signed_metadata_is_rejected(tmp_path):
    # Signed metadata for a sensor model, but the file holds a network pipeline.
    path = str(tmp_path / "sensor_model.skops")
    sensor = train_layer("sensor", PROBE, TINY_DETECTION, model_path=path, signer=SIGNER)
    network_records = pd.DataFrame(
        synthetic.normal_records("network", 60, np.random.default_rng(4))
    )
    network = build_pipeline("network", TINY_DETECTION).fit(network_records)
    save_model(network, path, signer=SIGNER, metadata=bundle_metadata(sensor))
    with pytest.raises(ModelMismatchError, match="does not match its signed metadata") as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED)
    assert info.value.reason == "bundle_mismatch"


def test_detector_type_must_match_the_signed_detection_settings(tmp_path):
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer("sensor", PROBE, TINY_DETECTION, model_path=path, signer=SIGNER)
    metadata = bundle_metadata(bundle)
    metadata["detection"] = metadata["detection"] | {"detector": "one_class_svm"}
    save_model(bundle["pipeline"], path, signer=SIGNER, metadata=metadata)
    with pytest.raises(ModelMismatchError) as info:
        load_layer_model("sensor", path, trusted_keys=TRUSTED)
    assert info.value.reason == "bundle_mismatch"


# key files


def _write_key(path, pem, mode=0o600):
    path.write_bytes(pem)
    path.chmod(mode)
    return str(path)


def test_load_signer_round_trip(tmp_path):
    private_pem, _, key = generate_key_pair()
    signer = load_signer(_write_key(tmp_path / "k.pem", private_pem))
    assert signer.key_id == key
    assert repr(signer) == f"Signer(key_id={key!r})"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o700 | 0o001])
def test_permissive_private_key_refused(tmp_path, mode):
    private_pem, _, _ = generate_key_pair()
    path = _write_key(tmp_path / "k.pem", private_pem, mode)
    with pytest.raises(ConfigError, match="chmod 600"):
        load_signer(path)


def test_encrypted_private_key(tmp_path):
    private_pem, _, key = generate_key_pair(b"correct horse")
    path = _write_key(tmp_path / "k.pem", private_pem)
    passphrase = _write_key(tmp_path / "pass", b"correct horse\n")
    assert load_signer(path, passphrase).key_id == key
    with pytest.raises(ConfigError, match="MODEL_SIGNING_KEY_PASSPHRASE_FILE"):
        load_signer(path)
    wrong = _write_key(tmp_path / "wrong", b"battery staple")
    with pytest.raises(ConfigError, match="passphrase is wrong"):
        load_signer(path, wrong)


def test_passphrase_for_unencrypted_key_refused(tmp_path):
    private_pem, _, _ = generate_key_pair()
    path = _write_key(tmp_path / "k.pem", private_pem)
    passphrase = _write_key(tmp_path / "pass", b"secret")
    with pytest.raises(ConfigError, match="not encrypted"):
        load_signer(path, passphrase)


def test_old_hmac_secret_in_key_file_explains_the_change(tmp_path):
    path = _write_key(tmp_path / "k", b"0123456789abcdef0123456789abcdef\n")
    with pytest.raises(ConfigError, match="models convert"):
        load_signer(path)


def test_non_ed25519_private_key_refused(tmp_path):
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(ConfigError, match="Ed25519"):
        load_signer(_write_key(tmp_path / "k.pem", pem))


def test_unreadable_private_key_refused(tmp_path):
    with pytest.raises(ConfigError, match="Cannot read MODEL_SIGNING_KEY_FILE"):
        load_signer(str(tmp_path / "missing.pem"))


def test_trusted_keys_file_with_several_keys():
    a, b = _signer(), _signer()
    keys = parse_trusted_keys(_pem(a.public_key()) + b"\n" + _pem(b.public_key()))
    assert set(keys) == {a.key_id, b.key_id}


@pytest.mark.parametrize(
    "data, match",
    [
        (b"", "no public key"),
        (b"just text", "outside PEM"),
        (generate_key_pair()[0], "private key"),
        (_pem(ec.generate_private_key(ec.SECP256R1()).public_key()), "not Ed25519"),
        (b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "CERTIFICATE"),
        (b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "cannot be loaded"),
    ],
)
def test_invalid_trusted_keys_refused(data, match):
    with pytest.raises(ConfigError, match=match):
        parse_trusted_keys(data)


def test_trusted_keys_refresh(tmp_path, caplog):
    a, b = _signer(), _signer()
    path = tmp_path / "trusted.pem"
    path.write_bytes(_pem(a.public_key()))
    trusted = TrustedKeys(str(path))
    assert a.key_id in trusted and not trusted.refresh()
    path.write_bytes(_pem(a.public_key()) + _pem(b.public_key()))
    os.utime(path, ns=(1, 1))
    assert trusted.refresh() and b.key_id in trusted
    # An invalid file is logged and the current keys stay.
    path.write_bytes(b"garbage")
    with caplog.at_level(logging.ERROR):
        assert not trusted.refresh()
    assert len(trusted) == 2 and "keeping the 2 keys" in caplog.text
    path.unlink()
    assert not trusted.refresh() and len(trusted) == 2


# rotation and revocation in the detection service

T0 = datetime(2026, 1, 1, 12, 0, 0)
CORRELATION = {"window_seconds": 60, "min_layers": 2, "alpha": "auto", "mode": "tumbling"}


def _train_all(directory, signer, layers=LAYERS):
    rng = np.random.default_rng(0)
    for layer in layers:
        records = pd.DataFrame(synthetic.normal_records(layer, 300, rng))
        records["timestamp"] = T0 - timedelta(hours=1)
        train_layer(
            layer, records, DETECTION, model_path=model_path(str(directory), layer), signer=signer
        )


def test_rotation_with_two_trusted_keys_and_revocation(tmp_path, caplog):
    old, new = _signer(), _signer()
    trusted_file = tmp_path / "trusted.pem"
    trusted_file.write_bytes(_pem(old.public_key()) + _pem(new.public_key()))
    trusted = TrustedKeys(str(trusted_file))
    _train_all(tmp_path, old)
    service = DetectionService(MockStorage(), str(tmp_path), trusted, CORRELATION, clock=lambda: T0)
    assert service.load_models()
    assert metrics.MODEL_LOADED.value(layer="sensor", key_id=old.key_id) == 1

    # The trainer switches to the new key and retrains one layer: both keys in use.
    _train_all(tmp_path, new, layers=["sensor"])
    assert service.load_models()
    assert service.bundles["sensor"]["key_id"] == new.key_id
    assert service.bundles["network"]["key_id"] == old.key_id
    assert metrics.MODEL_LOADED.matching(layer="sensor") == [1]
    assert metrics.MODEL_LOADED.value(layer="sensor", key_id=new.key_id) == 1

    # Removing the old key revokes it: its models stop being used at the next check.
    trusted_file.write_bytes(_pem(new.public_key()))
    os.utime(trusted_file, ns=(1, 1))
    with caplog.at_level(logging.ERROR):
        assert not service.load_models()
    assert set(service.bundles) == {"sensor"}
    assert f"signing key {old.key_id} was removed" in caplog.text
    assert metrics.MODEL_REJECTED.value(layer="network", reason="revoked") == 1
    assert metrics.MODEL_REJECTED.value(layer="network", reason="untrusted_key") == 1
    assert metrics.MODEL_LOADED.matching(layer="network") == []

    # Retraining with the new key restores detection.
    _train_all(tmp_path, new, layers=["network", "application"])
    assert service.load_models()


def test_trusting_a_key_again_reloads_its_models(tmp_path):
    other = _signer()
    trusted_file = tmp_path / "trusted.pem"
    trusted_file.write_bytes(_pem(other.public_key()))
    _train_all(tmp_path, SIGNER)
    trusted = TrustedKeys(str(trusted_file))
    service = DetectionService(MockStorage(), str(tmp_path), trusted, CORRELATION, clock=lambda: T0)
    assert not service.load_models()
    trusted_file.write_bytes(_pem(other.public_key()) + _pem(SIGNER.public_key()))
    os.utime(trusted_file, ns=(1, 1))
    assert service.load_models()


# key roles at startup


@pytest.mark.usefixtures("restore_root_logging", "detector_keys")
@pytest.mark.parametrize(
    "setting, value",
    [
        ("signing_key_file", "/keys/model_signing_key.pem"),
        ("signing_key_passphrase_file", "/keys/pass"),
    ],
)
def test_detect_refuses_a_private_key_setting(monkeypatch, capsys, setting, value):
    monkeypatch.setitem(main.MODEL_KEYS, setting, value)
    assert main.main(["detect", "--no-ingest"]) == 2
    assert "must not hold a signing key" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging", "detector_keys")
def test_detect_refuses_the_old_hmac_secret(monkeypatch, capsys):
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", b"s" * 32)
    assert main.main(["detect", "--no-ingest"]) == 2
    assert "MODEL_SIGNING_KEY is set" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_detect_refuses_a_private_key_in_the_trusted_keys_file(key_files, monkeypatch, capsys):
    monkeypatch.setitem(main.MODEL_KEYS, "trusted_keys_file", str(key_files.private))
    assert main.main(["detect", "--no-ingest"]) == 2
    assert "holds a private key" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.usefixtures("restore_root_logging")
def test_train_refuses_a_permissive_private_key(trainer_keys, capsys):
    trainer_keys.private.chmod(0o644)
    assert main.main(["train"]) == 2
    assert "chmod 600" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_detect_starts_with_public_keys_only(detector_keys, monkeypatch):
    started = {}

    async def run(
        storage, ingest=True, service=None, publisher=None, trusted_keys=None, exporters=()
    ):
        started["keys"] = set(trusted_keys.keys)

    monkeypatch.setitem(main.STATUS, "port", 0)
    monkeypatch.setattr(main, "detect_forever", run)
    assert main.main(["detect", "--no-ingest"]) == 0
    assert started["keys"] == {detector_keys.key_id}


# keygen


@pytest.mark.usefixtures("restore_root_logging")
def test_keygen_writes_a_key_pair(tmp_path, capsys):
    out = tmp_path / "keys"
    trust = tmp_path / "trusted.pem"
    assert main.main(["keygen", "--out", str(out), "--trust", str(trust)]) == 0
    printed = capsys.readouterr().out
    private, public = out / "model_signing_key.pem", out / "model_signing_key.pub.pem"
    signer = load_signer(str(private))
    assert f"key_id: {signer.key_id}" in printed
    if os.name == "posix":
        assert private.stat().st_mode & 0o777 == 0o600
    assert set(parse_trusted_keys(public.read_bytes())) == {signer.key_id}
    assert set(parse_trusted_keys(trust.read_bytes())) == {signer.key_id}
    # A second key is appended to the trusted keys, for rotation.
    assert main.main(["keygen", "--out", str(out), "--name", "next", "--trust", str(trust)]) == 0
    assert len(parse_trusted_keys(trust.read_bytes())) == 2
    assert "now holds 2" in capsys.readouterr().out


@pytest.mark.usefixtures("restore_root_logging")
def test_keygen_never_overwrites(tmp_path, capsys):
    out = tmp_path / "keys"
    assert main.main(["keygen", "--out", str(out)]) == 0
    before = (out / "model_signing_key.pem").read_bytes()
    assert main.main(["keygen", "--out", str(out)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert (out / "model_signing_key.pem").read_bytes() == before


@pytest.mark.usefixtures("restore_root_logging")
def test_keygen_if_missing_keeps_an_existing_key(tmp_path, capsys):
    out, trust = tmp_path / "keys", tmp_path / "trusted.pem"
    argv = ["keygen", "--out", str(out), "--trust", str(trust), "--if-missing"]
    assert main.main(argv) == 0
    key = load_signer(str(out / "model_signing_key.pem")).key_id
    before = (out / "model_signing_key.pem").read_bytes(), trust.read_bytes()
    capsys.readouterr()
    assert main.main(argv) == 0
    assert f"key_id: {key} (already exists" in capsys.readouterr().out
    assert ((out / "model_signing_key.pem").read_bytes(), trust.read_bytes()) == before
    # Half a key pair is an error, not something to paper over.
    (out / "model_signing_key.pub.pem").unlink()
    assert main.main(argv) == 2


@pytest.mark.usefixtures("restore_root_logging")
def test_keygen_encrypts_with_a_passphrase(tmp_path):
    passphrase = tmp_path / "pass"
    passphrase.write_bytes(b"correct horse\n")
    passphrase.chmod(0o600)
    out = tmp_path / "keys"
    assert main.main(["keygen", "--out", str(out), "--passphrase-file", str(passphrase)]) == 0
    assert b"ENCRYPTED" in (out / "model_signing_key.pem").read_bytes()
    assert load_signer(str(out / "model_signing_key.pem"), str(passphrase))


# models convert


def _write_v1(path, secret):
    """Write the version 1 manifest that releases before #39 produced."""
    data = open(path, "rb").read()
    name = os.path.basename(path)
    mac = hmac.new(secret, name.encode() + b"\0" + data, hashlib.sha256).hexdigest()
    manifest = {"version": 1, "algorithm": "HMAC-SHA256", "hmac": mac, "model_file": name}
    _write_manifest(path, manifest)


def _write_pickle_model(directory, layer, version, secret=None, signer=SIGNER, device_class=None):
    """A format 2 pickle bundle as earlier versions saved it, with a v1 or v2 manifest."""
    records = pd.DataFrame(synthetic.normal_records(layer, 120, np.random.default_rng(7)))
    records["id"] = np.arange(1, 121)
    records["timestamp"] = pd.date_range("2026-01-01", periods=120, freq="min")
    target = model_path(str(directory), layer, device_class)
    bundle = train_layer(layer, records, TINY_DETECTION, model_path=target, signer=SIGNER)
    remove_model(target)
    bundle = {k: v for k, v in bundle.items() if k != "key_id"} | {
        "format": 2,
        "device_class": device_class,
    }
    path = target[: -len(".skops")] + ".pkl"
    buffer = io.BytesIO()
    joblib.dump(bundle, buffer)
    open(path, "wb").write(buffer.getvalue())
    if version == 1:
        _write_v1(path, secret)
    else:
        anomaly_detection.write_manifest(path, buffer.getvalue(), signer, {"layer": layer})
    return path, bundle, records


@pytest.fixture
def pickle_models(tmp_path, monkeypatch):
    """A model directory as earlier versions left it: v1 and v2 pickle manifests."""
    directory = tmp_path / "models"
    directory.mkdir()
    secret = b"old-secret-0123456789abcdef-0123"
    models = {
        "sensor": _write_pickle_model(directory, "sensor", 1, secret),
        "network": _write_pickle_model(directory, "network", 2),
    }
    monkeypatch.setattr(main, "MODEL_DIR", str(directory))
    return directory, models, secret


@pytest.mark.usefixtures("restore_root_logging")
def test_convert_turns_verified_pickles_into_skops_models(
    pickle_models, trainer_keys, monkeypatch, capsys
):
    directory, models, secret = pickle_models
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", secret)
    # The network pickle was signed with the shared test key, not the trainer's.
    trusted_file = directory.parent / "old_trusted.pem"
    trusted_file.write_bytes(_pem(SIGNER.public_key()))
    assert main.main(["models", "convert", "--trusted-keys", str(trusted_file)]) == 0
    assert "2 converted to skops" in capsys.readouterr().out
    trusted = TrustedKeys(str(trainer_keys.trusted))
    for layer, (path, bundle, records) in models.items():
        assert not os.path.exists(path) and not os.path.exists(manifest_path(path))
        loaded = load_layer_model(layer, model_path(str(directory), layer), trusted_keys=trusted)
        assert loaded["key_id"] == trainer_keys.key_id
        assert loaded["format"] == anomaly_detection.BUNDLE_FORMAT
        assert loaded["calibration"] == bundle["calibration"]
        assert loaded["train_last_id"] == bundle["train_last_id"]
        # Scores match the pickle model exactly.
        expected = bundle["pipeline"].decision_function(records)
        assert (loaded["pipeline"].decision_function(records) == expected).all()
    # Nothing left to convert.
    assert main.main(["models", "convert"]) == 0
    assert "0 converted" in capsys.readouterr().out


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_convert_reads_the_secret_from_a_file(pickle_models, tmp_path, capsys):
    directory, models, secret = pickle_models
    secret_file = tmp_path / "hmac"
    secret_file.write_bytes(secret + b"\n")
    # The v2 pickle is not signed by the trainer's key and no --trusted-keys: it stays.
    assert main.main(["models", "convert", "--hmac-key-file", str(secret_file)]) == 1
    out = capsys.readouterr().out
    assert "1 converted" in out and "1 not converted" in out and "pass --trusted-keys" in out
    assert os.path.exists(models["network"][0])
    assert os.path.exists(model_path(str(directory), "sensor"))


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_convert_refuses_unverifiable_models(pickle_models, monkeypatch, capsys):
    directory, models, secret = pickle_models
    path = models["sensor"][0]
    before = open(manifest_path(path), "rb").read()
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", b"x" * 32)
    assert main.main(["models", "convert"]) == 1
    out = capsys.readouterr().out
    assert "HMAC mismatch" in out
    assert open(manifest_path(path), "rb").read() == before
    assert not os.path.exists(model_path(str(directory), "sensor"))

    # A model replaced after signing is refused too, and never unpickled.
    _Exploit.executed = False
    with open(path, "wb") as f:
        f.write(pickle.dumps(_Exploit()))
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", secret)
    assert main.main(["models", "convert"]) == 1
    assert _Exploit.executed is False


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_convert_without_the_secret_explains_what_to_pass(pickle_models, capsys):
    assert main.main(["models", "convert"]) == 1
    assert "pass --hmac-key-file" in capsys.readouterr().out


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_convert_refuses_old_bundles(tmp_path, monkeypatch, capsys):
    directory = tmp_path / "models"
    directory.mkdir()
    path = str(directory / "sensor_model.pkl")
    buffer = io.BytesIO()
    joblib.dump({"format": 1, "layer": "sensor"}, buffer)
    open(path, "wb").write(buffer.getvalue())
    secret = b"s" * 32
    _write_v1(path, secret)
    monkeypatch.setattr(main, "MODEL_DIR", str(directory))
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", secret)
    assert main.main(["models", "convert"]) == 1
    assert "retrain instead" in capsys.readouterr().out


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_convert_refuses_a_short_old_secret(pickle_models, monkeypatch, capsys):
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", b"short")
    assert main.main(["models", "convert"]) == 2
    assert "at least 32" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging", "detector_keys")
def test_detect_refuses_even_a_short_old_secret(monkeypatch, capsys):
    monkeypatch.setattr(main, "LEGACY_HMAC_KEY", b"short")
    assert main.main(["detect", "--no-ingest"]) == 2
    assert "MODEL_SIGNING_KEY is set" in capsys.readouterr().err


def test_detector_reports_pickle_models_it_ignores(pickle_models, caplog):
    directory, _, _ = pickle_models
    service = DetectionService(MockStorage(), str(directory), TRUSTED, CORRELATION)
    with caplog.at_level(logging.ERROR):
        assert not service.load_models()
        service.load_models()
    assert caplog.text.count("pickle models are no longer loaded") == 2
    assert metrics.MODEL_REJECTED.value(layer="sensor", reason="pickle") == 1


def test_training_removes_pickle_models(pickle_models, storage):
    directory, models, _ = pickle_models
    now = datetime(2026, 1, 2)
    rng = np.random.default_rng(0)
    for layer in LAYERS:
        records = synthetic.normal_records(layer, 100, rng)
        for i, record in enumerate(records):
            record["timestamp"] = now - timedelta(minutes=100 - i)
        storage.insert_records(layer, records)
    main.train_models(storage, SIGNER, now=now)
    assert all(not os.path.exists(path) for path, _, _ in models.values())
    assert all(os.path.exists(model_path(str(directory), layer)) for layer in LAYERS)


# metrics


def test_gauge_matching_and_clear():
    metrics.MODEL_LOADED.set(1, layer="sensor", key_id="a")
    metrics.MODEL_LOADED.set(1, layer="network", key_id="a")
    metrics.MODEL_LOADED.clear(layer="sensor")
    assert metrics.MODEL_LOADED.matching(layer="sensor") == []
    assert metrics.MODEL_LOADED.matching(key_id="a") == [1]
    assert 'protego_model_loaded{layer="network",key_id="a"} 1' in metrics.render()


def test_demo_uses_a_temporary_key_and_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MODEL_DIR", str(tmp_path / "models"))
    summary = main.run_demo(seed=0, windows=30)
    assert summary["coordinated_injected"] >= 0
    assert not (tmp_path / "models").exists()
