"""
Converting pickle models of earlier versions to skops models.

Earlier versions stored each model as a pickle, with a manifest authenticated
either by the shared MODEL_SIGNING_KEY (HMAC-SHA256, manifest version 1) or by
an Ed25519 key (version 2). The detection service now loads only skops models
and never unpickles anything. `protego-cps models convert` runs where models
are trained: it verifies each pickle model (with the old secret, or with the
trusted public keys), only then unpickles it, and writes the same fitted
pipeline as a skops model with a new signed manifest. Models that do not
verify are reported and left alone.

This is the only code that unpickles models. The detection service never
imports it (tests/test_model_format.py checks). It ships in 0.1.0, the release
that introduced skops models, and is removed in 0.2.0 (issue #52).
"""

import hashlib
import hmac
import io
import logging
import os
from dataclasses import dataclass

import joblib

from protego_cps.detection.anomaly_detection import (
    BUNDLE_FORMAT,
    LEGACY_SUFFIX,
    MAX_MODEL_BYTES,
    MODEL_SUFFIX,
    ModelMismatchError,
    bundle_metadata,
    legacy_model_files,
    load_layer_model,
    read_manifest,
    remove_model,
    save_model,
    verify_model_file,
)
from protego_cps.feature_config import LayerFeatures
from protego_cps.model_signing import ModelIntegrityError, Signer, TrustedKeys

logger = logging.getLogger(__name__)

V1_VERSION = 1
V1_ALGORITHM = "HMAC-SHA256"
# The format of pickle bundles this can convert: format 2, with a feature definition.
PICKLE_BUNDLE_FORMAT = 2


def _v1_mac(secret: bytes, model_file: str, data: bytes) -> str:
    message = model_file.encode("utf-8") + b"\0" + data
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_v1(model_path: str, secret: bytes) -> bytes:
    """
    Verify a version 1 (HMAC) manifest.
    :return: The verified model bytes.
    :raises ModelIntegrityError: If the manifest is not version 1 or does not verify.
    """
    manifest = read_manifest(model_path)
    if (
        not isinstance(manifest, dict)
        or manifest.get("version") != V1_VERSION
        or manifest.get("algorithm") != V1_ALGORITHM
        or not isinstance(manifest.get("hmac"), str)
        or manifest.get("model_file") != os.path.basename(model_path)
    ):
        raise ModelIntegrityError(f"Unsupported manifest for {model_path}", "unsupported_manifest")
    with open(model_path, "rb") as f:
        data = f.read(MAX_MODEL_BYTES + 1)
    if len(data) > MAX_MODEL_BYTES:
        raise ModelIntegrityError(f"Model file {model_path} exceeds the size limit", "size_limit")
    expected = _v1_mac(secret, os.path.basename(model_path), data)
    if not hmac.compare_digest(expected, manifest["hmac"]):
        raise ModelIntegrityError(
            f"HMAC mismatch for {model_path} under MODEL_SIGNING_KEY", "bad_signature"
        )
    return data


def _verified_pickle(path: str, secret: bytes | None, trusted: TrustedKeys) -> bytes:
    manifest = read_manifest(path)
    version = manifest.get("version") if isinstance(manifest, dict) else None
    if version == V1_VERSION:
        if not secret:
            raise ModelIntegrityError(
                f"{path} has a version 1 (HMAC) manifest; pass --hmac-key-file or set "
                "MODEL_SIGNING_KEY to verify it",
                "needs_secret",
            )
        return verify_v1(path, secret)
    try:
        data, _ = verify_model_file(path, trusted)
    except ModelIntegrityError as e:
        if e.reason != "untrusted_key":
            raise
        raise ModelIntegrityError(
            f"{path} is signed by a key other than MODEL_SIGNING_KEY_FILE's; pass "
            "--trusted-keys with the public key it was signed with",
            "untrusted_key",
        ) from None
    return data


@dataclass
class ConvertResult:
    path: str
    # "converted" or "failed".
    status: str
    detail: str = ""


def convert_models(
    model_dir: str,
    signer: Signer,
    secret: bytes | None = None,
    trusted: TrustedKeys | None = None,
) -> list[ConvertResult]:
    """
    Convert every pickle model in a directory to a skops model.

    A pickle is unpickled only after its manifest verifies; this runs with the
    trainer's trust, which already holds the signing key. The new model is
    loaded back as the detection service would load it before the pickle is
    removed.
    :param secret: The version 1 HMAC secret, for version 1 manifests.
    :param trusted: Public keys version 2 manifests may be signed with, in
        addition to the signer's own.
    """
    own = TrustedKeys.of(signer.public_key())
    accepted = TrustedKeys(keys={**(trusted.keys if trusted else {}), **own.keys})
    results: list[ConvertResult] = []
    for path in legacy_model_files(model_dir):
        target = path[: -len(LEGACY_SUFFIX)] + MODEL_SUFFIX
        try:
            data = _verified_pickle(path, secret, accepted)
            try:
                bundle = joblib.load(io.BytesIO(data))
            except Exception as e:  # unpickling a verified file can still fail in many ways
                raise ModelIntegrityError(
                    f"{path} cannot be unpickled ({type(e).__name__}); retrain instead", "unpickle"
                ) from None
            if (
                not isinstance(bundle, dict)
                or bundle.get("format") != PICKLE_BUNDLE_FORMAT
                or "features" not in bundle
                or "pipeline" not in bundle
            ):
                raise ModelIntegrityError(
                    f"{path} is not a current model bundle; retrain instead", "old_bundle"
                )
            metadata = bundle_metadata(bundle) | {"format": BUNDLE_FORMAT}
            save_model(bundle["pipeline"], target, signer=signer, metadata=metadata)
            load_layer_model(
                metadata["layer"],
                target,
                trusted_keys=own,
                device_class=metadata.get("device_class"),
                features=LayerFeatures.from_dict(metadata["features"]),
            )
        except (ModelIntegrityError, ModelMismatchError) as e:
            results.append(ConvertResult(path, "failed", str(e)))
            continue
        except (OSError, ValueError, KeyError, TypeError) as e:
            results.append(ConvertResult(path, "failed", f"{type(e).__name__}: {e}"))
            continue
        remove_model(path)
        results.append(ConvertResult(path, "converted", target))
    return results
