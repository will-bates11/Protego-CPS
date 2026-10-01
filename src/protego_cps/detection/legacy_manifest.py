"""
Re-signing version 1 (HMAC-SHA256) model manifests with an Ed25519 key.

Version 1 manifests were authenticated with the symmetric MODEL_SIGNING_KEY,
which the detection service had to hold as well. The detection service no
longer accepts them. `protego-cps models resign` runs where models are
trained, with both the old secret and the new private key: it verifies each
version 1 manifest with the secret and only then writes a version 2 manifest
for the same model bytes. Models that do not verify are reported and left
alone.

This module exists for the upgrade only and will be removed in the release
after the one that introduced it.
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
    MANIFEST_SUFFIX,
    MAX_MODEL_BYTES,
    bundle_metadata,
    read_manifest,
    write_manifest,
)
from protego_cps.model_signing import MANIFEST_VERSION, ModelIntegrityError, Signer

logger = logging.getLogger(__name__)

V1_VERSION = 1
V1_ALGORITHM = "HMAC-SHA256"


def _v1_mac(secret: bytes, model_file: str, data: bytes) -> str:
    message = model_file.encode("utf-8") + b"\0" + data
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_v1(model_path: str, secret: bytes) -> bytes:
    """
    Verify a version 1 manifest.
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


@dataclass
class ResignResult:
    path: str
    # "resigned", "already_v2" or "failed".
    status: str
    detail: str = ""


def resign_models(model_dir: str, signer: Signer, secret: bytes) -> list[ResignResult]:
    """
    Re-sign every version 1 model in a directory.

    A model is unpickled only after its HMAC verifies, to read the bundle
    metadata for the new manifest; this runs with the trainer's trust, which
    already holds both keys. The model file itself is not rewritten.
    """
    results: list[ResignResult] = []
    try:
        names = sorted(os.listdir(model_dir))
    except FileNotFoundError:
        return results
    for name in names:
        if not name.endswith(MANIFEST_SUFFIX):
            continue
        path = os.path.join(model_dir, name[: -len(MANIFEST_SUFFIX)])
        try:
            manifest = read_manifest(path)
            if isinstance(manifest, dict) and manifest.get("version") == MANIFEST_VERSION:
                results.append(ResignResult(path, "already_v2"))
                continue
            if not os.path.exists(path):
                raise ModelIntegrityError(f"{path} is missing", "missing_model")
            data = verify_v1(path, secret)
            try:
                bundle = joblib.load(io.BytesIO(data))
            except Exception as e:  # unpickling a verified file can still fail in many ways
                raise ModelIntegrityError(
                    f"{path} cannot be unpickled ({type(e).__name__}); retrain instead", "unpickle"
                ) from None
            if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
                raise ModelIntegrityError(
                    f"{path} is not a current model bundle; retrain instead", "old_bundle"
                )
            write_manifest(path, data, signer, bundle_metadata(bundle))
        except ModelIntegrityError as e:
            results.append(ResignResult(path, "failed", str(e)))
            continue
        except (OSError, ValueError) as e:
            results.append(ResignResult(path, "failed", f"{type(e).__name__}: {e}"))
            continue
        results.append(ResignResult(path, "resigned"))
    return results
