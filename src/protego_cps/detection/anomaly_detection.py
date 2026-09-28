import hashlib
import hmac
import io
import json
import logging
import os
import re
import tempfile
from datetime import UTC, datetime
from typing import Any

import joblib
import pandas as pd
import sklearn

from protego_cps.device_classes import CLASS_NAME
from protego_cps.feature_config import DEFAULTS, LayerFeatures
from protego_cps.layers import LAYERS, check_layer
from protego_cps.processing.features import build_pipeline, calibrate

logger = logging.getLogger(__name__)

# Models are serialized with pickle (via joblib), and loading a pickle runs
# code embedded in it. Every model file is therefore paired with a manifest
# holding an HMAC-SHA256 of the file under MODEL_SIGNING_KEY, and a model is
# only unpickled after that HMAC verifies. Anyone who can write the model
# directory but does not hold the key cannot get code executed or swap in a
# model that never flags anything.
MANIFEST_SUFFIX = ".manifest.json"
MANIFEST_VERSION = 1
HMAC_ALGORITHM = "HMAC-SHA256"
# Bound the bytes read before verification.
MAX_MODEL_BYTES = 512 * 1024 * 1024


class ModelIntegrityError(Exception):
    """A model file failed integrity verification or cannot be verified."""


def manifest_path(model_path: str) -> str:
    return model_path + MANIFEST_SUFFIX


def _require_key(signing_key):
    if not signing_key:
        raise ModelIntegrityError(
            "MODEL_SIGNING_KEY (or MODEL_SIGNING_KEY_FILE) is required to save or load models"
        )


def _mac(signing_key, model_file, data):
    # The file name is signed with the contents so that validly signed models
    # cannot be swapped between layers by renaming them.
    message = model_file.encode("utf-8") + b"\0" + data
    return hmac.new(signing_key, message, hashlib.sha256).hexdigest()


def _atomic_write(path, data):
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def save_model(model: Any, model_path: str, *, signing_key: bytes | None) -> None:
    """
    Serialize a model and write it with a signed manifest.
    :param model: Fitted estimator.
    :param model_path: Destination path for the model file.
    :param signing_key: HMAC key as bytes.
    """
    _require_key(signing_key)
    directory = os.path.dirname(model_path)
    if directory:
        os.makedirs(directory, exist_ok=True)

    buffer = io.BytesIO()
    joblib.dump(model, buffer)
    data = buffer.getvalue()

    model_file = os.path.basename(model_path)
    manifest = {
        "version": MANIFEST_VERSION,
        "algorithm": HMAC_ALGORITHM,
        "hmac": _mac(signing_key, model_file, data),
        "model_file": model_file,
        "sklearn_version": sklearn.__version__,
    }
    # Model first, manifest second: a reader that sees a new model with an old
    # manifest fails verification rather than loading an unverified file.
    _atomic_write(model_path, data)
    _atomic_write(manifest_path(model_path), json.dumps(manifest, indent=2).encode("utf-8"))
    logger.info("Model saved to %s", model_path)


def load_model(model_path: str, *, signing_key: bytes | None) -> Any:
    """
    Load a model after verifying its manifest HMAC.
    :param model_path: Path to the saved model.
    :param signing_key: HMAC key as bytes.
    :return: Loaded model.
    :raises FileNotFoundError: If the model file doesn't exist.
    :raises ModelIntegrityError: If the manifest is missing or invalid, or the HMAC does not match.
    """
    _require_key(signing_key)
    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model file not found: {model_path}. Please train the model first."
        )

    try:
        with open(manifest_path(model_path), "rb") as f:
            manifest = json.loads(f.read(64 * 1024))
    except FileNotFoundError:
        raise ModelIntegrityError(f"No manifest for {model_path}; refusing to load") from None
    except (OSError, ValueError) as e:
        raise ModelIntegrityError(f"Unreadable manifest for {model_path}: {e}") from None

    if (
        not isinstance(manifest, dict)
        or manifest.get("version") != MANIFEST_VERSION
        or manifest.get("algorithm") != HMAC_ALGORITHM
        or not isinstance(manifest.get("hmac"), str)
        or manifest.get("model_file") != os.path.basename(model_path)
    ):
        raise ModelIntegrityError(f"Unsupported manifest for {model_path}")

    with open(model_path, "rb") as f:
        data = f.read(MAX_MODEL_BYTES + 1)
    if len(data) > MAX_MODEL_BYTES:
        raise ModelIntegrityError(f"Model file {model_path} exceeds the size limit")

    expected = _mac(signing_key, os.path.basename(model_path), data)
    if not hmac.compare_digest(expected, manifest["hmac"]):
        raise ModelIntegrityError(f"Signature mismatch for {model_path}; refusing to load")

    if manifest.get("sklearn_version") != sklearn.__version__:
        logger.warning(
            "Model %s was trained with scikit-learn %s but %s is installed",
            model_path,
            manifest.get("sklearn_version"),
            sklearn.__version__,
        )

    logger.info("Loading model from %s", model_path)
    # Unpickle the bytes that were verified, not a second read of the file.
    return joblib.load(io.BytesIO(data))


class ModelMismatchError(Exception):
    """A verified model does not match the current layer or feature definition."""


# Format 2 added the calibration used by volume-aware correlation.
BUNDLE_FORMAT = 2


def model_path(model_dir: str, layer: str, device_class: str | None = None) -> str:
    """Path of a layer's shared model, or of its model for one device class."""
    if device_class is None:
        return os.path.join(model_dir, f"{layer}_model.pkl")
    return os.path.join(model_dir, f"{layer}__{device_class}_model.pkl")


_CLASS_MODEL_FILE = re.compile(rf"({'|'.join(LAYERS)})__({CLASS_NAME.pattern})_model\.pkl")


def class_model_files(model_dir: str) -> dict[tuple[str, str], str]:
    """
    Find the per-class model files in a directory.
    :return: Mapping of (layer, device class) to the model path.
    """
    try:
        names = os.listdir(model_dir)
    except FileNotFoundError:
        return {}
    found = {}
    for name in names:
        match = _CLASS_MODEL_FILE.fullmatch(name)
        if match:
            found[(match.group(1), match.group(2))] = os.path.join(model_dir, name)
    return found


def remove_model(model_path: str) -> None:
    """Delete a model and its manifest, manifest first so it is never loaded half-removed."""
    for path in (manifest_path(model_path), model_path):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


def _iso(value):
    return None if value is None or pd.isna(value) else pd.Timestamp(value).isoformat()


def train_layer(
    layer: str,
    records: pd.DataFrame,
    detection: dict[str, Any],
    *,
    model_path: str,
    signing_key: bytes | None,
    device_class: str | None = None,
    features: LayerFeatures | None = None,
) -> dict[str, Any]:
    """
    Fit a layer's preprocessing and detector pipeline and save it as a signed bundle.
    :param features: The layer's feature definition; the built-in one when None.
    :param records: Stored records for the layer (id, timestamp and fields).
    :param detection: DETECTION settings dict.
    :param device_class: The device class the records belong to, or None for
        the shared layer model.
    :return: The saved bundle.
    :raises ValueError: If there are no records to train on.
    """
    check_layer(layer)
    if records.empty:
        raise ValueError(f"No {layer} records to train on")
    label = layer if device_class is None else f"{layer} ({device_class})"
    logger.info("Training %s model on %d records", label, len(records))
    features = features or DEFAULTS[layer]
    pipeline = build_pipeline(layer, detection, features)
    pipeline.fit(records)
    calibration = calibrate(layer, detection, records, pipeline, features)
    bundle = {
        "format": BUNDLE_FORMAT,
        "layer": layer,
        "device_class": device_class,
        "features": features.as_dict(),
        "feature_names": list(features.feature_names(layer)),
        "detection": dict(detection),
        "pipeline": pipeline,
        "calibration": calibration,
        "trained_at": datetime.now(UTC).replace(tzinfo=None).isoformat(),
        "train_rows": int(len(records)),
        "train_first_id": int(records["id"].min()) if "id" in records else None,
        "train_last_id": int(records["id"].max()) if "id" in records else None,
        "train_start": _iso(records["timestamp"].min()) if "timestamp" in records else None,
        "train_end": _iso(records["timestamp"].max()) if "timestamp" in records else None,
        "sklearn_version": sklearn.__version__,
    }
    save_model(bundle, model_path, signing_key=signing_key)
    return bundle


def _summary(names):
    if not isinstance(names, list):
        return "(unknown)"
    shown = ", ".join(str(n) for n in names[:8])
    return f"[{shown}{', ...' if len(names) > 8 else ''}]"


def load_layer_model(
    layer: str,
    model_path: str,
    *,
    signing_key: bytes | None,
    device_class: str | None = None,
    features: LayerFeatures | None = None,
) -> dict[str, Any]:
    """
    Load and check a layer's bundle.
    :param device_class: The class the bundle must be for, or None for a shared model.
    :param features: The feature definition the bundle must have been trained with;
        the built-in one when None.
    :raises ModelIntegrityError: If verification fails (see load_model).
    :raises ModelMismatchError: If the bundle is for another layer, device class,
        format or feature set.
    """
    check_layer(layer)
    bundle = load_model(model_path, signing_key=signing_key)
    if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
        raise ModelMismatchError(f"{model_path} is not a current model bundle; retrain")
    if bundle.get("layer") != layer:
        raise ModelMismatchError(f"{model_path} holds a {bundle.get('layer')} model, not {layer}")
    # Bundles saved before device classes existed have no device_class: shared.
    if bundle.get("device_class") != device_class:
        raise ModelMismatchError(
            f"{model_path} is for device class {bundle.get('device_class')!r}, not {device_class!r}"
        )
    expected = list((features or DEFAULTS[layer]).feature_names(layer))
    trained = bundle.get("feature_names")
    if trained != expected:
        raise ModelMismatchError(
            f"{model_path} was trained on features {_summary(trained)} but the configured "
            f"definition has {_summary(expected)}; retrain with `protego-cps train`"
        )
    return bundle
