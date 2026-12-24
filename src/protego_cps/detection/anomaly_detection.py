import hashlib
import hmac
import json
import logging
import os
import re
import tempfile
from datetime import UTC, datetime
from typing import Any

import pandas as pd
import sklearn
from sklearn.pipeline import Pipeline

from protego_cps.detection import crosscheck, pairs, repeats, stuck
from protego_cps.device_classes import CLASS_NAME
from protego_cps.feature_config import DEFAULTS, LayerFeatures
from protego_cps.layers import LAYERS, REMOVED_DETECTORS, check_layer
from protego_cps.model_format import (
    decode_floats,
    dump_pipeline,
    encode_floats,
    load_pipeline,
)
from protego_cps.model_signing import (
    ModelIntegrityError,
    ModelUnreadableError,
    Signer,
    TrustedKeys,
    verify_manifest,
)
from protego_cps.processing.detectors import MaxDeviation, RelationResiduals, TailScaler
from protego_cps.processing.features import (
    derive_features,
    fit_layer,
    training_extent,
    training_range,
)

logger = logging.getLogger(__name__)

# A model is a fitted scikit-learn pipeline in skops format (see
# protego_cps.model_format), which is loaded without pickle and only from an
# exact list of types, so a model file cannot run code. It is paired with a
# manifest signed with the trainer's Ed25519 private key, holding the SHA-256
# of the model file and everything else about the model as JSON: layer, device
# class, feature definition, calibration and training provenance. The
# detection service holds only the public keys: it checks the signature, the
# hash and the metadata before building the pipeline from the bytes it
# verified, and then checks the pipeline against the metadata. Anyone who can
# write the model directory, including a compromised detection service, but
# does not hold the private key cannot swap in a model that never flags
# anything.
MANIFEST_SUFFIX = ".manifest.json"
# Bound the bytes read before verification. A manifest holds values per source
# (see stuck.learn and repeats.learn): at their limits, with 128 fields and the
# longest source ids, it is about 13 MiB. Saving applies the same limit.
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_MODEL_BYTES = 512 * 1024 * 1024


def manifest_path(model_path: str) -> str:
    return model_path + MANIFEST_SUFFIX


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


def _signed_manifest(
    model_path: str, data: bytes, signer: Signer, metadata: dict[str, Any]
) -> bytes:
    """:raises ModelIntegrityError: If read_manifest would refuse it for its size."""
    manifest = signer.sign(
        {
            "model_file": os.path.basename(model_path),
            "model_sha256": hashlib.sha256(data).hexdigest(),
            "bundle": metadata,
            "sklearn_version": sklearn.__version__,
        }
    )
    encoded = json.dumps(manifest, indent=2).encode("utf-8")
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise ModelIntegrityError(
            f"Not writing {model_path}: its manifest would be {len(encoded)} bytes, over the "
            f"limit of {MAX_MANIFEST_BYTES} that detection reads; train on fewer sources or fields",
            "manifest_size",
        )
    return encoded


def write_manifest(model_path: str, data: bytes, signer: Signer, metadata: dict[str, Any]) -> None:
    """Write the signed manifest for model bytes already at model_path."""
    _atomic_write(manifest_path(model_path), _signed_manifest(model_path, data, signer, metadata))


def save_model(
    pipeline: Any,
    model_path: str,
    *,
    signer: Signer | None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """
    Serialize a fitted pipeline in skops format and write it with a signed manifest.
    :param pipeline: The fitted pipeline.
    :param model_path: Destination path for the model file.
    :param signer: The trainer's private key.
    :param metadata: Everything else about the model; signed with the manifest
        and checked before the pipeline is built. Floats are encoded exactly.
    :raises ModelIntegrityError: Without a signer, or if the pipeline holds types
        outside the allowed list, or if the manifest would be too large to load;
        nothing is written.
    :raises ValueError: If the metadata holds values JSON cannot hold.
    """
    if signer is None:
        raise ModelIntegrityError(
            "MODEL_SIGNING_KEY_FILE is required to save models", "no_signing_key"
        )
    directory = os.path.dirname(model_path)
    if directory:
        os.makedirs(directory, exist_ok=True)

    data = dump_pipeline(pipeline)
    encoded = encode_floats(dict(metadata or {}))
    manifest = _signed_manifest(model_path, data, signer, encoded)
    # Model first, manifest second: a reader that sees a new model with an old
    # manifest fails verification rather than loading an unverified file.
    _atomic_write(model_path, data)
    _atomic_write(manifest_path(model_path), manifest)
    logger.info("Model saved to %s (key %s)", model_path, signer.key_id)


def read_manifest(model_path: str) -> Any:
    """:raises ModelIntegrityError: If the manifest is missing, too large or not JSON."""
    try:
        with open(manifest_path(model_path), "rb") as f:
            raw = f.read(MAX_MANIFEST_BYTES + 1)
    except FileNotFoundError:
        raise ModelIntegrityError(
            f"No manifest for {model_path}; refusing to load", "missing_manifest"
        ) from None
    except OSError as e:
        raise ModelUnreadableError(
            f"Unreadable manifest for {model_path}: {e.strerror or type(e).__name__}",
            "unreadable_manifest",
        ) from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ModelIntegrityError(
            f"Manifest for {model_path} exceeds the size limit", "unreadable_manifest"
        )
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise ModelIntegrityError(
            f"Unreadable manifest for {model_path}: {type(e).__name__}", "unreadable_manifest"
        ) from None


def verify_model_file(model_path: str, trusted_keys: TrustedKeys) -> tuple[bytes, dict[str, Any]]:
    """
    Verify a model file against its manifest without building anything from it.
    :return: The verified model bytes and the manifest.
    :raises FileNotFoundError: If the model file doesn't exist.
    :raises ModelIntegrityError: If the manifest is missing, unsigned by a trusted
        key or altered, or the model bytes do not match it.
    """
    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model file not found: {model_path}. Please train the model first."
        )
    manifest = read_manifest(model_path)
    verify_manifest(manifest, trusted_keys.keys, model_path)
    # Signed with the contents, so validly signed models cannot be swapped
    # between layers or classes by renaming them.
    if manifest.get("model_file") != os.path.basename(model_path):
        raise ModelIntegrityError(
            f"{model_path} was signed as {str(manifest.get('model_file'))[:200]!r}; "
            "refusing to load a renamed model",
            "renamed",
        )
    try:
        with open(model_path, "rb") as f:
            data = f.read(MAX_MODEL_BYTES + 1)
    except OSError as e:
        # Owned by another user, a directory, a failing disk: refused like any
        # other model that cannot be verified, not a reason to stop the caller.
        raise ModelUnreadableError(
            f"Unreadable model file {model_path}: {e.strerror or type(e).__name__}",
            "unreadable_model",
        ) from None
    if len(data) > MAX_MODEL_BYTES:
        raise ModelIntegrityError(f"Model file {model_path} exceeds the size limit", "size_limit")
    expected = manifest.get("model_sha256")
    actual = hashlib.sha256(data).hexdigest()
    if not isinstance(expected, str) or not hmac.compare_digest(expected, actual):
        raise ModelIntegrityError(
            f"{model_path} does not match the SHA-256 in its manifest; refusing to load",
            "model_hash",
        )
    if manifest.get("sklearn_version") != sklearn.__version__:
        logger.warning(
            "Model %s was trained with scikit-learn %r but %s is installed",
            model_path,
            str(manifest.get("sklearn_version"))[:40],
            sklearn.__version__,
        )
    return data, manifest


def load_model(model_path: str, *, trusted_keys: TrustedKeys) -> Any:
    """
    Load a pipeline after verifying its manifest.
    :raises FileNotFoundError: If the model file doesn't exist.
    :raises ModelIntegrityError: See verify_model_file and model_format.load_pipeline.
    """
    data, _ = verify_model_file(model_path, trusted_keys)
    logger.info("Loading model from %s", model_path)
    # Build from the bytes that were verified, not a second read of the file.
    return load_pipeline(data)


class ModelMismatchError(Exception):
    """
    A verified model does not match the current layer or feature definition.
    :ivar reason: "metadata_mismatch" when found in the signed manifest, before the
        pipeline is built; "bundle_mismatch" when the built pipeline disagrees with it.
    """

    def __init__(self, message: str, reason: str = "metadata_mismatch"):
        super().__init__(message)
        self.reason = reason


# Format 2 added the calibration used by volume-aware correlation; format 3
# keeps only the pipeline in the model file (skops) and the rest in the manifest.
# Format 3 bundles may carry "training_range" (see training_range); bundles
# saved before it was recorded have none, and their models report no readings
# outside it. They may also carry "repeats", the sources whose replayed
# readings are flagged (see protego_cps.detection.repeats); without it none are.
# And "training_extent" (see training_extent), which range alerts need, and
# "stuck", the stuck-value check (see protego_cps.detection.stuck), and
# "pairs", the paired-field check (see protego_cps.detection.pairs), and
# "cross_check" (see protego_cps.detection.crosscheck).
BUNDLE_FORMAT = 3
MODEL_SUFFIX = ".skops"


def bundle_metadata(bundle: dict[str, Any]) -> dict[str, Any]:
    """Everything in a bundle but the pipeline: what the manifest signs."""
    return {key: value for key, value in bundle.items() if key not in ("pipeline", "key_id")}


def model_path(model_dir: str, layer: str, device_class: str | None = None) -> str:
    """Path of a layer's shared model, or of its model for one device class."""
    if device_class is None:
        return os.path.join(model_dir, f"{layer}_model{MODEL_SUFFIX}")
    return os.path.join(model_dir, f"{layer}__{device_class}_model{MODEL_SUFFIX}")


_LAYER = "|".join(LAYERS)
_CLASS_MODEL_FILE = re.compile(rf"({_LAYER})__({CLASS_NAME.pattern})_model\.skops")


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
    signer: Signer | None,
    device_class: str | None = None,
    features: LayerFeatures | None = None,
    provenance: dict[str, Any] | None = None,
    repeat_lookback: int = repeats.DEFAULT_LOOKBACK,
    repeat_long_hours: int = repeats.DEFAULT_LONG_HOURS,
    repeat_tolerance: float | None = repeats.DEFAULT_TOLERANCE,
    stuck_check: bool = True,
) -> dict[str, Any]:
    """
    Fit a layer's preprocessing and detector pipeline and save it as a signed bundle.
    :param model_path: Where to save it; see fit_bundle for the other parameters.
    :return: The saved bundle.
    """
    bundle = fit_bundle(
        layer,
        records,
        detection,
        device_class=device_class,
        features=features,
        provenance=provenance,
        repeat_lookback=repeat_lookback,
        repeat_long_hours=repeat_long_hours,
        repeat_tolerance=repeat_tolerance,
        stuck_check=stuck_check,
    )
    save_bundle(bundle, model_path, signer)
    return bundle


def save_bundle(bundle: dict[str, Any], model_path: str, signer: Signer | None) -> None:
    """Save a bundle from fit_bundle as a signed model file."""
    save_model(bundle["pipeline"], model_path, signer=signer, metadata=bundle_metadata(bundle))


def fit_bundle(
    layer: str,
    records: pd.DataFrame,
    detection: dict[str, Any],
    *,
    device_class: str | None = None,
    features: LayerFeatures | None = None,
    provenance: dict[str, Any] | None = None,
    repeat_lookback: int = repeats.DEFAULT_LOOKBACK,
    repeat_long_hours: int = repeats.DEFAULT_LONG_HOURS,
    repeat_tolerance: float | None = repeats.DEFAULT_TOLERANCE,
    stuck_check: bool = True,
) -> dict[str, Any]:
    """
    Fit a layer's preprocessing and detector pipeline, without saving it.
    :param features: The layer's feature definition; the built-in one when None.
    :param provenance: Where the model came from (see protego_cps.provenance),
        signed with it; None leaves it out, as for models trained outside
        `protego-cps train`.
    :param repeat_lookback: Records of each source a record is compared with to
        flag replayed readings (see protego_cps.detection.repeats); 0 flags none.
    :param repeat_long_hours: Hours of each source's records, sampled, it is
        also compared with; 0 compares the last repeat_lookback records only.
    :param repeat_tolerance: Resolution steps within which runs of records match
        an earlier run (see protego_cps.detection.repeats); None leaves runs out.
    :param stuck_check: Whether to learn the stuck-value check (see
        protego_cps.detection.stuck).
    :param records: Stored records for the layer (id, timestamp and fields).
    :param detection: DETECTION settings dict.
    :param device_class: The device class the records belong to, or None for
        the shared layer model.
    :return: The bundle, ready for save_bundle.
    :raises ValueError: If there are no records to train on.
    """
    check_layer(layer)
    if records.empty:
        raise ValueError(f"No {layer} records to train on")
    label = layer if device_class is None else f"{layer} ({device_class})"
    logger.info("Training %s model on %d records", label, len(records))
    features = features or DEFAULTS[layer]
    pipeline, calibration = fit_layer(layer, detection, records, features)
    bundle = {
        "format": BUNDLE_FORMAT,
        "layer": layer,
        "device_class": device_class,
        "features": features.as_dict(),
        "feature_names": list(features.feature_names(layer)),
        "detection": dict(detection),
        "pipeline": pipeline,
        "calibration": calibration,
        "training_range": training_range(layer, records, features),
        "training_extent": training_extent(layer, records, features),
        "trained_at": datetime.now(UTC).replace(tzinfo=None).isoformat(),
        "train_rows": int(len(records)),
        "train_first_id": int(records["id"].min()) if "id" in records else None,
        "train_last_id": int(records["id"].max()) if "id" in records else None,
        "train_start": _iso(records["timestamp"].min()) if "timestamp" in records else None,
        "train_end": _iso(records["timestamp"].max()) if "timestamp" in records else None,
        "sklearn_version": sklearn.__version__,
    }
    if repeat_lookback:
        bundle["repeats"] = repeats.learn(
            records, list(features.fields), repeat_lookback, repeat_long_hours, repeat_tolerance
        )
    if stuck_check:
        bundle["stuck"] = stuck.learn(records, list(features.fields))
    if features.pair_check is not None:
        named, correlation, _ = features.pair_check
        bundle["pairs"] = pairs.learn(records, list(features.fields), named, correlation)
    if features.cross_check is not None:
        learned = crosscheck.learn(records, list(features.fields))
        if learned is not None:
            bundle["cross_check"] = learned
    if provenance is not None:
        bundle["provenance"] = provenance
    return bundle


def _summary(names):
    if not isinstance(names, list):
        return "(unknown)"
    shown = ", ".join(str(n) for n in names[:8])
    return f"[{shown}{', ...' if len(names) > 8 else ''}]"


def _check_bundle(path, found, layer, device_class, expected, reason):
    if found.get("format") != BUNDLE_FORMAT:
        raise ModelMismatchError(f"{path} is not a current model bundle; retrain", reason)
    detection = found.get("detection")
    trained_with = detection.get("detector") if isinstance(detection, dict) else None
    if isinstance(trained_with, str) and trained_with in REMOVED_DETECTORS:
        raise ModelMismatchError(
            f"{path} was trained with the {trained_with} detector, which was removed; "
            "retrain with `protego-cps train`",
            reason,
        )
    if found.get("layer") != layer:
        raise ModelMismatchError(
            f"{path} holds a {str(found.get('layer'))[:40]} model, not {layer}", reason
        )
    # Bundles saved before device classes existed have no device_class: shared.
    if found.get("device_class") != device_class:
        raise ModelMismatchError(
            f"{path} is for device class {str(found.get('device_class'))[:40]!r}, "
            f"not {device_class!r}",
            reason,
        )
    if "training_range" in found and not _valid_range(found["training_range"], found):
        raise ModelMismatchError(f"{path} has a malformed training range; retrain", reason)
    if "training_extent" in found and not _valid_range(found["training_extent"], found):
        raise ModelMismatchError(f"{path} has a malformed training extent; retrain", reason)
    if "repeats" in found and not repeats.valid(found["repeats"]):
        raise ModelMismatchError(f"{path} has a malformed repeat check; retrain", reason)
    if "stuck" in found and not _valid_stuck(found):
        raise ModelMismatchError(f"{path} has a malformed stuck-value check; retrain", reason)
    if "pairs" in found and not _valid_pairs(found):
        raise ModelMismatchError(f"{path} has a malformed paired-field check; retrain", reason)
    if "cross_check" in found and not _valid_cross_check(found):
        raise ModelMismatchError(f"{path} has a malformed cross-check; retrain", reason)
    trained = found.get("feature_names")
    if trained != expected:
        raise ModelMismatchError(
            f"{path} was trained on features {_summary(trained)} but the configured "
            f"definition has {_summary(expected)}; retrain with `protego-cps train`",
            reason,
        )


def _relation_settings(definition: LayerFeatures) -> str:
    if definition.relations is None:
        return "no relations"
    return f"{definition.relations} relations" + (
        "" if definition.relation_envelope else " without the training regime check"
    )


def _check_relations(path, found, configured):
    """
    Relations are fitted with the model but are not in its feature names, so a
    changed setting would not take effect until the next training (#171).
    """
    try:
        trained = LayerFeatures.from_dict(found["features"])
    except (KeyError, TypeError, ValueError):
        raise ModelMismatchError(f"{path} has a malformed feature definition; retrain") from None
    if (trained.relations, trained.relation_envelope) != (
        configured.relations,
        configured.relation_envelope,
    ):
        raise ModelMismatchError(
            f"{path} was trained with {_relation_settings(trained)} but the configured "
            f"definition has {_relation_settings(configured)}; retrain with `protego-cps train`"
        )


def _valid_pairs(metadata):
    spec = metadata.get("features")
    fields = spec.get("fields") if isinstance(spec, dict) else None
    return isinstance(fields, list) and pairs.valid(metadata["pairs"], fields)


def _valid_cross_check(metadata):
    spec = metadata.get("features")
    fields = spec.get("fields") if isinstance(spec, dict) else None
    return isinstance(fields, list) and crosscheck.valid(metadata["cross_check"], len(fields))


def _valid_stuck(metadata):
    spec = metadata.get("features")
    fields = spec.get("fields") if isinstance(spec, dict) else None
    return isinstance(fields, list) and stuck.valid(metadata["stuck"], len(fields))


def _valid_range(trained, metadata):
    """A training range lists the bundle's fields, each with numeric bounds or none."""
    if not isinstance(trained, dict) or set(trained) != {"fields", "low", "high"}:
        return False
    fields, low, high = trained["fields"], trained["low"], trained["high"]
    spec = metadata.get("features")
    if not isinstance(spec, dict) or not all(isinstance(x, list) for x in (fields, low, high)):
        return False
    try:
        if fields != list(LayerFeatures.from_dict(spec).fields):
            return False
    except (KeyError, TypeError, ValueError):
        return False
    if not len(fields) == len(low) == len(high):
        return False
    for lo, hi in zip(low, high, strict=True):
        if lo is None and hi is None:
            continue
        numbers = all(isinstance(x, float | int) and not isinstance(x, bool) for x in (lo, hi))
        if not numbers or lo > hi:
            return False
    return True


def _check_pipeline(path, pipeline, metadata):
    """The built pipeline must be the one the signed metadata describes."""
    detectors: dict[str, Any] = {"deviation": MaxDeviation}
    try:
        steps: dict[str, Any] = dict(pipeline.named_steps) if isinstance(pipeline, Pipeline) else {}
        features: Any = steps.get("features")
        detector = detectors.get(str((metadata.get("detection") or {}).get("detector")))
        relations = (metadata.get("features") or {}).get("relations")
        expected = ["features", "impute", "scale", "detector"]
        if relations == "linear":
            expected[2:2] = ["relations"]
            if LayerFeatures.from_dict(metadata["features"]).lag_names():
                expected[4:4] = ["equalise"]
        first = steps["relations"] if relations == "linear" else steps["scale"]
        consistent = (
            list(steps) == expected
            and (relations is None or type(steps["relations"]) is RelationResiduals)
            and ("equalise" not in steps or type(steps["equalise"]) is TailScaler)
            and features.func is derive_features
            and features.kw_args == {"layer": metadata["layer"], "spec": metadata["features"]}
            and detector is not None
            and type(steps["detector"]) is detector
            and first.n_features_in_ == len(metadata["feature_names"])
        )
    except (AttributeError, KeyError, TypeError):
        consistent = False
    if not consistent:
        raise ModelMismatchError(
            f"{path} does not match its signed metadata; refusing to use it", "bundle_mismatch"
        )


def load_layer_model(
    layer: str,
    model_path: str,
    *,
    trusted_keys: TrustedKeys,
    device_class: str | None = None,
    features: LayerFeatures | None = None,
) -> dict[str, Any]:
    """
    Verify, check and load a layer's model.

    The layer, device class, format and features are checked in the signed
    manifest before the pipeline is built, and the built pipeline must match
    the signed metadata.
    :param device_class: The class the model must be for, or None for a shared model.
    :param features: The feature definition the model must have been trained with;
        the built-in one when None.
    :return: The bundle: the signed metadata, "pipeline", and "key_id" set to the
        key that signed it.
    :raises ModelIntegrityError: If verification fails (see verify_model_file).
    :raises ModelMismatchError: If the model is for another layer, device class,
        format or feature set.
    """
    check_layer(layer)
    data, manifest = verify_model_file(model_path, trusted_keys)
    try:
        metadata = decode_floats(manifest.get("bundle"))
    except ValueError as e:
        raise ModelMismatchError(f"{model_path} has malformed signed metadata: {e}") from None
    if not isinstance(metadata, dict):
        raise ModelMismatchError(f"{model_path} has no signed bundle metadata; retrain")
    configured = features or DEFAULTS[layer]
    expected = list(configured.feature_names(layer))
    _check_bundle(model_path, metadata, layer, device_class, expected, "metadata_mismatch")
    _check_relations(model_path, metadata, configured)
    logger.info("Loading model from %s", model_path)
    pipeline = load_pipeline(data)
    _check_pipeline(model_path, pipeline, metadata)
    return {**metadata, "pipeline": pipeline, "key_id": manifest["key_id"]}


def load_signed_bundle(model_path: str, *, trusted_keys: TrustedKeys) -> dict[str, Any]:
    """
    Verify and load a model by its own signed metadata, whatever the current
    configuration: for checking a model (verify-model, train --reproduce), not
    for detection, which uses load_layer_model.
    :return: The bundle, as load_layer_model returns it.
    :raises ModelIntegrityError: If verification fails (see verify_model_file).
    :raises ModelMismatchError: If the metadata is malformed or the pipeline
        does not match it.
    """
    data, manifest = verify_model_file(model_path, trusted_keys)
    try:
        metadata = decode_floats(manifest.get("bundle"))
    except ValueError as e:
        raise ModelMismatchError(f"{model_path} has malformed signed metadata: {e}") from None
    if not isinstance(metadata, dict) or not isinstance(metadata.get("layer"), str):
        raise ModelMismatchError(f"{model_path} has no signed bundle metadata; retrain")
    layer = metadata["layer"]
    if layer not in LAYERS:
        raise ModelMismatchError(f"{model_path} names an unknown layer")
    _check_bundle(
        model_path,
        metadata,
        layer,
        metadata.get("device_class"),
        metadata.get("feature_names"),
        "metadata_mismatch",
    )
    pipeline = load_pipeline(data)
    _check_pipeline(model_path, pipeline, metadata)
    return {**metadata, "pipeline": pipeline, "key_id": manifest["key_id"]}
