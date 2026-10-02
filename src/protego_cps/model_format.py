"""
The model file format: a fitted pipeline in skops format, loaded without pickle.

skops builds objects only from types it is told to trust, so a model file
cannot run arbitrary code when it is loaded. Before skops builds anything,
every node of the file's schema is checked against ALLOWED_NODES: the exact
(type, node kind) pairs that the pipelines built by
protego_cps.processing.features produce. Anything else, including types skops
would trust by default, is refused. Adding a pipeline step therefore means
updating this list deliberately (tests/test_model_format.py fails until then).

Everything else a model needs (calibration, feature definition, training
provenance) is plain JSON in the signed manifest. Signed JSON may not hold
floats (see protego_cps.model_signing), so floats are written as
{"$float": "<repr>"}, which round-trips every finite float exactly.
"""

import io
import json
import math
import zipfile
from typing import Any

import skops.io as sio
from skops.io.exceptions import UntrustedTypesFoundException

from protego_cps.model_signing import ModelIntegrityError

# (module.type, skops node kind) for every node a pipeline's file may contain.
ALLOWED_NODES = frozenset(
    {
        ("builtins.dict", "DictNode"),
        ("builtins.list", "ListNode"),
        ("builtins.str", "JsonNode"),
        ("builtins.str", "TypeNode"),
        ("builtins.tuple", "TupleNode"),
        ("numpy.dtype", "DTypeNode"),
        ("numpy.float64", "NdArrayNode"),
        ("numpy.ndarray", "NdArrayNode"),
        ("protego_cps.processing.detectors.MaxDeviation", "ObjectNode"),
        ("protego_cps.processing.detectors.RelationResiduals", "ObjectNode"),
        ("protego_cps.processing.detectors.TailScaler", "ObjectNode"),
        ("protego_cps.processing.features.derive_features", "FunctionNode"),
        ("sklearn.ensemble._iforest.IsolationForest", "ObjectNode"),
        ("sklearn.impute._base.SimpleImputer", "ObjectNode"),
        ("sklearn.pipeline.Pipeline", "ObjectNode"),
        ("sklearn.preprocessing._data.RobustScaler", "ObjectNode"),
        ("sklearn.preprocessing._function_transformer.FunctionTransformer", "ObjectNode"),
        ("sklearn.svm._classes.OneClassSVM", "ObjectNode"),
        ("sklearn.tree._classes.ExtraTreeRegressor", "ObjectNode"),
        ("sklearn.tree._tree.Tree", "TreeNode"),
    }
)
ALLOWED_TYPES = sorted({name for name, _ in ALLOWED_NODES})
SCHEMA_FILE = "schema.json"
# Bound the schema read before it is parsed.
MAX_SCHEMA_BYTES = 64 * 1024 * 1024
_NODE_KEYS = ("__class__", "__module__", "__loader__")


def dump_pipeline(pipeline: Any) -> bytes:
    """Serialize a fitted pipeline; refuses one holding types outside ALLOWED_NODES."""
    data = sio.dumps(pipeline)
    audit(data)
    return data


def _schema(data: bytes) -> Any:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.getinfo(SCHEMA_FILE)
            if info.file_size > MAX_SCHEMA_BYTES:
                raise ModelIntegrityError("Model schema exceeds the size limit", "untrusted_type")
            return json.loads(archive.read(info))
    except ModelIntegrityError:
        raise
    except (zipfile.BadZipFile, KeyError, ValueError, RecursionError, OSError) as e:
        raise ModelIntegrityError(
            f"Not a readable skops model file ({type(e).__name__})", "unreadable_model"
        ) from None


def node_types(schema: Any) -> set[tuple[str, str]]:
    """
    Every (module.type, node kind) in a skops schema.
    :raises ModelIntegrityError: If a node's type fields are missing or not strings.
    """
    found: set[tuple[str, str]] = set()
    stack = [schema]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if any(key in item for key in _NODE_KEYS):
                name, module, loader = (item.get(key) for key in _NODE_KEYS)
                if not (
                    isinstance(name, str) and isinstance(module, str) and isinstance(loader, str)
                ):
                    raise ModelIntegrityError("Model schema has a malformed node", "untrusted_type")
                found.add((f"{module}.{name}", loader))
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def audit(data: bytes) -> None:
    """
    Refuse a model file holding any node outside ALLOWED_NODES, before anything is built.
    :raises ModelIntegrityError: With reason "untrusted_type" or "unreadable_model".
    """
    untrusted = node_types(_schema(data)) - ALLOWED_NODES
    if untrusted:
        names = ", ".join(sorted(f"{name} ({kind})" for name, kind in untrusted)[:5])
        raise ModelIntegrityError(
            f"Model file holds types outside the allowed list: {names[:500]}", "untrusted_type"
        )


def load_pipeline(data: bytes) -> Any:
    """
    Build a pipeline from verified skops bytes, without pickle.
    :raises ModelIntegrityError: If the file holds untrusted types or cannot be read.
    """
    audit(data)
    try:
        return sio.loads(data, trusted=ALLOWED_TYPES)
    except UntrustedTypesFoundException as e:
        raise ModelIntegrityError(f"skops refused the model: {e}"[:500], "untrusted_type") from None
    except (zipfile.BadZipFile, KeyError, ValueError, TypeError, AttributeError) as e:
        raise ModelIntegrityError(
            f"Not a readable skops model file ({type(e).__name__})", "unreadable_model"
        ) from None


# Floats in signed metadata

FLOAT_TAG = "$float"


def encode_floats(value: Any) -> Any:
    """Replace finite floats with {"$float": repr} so the value can be signed."""
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Signed metadata cannot hold NaN or infinite values")
        return {FLOAT_TAG: repr(value)}
    if isinstance(value, dict):
        if FLOAT_TAG in value:
            raise ValueError(f"Signed metadata cannot use the key {FLOAT_TAG}")
        return {key: encode_floats(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [encode_floats(item) for item in value]
    return value


def decode_floats(value: Any) -> Any:
    """
    Inverse of encode_floats.
    :raises ValueError: If a tagged value is not a finite float written as a string.
    """
    if isinstance(value, dict):
        if FLOAT_TAG in value:
            text = value[FLOAT_TAG]
            if len(value) != 1 or not isinstance(text, str):
                raise ValueError("Malformed float in signed metadata")
            number = float(text)
            if not math.isfinite(number):
                raise ValueError("Non-finite float in signed metadata")
            return number
        return {key: decode_floats(item) for key, item in value.items()}
    if isinstance(value, list):
        return [decode_floats(item) for item in value]
    return value
