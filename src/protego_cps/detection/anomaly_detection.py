import hashlib
import hmac
import io
import json
import logging
import os
import tempfile

import joblib
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM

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


def manifest_path(model_path):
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


def save_model(model, model_path, *, signing_key):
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


def load_model(model_path, *, signing_key):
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


def train_isolation_forest(
    X, contamination=0.1, model_path="models/isolation_forest.pkl", *, signing_key
):
    """
    Trains an Isolation Forest model for anomaly detection.
    :param X: Feature matrix.
    :param contamination: Proportion of anomalies in the dataset.
    :param model_path: Path to save the trained model.
    :param signing_key: HMAC key used to sign the saved model.
    :return: Trained model.
    """
    logger.info("Training Isolation Forest model...")
    model = IsolationForest(contamination=contamination, random_state=42)
    model.fit(X)
    save_model(model, model_path, signing_key=signing_key)
    return model


def train_one_class_svm(X, model_path="models/one_class_svm.pkl", *, signing_key):
    """
    Trains a One-Class SVM model for anomaly detection.
    :param X: Feature matrix.
    :param model_path: Path to save the trained model.
    :param signing_key: HMAC key used to sign the saved model.
    :return: Trained model.
    """
    logger.info("Training One-Class SVM model...")
    model = OneClassSVM(kernel="rbf", gamma=0.01, nu=0.1)
    model.fit(X)
    save_model(model, model_path, signing_key=signing_key)
    return model


def detect_anomalies(model, X):
    """
    Detects anomalies using a trained model.
    :param model: Trained anomaly detection model.
    :param X: Feature matrix.
    :return: Anomaly predictions (-1 for anomalies, 1 for normal).
    """
    logger.info("Detecting anomalies...")
    return model.predict(X)
