"""
Guarding retraining against attack records in the training data (issue #80).

A model's threshold is set on the most extreme of its held-out training
records, so a few attack records in a training window set it above that
attack. Real plants also have legitimately extreme training records (a pump
switching, a tag that starts to move), as extreme as any attack, so how far a
record deviates cannot tell the two apart. The model already in service can:
it was trained on earlier data that included the plant's real extremes.

- screen() leaves out of the new training records those the model in service
  rates as strong anomalies (deviating at least twice as far as anything in its
  own held-out training data). Retraining after the plant has deliberately
  changed how it runs needs `protego-cps train --no-screen`, since the new
  operation looks anomalous to the old model too.
- threshold_rise() compares a new deviation model's threshold with the
  model's in service; `protego-cps train` refuses to replace a model when it
  rises more than TRAIN_MAX_THRESHOLD_RISE times, unless told to accept it.

Neither protects the first training, when no model is in service.
"""

import logging
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

from protego_cps.detection.anomaly_detection import ModelMismatchError, load_signed_bundle
from protego_cps.feature_config import LayerFeatures
from protego_cps.model_signing import ModelIntegrityError, TrustedKeys
from protego_cps.processing.detectors import MaxDeviation
from protego_cps.processing.features import add_history, score_records

logger = logging.getLogger(__name__)


def model_in_service(path: str, trusted_keys: TrustedKeys) -> dict[str, Any] | None:
    """
    The verified model at path, or None when there is none. A model that does
    not verify (for example one signed with a key the trainer no longer has)
    is logged and treated as absent.
    """
    try:
        return load_signed_bundle(path, trusted_keys=trusted_keys)
    except FileNotFoundError:
        return None
    except (ModelIntegrityError, ModelMismatchError, OSError, ValueError) as e:
        logger.warning(
            "The model in service at %s cannot be verified with the signing key (%s); "
            "training without screening or the threshold check",
            path,
            e,
        )
        return None


@dataclass
class Screening:
    """
    :ivar kept: The records to train on.
    :ivar excluded_ids: Ids of the records left out, in ascending order.
    :ivar skipped: Why no screening took place, or None if it did.
    """

    kept: pd.DataFrame
    excluded_ids: list[int] = field(default_factory=list)
    skipped: str | None = None


def screen(
    records: pd.DataFrame,
    previous: dict[str, Any] | None,
    layer: str,
    features: LayerFeatures,
    device_class: str | None = None,
) -> Screening:
    """
    Leave out the records the model in service rates as strong anomalies.
    :param records: Candidate training records, with id, timestamp, source_id and fields.
    :param previous: The model in service (see model_in_service), or None.
    """
    if previous is None:
        return Screening(records, skipped="no model in service")
    if (
        previous.get("layer") != layer
        or previous.get("device_class") != device_class
        or previous.get("features") != features.as_dict()
    ):
        return Screening(records, skipped="the model in service has other features")
    strong = (previous.get("calibration") or {}).get("strong_threshold")
    if strong is None or records.empty:
        return Screening(records, skipped="the model in service has no strong threshold")
    frame = records
    if not all(name in frame.columns for name in features.history_names()):
        frame = add_history(frame, layer, features)
    scored = score_records(previous["pipeline"], frame)
    excluded = scored["score"].to_numpy() <= float(strong)
    ids = sorted(int(i) for i in records.loc[excluded, "id"]) if "id" in records else []
    return Screening(records.loc[~excluded], ids)


def identity(previous: dict[str, Any]) -> dict[str, Any]:
    """What identifies the model in service, for the new model's provenance."""
    run = (previous.get("provenance") or {}).get("run") or {}
    return {
        "run_id": run.get("run_id"),
        "trained_at": previous.get("trained_at"),
        "key_id": previous.get("key_id"),
    }


def threshold(pipeline) -> float | None:
    """A deviation model's threshold: how far, in scaled units, a record must deviate."""
    detector = pipeline.named_steps.get("detector")
    if not isinstance(detector, MaxDeviation):
        return None
    return -float(detector.offset_)


def threshold_rise(previous: dict[str, Any] | None, pipeline) -> float | None:
    """
    How many times further from normal the new model's threshold lies than the
    model's in service; None when either is not a deviation model, or there is
    no model in service, or its features differ.
    """
    if previous is None:
        return None
    old, new = threshold(previous["pipeline"]), threshold(pipeline)
    if old is None or new is None or old <= 0:
        return None
    return new / old
