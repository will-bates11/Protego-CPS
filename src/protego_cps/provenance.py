"""
Provenance of trained models: which data, code and configuration produced them.

Every model trained by `protego-cps train` carries a "provenance" object in its
signed metadata (see protego_cps.detection.anomaly_detection):

- run: an id shared by every model of one training run, and when it started;
- code: the package version and, in the container image, the git commit;
- environment: the Python and library versions;
- data: the training query (time window, row limit, and the highest record
  id it returned), how many records it returned, how many were used and how
  many were left out for lacking a configured field, the first and last id
  used, and a SHA-256 over the records used (see data_digest);
- config: a digest of the device classes in force and the model's class;
- seed: the random state.

The detection settings and the feature definition are signed fields of the
bundle itself. Models trained before provenance was recorded have none.

Running the recorded query again with the recorded highest id returns the
same records if nothing changed: records stored later have higher ids, so
they never enter it, and records changed or deleted since show up as a
different digest or count (see check_training_data).
"""

import hashlib
import json
import math
import platform
import uuid
from dataclasses import dataclass
from datetime import datetime
from importlib import metadata
from typing import Any

import pandas as pd

from protego_cps.device_classes import DeviceClassifier
from protego_cps.layers import DEFAULT_SOURCE_ID

TRAINING_DATA_DOMAIN = "protego-cps.training-data.v1"
DEVICE_CLASSES_DOMAIN = "protego-cps.device-classes.v1"
LIBRARIES = ("numpy", "pandas", "scikit-learn", "scipy", "skops")


def _version(distribution: str) -> str | None:
    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return None


def new_run(started_at: datetime) -> dict[str, str]:
    """The run every model of one training run shares."""
    return {"run_id": uuid.uuid4().hex, "started_at": started_at.isoformat()}


def code_info(commit: str | None) -> dict[str, str | None]:
    return {"version": _version("protego-cps"), "commit": commit}


def environment_info() -> dict[str, str | None]:
    return {"python": platform.python_version(), **{name: _version(name) for name in LIBRARIES}}


def device_classes_digest(classes: dict[str, tuple[str, ...]]) -> str | None:
    """
    SHA-256 over the device classes in file order (the order decides between
    globs), or None when there are none.
    """
    if not classes:
        return None
    text = json.dumps(
        [[name, list(patterns)] for name, patterns in classes.items()], separators=(",", ":")
    )
    return hashlib.sha256(f"{DEVICE_CLASSES_DOMAIN}\n{text}".encode()).hexdigest()


def _value(value: Any) -> str | None:
    """A field value as text that restores it exactly; None when missing."""
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return None
    number = float(value)
    return repr(number) if math.isfinite(number) else None


def data_digest(records: pd.DataFrame, fields: list[str]) -> str:
    """
    SHA-256 over the records in id order, one canonical JSON line each:
    [id, timestamp (ISO 8601), source_id or null, [field values as repr
    strings or null]], after a domain line. Floats are written as their
    repr, which restores them exactly, so one digest exists for one set of
    records.
    """
    digest = hashlib.sha256(f"{TRAINING_DATA_DOMAIN}\n".encode())
    ordered = records.sort_values("id", kind="stable")
    sources = (
        ordered["source_id"] if "source_id" in ordered else pd.Series(None, index=ordered.index)
    )
    columns = [ordered[f].to_numpy() for f in fields]
    for i, (record_id, timestamp, source) in enumerate(
        zip(ordered["id"], ordered["timestamp"], sources, strict=True)
    ):
        source = (
            None
            if source is None or (isinstance(source, float) and math.isnan(source))
            else str(source)
        )
        line = [
            int(record_id),
            pd.Timestamp(timestamp).isoformat(),
            source,
            [_value(column[i]) for column in columns],
        ]
        digest.update(json.dumps(line, separators=(",", ":"), ensure_ascii=False).encode())
        digest.update(b"\n")
    return digest.hexdigest()


@dataclass
class TrainingQuery:
    """The records a training run asked for (see fetch_training_records)."""

    since: datetime
    until: datetime
    limit: int
    max_id: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "since": self.since.isoformat(),
            "until": self.until.isoformat(),
            "limit": self.limit,
            "max_id": self.max_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TrainingQuery":
        max_id = data.get("max_id")
        return cls(
            since=datetime.fromisoformat(data["since"]),
            until=datetime.fromisoformat(data["until"]),
            limit=int(data["limit"]),
            max_id=None if max_id is None else int(max_id),
        )


@dataclass
class TrainingRecords:
    """
    :ivar fetched: How many records the query returned.
    :ivar complete: The fetched records that carry every configured field.
    :ivar max_id: The highest id the query returned, or None when it returned none.
    """

    fetched: int
    complete: pd.DataFrame
    max_id: int | None

    @property
    def skipped(self) -> int:
        return self.fetched - len(self.complete)


def fetch_training_records(storage, layer: str, fields: list[str], query: TrainingQuery):
    """
    Fetch a layer's training records. Records lacking a configured field (stored
    before the fields changed) are left out: they would only teach the model
    imputed values. Training and the checks of its provenance select records
    only through this function.
    """
    frame = storage.fetch_records(
        layer, since=query.since, until=query.until, limit=query.limit, max_id=query.max_id
    )
    complete = frame[fields].notna().all(axis=1).to_numpy(dtype=bool)
    max_id = int(frame["id"].max()) if len(frame) else None
    return TrainingRecords(len(frame), frame[complete], max_id)


def class_records(
    records: pd.DataFrame, classifier: DeviceClassifier, device_class: str
) -> pd.DataFrame:
    """The records of one device class."""
    if "source_id" in records:
        sources = records["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
    else:
        sources = pd.Series(DEFAULT_SOURCE_ID, index=records.index)
    return records[(classifier.classify_all(sources) == device_class).to_numpy()]


def build(
    *,
    run: dict[str, str],
    commit: str | None,
    layer: str,
    query: TrainingQuery,
    selected: TrainingRecords,
    used: pd.DataFrame,
    fields: list[str],
    device_classes: dict[str, tuple[str, ...]],
    device_class: str | None,
    seed: int,
    screened: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    The provenance of one model, for its signed metadata.
    :param screened: When the model in service screened the records (see
        protego_cps.detection.screening): {"by": what identifies that model,
        "excluded_ids": ids of the records left out}. `used` is what remained.
    """
    recorded = TrainingQuery(query.since, query.until, query.limit, selected.max_id)
    provenance: dict[str, Any] = {
        "run": dict(run),
        "code": code_info(commit),
        "environment": environment_info(),
        "data": {
            "layer": layer,
            "query": recorded.as_dict(),
            "fetched": selected.fetched,
            "skipped": selected.skipped,
            "used": int(len(used)),
            "first_id": int(used["id"].min()) if len(used) else None,
            "last_id": int(used["id"].max()) if len(used) else None,
            "sha256": data_digest(used, fields),
        },
        "config": {
            "device_classes_sha256": device_classes_digest(device_classes),
            "device_class": device_class,
        },
        "seed": int(seed),
    }
    if screened is not None:
        provenance["data"]["screened"] = {
            "by": dict(screened["by"]),
            "excluded_ids": [int(i) for i in screened["excluded_ids"]],
        }
    return provenance


@dataclass
class DataCheck:
    """
    Whether a model's training data is still as it was.
    :ivar status: "unchanged", "changed", or "unavailable" when it cannot be
        checked (no provenance, records no longer stored, device classes changed).
    :ivar records: The records the recorded query selects now, when they could be
        compared.
    """

    status: str
    detail: str
    records: pd.DataFrame | None = None


def check_training_data(
    storage, bundle: dict[str, Any], device_classes: dict[str, tuple[str, ...]]
) -> DataCheck:
    """
    Run a model's recorded training query again and compare what it selects
    with what the model was trained on.
    :param bundle: The model's signed metadata.
    :param device_classes: The device classes in force now.
    """
    provenance = bundle.get("provenance")
    if not isinstance(provenance, dict):
        return DataCheck("unavailable", "the model was trained before provenance was recorded")
    try:
        data = provenance["data"]
        config = provenance["config"]
        query = TrainingQuery.from_dict(data["query"])
        fields = list(bundle["features"]["fields"])
        layer = bundle["layer"]
        expected_fetched = int(data["fetched"])
        expected_used, expected_digest = int(data["used"]), str(data["sha256"])
        device_class = config["device_class"]
        recorded_classes = config["device_classes_sha256"]
        excluded = {int(i) for i in (data.get("screened") or {}).get("excluded_ids", [])}
    except (KeyError, TypeError, ValueError) as e:
        return DataCheck("unavailable", f"the recorded provenance is malformed ({e})")
    if device_class is not None and recorded_classes != device_classes_digest(device_classes):
        return DataCheck(
            "unavailable",
            "DEVICE_CLASSES_FILE differs from the one in force at training, so the "
            "class's records cannot be selected as they were",
        )
    selected = fetch_training_records(storage, layer, fields, query)
    used = selected.complete
    if device_class is not None:
        used = class_records(used, DeviceClassifier(device_classes), device_class)
    if excluded:
        # Left out by the model in service when this model was trained.
        used = used[~used["id"].isin(excluded)]
    if selected.fetched < expected_fetched:
        return DataCheck(
            "unavailable",
            f"{expected_fetched - selected.fetched} of the {expected_fetched} records the "
            "training query returned are no longer stored (pruned by RETENTION_DAYS, or "
            "deleted), so the rest cannot be compared",
        )
    if selected.fetched > expected_fetched or len(used) != expected_used:
        return DataCheck(
            "changed",
            f"the training query now selects {len(used)} of {selected.fetched} records, not "
            f"{expected_used} of {expected_fetched}",
            used,
        )
    if data_digest(used, fields) != expected_digest:
        return DataCheck(
            "changed", "a training record was changed since the model was trained", used
        )
    return DataCheck("unchanged", f"all {expected_used} training records are unchanged", used)


def reproduce(
    storage, bundle: dict[str, Any], device_classes: dict[str, tuple[str, ...]]
) -> dict[str, Any]:
    """
    Train a model again from its recorded query and its signed settings, without
    saving anything, and compare the result with the model.

    The comparison scores the training records (a probe set fixed by the
    provenance) with both pipelines, and compares the calibration, training
    range and repeat check. Identical results need the same records, code and library versions;
    the report lists the versions that differ.
    :param bundle: The model, as load_signed_bundle returns it.
    :return: A report with "status": "identical", "different", or the data
        check's "changed" or "unavailable".
    """
    from protego_cps.detection import repeats
    from protego_cps.feature_config import LayerFeatures
    from protego_cps.processing.features import fit_layer, training_range

    check = check_training_data(storage, bundle, device_classes)
    report: dict[str, Any] = {"data": check.status, "detail": check.detail}
    recorded_environment = (bundle.get("provenance") or {}).get("environment") or {}
    current = environment_info()
    report["environment_differences"] = {
        name: {"trained": recorded_environment.get(name), "now": version}
        for name, version in current.items()
        if recorded_environment.get(name) != version
    }
    if check.status != "unchanged" or check.records is None:
        report["status"] = check.status
        return report
    records = check.records
    layer = bundle["layer"]
    features = LayerFeatures.from_dict(bundle["features"])
    pipeline, calibration = fit_layer(layer, dict(bundle["detection"]), records, features)
    original = bundle["pipeline"].decision_function(records)
    again = pipeline.decision_function(records)
    difference = float(abs(original - again).max()) if len(records) else 0.0
    same_scores = bool((original == again).all())
    same_calibration = calibration == bundle.get("calibration")
    same_range = "training_range" not in bundle or (
        training_range(layer, records, features) == bundle["training_range"]
    )
    saved_repeats = bundle.get("repeats")
    # A check saved before resolutions were learned (#87) cannot be learned again.
    same_repeats = (
        saved_repeats is None
        or "steps" not in saved_repeats
        or repeats.learn(
            records,
            list(features.fields),
            saved_repeats["lookback"],
            saved_repeats["long_hours"],
        )
        == saved_repeats
    )
    report.update(
        {
            "records": int(len(records)),
            "scores_identical": same_scores,
            "max_score_difference": difference,
            "calibration_identical": same_calibration,
            "training_range_identical": same_range,
            "repeats_identical": same_repeats,
        }
    )
    identical = same_scores and same_calibration and same_range and same_repeats
    report["status"] = "identical" if identical else "different"
    return report
