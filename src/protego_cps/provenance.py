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

import gzip
import hashlib
import json
import logging
import math
import os
import platform
import uuid
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from importlib import metadata
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.device_classes import DeviceClassifier
from protego_cps.feature_config import Limit, beyond_limits, limits_as_dict, parse_limits
from protego_cps.layers import DEFAULT_SOURCE_ID, MAX_READING

TRAINING_DATA_DOMAIN = "protego-cps.training-data.v1"
DEVICE_CLASSES_DOMAIN = "protego-cps.device-classes.v1"
LIBRARIES = ("numpy", "pandas", "scikit-learn", "scipy", "skops")

logger = logging.getLogger(__name__)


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


def canonical_lines(records: pd.DataFrame, fields: list[str]) -> Iterator[bytes]:
    """
    The records in id order as the data digest reads them: a domain line, then
    one canonical JSON line per record, [id, timestamp (ISO 8601), source_id
    or null, [field values as repr strings or null]], each ending in a newline.
    Floats are written as their repr, which restores them exactly, so one set
    of records gives one text, and one digest.
    """
    yield f"{TRAINING_DATA_DOMAIN}\n".encode()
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
        yield json.dumps(line, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def data_digest(records: pd.DataFrame, fields: list[str]) -> str:
    """SHA-256 over the records' canonical lines (see canonical_lines)."""
    digest = hashlib.sha256()
    for line in canonical_lines(records, fields):
        digest.update(line)
    return digest.hexdigest()


# Training data exports (#78): the canonical lines of a model's training
# records, gzip-compressed, so their SHA-256 is the signed data digest.
EXPORT_SUFFIX = ".training-data.jsonl.gz"
# Bounds on reading an export, which may come from anywhere.
MAX_LINE_BYTES = 1 << 20


class TrainingDataFileError(ValueError):
    """A training data export is malformed, or not the model's training data."""


def export_path(directory: str, model_file: str) -> str:
    """Where the training data of a model file is exported to in a directory."""
    name = os.path.basename(model_file)
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return os.path.join(directory, stem + EXPORT_SUFFIX)


def write_training_data(path: str, records: pd.DataFrame, fields: list[str]) -> str:
    """
    Write records as a training data export, readable by its owner only (0600
    on POSIX), replacing any earlier file atomically.
    :return: The data digest of what was written (see data_digest).
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    temporary = f"{path}.{uuid.uuid4().hex}.tmp"
    digest = hashlib.sha256()
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as raw:
            # mtime 0: the same records always give the same file.
            with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
                for line in canonical_lines(records, fields):
                    digest.update(line)
                    compressed.write(line)
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    return digest.hexdigest()


def _parse_line(
    line: bytes, fields: list[str]
) -> tuple[int, pd.Timestamp, str | None, list[float]]:
    try:
        record_id, timestamp, source, values = json.loads(line)
        if isinstance(record_id, bool) or not isinstance(record_id, int):
            raise TypeError("id")
        if not isinstance(timestamp, str) or not (source is None or isinstance(source, str)):
            raise TypeError("timestamp or source_id")
        if not isinstance(values, list) or len(values) != len(fields):
            raise TypeError("field values")
        numbers = [
            math.nan if v is None else float(v) for v in values if v is None or isinstance(v, str)
        ]
        if len(numbers) != len(fields):
            raise TypeError("field values")
        return record_id, pd.Timestamp(timestamp), source, numbers
    except (ValueError, TypeError) as e:
        raise TrainingDataFileError(f"a record line is malformed ({e})") from None


def read_training_data(
    path: str, fields: list[str], expected_sha256: str, expected_count: int
) -> pd.DataFrame:
    """
    Read a training data export, checking it against the model's signed data
    digest and record count; nothing in the file is trusted before that.
    :raises TrainingDataFileError: If the file is malformed, holds more or fewer
        records, or its content does not match the digest.
    :raises OSError: If the file cannot be opened.
    """
    digest = hashlib.sha256()
    rows: list[tuple[int, pd.Timestamp, str | None, list[float]]] = []
    with open(path, "rb") as raw:
        try:
            with gzip.GzipFile(fileobj=raw, mode="rb") as compressed:
                first = compressed.readline(MAX_LINE_BYTES + 1)
                digest.update(first)
                if first != f"{TRAINING_DATA_DOMAIN}\n".encode():
                    raise TrainingDataFileError("it is not a training data export")
                while True:
                    line = compressed.readline(MAX_LINE_BYTES + 1)
                    if not line:
                        break
                    if len(line) > MAX_LINE_BYTES or not line.endswith(b"\n"):
                        raise TrainingDataFileError("a record line is too long or unterminated")
                    if len(rows) >= expected_count:
                        raise TrainingDataFileError(
                            f"it holds more than the {expected_count} records the model was "
                            "trained on"
                        )
                    digest.update(line)
                    rows.append(_parse_line(line, fields))
        except (OSError, EOFError, zlib.error) as e:
            if isinstance(e, FileNotFoundError | PermissionError):
                raise
            raise TrainingDataFileError(f"it is not a readable gzip file ({e})") from None
    if len(rows) != expected_count:
        raise TrainingDataFileError(
            f"it holds {len(rows)} records, not the {expected_count} the model was trained on"
        )
    if digest.hexdigest() != expected_sha256:
        raise TrainingDataFileError("its content does not match the model's signed data digest")
    frame = pd.DataFrame(
        {
            "id": [r[0] for r in rows],
            "timestamp": [r[1].to_pydatetime() for r in rows],
            "source_id": [r[2] for r in rows],
        }
    )
    for j, field in enumerate(fields):
        frame[field] = np.array([r[3][j] for r in rows], dtype=float)
    return frame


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
    :ivar records: Every record the query returned.
    :ivar max_id: The highest id the query returned, or None when it returned none.
    """

    fetched: int
    records: pd.DataFrame
    max_id: int | None


def fetch_training_records(storage, layer: str, query: TrainingQuery) -> TrainingRecords:
    """
    Fetch the records of a layer's training query. Training and the checks of
    its provenance select records only through this function and model_records.
    """
    frame = storage.fetch_records(
        layer, since=query.since, until=query.until, limit=query.limit, max_id=query.max_id
    )
    max_id = int(frame["id"].max()) if len(frame) else None
    return TrainingRecords(len(frame), frame, max_id)


def _record_classes(records: pd.DataFrame, classifier: DeviceClassifier) -> pd.Series:
    if "source_id" in records:
        sources = records["source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)
    else:
        sources = pd.Series(DEFAULT_SOURCE_ID, index=records.index)
    return classifier.classify_all(sources)


def model_records(
    records: pd.DataFrame,
    fields: list[str],
    classifier: DeviceClassifier | None = None,
    device_class: str | None = None,
    separate: tuple[str, ...] | list[str] = (),
) -> tuple[pd.DataFrame, int]:
    """
    The records one model trains on: those of its sources (the class's, or for
    the shared model every source outside the `separate` classes, which carry
    other fields) that carry every one of its fields. Records lacking one
    (stored before the fields changed) are left out: they would only teach the
    model imputed values.
    :return: (the records, how many of its sources' records lacked a field).
    """
    if device_class is not None or separate:
        classes = _record_classes(records, classifier or DeviceClassifier())
        mine = (classes == device_class) if device_class is not None else ~classes.isin(separate)
        records = records[mine.to_numpy(dtype=bool)]
    missing = [f for f in fields if f not in records]
    if missing:
        return records.iloc[:0], len(records)
    complete = records[fields].notna().all(axis=1).to_numpy(dtype=bool)
    usable = records[complete]
    # Not something to learn, whatever limits are configured (#126). Applied
    # whenever a model's records are selected, so verifying selects the same.
    values = usable[fields].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=float)
    with np.errstate(invalid="ignore"):
        absurd = (np.abs(values) > MAX_READING).any(axis=1)
    if absurd.any():
        sources = (
            sorted(set(usable.loc[absurd, "source_id"].fillna(DEFAULT_SOURCE_ID).astype(str)))
            if "source_id" in usable
            else []
        )
        logger.warning(
            "%d training records have a reading beyond %g in magnitude and are left out%s; "
            "check those sources for a fault or an attack",
            int(absurd.sum()),
            MAX_READING,
            f" (sources: {', '.join(s[:60] for s in sources[:10])})" if sources else "",
        )
        usable = usable[~absurd]
    return usable, int((~complete).sum())


def within_limits(records: pd.DataFrame, limits: tuple[Limit, ...]) -> tuple[pd.DataFrame, int]:
    """
    Leave out records with a reading beyond its field's physical limits (see
    protego_cps.feature_config): impossible in normal operation, so they are
    a fault or an attack, not something to learn.
    :return: (the records within them, how many were left out).
    """
    if not limits or records.empty:
        return records, 0
    beyond = beyond_limits(records, limits).any(axis=1)
    return records[~beyond], int(beyond.sum())


def build(
    *,
    run: dict[str, str],
    commit: str | None,
    layer: str,
    query: TrainingQuery,
    selected: TrainingRecords,
    used: pd.DataFrame,
    skipped: int,
    fields: list[str],
    device_classes: dict[str, tuple[str, ...]],
    device_class: str | None,
    seed: int,
    screened: dict[str, Any] | None = None,
    separate: tuple[str, ...] = (),
    limits: tuple[Limit, ...] = (),
    beyond: int = 0,
) -> dict[str, Any]:
    """
    The provenance of one model, for its signed metadata.
    :param skipped: How many of its sources' records lacked one of its fields.
    :param limits: The physical limits applied to its records (within_limits),
        and `beyond` how many records they left out.
    :param separate: For a shared model, the device classes whose records it
        left out because they carry other fields (see model_records).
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
            "skipped": int(skipped),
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
    if separate:
        provenance["config"]["separate_classes"] = list(separate)
    if limits:
        provenance["config"]["limits"] = limits_as_dict(limits)
        provenance["data"]["beyond_limits"] = int(beyond)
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
    storage,
    bundle: dict[str, Any],
    device_classes: dict[str, tuple[str, ...]],
    training_data: str | None = None,
) -> DataCheck:
    """
    Run a model's recorded training query again and compare what it selects
    with what the model was trained on; or, with training_data, check an export
    of the training records (see write_training_data) against the model's
    signed digest instead, without the database.
    :param bundle: The model's signed metadata.
    :param device_classes: The device classes in force now.
    :param training_data: Path of a training data export, or None.
    :return: With training_data: "unchanged" with the records when the export
        is the model's training data, "invalid" when it is not, and
        "unavailable" when it cannot be read.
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
        separate = [str(name) for name in config.get("separate_classes", [])]
        excluded = {int(i) for i in (data.get("screened") or {}).get("excluded_ids", [])}
        limits = parse_limits("limits", config.get("limits", {}), tuple(fields))
    except (KeyError, TypeError, ValueError) as e:
        return DataCheck("unavailable", f"the recorded provenance is malformed ({e})")
    if training_data is not None:
        try:
            records = read_training_data(training_data, fields, expected_digest, expected_used)
        except TrainingDataFileError as e:
            return DataCheck("invalid", f"{training_data} is refused: {e}")
        except OSError as e:
            return DataCheck("unavailable", f"{training_data} cannot be read ({e.strerror})")
        return DataCheck(
            "unchanged",
            f"the {expected_used} training records in {training_data} match the model's "
            "signed data digest",
            records,
        )
    if (device_class is not None or separate) and recorded_classes != device_classes_digest(
        device_classes
    ):
        return DataCheck(
            "unavailable",
            "DEVICE_CLASSES_FILE differs from the one in force at training, so the "
            "model's records cannot be selected as they were",
        )
    selected = fetch_training_records(storage, layer, query)
    missing = [f for f in fields if f not in selected.records]
    if missing:
        return DataCheck(
            "unavailable",
            f"the model's fields {', '.join(missing[:5])} are no longer configured "
            "(FEATURES_FILE or DEVICE_CLASSES_FILE), so its records cannot be read",
        )
    used, _ = model_records(
        selected.records, fields, DeviceClassifier(device_classes), device_class, separate
    )
    # Left out for readings beyond the physical limits in force at training.
    used, _ = within_limits(used, limits)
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


def _learn_again(repeats, records, fields, saved):
    """
    The repeat check learned again with the saved settings: without runs
    before #88, and with the resolution rule the model was trained with (1,
    before #106, when it saved none).
    """
    tolerance = saved["runs"]["tolerance"] if "runs" in saved else None
    return repeats.learn(
        records,
        fields,
        saved["lookback"],
        saved["long_hours"],
        tolerance,
        rule=saved.get("resolution", 1),
    )


def reproduce(
    storage,
    bundle: dict[str, Any],
    device_classes: dict[str, tuple[str, ...]],
    training_data: str | None = None,
) -> dict[str, Any]:
    """
    Train a model again from its recorded query and its signed settings, without
    saving anything, and compare the result with the model.

    The comparison scores the training records (a probe set fixed by the
    provenance) with both pipelines, and compares the calibration, training
    range and extent, and the repeat, stuck-value, paired-field and cross-checks.
    Identical results need the same records, code and library versions; the
    report lists the versions that differ.
    :param bundle: The model, as load_signed_bundle returns it.
    :param training_data: A training data export to use instead of the database
        (see check_training_data).
    :return: A report with "status": "identical", "different", or the data
        check's "changed" or "unavailable".
    """
    from protego_cps.detection import crosscheck, pairs, repeats, stuck
    from protego_cps.feature_config import LayerFeatures
    from protego_cps.processing.features import fit_layer, training_extent, training_range

    check = check_training_data(storage, bundle, device_classes, training_data)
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
    # The fields' minima and maxima (range alerts) count with the range.
    if "training_extent" in bundle:
        same_range = same_range and (
            training_extent(layer, records, features) == bundle["training_extent"]
        )
    saved_repeats = bundle.get("repeats")
    # A check saved before resolutions were learned (#87) cannot be learned again.
    same_repeats = (
        saved_repeats is None
        or "steps" not in saved_repeats
        or _learn_again(repeats, records, list(features.fields), saved_repeats) == saved_repeats
    )
    same_stuck = "stuck" not in bundle or (
        stuck.learn(records, list(features.fields)) == bundle["stuck"]
    )
    saved_pairs = bundle.get("pairs")
    same_pairs = saved_pairs is None or (
        pairs.learn(
            records, list(features.fields), saved_pairs["named"], saved_pairs["correlation"]
        )
        == saved_pairs
    )
    same_cross_check = "cross_check" not in bundle or (
        crosscheck.learn(records, list(features.fields)) == bundle["cross_check"]
    )
    report.update(
        {
            "records": int(len(records)),
            "scores_identical": same_scores,
            "max_score_difference": difference,
            "calibration_identical": same_calibration,
            "training_range_identical": same_range,
            "repeats_identical": same_repeats,
            "stuck_identical": same_stuck,
            "pairs_identical": same_pairs,
            "cross_check_identical": same_cross_check,
        }
    )
    identical = (
        same_scores
        and same_calibration
        and same_range
        and same_repeats
        and same_stuck
        and same_pairs
        and same_cross_check
    )
    report["status"] = "identical" if identical else "different"
    return report
