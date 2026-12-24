"""
The measurement fields and features of each layer.

By default each layer has its built-in fields (sensor_1 to sensor_3,
traffic_1 to traffic_3, log_1 and log_2) and a few built-in derived features
computed from each record. FEATURES_FILE names a JSON file that can change
the fields of any layer and add history features computed from each
source's earlier records:

    {
      "sensor": {
        "fields": ["temperature", "pressure", "flow"],
        "history": [
          {"type": "delta"},
          {"type": "rolling_mean", "records": 10},
          {"type": "rolling_std", "records": 10},
          {"type": "interval"}
        ]
      },
      "network": {"history": [{"type": "rolling_mean", "records": 30}]}
    }

A layer can also set "relations": "linear": each field is then replaced by
how far it is from what the layer's other fields imply, so a tag that keeps
a plausible value but stops agreeing with the others is detected (see
protego_cps.processing.detectors.RelationResiduals). A reading outside the
training regime excuses what it can explain of each field's error, unless
"relation_envelope" is false.

- "fields": the numeric fields every message for the layer must carry. When
  omitted, the built-in fields and their built-in derived features are used;
  custom fields have no built-in derived features.
- "history", per field: "delta" (change since the source's previous record),
  "lag" (the value "records" records earlier, 1 to 1000),
  "rolling_mean" and "rolling_std" over the source's last "records" records
  (2 to 1000, including the current one). "interval" adds the seconds since
  the source's previous record, once per layer.
- "limits", per field: the physical range it can take, {"low": number,
  "high": number}, either bound optional (issue #105). A reading beyond them
  is impossible in normal operation whatever the data says: training leaves
  such records out, and the detection service flags them as strong
  anomalies. Limits are facts about the plant rather than part of the model,
  so the detection service applies the ones configured now; the pipeline's
  feature definition (as_dict) leaves them out.
- "range_alert": {"fields": [...], "margin": 0.1} flags, as a strong anomaly,
  a record with a reading of one of these fields outside the field's training
  minimum and maximum, widened on each side by "margin" times their distance
  (issue #121). "fields" may be left out for every field of the layer, or
  "except": [...] given instead to name the fields left out; "margin" is 0 to
  10 and 0.1 when omitted. Only for fields whose training covers their normal
  operation: any other raises alerts whenever the plant runs as it did not in
  training. Like limits, the definition in force now applies, to the minimum
  and maximum saved with the model.
- "stuck_check": {"except": [...]} names fields left out of the stuck-value
  check (issue #122; see protego_cps.detection.stuck): fields that hold
  their value for longer in normal operation than they did in training.
  Like limits, the definition in force now applies.
- "pair_check": {"pairs": [["a", "b"], ...], "correlation": 0.999,
  "margin": 0.5} checks fields that report the same quantity against each
  other (issue #142; see protego_cps.detection.pairs): a record is flagged,
  as a strong anomaly, when a pair's readings disagree by more than they
  ever did in the model's training records, widened by "margin" (0 to 100,
  0.5 when omitted). "pairs" names them; "correlation" (0.9 to 1) also pairs
  every two fields correlating at least that strongly in training. One of
  the two is required. The pairs are learned at training and saved with the
  model, so changing them needs retraining; the margin in force now applies.
- "cross_check": {"except": [...], "margin": 0} judges each field by what the
  other fields say about it (see protego_cps.detection.crosscheck): a record
  is flagged, as a strong anomaly, when a field's reading is further from
  that than its limit, learned at training and widened by "margin" (0 to 100,
  0 when omitted). {} turns it on for every field; "except" names fields
  left out. Turning it on needs retraining; the exceptions and the margin in
  force now apply.

Layers not in the file keep their defaults. Field names are lowercase letters,
digits and "_", starting with a letter, at most 63 characters.
"""

import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

from protego_cps.layers import FIELDS, LAYERS

# Built-in features derived from each record of the built-in fields.
BUILTIN_DERIVED = {
    "sensor": ("sensor_mean", "sensor_std"),
    "network": ("traffic_sum", "traffic_max"),
    "application": ("log_diff",),
}

FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
# Column names used by storage, scoring and evaluation.
RESERVED_NAMES = frozenset(
    {"id", "timestamp", "source_id", "measurements", "label", "scenario", "score", "is_anomaly"}
)
PER_FIELD_HISTORY = ("delta", "lag", "rolling_mean", "rolling_std")
HISTORY_TYPES = (*PER_FIELD_HISTORY, "interval")
# Real plants report dozens of tags per device; 128 bounds message size and model width.
MAX_FIELDS = 128
MAX_HISTORY = 16
MIN_ROLLING, MAX_ROLLING = 2, 1000
MAX_FILE_BYTES = 256 * 1024
RELATIONS = ("linear",)
# (field, low or None, high or None)
Limit = tuple[str, float | None, float | None]
DEFAULT_RANGE_MARGIN = 0.1
MAX_RANGE_MARGIN = 10.0
# (fields, margin)
RangeAlert = tuple[tuple[str, ...], float]
DEFAULT_PAIR_MARGIN = 0.5
MAX_PAIR_MARGIN = 100.0
# The weakest correlation a pair check may pair fields by.
MIN_PAIR_CORRELATION = 0.9
# Pairs a definition may name, and pairs a model keeps.
MAX_FIELD_PAIRS = 256
# (named pairs, correlation or None, margin)
PairCheck = tuple[tuple[tuple[str, str], ...], float | None, float]
MAX_CROSS_MARGIN = 100.0
# (fields left out, margin)
CrossCheck = tuple[tuple[str, ...], float]


@dataclass(frozen=True)
class LayerFeatures:
    """One layer's fields, whether it uses the built-in derived features, and history."""

    fields: tuple[str, ...]
    builtin: bool = False
    # (type, records); records is 0 for delta and interval.
    history: tuple[tuple[str, int], ...] = ()
    # "linear" to model each field by its error against the others; None for values.
    relations: str | None = None
    # With relations: readings outside the training regime excuse what they can explain.
    relation_envelope: bool = True
    # Physical limits of some fields, in field order; not part of as_dict.
    limits: tuple[Limit, ...] = ()
    # Fields alerted on outside their training range, and the margin; not part of as_dict.
    range_alert: RangeAlert | None = None
    # Fields left out of the stuck-value check, in field order; not part of as_dict.
    stuck_except: tuple[str, ...] = ()
    # Fields checked against each other (see protego_cps.detection.pairs); not part of as_dict.
    pair_check: PairCheck | None = None
    # Whether each field is checked against what the others say about it (see
    # protego_cps.detection.crosscheck); not part of as_dict.
    cross_check: CrossCheck | None = None

    def history_names(self) -> tuple[str, ...]:
        names: list[str] = []
        for kind, records in self.history:
            if kind == "interval":
                names.append("interval_seconds")
            elif kind == "delta":
                names.extend(f"{field}_delta" for field in self.fields)
            elif kind == "lag":
                names.extend(f"{field}_lag_{records}" for field in self.fields)
            else:
                suffix = "mean" if kind == "rolling_mean" else "std"
                names.extend(f"{field}_{suffix}_{records}" for field in self.fields)
        return tuple(names)

    def feature_names(self, layer: str) -> tuple[str, ...]:
        derived = BUILTIN_DERIVED[layer] if self.builtin else ()
        return (*self.fields, *derived, *self.history_names())

    def history_depth(self) -> int:
        """Earlier records per source needed to compute every history feature."""
        return max(
            (
                records if kind == "lag" else records - 1 if records else 1
                for kind, records in self.history
            ),
            default=0,
        )

    def lag_names(self) -> tuple[str, ...]:
        """Names of the lag features, which relations use as predictors only."""
        return tuple(
            f"{field}_lag_{records}"
            for kind, records in self.history
            if kind == "lag"
            for field in self.fields
        )

    def as_dict(self) -> dict[str, Any]:
        """
        Plain form stored in model bundles and passed to the fitted pipeline.
        "relations" is only present when set, so models trained before it
        existed keep matching their definitions.
        """
        data: dict[str, Any] = {
            "fields": list(self.fields),
            "builtin": self.builtin,
            "history": [list(item) for item in self.history],
        }
        if self.relations is not None:
            data["relations"] = self.relations
        if not self.relation_envelope:
            data["relation_envelope"] = False
        return data

    def limits_dict(self) -> dict[str, dict[str, float]]:
        """The limits in the form of the features file (and of model provenance)."""
        return limits_as_dict(self.limits)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LayerFeatures":
        return cls(
            fields=tuple(data["fields"]),
            builtin=bool(data["builtin"]),
            history=tuple((str(kind), int(records)) for kind, records in data["history"]),
            relations=data.get("relations"),
            relation_envelope=bool(data.get("relation_envelope", True)),
        )


DEFAULTS: dict[str, LayerFeatures] = {
    layer: LayerFeatures(fields=FIELDS[layer], builtin=True) for layer in LAYERS
}


def layer_definition(layer: str, data: Any) -> LayerFeatures:
    """Validate one layer's definition. :raises ValueError: Saying why it is invalid."""
    if not isinstance(data, dict):
        raise ValueError(f'{layer} must be an object with "fields", "history" or "relations"')
    unknown = set(data) - {
        "fields",
        "history",
        "relations",
        "relation_envelope",
        "limits",
        "range_alert",
        "stuck_check",
        "pair_check",
        "cross_check",
    }
    if unknown:
        raise ValueError(f"{layer} has unknown keys: {', '.join(sorted(unknown))}")

    if "fields" in data:
        fields = data["fields"]
        if (
            not isinstance(fields, list)
            or not 1 <= len(fields) <= MAX_FIELDS
            or not all(isinstance(f, str) for f in fields)
        ):
            raise ValueError(f"{layer}.fields must be a list of 1 to {MAX_FIELDS} names")
        for field in fields:
            if not FIELD_NAME.fullmatch(field) or field in RESERVED_NAMES:
                raise ValueError(
                    f"{layer}.fields: {field[:70]!r} is not a valid field name (lowercase "
                    "letters, digits and '_', starting with a letter; not a reserved name)"
                )
        if len(set(fields)) != len(fields):
            raise ValueError(f"{layer}.fields lists a field twice")
        fields = tuple(fields)
        builtin = fields == FIELDS[layer]
    else:
        fields, builtin = FIELDS[layer], True

    history_data = data.get("history", [])
    if not isinstance(history_data, list) or len(history_data) > MAX_HISTORY:
        raise ValueError(f"{layer}.history must be a list of at most {MAX_HISTORY} entries")
    history: list[tuple[str, int]] = []
    for item in history_data:
        if not isinstance(item, dict) or item.get("type") not in HISTORY_TYPES:
            raise ValueError(f'{layer}.history entries need a "type" of {", ".join(HISTORY_TYPES)}')
        kind = item["type"]
        if kind in ("rolling_mean", "rolling_std", "lag"):
            if set(item) != {"type", "records"}:
                raise ValueError(f'{layer}.history {kind} needs "records" and nothing else')
            records = item["records"]
            least = 1 if kind == "lag" else MIN_ROLLING
            if (
                isinstance(records, bool)
                or not isinstance(records, int)
                or not least <= records <= MAX_ROLLING
            ):
                raise ValueError(f"{layer}.history {kind} records must be {least} to {MAX_ROLLING}")
        else:
            if set(item) != {"type"}:
                raise ValueError(f"{layer}.history {kind} takes no other keys")
            records = 0
        if (kind, records) in history:
            raise ValueError(f"{layer}.history lists {kind} twice")
        history.append((kind, records))

    relations = data.get("relations")
    if relations is not None and relations not in RELATIONS:
        raise ValueError(f"{layer}.relations must be {', '.join(RELATIONS)}")

    envelope = data.get("relation_envelope", True)
    if not isinstance(envelope, bool):
        raise ValueError(f"{layer}.relation_envelope must be true or false")
    if not envelope and relations is None:
        raise ValueError(f'{layer}.relation_envelope needs "relations"')

    features = LayerFeatures(
        fields=fields,
        builtin=builtin,
        history=tuple(history),
        relations=relations,
        relation_envelope=envelope,
        limits=parse_limits(f"{layer}.limits", data.get("limits", {}), fields),
        range_alert=parse_range_alert(f"{layer}.range_alert", data.get("range_alert"), fields),
        stuck_except=parse_stuck_check(f"{layer}.stuck_check", data.get("stuck_check"), fields),
        pair_check=parse_pair_check(f"{layer}.pair_check", data.get("pair_check"), fields),
        cross_check=parse_cross_check(f"{layer}.cross_check", data.get("cross_check"), fields),
    )
    names = features.feature_names(layer)
    if len(set(names)) != len(names):
        raise ValueError(f"{layer}: a field name clashes with a derived feature name")
    return features


def _bound(name, value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be finite")
    return number


def parse_limits(name: str, data: Any, fields: tuple[str, ...]) -> tuple[Limit, ...]:
    """
    Validate physical limits, {field: {"low": number, "high": number}}.
    :param fields: The fields limits may be given for.
    :return: (field, low, high) in field order.
    :raises ValueError: Saying why they are invalid.
    """
    if not isinstance(data, dict):
        raise ValueError(f'{name} must be an object of {{"low": ..., "high": ...}} by field')
    unknown = [field for field in data if field not in fields]
    if unknown:
        raise ValueError(f"{name}: {str(unknown[0])[:70]!r} is not one of the layer's fields")
    found = {}
    for field, bounds in data.items():
        if not isinstance(bounds, dict) or not bounds or set(bounds) - {"low", "high"}:
            raise ValueError(f'{name}.{field} must be an object with "low", "high" or both')
        low = _bound(f"{name}.{field}.low", bounds.get("low"))
        high = _bound(f"{name}.{field}.high", bounds.get("high"))
        if low is None and high is None:
            raise ValueError(f'{name}.{field} needs "low", "high" or both')
        if low is not None and high is not None and not low < high:
            raise ValueError(f"{name}.{field}: low must be below high")
        found[field] = (low, high)
    return tuple((field, *found[field]) for field in fields if field in found)


def _field_list(name: str, value: Any, fields: tuple[str, ...]) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(field, str) for field in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError(f"{name} must be a non-empty list of field names, each once")
    unknown = [field for field in value if field not in fields]
    if unknown:
        raise ValueError(f"{name}: {unknown[0][:70]!r} is not one of the layer's fields")
    return value


def parse_range_alert(name: str, data: Any, fields: tuple[str, ...]) -> RangeAlert | None:
    """
    Validate a range alert, {"fields": [...] or "except": [...], "margin": number}.
    :param fields: The layer's fields.
    :return: (the fields alerted on, in field order; the margin), or None when not set.
    :raises ValueError: Saying why it is invalid.
    """
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) - {"fields", "except", "margin"}:
        raise ValueError(f'{name} must be an object with "fields" or "except", and "margin"')
    if "fields" in data and "except" in data:
        raise ValueError(f'{name} takes "fields" or "except", not both')
    if "fields" in data:
        chosen = set(_field_list(f"{name}.fields", data["fields"], fields))
    elif "except" in data:
        chosen = set(fields) - set(_field_list(f"{name}.except", data["except"], fields))
        if not chosen:
            raise ValueError(f"{name}.except leaves no field")
    else:
        chosen = set(fields)
    margin = data.get("margin", DEFAULT_RANGE_MARGIN)
    if (
        isinstance(margin, bool)
        or not isinstance(margin, int | float)
        or not 0 <= margin <= MAX_RANGE_MARGIN
    ):
        raise ValueError(f"{name}.margin must be a number from 0 to {MAX_RANGE_MARGIN:g}")
    return tuple(field for field in fields if field in chosen), float(margin)


def parse_stuck_check(name: str, data: Any, fields: tuple[str, ...]) -> tuple[str, ...]:
    """
    Validate a stuck-value check definition, {"except": [...]}.
    :param fields: The layer's fields.
    :return: The fields left out of the check, in field order.
    :raises ValueError: Saying why it is invalid.
    """
    if data is None:
        return ()
    if not isinstance(data, dict) or set(data) != {"except"}:
        raise ValueError(f'{name} must be an object with "except"')
    excepted = set(_field_list(f"{name}.except", data["except"], fields))
    return tuple(field for field in fields if field in excepted)


def parse_pair_check(name: str, data: Any, fields: tuple[str, ...]) -> PairCheck | None:
    """
    Validate a pair check, {"pairs": [[a, b], ...], "correlation": number, "margin": number}.
    :param fields: The layer's fields.
    :return: (the named pairs, the correlation or None, the margin), or None when not set.
    :raises ValueError: Saying why it is invalid.
    """
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) - {"pairs", "correlation", "margin"}:
        raise ValueError(f'{name} must be an object with "pairs", "correlation" and "margin"')
    if "pairs" not in data and "correlation" not in data:
        raise ValueError(f'{name} needs "pairs", "correlation" or both')
    named: list[tuple[str, str]] = []
    if "pairs" in data:
        pairs = data["pairs"]
        if not isinstance(pairs, list) or not 1 <= len(pairs) <= MAX_FIELD_PAIRS:
            raise ValueError(f"{name}.pairs must be a list of 1 to {MAX_FIELD_PAIRS} pairs")
        for pair in pairs:
            if (
                not isinstance(pair, list)
                or len(pair) != 2
                or not all(isinstance(field, str) for field in pair)
                or pair[0] == pair[1]
            ):
                raise ValueError(f"{name}.pairs entries must be two different field names")
            unknown = [field for field in pair if field not in fields]
            if unknown:
                raise ValueError(
                    f"{name}.pairs: {unknown[0][:70]!r} is not one of the layer's fields"
                )
            if any(set(pair) == set(other) for other in named):
                raise ValueError(f"{name}.pairs lists {pair[0]}, {pair[1]} twice")
            named.append((pair[0], pair[1]))
    correlation = data.get("correlation")
    if correlation is not None and (
        isinstance(correlation, bool)
        or not isinstance(correlation, int | float)
        or not MIN_PAIR_CORRELATION <= correlation <= 1
    ):
        raise ValueError(f"{name}.correlation must be a number from {MIN_PAIR_CORRELATION:g} to 1")
    margin = data.get("margin", DEFAULT_PAIR_MARGIN)
    if (
        isinstance(margin, bool)
        or not isinstance(margin, int | float)
        or not 0 <= margin <= MAX_PAIR_MARGIN
    ):
        raise ValueError(f"{name}.margin must be a number from 0 to {MAX_PAIR_MARGIN:g}")
    return tuple(named), None if correlation is None else float(correlation), float(margin)


def parse_cross_check(name: str, data: Any, fields: tuple[str, ...]) -> CrossCheck | None:
    """
    Validate a cross-check, {"except": [...], "margin": number}.
    :param fields: The layer's fields.
    :return: (the fields left out, in field order; the margin), or None when not set.
    :raises ValueError: Saying why it is invalid.
    """
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) - {"except", "margin"}:
        raise ValueError(f'{name} must be an object with "except" and "margin", both optional')
    if len(fields) < 2:
        raise ValueError(f"{name} needs a layer of at least two fields")
    excepted: set[str] = set()
    if "except" in data:
        excepted = set(_field_list(f"{name}.except", data["except"], fields))
        if len(excepted) == len(fields):
            raise ValueError(f"{name}.except leaves no field")
    margin = data.get("margin", 0.0)
    if (
        isinstance(margin, bool)
        or not isinstance(margin, int | float)
        or not 0 <= margin <= MAX_CROSS_MARGIN
    ):
        raise ValueError(f"{name}.margin must be a number from 0 to {MAX_CROSS_MARGIN:g}")
    return tuple(field for field in fields if field in excepted), float(margin)


def limits_as_dict(limits: tuple[Limit, ...]) -> dict[str, dict[str, float]]:
    """Limits in the form parse_limits reads."""
    result: dict[str, dict[str, float]] = {}
    for field, low, high in limits:
        bounds = {}
        if low is not None:
            bounds["low"] = low
        if high is not None:
            bounds["high"] = high
        result[field] = bounds
    return result


def beyond_limits(records: Any, limits: tuple[Limit, ...]) -> Any:
    """
    Which readings lie beyond their field's limits.
    :param records: A DataFrame with the limited fields as columns (missing
        columns and values are never beyond).
    :return: A boolean array of shape (records, limits), in the order of limits.
    """
    result = np.zeros((len(records), len(limits)), dtype=bool)
    for i, (field, low, high) in enumerate(limits):
        if field not in records:
            continue
        values = pd.to_numeric(records[field], errors="coerce").to_numpy(dtype=float)
        with np.errstate(invalid="ignore"):
            if low is not None:
                result[:, i] |= values < low
            if high is not None:
                result[:, i] |= values > high
    return result


def parse_features(text: str) -> dict[str, LayerFeatures]:
    """
    Parse and validate a feature definition.
    :return: Every layer's LayerFeatures (defaults for layers not in the file).
    :raises ValueError: If the definition is invalid; the message says why.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict):
        raise ValueError("must be a JSON object keyed by layer")
    unknown = set(data) - set(LAYERS)
    if unknown:
        raise ValueError(f"unknown layers: {', '.join(sorted(unknown)[:5])}")
    return {
        layer: layer_definition(layer, data[layer]) if layer in data else DEFAULTS[layer]
        for layer in LAYERS
    }


def load_features(path: str) -> dict[str, LayerFeatures]:
    """
    Read and validate a feature definition file.
    :raises ValueError: If the file cannot be read or is invalid.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise ValueError(f"cannot be read ({e.strerror})") from None
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"larger than {MAX_FILE_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not UTF-8") from None
    return parse_features(text)


def custom_field_layers(features: Mapping[str, LayerFeatures]) -> list[str]:
    """Layers whose fields differ from the built-in ones."""
    return [layer for layer in LAYERS if features[layer].fields != FIELDS[layer]]


def model_features(
    features: Mapping[str, LayerFeatures],
    class_features: Mapping[str, Mapping[str, LayerFeatures]],
    layer: str,
    device_class: str | None,
) -> LayerFeatures:
    """
    The feature definition of a layer's model for a device class (None for the
    shared model): the class's own in that layer (DEVICE_CLASSES_FILE), or the layer's.
    """
    own = class_features.get(device_class, {}) if device_class is not None else {}
    return own.get(layer, features[layer])


def separate_classes(
    features: Mapping[str, LayerFeatures],
    class_features: Mapping[str, Mapping[str, LayerFeatures]],
    layer: str,
) -> tuple[str, ...]:
    """
    The classes whose own fields in a layer differ from the layer's. Their
    sources carry other fields, so the shared model neither trains on nor
    scores them; only their class model does.
    """
    return tuple(
        name
        for name, layers in class_features.items()
        if layer in layers and layers[layer].fields != features[layer].fields
    )


def stored_fields(
    features: Mapping[str, LayerFeatures],
    class_features: Mapping[str, Mapping[str, LayerFeatures]],
) -> dict[str, tuple[str, ...]]:
    """Per layer, every field a record may carry: the layer's, then the classes' own."""
    result = {}
    for layer in LAYERS:
        names = dict.fromkeys(features[layer].fields)
        for layers in class_features.values():
            if layer in layers:
                names.update(dict.fromkeys(layers[layer].fields))
        result[layer] = tuple(names)
    return result
