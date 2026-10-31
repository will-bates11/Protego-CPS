"""
Device classes: groups of sources that share a detection model.

Devices with different normal operating ranges (a pump around 50 units, a
boiler around 300) should not share one baseline. DEVICE_CLASSES_FILE names
a JSON object mapping each class to the source_id patterns that belong to it:

    {
      "pump": ["pump-*"],
      "boiler": ["boiler-*", "plc-7"]
    }

Patterns are exact source_ids or shell-style globs (`*`, `?`, `[...]`),
matched case-sensitively. An exact source_id takes precedence over any glob;
otherwise the first class in the file with a matching glob wins. Sources that
match no class use the shared layer model.

Class names are lowercase letters, digits, `_` and `-` (at most 64
characters, starting with a letter or digit), because they appear in model
file names.

A class can instead be an object with its patterns under "sources" and its
own fields per layer under "features", each layer defined as in FEATURES_FILE
("fields", required here, and optionally "history", "relations" and
"relation_envelope"):

    {
      "pump": ["pump-*"],
      "boiler": {
        "sources": ["boiler-*"],
        "features": {"sensor": {"fields": ["steam_pressure", "drum_level"]}}
      }
    }

Messages from the class's sources in that layer must carry the class's
fields, not the layer's, and the class's model there is trained on them. In
layers the class does not define, it uses the layer's fields.
"""

import fnmatch
import json
import re
from collections.abc import Mapping, Sequence

import pandas as pd

from protego_cps.feature_config import LayerFeatures, layer_definition
from protego_cps.layers import LAYERS

CLASS_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
# source_id characters plus the glob characters.
_PATTERN = re.compile(r"[A-Za-z0-9._:*?\[\]!-]{1,128}")
_GLOB_CHARS = set("*?[")
MAX_FILE_BYTES = 1024 * 1024
MAX_CLASSES = 100
MAX_PATTERNS = 10_000
# Bound the per-source memo; the number of distinct sources is external input.
_CACHE_LIMIT = 100_000


# Class name -> layer -> the class's own feature definition there.
ClassFeatures = dict[str, dict[str, LayerFeatures]]


def parse_device_classes(text: str) -> dict[str, tuple[str, ...]]:
    """
    Parse and validate a device class definition.
    :return: Mapping of class name to its patterns, in file order.
    :raises ValueError: If the definition is invalid; the message says why.
    """
    return parse_device_class_file(text)[0]


def _class_features(name: str, data: object) -> dict[str, LayerFeatures]:
    if not isinstance(data, dict) or not data:
        raise ValueError(f"class {name!r} features must be a non-empty object keyed by layer")
    unknown = set(data) - set(LAYERS)
    if unknown:
        raise ValueError(
            f"class {name!r} features has unknown layers: {', '.join(sorted(unknown)[:5])}"
        )
    features = {}
    for layer in LAYERS:
        if layer not in data:
            continue
        if not isinstance(data[layer], dict) or "fields" not in data[layer]:
            raise ValueError(f'class {name!r} features.{layer} needs "fields"')
        try:
            features[layer] = layer_definition(layer, data[layer])
        except ValueError as e:
            raise ValueError(f"class {name!r} features.{e}") from None
    return features


def parse_device_class_file(text: str) -> tuple[dict[str, tuple[str, ...]], ClassFeatures]:
    """
    Parse and validate a device class definition, with any class's own fields.
    :return: (class name -> patterns in file order, class name -> layer -> the
        class's own feature definition, for the classes and layers that set one).
    :raises ValueError: If the definition is invalid; the message says why.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict) or not data:
        raise ValueError("must be a non-empty JSON object mapping class names to pattern lists")
    if len(data) > MAX_CLASSES:
        raise ValueError(f"more than {MAX_CLASSES} classes")
    classes: dict[str, tuple[str, ...]] = {}
    class_features: ClassFeatures = {}
    exact_owner: dict[str, str] = {}
    total = 0
    for name, entry in data.items():
        if not CLASS_NAME.fullmatch(name):
            raise ValueError(
                f"class name {name[:70]!r} must be 1 to 64 lowercase letters, digits, "
                "'_' or '-', starting with a letter or digit"
            )
        patterns = entry
        if isinstance(entry, dict):
            unknown = set(entry) - {"sources", "features"}
            if unknown or "sources" not in entry:
                raise ValueError(
                    f'class {name!r} must be a list of patterns or an object with "sources" '
                    'and optionally "features"'
                )
            patterns = entry["sources"]
            if "features" in entry:
                class_features[name] = _class_features(name, entry["features"])
        if (
            not isinstance(patterns, list)
            or not patterns
            or not all(isinstance(p, str) for p in patterns)
        ):
            raise ValueError(
                f"class {name!r} must map to a non-empty list of strings, or to an object "
                'whose "sources" is one'
            )
        for pattern in patterns:
            if not _PATTERN.fullmatch(pattern):
                raise ValueError(
                    f"class {name!r} has an invalid pattern; patterns are 1 to 128 characters "
                    "from A-Z a-z 0-9 . _ : - and the glob characters * ? [ ] !"
                )
            if not _GLOB_CHARS & set(pattern):
                owner = exact_owner.setdefault(pattern, name)
                if owner != name:
                    raise ValueError(
                        f"source_id {pattern!r} is listed in both {owner!r} and {name!r}"
                    )
        total += len(patterns)
        if total > MAX_PATTERNS:
            raise ValueError(f"more than {MAX_PATTERNS} patterns")
        classes[name] = tuple(dict.fromkeys(patterns))
    return classes, class_features


def load_device_classes(path: str) -> dict[str, tuple[str, ...]]:
    """
    Read and validate a device class file.
    :raises ValueError: If the file cannot be read or is invalid.
    """
    return load_device_class_file(path)[0]


def load_device_class_file(path: str) -> tuple[dict[str, tuple[str, ...]], ClassFeatures]:
    """
    Read and validate a device class file (see parse_device_class_file).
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
    return parse_device_class_file(text)


class DeviceClassifier:
    """Map source_ids to device classes."""

    def __init__(self, classes: Mapping[str, Sequence[str]] | None = None):
        self.classes: tuple[str, ...] = tuple(classes or {})
        self._exact: dict[str, str] = {}
        self._globs: list[tuple[re.Pattern[str], str]] = []
        for name, patterns in (classes or {}).items():
            for pattern in patterns:
                if _GLOB_CHARS & set(pattern):
                    self._globs.append((re.compile(fnmatch.translate(pattern)), name))
                else:
                    self._exact.setdefault(pattern, name)
        self._cache: dict[str, str | None] = {}

    def __bool__(self) -> bool:
        return bool(self.classes)

    def classify(self, source_id: str) -> str | None:
        """:return: The source's class, or None when it uses the shared model."""
        if source_id in self._cache:
            return self._cache[source_id]
        found = self._exact.get(source_id)
        if found is None:
            found = next((name for regex, name in self._globs if regex.match(source_id)), None)
        if len(self._cache) >= _CACHE_LIMIT:
            self._cache.clear()
        self._cache[source_id] = found
        return found

    def classify_all(self, sources: pd.Series) -> pd.Series:
        """Classify a Series of source_ids; unmatched sources map to None."""
        mapping = {source: self.classify(str(source)) for source in pd.unique(sources)}
        return pd.Series([mapping[s] for s in sources], index=sources.index, dtype=object)
