"""
Which producers may write records for which sources (issue #83).

A message's source_id comes from its payload, and Kafka does not tell a
consumer which producer sent a message. So any producer allowed to write a
topic could write records for any source: dilute a source's windows with
normal records, or attribute its own records to another source.

The binding uses what Kafka does enforce: which principals may write which
topic (ACLs, after SASL or TLS client authentication). Each producer, or
each gateway, writes its own topics, and SOURCE_TOPICS_FILE names, per
layer, the topics ingestion consumes and the source_ids allowed on each:

    {
      "sensor": {
        "sensors_gw1": ["pump-*", "boiler-1"],
        "sensors_gw2": ["plc-*"]
      },
      "network": {"network_gw1": ["pump-*", "boiler-1", "plc-*"]}
    }

Patterns are exact source_ids or shell-style globs, as in DEVICE_CLASSES_FILE.
A record whose source_id no pattern of its topic matches is rejected
(reason source_not_allowed), and so is one from a topic the file does not
list for its layer. A source may be allowed on several topics, for one that
moves between gateways; a topic belongs to one layer. A layer the file does
not name is consumed from its KAFKA_TOPIC_* topic with any source allowed,
as without the file.
"""

import fnmatch
import json
import re
from collections.abc import Mapping, Sequence

from protego_cps.layers import LAYERS

# Kafka's topic names.
_TOPIC = re.compile(r"[A-Za-z0-9._-]{1,249}")
# source_id characters plus the glob characters (as in device_classes).
_PATTERN = re.compile(r"[A-Za-z0-9._:*?\[\]!-]{1,128}")
_GLOB_CHARS = set("*?[")
MAX_FILE_BYTES = 1024 * 1024
MAX_TOPICS = 1000
MAX_PATTERNS = 10_000
# Bound the per-source memo; the number of distinct sources is external input.
_CACHE_LIMIT = 100_000


def parse_source_topics(text: str) -> dict[str, dict[str, tuple[str, ...]]]:
    """
    Parse and validate a source binding.
    :return: Per layer, per topic, the allowed source_id patterns.
    :raises ValueError: If the definition is invalid; the message says why.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict) or not data:
        raise ValueError("must be a non-empty JSON object mapping layers to their topics")
    unknown = [str(k)[:40] for k in data if k not in LAYERS]
    if unknown:
        raise ValueError(f"unknown layers {unknown}; layers are {', '.join(LAYERS)}")
    binding: dict[str, dict[str, tuple[str, ...]]] = {}
    owner: dict[str, str] = {}
    topics_seen = patterns_seen = 0
    for layer in LAYERS:
        if layer not in data:
            continue
        topics = data[layer]
        if not isinstance(topics, dict) or not topics:
            raise ValueError(f"{layer} must map to a non-empty object of topics")
        binding[layer] = {}
        for topic, patterns in topics.items():
            if not _TOPIC.fullmatch(topic):
                raise ValueError(
                    f"{layer}: topic {topic[:70]!r} must be 1 to 249 characters "
                    "from A-Z a-z 0-9 . _ -"
                )
            previous = owner.setdefault(topic, layer)
            if previous != layer:
                raise ValueError(f"topic {topic!r} is listed in both {previous} and {layer}")
            if (
                not isinstance(patterns, list)
                or not patterns
                or not all(isinstance(p, str) for p in patterns)
            ):
                raise ValueError(
                    f"{layer}: topic {topic!r} must map to a non-empty list of strings"
                )
            for pattern in patterns:
                if not _PATTERN.fullmatch(pattern):
                    raise ValueError(
                        f"{layer}: topic {topic!r} has an invalid pattern; patterns are 1 to 128 "
                        "characters from A-Z a-z 0-9 . _ : - and the glob characters * ? [ ] !"
                    )
            topics_seen += 1
            patterns_seen += len(patterns)
            if topics_seen > MAX_TOPICS:
                raise ValueError(f"more than {MAX_TOPICS} topics")
            if patterns_seen > MAX_PATTERNS:
                raise ValueError(f"more than {MAX_PATTERNS} patterns")
            binding[layer][topic] = tuple(dict.fromkeys(patterns))
    return binding


def load_source_topics(path: str) -> dict[str, dict[str, tuple[str, ...]]]:
    """
    Read and validate a source binding file.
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
    return parse_source_topics(text)


class _Patterns:
    def __init__(self, patterns: Sequence[str]):
        self.exact = {p for p in patterns if not _GLOB_CHARS & set(p)}
        self.globs = [re.compile(fnmatch.translate(p)) for p in patterns if _GLOB_CHARS & set(p)]

    def match(self, source_id: str) -> bool:
        return source_id in self.exact or any(g.match(source_id) for g in self.globs)


class SourceBinding:
    """Which topics a layer is consumed from, and which sources each may carry."""

    def __init__(self, binding: Mapping[str, Mapping[str, Sequence[str]]] | None = None):
        self._topics = {
            layer: {topic: _Patterns(patterns) for topic, patterns in topics.items()}
            for layer, topics in (binding or {}).items()
        }
        self._cache: dict[tuple[str, str], bool] = {}

    def bound(self, layer: str) -> bool:
        """Whether the layer's sources are bound to topics."""
        return layer in self._topics

    def topics(self, layer: str, default: str) -> list[str]:
        """The topics to consume for a layer: its bound topics, or the default one."""
        return list(self._topics[layer]) if layer in self._topics else [default]

    def allows(self, layer: str, topic: str | None, source_id: str) -> bool:
        """Whether a record of the source may arrive on the topic; unbound layers allow any."""
        topics = self._topics.get(layer)
        if topics is None:
            return True
        patterns = topics.get(topic or "")
        if patterns is None:
            return False
        key = (topic or "", source_id)
        if key not in self._cache:
            if len(self._cache) >= _CACHE_LIMIT:
                self._cache.clear()
            self._cache[key] = patterns.match(source_id)
        return self._cache[key]
