"""
Sources divided into shards, so that several detection instances share the work (issue #41).

Correlation needs every layer of a source in one place, so a source is the
unit of work: each source belongs to one of SHARDS shards, and each shard is
detected by one instance at a time (see protego_cps.detection.leases). A
source's shard is the first byte of the SHA-256 of its id (UTF-8) modulo
SHARDS. PostgreSQL computes the same with cps_data.source_shard (migration
0008), which an index per record table uses, so an instance reads only its
shards' records. SHA-256 rather than PostgreSQL's own hashtext, which is not
documented to stay the same across major versions: a source that changed
shard would lose its state.

The number of shards is fixed, since the indexes are built for it; it bounds
the number of instances that can share the work.
"""

import functools
import hashlib
from collections.abc import Callable, Mapping
from typing import Any

from protego_cps.layers import DEFAULT_SOURCE_ID

SHARDS = 16
# The shard whose owner also watches whole-layer feeds, runs the alert
# exporters and prunes old data: work that is not per source.
LEAD_SHARD = 0


def shard_of(source_id: str | None) -> int:
    """The shard a source belongs to."""
    source = DEFAULT_SOURCE_ID if source_id is None else str(source_id)
    return _shard(source)


@functools.lru_cache(maxsize=65536)
def _shard(source: str) -> int:
    return hashlib.sha256(source.encode("utf-8")).digest()[0] % SHARDS


SHARD_SCOPE_PREFIX = "shard-"


def checkpoint_scope(shard: int) -> str:
    """The detection checkpoint row of a shard."""
    return f"{SHARD_SCOPE_PREFIX}{shard}"


def _sources(entries: Any, keep: Callable[[str], bool]) -> Any:
    """A {source: ...} mapping restricted to the kept sources; anything else unchanged."""
    if not isinstance(entries, Mapping):
        return entries
    return {source: value for source, value in entries.items() if keep(str(source))}


def split_checkpoint(saved: Mapping[str, Any], shard: int) -> dict[str, Any]:
    """
    The part of a single detection service's checkpoint that concerns one shard.

    Used once, when sharded detection first starts on a database a single
    service detected: each shard continues from the same watermarks and last
    evaluated window, with the state of its own sources (held-back findings,
    silence tracking, finding links). The feed watch, which is not per
    source, goes to LEAD_SHARD. Malformed parts are passed on as they are;
    restoring them reports and ignores them as for any checkpoint.
    """

    def keep(source: str) -> bool:
        return shard_of(source) == shard

    state = dict(saved.get("state") or {})
    if "chains" in state:
        state["chains"] = _sources(state["chains"], keep)
    silence = state.get("silence")
    if isinstance(silence, Mapping) and isinstance(silence.get("layers"), Mapping):
        state["silence"] = {
            **silence,
            "layers": {layer: _sources(known, keep) for layer, known in silence["layers"].items()},
        }
    linked = state.get("linked")
    if isinstance(linked, Mapping) and "recent" in linked:
        state["linked"] = {**linked, "recent": _sources(linked["recent"], keep)}
    if shard != LEAD_SHARD:
        state.pop("feed", None)
    # Known sources are found again from each shard's stored records.
    state.pop("new_sources", None)
    return {
        "watermarks": dict(saved.get("watermarks") or {}),
        "horizon": saved.get("horizon"),
        "state": state,
    }
