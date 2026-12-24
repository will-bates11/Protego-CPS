"""
Where the Modbus bridge stopped in the Zeek log, kept across restarts (issue #150).

The state file holds the log's path, the offset after the last line whose
records Kafka has, and a hash of the bytes just before that offset. The hash
says whether the file at the path is still the one that was read: Zeek starts a
new file under the same name when it rotates, and an inode number can be used
again or change with a container's mounts, while the bytes before the offset
hold times that no other file repeats.
"""

import contextlib
import hashlib
import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass
from typing import BinaryIO

VERSION = 1
MAX_STATE_BYTES = 64 * 1024
# How much of the log before the offset is hashed: several lines.
BEFORE_BYTES = 4096
_MAX_OFFSET = 2**63 - 1
_SHA256 = re.compile(r"[0-9a-f]{64}")


class Unusable(Exception):
    """The state file cannot be used; the message says why."""


@dataclass(frozen=True)
class Position:
    log: str
    offset: int
    before: str


def position_at(handle: BinaryIO, log: str, offset: int) -> Position:
    """The position `offset` bytes into the log. Leaves the handle where it was."""
    here = handle.tell()
    try:
        start = max(offset - BEFORE_BYTES, 0)
        handle.seek(start)
        before = handle.read(offset - start)
    finally:
        handle.seek(here)
    return Position(log, offset, hashlib.sha256(before).hexdigest())


def load(path: str) -> Position | None:
    """
    The saved position, or None when there is no state file yet.
    :raises Unusable: If the file cannot be read or is not a valid position.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Unusable(e.strerror or type(e).__name__) from None
    if len(data) > MAX_STATE_BYTES:
        raise Unusable("too large")
    try:
        state = json.loads(data)
    except (ValueError, RecursionError):
        raise Unusable("not valid JSON") from None
    if not isinstance(state, dict) or state.get("version") != VERSION:
        raise Unusable("not a position this version writes")
    log, offset, before = state.get("log"), state.get("offset"), state.get("before")
    if (
        not isinstance(log, str)
        or isinstance(offset, bool)
        or not isinstance(offset, int)
        or not 0 <= offset <= _MAX_OFFSET
        or not isinstance(before, str)
        or not _SHA256.fullmatch(before)
    ):
        raise Unusable("not a position this version writes")
    return Position(log, offset, before)


def save(path: str, position: Position) -> None:
    """
    Replace the state file in one step, so that a crash leaves the old or the
    new one. It is not flushed to disk: a power failure may lose the last
    positions, and the lines after the older one are then read again.
    :raises OSError: If it cannot be written.
    """
    data = json.dumps({"version": VERSION, **asdict(position)}).encode("utf-8")
    # mkstemp creates the file readable and writable by this user only.
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".modbus-state-")
    try:
        with os.fdopen(handle, "wb") as f:
            f.write(data)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
