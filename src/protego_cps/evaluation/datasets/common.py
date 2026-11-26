"""Shared helpers for dataset loaders: downloads, checksums, names and events."""

import hashlib
import logging
import os
import re
import tempfile
import urllib.request

import pandas as pd

from protego_cps.evaluation.datasets import DatasetError
from protego_cps.feature_config import FIELD_NAME, RESERVED_NAMES

logger = logging.getLogger(__name__)

CHUNK = 1024 * 1024


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(path: str, expected: str) -> str:
    """:raises DatasetError: If the file's SHA-256 differs from the pinned value."""
    actual = sha256_file(path)
    if actual != expected:
        raise DatasetError(
            f"{path} has SHA-256 {actual}, but {expected} is pinned for it; delete it and "
            "download again, or check where it came from"
        )
    return actual


def download(url: str, path: str, expected_sha256: str, size: int, timeout: float = 120) -> None:
    """
    Download a file unless it is already present, then verify its pinned SHA-256.
    The download is written to a temporary file and only renamed into place once
    it verifies, so an interrupted or tampered download never looks complete.
    """
    if os.path.exists(path):
        verify(path, expected_sha256)
        return
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    logger.info("Downloading %s (%.1f MB)", url, size / 1e6)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".download-")
    try:
        digest = hashlib.sha256()
        received = 0
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
            for chunk in iter(lambda: response.read(CHUNK), b""):
                received += len(chunk)
                if received > size:
                    raise DatasetError(f"{url} is larger than the {size} bytes pinned for it")
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != expected_sha256:
            raise DatasetError(
                f"{url} has SHA-256 {digest.hexdigest()}, not the pinned {expected_sha256}"
            )
        os.replace(tmp, path)
    except OSError as e:
        raise DatasetError(f"Could not download {url}: {e}") from None
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def field_names(columns: list[str]) -> dict[str, str]:
    """
    Map dataset tag names to valid field names: lowercase letters, digits and
    "_", starting with a letter, not reserved.
    :raises DatasetError: If two tags map to the same name.
    """
    mapping: dict[str, str] = {}
    for column in columns:
        name = re.sub(r"[^a-z0-9_]+", "_", column.strip().lower()).strip("_")
        if not name or not name[0].isalpha():
            name = f"t{name}"
        if name in RESERVED_NAMES:
            name = f"{name}_tag"
        name = name[:63]
        if not FIELD_NAME.fullmatch(name):
            raise DatasetError(f"Cannot make a field name of the tag {column!r}")
        if name in mapping.values():
            raise DatasetError(f"Two tags map to the field name {name!r}")
        mapping[column] = name
    return mapping


def attack_events(test: pd.DataFrame) -> list[tuple[pd.Timestamp, pd.Timestamp]]:
    """Contiguous runs of attack rows within each segment, as (first, last) timestamps."""
    events = []
    for _, part in test.sort_values(["segment", "timestamp"]).groupby("segment", sort=False):
        attack = part["attack"].to_numpy(dtype=bool)
        times = part["timestamp"].to_numpy()
        start = None
        for i, flagged in enumerate(attack):
            if flagged and start is None:
                start = i
            if start is not None and (not flagged or i == len(attack) - 1):
                end = i if flagged else i - 1
                events.append((pd.Timestamp(times[start]), pd.Timestamp(times[end])))
                start = None
    return events


def require_files(directory: str, names: list[str], hint: str) -> None:
    missing = [name for name in names if not os.path.exists(os.path.join(directory, name))]
    if missing:
        raise DatasetError(f"Missing in {directory}: {', '.join(missing)}. {hint}")


def check_same_tags(tags: list[str], test: pd.DataFrame) -> None:
    """:raises DatasetError: If the test split lacks a tag of the training split."""
    missing = [tag for tag in tags if tag not in test.columns]
    if missing:
        raise DatasetError(f"The test split lacks training tags: {', '.join(missing[:5])}")


def find_header(path: str, required: tuple[str, ...], max_lines: int = 5) -> int:
    """Index of the first of the first lines that holds every required column name."""
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for index in range(max_lines):
            line = f.readline()
            if all(name.lower() in line.lower() for name in required):
                return index
    raise DatasetError(f"{path} has no header row with {', '.join(required)}")
