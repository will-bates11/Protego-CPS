"""
InTaSet: the Interconnected Tank System dataset, sensor-fault part
(https://doi.org/10.5281/zenodo.17652851, CC BY 4.0; Putri, Villacres, Raza,
Iwakin and Moazeni, 2025).

A physical rig of four connected water tanks and two pumps, read about ten
times a second: the level of each tank and the command of each pump in per
cent. InTaSet-FD-Training (19 minutes under level control, no faults) is the
training split; the test split is two of the three five-minute scenarios, in
which the level sensor of tank 3 (scenario 2) or of tanks 1 and 3 (scenario 3)
reports false values for a time. The faults are sensor faults, not attacks; to
the controller, which acts on the false level, they look like a manipulated
reading.

Two things about the published files:

- Label is 1 for normal operation and 0 for a fault.
- Scenario 1 is left out. Its labels do not belong to its readings: they mark
  the times at which tank 1's sensor fails in scenario 3, while the level in
  the file jumps at other times.

The readings have seconds since the start of a recording and no date, so each
recording is given a day of its own. The recording for training stalled once:
rows that repeat a time are dropped, and the jump after them starts a segment.
The other half of the dataset, recordings for system identification, was made
with other pipes and has no labels; it is not used.

The file is downloaded from Zenodo and checked against the SHA-256 value below.
"""

import os
import re
import zipfile
from xml.etree import ElementTree

import pandas as pd

from protego_cps.evaluation.datasets import Dataset, DatasetError
from protego_cps.evaluation.datasets.common import download, require_files, verify

NAME = "intaset"
DEFAULT_VERSION = "1"
BASE = "https://zenodo.org/api/records/17652851/files"
ARCHIVE = "InTaSet.zip"
# file -> (sha256, bytes)
FILES = {ARCHIVE: ("a0aac3b0985bec232afa8f9e95cd87612515904f5e574bc483777e4d532e8c85", 6107043)}
TRAIN_MEMBER = "InTaSet/InTaSet-FD/Clean training data/InTaSet-FD-Training.xlsx"
TEST_MEMBERS = (
    "InTaSet/InTaSet-FD/Scenario 2/InTaSet-FD-Scenario2.xlsx",
    "InTaSet/InTaSet-FD/Scenario 3/InTaSet-FD-Scenario3.xlsx",
)
TAGS = ("tank_1", "tank_2", "tank_3", "tank_4", "pump_1", "pump_2")
INTERVAL = 0.1
# A longer pause than this between two readings starts a new segment.
MAX_PAUSE = 1.0
SHEET = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _rows(archive: zipfile.ZipFile, member: str) -> list[list[str | None]]:
    """
    The cells of a workbook's first sheet, as text. Only what these files use
    is read (numbers and shared strings), which spares a dependency; the
    archive's checksum was verified before.
    """
    with archive.open(member) as f, zipfile.ZipFile(f) as book:
        shared = [
            "".join(text.text or "" for text in item.iter(f"{SHEET}t"))
            for item in ElementTree.fromstring(book.read("xl/sharedStrings.xml"))  # noqa: S314
        ]
        sheet = ElementTree.fromstring(book.read("xl/worksheets/sheet1.xml"))  # noqa: S314
    rows = []
    for row in sheet.iter(f"{SHEET}row"):
        cells: dict[int, str | None] = {}
        for cell in row.iter(f"{SHEET}c"):
            value = cell.findtext(f"{SHEET}v")
            if value is not None and cell.get("t") == "s":
                value = shared[int(value)]
            # A cell names its place, for example "C7"; no file has over 26 columns.
            cells[ord(cell.get("r", "A")[0]) - ord("A")] = value
        rows.append([cells.get(k) for k in range(max(cells, default=-1) + 1)])
    return rows


def _name(header: str | None) -> str:
    """ " - Tank 1" and "x_Tank1" are both tank_1."""
    found = re.search(r"(time|label|(?:tank|pump) ?\d)$", (header or "").strip().lower())
    return re.sub(r" ?(\d)$", r"_\1", found.group(1)) if found else ""


def _read(archive: zipfile.ZipFile, member: str, day: int) -> pd.DataFrame:
    header, *rows = _rows(archive, member)
    names = [_name(cell) for cell in header]
    labelled = "label" in names
    if names != ["time", *TAGS, *(["label"] if labelled else [])]:
        raise DatasetError(f"{member} does not have the columns expected: {header}")
    values = pd.DataFrame(rows, columns=names).apply(pd.to_numeric, errors="coerce")
    incomplete = values.isna().any(axis=1)
    if incomplete.any():
        raise DatasetError(f"{member}: row {int(incomplete.idxmax()) + 2} lacks a number")
    values = values[values["time"].diff().fillna(INTERVAL) > 0].reset_index(drop=True)
    start = pd.Timestamp("2000-01-01") + pd.Timedelta(days=day)
    result = values[list(TAGS)].astype(float)
    result.insert(0, "timestamp", start + pd.to_timedelta(values["time"].round(6), unit="s"))
    result.insert(1, "segment", (values["time"].diff() > MAX_PAUSE).cumsum())
    if labelled:
        result["attack"] = values["label"] == 0
    return result


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"InTaSet has one version: {DEFAULT_VERSION}")
    directory = os.path.join(directory, NAME)
    if fetch:
        for name, (sha, size) in FILES.items():
            download(f"{BASE}/{name}/content", os.path.join(directory, name), sha, size)
    require_files(directory, list(FILES), "Pass --download, or copy the file from Zenodo.")
    files = {name: verify(os.path.join(directory, name), sha) for name, (sha, _) in FILES.items()}
    tests = []
    with zipfile.ZipFile(os.path.join(directory, ARCHIVE)) as archive:
        train = _read(archive, TRAIN_MEMBER, 0)
        for number, member in enumerate(TEST_MEMBERS, start=1):
            part = _read(archive, member, number)
            if "attack" not in part or (part["segment"] != 0).any():
                raise DatasetError(f"{member} is not one labelled recording")
            tests.append(part.assign(segment=number))
    # Five seconds hold 50 readings; the faults last from 0.2 to 69 seconds.
    return Dataset(
        NAME,
        DEFAULT_VERSION,
        train,
        pd.concat(tests, ignore_index=True),
        {"tanks": list(TAGS)},
        INTERVAL,
        5,
        files,
    )
