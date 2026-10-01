"""
BATADAL: the BATtle of the Attack Detection ALgorithms (https://www.batadal.net).

Hourly SCADA readings of C-Town, a simulated water distribution network:
tank levels, pump and valve flows and states, and junction pressures.
dataset03 (one year, no attacks) is the training split; dataset04 (six
months with seven labelled attacks, ATT_FLAG 1) is the test split. The
published test dataset has no labels and is not used.

Stages group the tags by kind (tanks, pumps, valve, junctions), not by the
network's PLCs.

Download is not available yet: www.batadal.net could not be reached when this
loader was written, so no checksums are pinned. Copy the two files from the
site into the directory instead.
"""

import os

import pandas as pd

from protego_cps.datasets import Dataset, DatasetError
from protego_cps.datasets.common import (
    check_same_tags,
    field_names,
    require_files,
    sha256_file,
)

NAME = "batadal"
DEFAULT_VERSION = "2017"
TRAIN_FILE = "BATADAL_dataset03.csv"
TEST_FILE = "BATADAL_dataset04.csv"
STAGE_PREFIXES = {"L_T": "tanks", "F_PU": "pumps", "S_PU": "pumps", "F_V": "valve", "S_V": "valve"}


def _read(path, segment):
    frame = pd.read_csv(path, skipinitialspace=True)
    frame.columns = [str(c).strip() for c in frame.columns]
    if "DATETIME" not in frame or "ATT_FLAG" not in frame:
        raise DatasetError(f"{path} lacks the DATETIME or ATT_FLAG column")
    result = frame.drop(columns=["DATETIME", "ATT_FLAG"])
    result.insert(0, "timestamp", pd.to_datetime(frame["DATETIME"], format="%d/%m/%y %H"))
    result.insert(1, "segment", segment)
    result["attack"] = frame["ATT_FLAG"].astype(int) == 1
    return result


def _stage(tag):
    for prefix, stage in STAGE_PREFIXES.items():
        if tag.startswith(prefix):
            return stage
    return "junctions" if tag.startswith("P_J") else "other"


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"BATADAL has one version: {DEFAULT_VERSION}")
    if fetch:
        raise DatasetError(
            "Downloading BATADAL is not available yet (no checksums are pinned). Copy "
            f"{TRAIN_FILE} and {TEST_FILE} from https://www.batadal.net/data.html into "
            f"{os.path.join(directory, 'batadal')} and run without --download."
        )
    directory = os.path.join(directory, "batadal")
    require_files(
        directory,
        [TRAIN_FILE, TEST_FILE],
        "Copy them from https://www.batadal.net/data.html.",
    )
    train = _read(os.path.join(directory, TRAIN_FILE), 0)
    train = train[~train["attack"]].drop(columns="attack").reset_index(drop=True)
    test = _read(os.path.join(directory, TEST_FILE), 0)
    tags = [c for c in train.columns if c not in ("timestamp", "segment")]
    check_same_tags(tags, test)
    names = field_names(tags)
    stages: dict[str, list[str]] = {}
    for tag in tags:
        stages.setdefault(_stage(tag), []).append(names[tag])
    files = {name: sha256_file(os.path.join(directory, name)) for name in (TRAIN_FILE, TEST_FILE)}
    # Twelve hourly readings per window and source.
    return Dataset(
        NAME,
        DEFAULT_VERSION,
        train.rename(columns=names),
        test.rename(columns=names),
        stages,
        3600.0,
        12 * 3600,
        files,
    )
