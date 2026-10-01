"""
BATADAL: the BATtle of the Attack Detection ALgorithms (https://www.batadal.net).

Hourly SCADA readings of C-Town, a simulated water distribution network:
tank levels, pump and valve flows and states, and junction pressures.
dataset03 (one year, no attacks) is the training split; dataset04 (six
months with seven labelled attacks, ATT_FLAG 1) is the test split. The
published test dataset has no labels and is not used.

Stages group the tags by kind (tanks, pumps, valve, junctions), not by the
network's PLCs.

dataset04 is published with two decimals, dataset03 with up to nine. Some
junction pressures vary by less than 0.01, so a model of how tags relate
would read the rounding alone as an anomaly. The training readings are
therefore rounded to the test file's resolution, as if both came from the
same historian.

--download fetches the copies that Riccardo Taormina, one of the
competition's organisers, publishes with the AEED code
(https://github.com/rtaormina/aeed, data/dataset03.csv and dataset04.csv;
Taormina and Galelli, J. Water Resour. Plann. Manage. 144(10), 2018), and
verifies the SHA-256 values pinned below. In those copies, dataset04's
unlabelled rows carry ATT_FLAG 0 instead of -999. Files copied from
www.batadal.net under their own names (BATADAL_dataset03.csv and
BATADAL_dataset04.csv) are read as well, and their checksums reported.
"""

import os

import numpy as np
import pandas as pd

from protego_cps.datasets import Dataset, DatasetError
from protego_cps.datasets.common import (
    check_same_tags,
    download,
    field_names,
    require_files,
    sha256_file,
    verify,
)

NAME = "batadal"
DEFAULT_VERSION = "2017"
TRAIN_FILE = "BATADAL_dataset03.csv"
TEST_FILE = "BATADAL_dataset04.csv"
MIRROR = "https://raw.githubusercontent.com/rtaormina/aeed/master/data"
# The organiser's copies: file -> (sha256, bytes).
MIRROR_FILES = {
    "dataset03.csv": ("8ca6cb851242254d2605b5a53ba3ba5009e2213a545d65396615f1ce0b426e1b", 2940389),
    "dataset04.csv": ("a12c30bdd0d40de7f44a73d1cb17e9e4093d437eb97ca55feeb10eb76d16ed74", 779791),
}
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


def resolution(frame: pd.DataFrame, most: int = 9) -> int:
    """The fewest decimals that represent every reading in frame (at most `most`)."""
    values = frame.to_numpy(dtype=float)
    values = values[np.isfinite(values)]
    for decimals in range(most):
        if np.allclose(np.round(values, decimals), values, rtol=0.0, atol=1e-9):
            return decimals
    return most


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"BATADAL has one version: {DEFAULT_VERSION}")
    directory = os.path.join(directory, "batadal")
    official = [os.path.join(directory, name) for name in (TRAIN_FILE, TEST_FILE)]
    mirror = [os.path.join(directory, name) for name in MIRROR_FILES]
    if fetch and not all(os.path.exists(path) for path in official):
        for name, (sha, size) in MIRROR_FILES.items():
            download(f"{MIRROR}/{name}", os.path.join(directory, name), sha, size)
    if all(os.path.exists(path) for path in official):
        paths = official
        files = {os.path.basename(p): sha256_file(p) for p in paths}
    else:
        require_files(
            directory,
            list(MIRROR_FILES),
            f"Pass --download, or copy {TRAIN_FILE} and {TEST_FILE} from "
            "https://www.batadal.net/data.html.",
        )
        paths = mirror
        files = {
            name: verify(os.path.join(directory, name), sha)
            for name, (sha, _) in MIRROR_FILES.items()
        }
    train = _read(paths[0], 0)
    train = train[~train["attack"]].drop(columns="attack").reset_index(drop=True)
    test = _read(paths[1], 0)
    tags = [c for c in train.columns if c not in ("timestamp", "segment")]
    check_same_tags(tags, test)
    train[tags] = train[tags].round(resolution(test[tags]))
    names = field_names(tags)
    stages: dict[str, list[str]] = {}
    for tag in tags:
        stages.setdefault(_stage(tag), []).append(names[tag])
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
