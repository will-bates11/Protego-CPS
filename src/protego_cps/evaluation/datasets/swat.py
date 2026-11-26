"""
SWaT: Secure Water Treatment testbed, iTrust, SUTD (A1, December 2015).

Available only on request from iTrust, under terms that forbid
redistribution; results must not be published without their permission.
Convert the two spreadsheets to CSV (SWaT_Dataset_Normal_v1.csv and
SWaT_Dataset_Attack_v0.csv) and place them in the directory. Readings are
once a second; stages P1 to P6 come from the first digit of each tag's number
(FIT101 is in P1).
"""

import os
import re

import pandas as pd

from protego_cps.evaluation.datasets import Dataset, DatasetError
from protego_cps.evaluation.datasets.common import (
    check_same_tags,
    field_names,
    find_header,
    require_files,
    sha256_file,
)

NAME = "swat"
DEFAULT_VERSION = "A1-2015"
TRAIN_FILE = "SWaT_Dataset_Normal_v1.csv"
TEST_FILE = "SWaT_Dataset_Attack_v0.csv"
NOTICE = (
    "SWaT is provided by iTrust, SUTD, under terms that forbid redistribution; do not "
    "publish these results without iTrust's permission."
)
LABEL = "Normal/Attack"


def _read(path, segment):
    header = find_header(path, ("Timestamp", LABEL))
    frame = pd.read_csv(path, skiprows=header, skipinitialspace=True)
    frame.columns = [str(c).strip() for c in frame.columns]
    if "Timestamp" not in frame or LABEL not in frame:
        raise DatasetError(f"{path} lacks the Timestamp or {LABEL} column")
    result = frame.drop(columns=["Timestamp", LABEL])
    result = result.apply(pd.to_numeric, errors="coerce")
    times = frame["Timestamp"].astype(str).str.strip()
    result.insert(0, "timestamp", pd.to_datetime(times, dayfirst=True, format="mixed"))
    result.insert(1, "segment", segment)
    # The attack file spells the label "Attack" and, in places, "A ttack".
    label = frame[LABEL].astype(str).str.replace(" ", "").str.lower()
    result["attack"] = label == "attack"
    return result


def _stage(tag):
    match = re.search(r"(\d)\d\d", tag)
    return f"p{match.group(1)}" if match else "other"


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"The SWaT loader reads version {DEFAULT_VERSION}")
    if fetch:
        raise DatasetError("SWaT cannot be downloaded; request it from iTrust, SUTD.")
    directory = os.path.join(directory, "swat")
    require_files(directory, [TRAIN_FILE, TEST_FILE], "Request the dataset from iTrust, SUTD.")
    train = _read(os.path.join(directory, TRAIN_FILE), 0)
    train = train[~train["attack"]].drop(columns="attack").reset_index(drop=True)
    test = _read(os.path.join(directory, TEST_FILE), 0)
    tags = [c for c in train.columns if c not in ("timestamp", "segment")]
    check_same_tags(tags, test)
    names = field_names(tags)
    stages: dict[str, list[str]] = {}
    for tag in tags:
        stages.setdefault(_stage(tag), []).append(names[tag])
    files = {n: sha256_file(os.path.join(directory, n)) for n in (TRAIN_FILE, TEST_FILE)}
    return Dataset(
        NAME,
        DEFAULT_VERSION,
        train.rename(columns=names),
        test.rename(columns=names),
        stages,
        1.0,
        60,
        files,
        NOTICE,
    )
