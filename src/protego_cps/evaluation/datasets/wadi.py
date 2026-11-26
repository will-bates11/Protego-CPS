"""
WADI: Water Distribution testbed, iTrust, SUTD (A2, 2019).

Available only on request from iTrust, under terms that forbid
redistribution; results must not be published without their permission.
Place WADI_14days_new.csv (normal operation) and WADI_attackdataLABLE.csv
(labelled attacks) in the directory. Readings are once a second; tag names
carry a logging path prefix, which is removed, and the stage is the leading
digit (1_AIT_001_PV is in stage 1).
"""

import os

import pandas as pd

from protego_cps.evaluation.datasets import Dataset, DatasetError
from protego_cps.evaluation.datasets.common import (
    check_same_tags,
    field_names,
    find_header,
    require_files,
    sha256_file,
)

NAME = "wadi"
DEFAULT_VERSION = "A2-2019"
TRAIN_FILE = "WADI_14days_new.csv"
TEST_FILE = "WADI_attackdataLABLE.csv"
NOTICE = (
    "WADI is provided by iTrust, SUTD, under terms that forbid redistribution; do not "
    "publish these results without iTrust's permission."
)


def _tag(column):
    return str(column).strip().split("\\")[-1].strip()


def _read(path, segment):
    header = find_header(path, ("Date", "Time"))
    frame = pd.read_csv(path, skiprows=header, low_memory=False)
    frame.columns = [_tag(c) for c in frame.columns]
    if "Date" not in frame or "Time" not in frame:
        raise DatasetError(f"{path} lacks the Date or Time column")
    labels = [c for c in frame.columns if c.lower().startswith("attack")]
    result = frame.drop(columns=[c for c in ("Row", "Date", "Time", *labels) if c in frame])
    result = result.apply(pd.to_numeric, errors="coerce")
    stamp = frame["Date"].astype(str).str.strip() + " " + frame["Time"].astype(str).str.strip()
    result.insert(0, "timestamp", pd.to_datetime(stamp, format="%m/%d/%Y %I:%M:%S.%f %p"))
    result.insert(1, "segment", segment)
    # "Attack LABLE (1:No Attack, -1:Attack)"; the normal file has no label.
    result["attack"] = frame[labels[0]].astype(int) == -1 if labels else False
    return result


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"The WADI loader reads version {DEFAULT_VERSION}")
    if fetch:
        raise DatasetError("WADI cannot be downloaded; request it from iTrust, SUTD.")
    directory = os.path.join(directory, "wadi")
    require_files(directory, [TRAIN_FILE, TEST_FILE], "Request the dataset from iTrust, SUTD.")
    train = _read(os.path.join(directory, TRAIN_FILE), 0)
    train = train[~train["attack"]].drop(columns="attack").reset_index(drop=True)
    test = _read(os.path.join(directory, TEST_FILE), 0)
    tags = [c for c in train.columns if c not in ("timestamp", "segment")]
    check_same_tags(tags, test)
    names = field_names(tags)
    stages: dict[str, list[str]] = {}
    for tag in tags:
        stages.setdefault(f"s{tag[0]}" if tag[:1].isdigit() else "other", []).append(names[tag])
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
