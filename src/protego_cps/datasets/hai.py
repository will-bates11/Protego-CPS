"""
HAI: HIL-based Augmented ICS security dataset (https://github.com/icsdataset/hai).

A boiler, turbine and water treatment testbed joined by a hardware-in-the-loop
simulator, sampled once a second. Published under CC BY-SA 4.0 by the
Affiliated Institute of ETRI. Process stages P1 to P4 are taken from the tag
prefixes. The SHA-256 values below were taken from the published files (for
22.04, from the repository's Git LFS pointers).
"""

import os

import pandas as pd

from protego_cps.datasets import Dataset
from protego_cps.datasets.common import (
    check_same_tags,
    download,
    field_names,
    require_files,
    verify,
)

NAME = "hai"
DEFAULT_VERSION = "21.03"
RAW = "https://raw.githubusercontent.com/icsdataset/hai/master"
LFS = "https://media.githubusercontent.com/media/icsdataset/hai/master"

# version -> (base URL, time column, label column, {file: (sha256, bytes)} for train and test)
VERSIONS = {
    "21.03": (
        RAW,
        "time",
        "attack",
        {
            "train1.csv.gz": (
                "fdd0162315b32817ba665e2cc8990eb09c47c4edc29683a86b11dc9df062b3a9",
                30651421,
            ),
            "train2.csv.gz": (
                "c330af06a24f5fe3df864dddc0e9cbbbfd27db2e005bd32dc8ab3eb2ab356337",
                31430645,
            ),
            "train3.csv.gz": (
                "de09120c617bad5f4f3cab86705137fe7ced4b1123fb67ffdf67fd645f3d1b8f",
                67961579,
            ),
        },
        {
            "test1.csv.gz": (
                "532de41bed372206941609d05b763958f59abecfd63c8c123649f823452e445e",
                6149549,
            ),
            "test2.csv.gz": (
                "c5572e0ed19906107ceb56c4b4f40e165153fc7ba87b3506230d53d2478c29bb",
                16765328,
            ),
            "test3.csv.gz": (
                "bff835894baff0c73871bc01ece4f5cf759d455a049e808b012128767420caaf",
                15477098,
            ),
            "test4.csv.gz": (
                "51380fd28fd985b94a10cae3d8b80926becb3af9f233f2d3a38ab8be9482a482",
                5602841,
            ),
            "test5.csv.gz": (
                "f0d59308b167ed95d0e81fb3e27c906682c9b21d3dba0ab4c4d696565df35179",
                13199829,
            ),
        },
    ),
    "22.04": (
        LFS,
        "timestamp",
        "Attack",
        {
            "train1.csv": (
                "63383690ffc5344ba68a019c7000854a4d341a22d743ac035f5207072a197b33",
                53190281,
            ),
            "train2.csv": (
                "f496991bbef4a6ef5881505aa242fe05cc500b4d5c4cea0d2cf1cf79e4e99285",
                114199064,
            ),
            "train3.csv": (
                "4910c49dc07cce238e05c449972a30b7588139ef92d36067f32aadd820e63de7",
                69953332,
            ),
            "train4.csv": (
                "81a1c3a8e1726c92c9253602b8628b72d0508a9c260ff21109433ad2b82687bf",
                47917707,
            ),
            "train5.csv": (
                "298468467991e73689b61f3cd3975ca21685ef8ba5b5ced4d6a7874f304d9cf7",
                131777589,
            ),
            "train6.csv": (
                "717b37b7b88b40885cb6994c9fe00d08a941ec0c3c73801e378f84e846ae35d4",
                143438209,
            ),
        },
        {
            "test1.csv": (
                "19627f5dac40c3a5039e7468cfd6c6e4ccd37a85055671e8c349b6bce5f50ed1",
                50536532,
            ),
            "test2.csv": (
                "b2ba5d6665deee1c86870a3970417b51a3e640a2cc18b9f8de2d6d8a21979923",
                46616720,
            ),
            "test3.csv": (
                "f253f1c78a4a4654d843f8f670a24caa7a72ac91e4418b4505009822b3c55940",
                35066591,
            ),
            "test4.csv": (
                "2d2e99ed3364d75d27ab84f0a6523496f7295decf363c90b8a1b9b84e1070376",
                72931406,
            ),
        },
    ),
}


def _read(path, time_column, label_column, segment):
    frame = pd.read_csv(path)
    frame.columns = [str(c).strip() for c in frame.columns]
    labels = [c for c in frame.columns if c.lower().startswith("attack")]
    result = frame.drop(columns=[time_column, *labels])
    result.insert(0, "timestamp", pd.to_datetime(frame[time_column]))
    result.insert(1, "segment", segment)
    result["attack"] = frame[label_column].astype(int) == 1 if label_column in frame else False
    return result


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    version = version or DEFAULT_VERSION
    if version not in VERSIONS:
        raise ValueError(f"HAI version must be one of {', '.join(VERSIONS)}")
    base, time_column, label_column, train_files, test_files = VERSIONS[version]
    directory = os.path.join(directory, f"hai-{version}")
    pinned = {**train_files, **test_files}
    if fetch:
        for name, (sha, size) in pinned.items():
            download(f"{base}/hai-{version}/{name}", os.path.join(directory, name), sha, size)
    require_files(
        directory, list(pinned), "Pass --download, or copy the files from the HAI repository."
    )
    files = {name: verify(os.path.join(directory, name), sha) for name, (sha, _) in pinned.items()}
    train = pd.concat(
        [
            _read(os.path.join(directory, n), time_column, label_column, i)
            for i, n in enumerate(train_files)
        ],
        ignore_index=True,
    )
    # Training must be attack-free; drop any labelled rows.
    train = train[~train["attack"]].drop(columns="attack").reset_index(drop=True)
    test = pd.concat(
        [
            _read(os.path.join(directory, n), time_column, label_column, i)
            for i, n in enumerate(test_files)
        ],
        ignore_index=True,
    )
    tags = [c for c in train.columns if c not in ("timestamp", "segment")]
    check_same_tags(tags, test)
    names = field_names(tags)
    train = train.rename(columns=names)
    test = test.rename(columns=names)
    stages: dict[str, list[str]] = {}
    for tag in tags:
        stages.setdefault(tag.split("_")[0].lower(), []).append(names[tag])
    return Dataset(NAME, version, train, test, stages, 1.0, 60, files)
