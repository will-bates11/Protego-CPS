"""
HAI: HIL-based Augmented ICS security dataset (https://github.com/icsdataset/hai).

A boiler, turbine and water treatment testbed joined by a hardware-in-the-loop
simulator, sampled once a second. Published under CC BY-SA 4.0 by the
Affiliated Institute of ETRI. Process stages P1 to P4 are taken from the tag
prefixes. The SHA-256 values below were taken from the published files (for
22.04 and 23.05, from the repository's Git LFS pointers).

Versions differ in format: 20.07 separates columns with ";", and 23.05 keeps
each test file's labels in a separate file (label-test1.csv for
hai-test1.csv), whose rows must match the test file's timestamps (see
_labels_match).

HAIEnd 23.05 ("haiend-23.05") is the same experiment as 23.05 seen from inside
the boiler's controller: the internal tags of its DCS logic in place of the
field tags, with 23.05's label files. Its tags are named by logic block
("1001.2-OUT") or signal ("DM-FT01Z"), so its stages are the blocks, and each
of its files starts one reading before the matching 23.05 file.
"""

import os
import re
from collections.abc import Callable
from typing import NamedTuple

import pandas as pd

from protego_cps.evaluation.datasets import Dataset, DatasetError
from protego_cps.evaluation.datasets.common import (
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


# Label files of versions that keep labels apart from the readings: file -> (sha256, bytes).
LABEL_FILES = {
    "label-test1.csv": (
        "eaf69edb9c5834bc393afd7bf658b5e408d34fd7bfc3261f80516765fb818fbc",
        1242017,
    ),
    "label-test2.csv": (
        "8090c44981176e39b0f01a7126a80248ac0b93355c00f9db4d4e2f2106452b92",
        4500018,
    ),
}


def _prefix_stage(tag: str) -> str:
    return tag.split("_")[0].lower()


def _block_stage(tag: str) -> str:
    """HAIEnd: the DCS logic block a tag belongs to, or "dm" for the named signals."""
    block = re.match(r"(\d{4})\.", tag)
    return f"b{block.group(1)}" if block else "dm"


class Version(NamedTuple):
    """Where a version's files are and how they are laid out; files map to (sha256, bytes)."""

    base: str
    time_column: str
    label_column: str
    train: dict[str, tuple[str, int]]
    test: dict[str, tuple[str, int]]
    separator: str = ","
    # Test file -> the file holding its labels, in a column named label_column.
    labels: dict[str, str] = {}
    # Directory of the files, in the repository and under the data directory.
    directory: str | None = None
    # Readings at the start of each test file that come before its label file's first row.
    label_lead: int = 0
    stage: Callable[[str], str] = _prefix_stage


VERSIONS = {
    "20.07": Version(
        RAW,
        "time",
        "attack",
        {
            "train1.csv.gz": (
                "376e8288a5e3cf69bc5c506f75d6fb9cebb30ff43326c60ed675ccea37700844",
                35252451,
            ),
            "train2.csv.gz": (
                "30caafaeba9736238fe746a780c0baf3aa71ee7bcf494fb3daf721128ad7fdde",
                26725939,
            ),
        },
        {
            "test1.csv.gz": (
                "68cc18af44efcd756e9eaaa81790855836e8aee3f2ce9c4d9dd95a0ada36c2e4",
                32813703,
            ),
            "test2.csv.gz": (
                "427841d8240d5fa557fb28ed58da21bb93d0a3c2b30e43b82ab2d816330185e2",
                16907509,
            ),
        },
        separator=";",
    ),
    "21.03": Version(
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
    "22.04": Version(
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
    "23.05": Version(
        LFS,
        "timestamp",
        "label",
        {
            "hai-train1.csv": (
                "53007b0ba604fbf338e7ac2e08cd81d874b5d1388f3aecb213ddcba5bf2bec4a",
                162418984,
            ),
            "hai-train2.csv": (
                "0e520e82bf78a661ab19ce4967f3c766bd809820f457a9c90c365102d4534c56",
                169121615,
            ),
            "hai-train3.csv": (
                "bfcec2dc05adea103e7491546b0e28268faaa26d3cc717d10f4595c94b81e85d",
                72774793,
            ),
            "hai-train4.csv": (
                "56658c83657d42a65db982b864362e0d0ffeb96d1f7b357d5e76e3a5c522d940",
                114494940,
            ),
        },
        {
            "hai-test1.csv": (
                "78c7f1d4de1f2ab9ccc2f8c719f80f831033543adb0c81d0d78f84f40838d4be",
                31255559,
            ),
            "hai-test2.csv": (
                "b2b8dd295aefd87e39260fe43cb4c73ee86d6264b0ac4b0761e7efb0c2b545c3",
                132946575,
            ),
        },
        labels={"hai-test1.csv": "label-test1.csv", "hai-test2.csv": "label-test2.csv"},
    ),
    "haiend-23.05": Version(
        LFS,
        "Timestamp",
        "label",
        {
            "end-train1.csv": (
                "112ab5a553e53b14f48e6fc7c8b81a844ee82c2bf3284cc422345e129b3af476",
                256552242,
            ),
            "end-train2.csv": (
                "7f2367efabbb2fa5a65ef1e95c06b687c47836577f7b2e7fbee6238e00e41855",
                266924893,
            ),
            "end-train3.csv": (
                "92dbb6a92a4f05cbd5cf9d6d9747a9e9938d544ef7fe1edb1954cabce52a4c08",
                115378733,
            ),
            "end-train4.csv": (
                "b995dabac6321a34e5b69bdd01abec08f7f844dbdc489bdb5f9935a8da0b2038",
                180186249,
            ),
        },
        {
            "end-test1.csv": (
                "e1929829ce3437281eddb97f549121ebc4676384a390136c2b052ce649eb8d58",
                49351620,
            ),
            "end-test2.csv": (
                "587dc7a73eb92dd119dc7e3f902d2fa308b8af47352d1aa388ea5ef9da63390c",
                209737755,
            ),
        },
        labels={"end-test1.csv": "label-test1.csv", "end-test2.csv": "label-test2.csv"},
        directory="haiend-23.05",
        label_lead=1,
        stage=_block_stage,
    ),
}


def _labels_match(labels, times, version):
    """
    Whether a label file has one row per reading, at the same times. 23.05's
    label-test2.csv writes its times to the minute only ("2022-08-17 0:00"),
    so times that equal the readings' times truncated to the minute match too.
    """
    time_column = next(
        (c for c in labels.columns if c.lower() == version.time_column.lower()), None
    )
    if len(labels) != len(times) or version.label_column not in labels or time_column is None:
        return False
    label_times = pd.to_datetime(labels[time_column], format="mixed").to_numpy()
    return bool(
        (label_times == times.to_numpy()).all()
        or (label_times == times.dt.floor("min").to_numpy()).all()
    )


def valve_pairs(tags: list[str]) -> list[tuple[str, str]]:
    """
    Each boiler valve's position command and position, as the data points table
    of the dataset's technical details names them: P1_FCV01D and P1_FCV01Z.
    """
    commands = [tag for tag in tags if re.fullmatch(r"P1_[A-Z]CV\d+D", tag)]
    return [(tag, f"{tag[:-1]}Z") for tag in commands if f"{tag[:-1]}Z" in tags]


def _read(path, version, segment, label_path=None):
    frame = pd.read_csv(path, sep=version.separator)
    frame.columns = [str(c).strip() for c in frame.columns]
    labels = [c for c in frame.columns if c.lower().startswith("attack")]
    result = frame.drop(columns=[version.time_column, *labels])
    result.insert(0, "timestamp", pd.to_datetime(frame[version.time_column], format="mixed"))
    result.insert(1, "segment", segment)
    label_column = version.label_column
    if label_path is not None:
        label_frame = pd.read_csv(label_path, sep=version.separator)
        label_frame.columns = [str(c).strip() for c in label_frame.columns]
        lead = version.label_lead
        if lead:
            # The readings start `lead` rows before the labels and end as much before them:
            # the readings without a label and the labels without a reading are left out.
            result = result.iloc[lead:].reset_index(drop=True)
            label_frame = label_frame.iloc[: len(label_frame) - lead].reset_index(drop=True)
        if not _labels_match(label_frame, result["timestamp"], version):
            raise DatasetError(f"{label_path} does not match the rows of {path}")
        frame = label_frame
    result["attack"] = frame[label_column].astype(int) == 1 if label_column in frame else False
    return result


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    version = version or DEFAULT_VERSION
    if version not in VERSIONS:
        raise ValueError(f"HAI version must be one of {', '.join(VERSIONS)}")
    layout = VERSIONS[version]
    folder = layout.directory or f"hai-{version}"
    directory = os.path.join(directory, folder)
    pinned = {
        **layout.train,
        **layout.test,
        **{name: LABEL_FILES[name] for name in layout.labels.values()},
    }
    if fetch:
        for name, (sha, size) in pinned.items():
            download(f"{layout.base}/{folder}/{name}", os.path.join(directory, name), sha, size)
    require_files(
        directory, list(pinned), "Pass --download, or copy the files from the HAI repository."
    )
    files = {name: verify(os.path.join(directory, name), sha) for name, (sha, _) in pinned.items()}
    train = pd.concat(
        [_read(os.path.join(directory, n), layout, i) for i, n in enumerate(layout.train)],
        ignore_index=True,
    )
    # Training must be attack-free; drop any labelled rows.
    train = train[~train["attack"]].drop(columns="attack").reset_index(drop=True)
    test = pd.concat(
        [
            _read(
                os.path.join(directory, n),
                layout,
                i,
                os.path.join(directory, layout.labels[n]) if n in layout.labels else None,
            )
            for i, n in enumerate(layout.test)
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
        stages.setdefault(layout.stage(tag), []).append(names[tag])
    pairs = tuple((names[a], names[b]) for a, b in valve_pairs(tags))
    return Dataset(NAME, version, train, test, stages, 1.0, 60, files, pairs=pairs)
