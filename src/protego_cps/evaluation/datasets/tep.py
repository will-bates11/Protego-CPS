"""
Tennessee Eastman process, the data sets of Braatz et al.
(https://github.com/camaramm/tennessee-eastman-profBraatz; Downs and Vogel,
Computers and Chemical Engineering 17(3), 1993).

A simulated chemical plant under its standard control scheme, sampled every
three minutes: 41 measured variables (xmeas_1 to xmeas_41) and 11
manipulated variables (xmv_1 to xmv_11). d00.dat (500 samples of normal
operation, stored transposed) is the training split. The test split is
d00_te.dat (48 hours of normal operation) and d01_te.dat to d21_te.dat, 48
hours each with fault 1 to 21 introduced after 8 hours (from sample 161 on);
those samples are labelled as attacks. Faults are disturbances and
equipment failures rather than attacks, and some (3, 9 and 15) are known to
be nearly invisible in the data. Distributed by the University of Illinois
under a permissive licence that asks users to cite Downs and Vogel (1993)
and Russell, Chiang and Braatz (2000). The files have
no times: readings are given times three minutes apart, each test file in
its own period. All variables form one stage.
"""

import os

import numpy as np
import pandas as pd

from protego_cps.evaluation.datasets import Dataset, DatasetError
from protego_cps.evaluation.datasets.common import download, require_files, verify

NAME = "tep"
DEFAULT_VERSION = "braatz"
BASE = "https://raw.githubusercontent.com/camaramm/tennessee-eastman-profBraatz/master"
TRAIN_FILE = "d00.dat"
NORMAL_TEST_FILE = "d00_te.dat"
# Samples before the fault in each fault test file.
FAULT_START = 160
INTERVAL = 180.0
TAGS = [f"xmeas_{i}" for i in range(1, 42)] + [f"xmv_{i}" for i in range(1, 12)]
# file -> (sha256, bytes)
FILES = {
    "d00.dat": (
        "4c3c0b11eefacf93e5d2529e2866d7a625e37aa9153d0f95fae17a6c9e560deb",
        416049,
    ),
    "d00_te.dat": (
        "57d56da4199e3d73582855d810be1d13d931386fd728bf1694798c7b0a03678c",
        799680,
    ),
    "d01_te.dat": (
        "e7e6992fb39664e739fccbc001a1c5d5f7cb21829544f734ca3f282c26f680e5",
        799680,
    ),
    "d02_te.dat": (
        "a34bd9c3693fa96bd3ee533fb7fbe29a9d226a4e3250b585ef1308e1136dbfb0",
        799680,
    ),
    "d03_te.dat": (
        "b7bf6f2ed7cff0a5577898b009edd252b9bdf6ee9ff7dbeacf9af9aa4c6abace",
        799680,
    ),
    "d04_te.dat": (
        "1ccb488dd5feac11aad54623451168abef066229e685872597897800363916f9",
        799680,
    ),
    "d05_te.dat": (
        "1def7258a2865aeead699d52c8cf926fbf34c1467aaf298121987ab858fd0888",
        799680,
    ),
    "d06_te.dat": (
        "8a3adc7121eaa9b9300c27f9c57a8ab356315401cb964310a4a8244dd34bf79d",
        799680,
    ),
    "d07_te.dat": (
        "e01b7c81daf9fccc4495cbde5658296918276b3c078044893f6e945dd91d3446",
        799680,
    ),
    "d08_te.dat": (
        "c0637f02f23b79890b43cfee9604818ad6d7f81532223d76acf1da0d6e2a2cc1",
        799680,
    ),
    "d09_te.dat": (
        "513df6c3a4fd48e0eaddb0002cd8cdab3a78a5c83c47883bb52d2dc6c2472428",
        799680,
    ),
    "d10_te.dat": (
        "3a278be79d8d111fc60be3cfb4f961c28e2dc632f17eb519886aa0f95864ffc6",
        799680,
    ),
    "d11_te.dat": (
        "6d60a4c932d918e1ab26ae5d16320936a665f3aad3f05482d23f5c4550b9f29a",
        799680,
    ),
    "d12_te.dat": (
        "2180fcecb01d1b110b429ba2969d6b18dcc625599e3640e54f69afa32dccbe50",
        799680,
    ),
    "d13_te.dat": (
        "2e34e0c427d6e41d77d6cae76550b7e95004f9f13bc093278ecf5c282a1c9f03",
        799680,
    ),
    "d14_te.dat": (
        "e8976d056c0769cebbcec3bcba89d2468040ccae7acbea55ebc3b2e56b217396",
        799680,
    ),
    "d15_te.dat": (
        "a7242b956837bec8ca7f224d01805247f2aea6ea868eaa064e068b5c0761b1e5",
        799680,
    ),
    "d16_te.dat": (
        "8381d7371aac49b498e7bf93149b77a0a6bbeffe73520881dcbe8ae96277244d",
        799680,
    ),
    "d17_te.dat": (
        "27d2d72052064e3cbb7a45df8073f15bb83b77403f532616e73c8869b043e7c9",
        799680,
    ),
    "d18_te.dat": (
        "1db5b93a7daa58ed1b641845b58ad818546ced7f3de866c086da18a7ebef5041",
        799680,
    ),
    "d19_te.dat": (
        "c24dd77f787f89347273addc8a453d79f0b99edd64d43be11a5e0907bd515c5f",
        799680,
    ),
    "d20_te.dat": (
        "e54035eda95311f13dd095f87607d97a89b7541afa2a3f68af098f33a5e2e6e5",
        799680,
    ),
    "d21_te.dat": (
        "b6823aa09638cd59cb168bc24f991b6d4d557d8aea62b0b2a87ee67c21ba5a83",
        799680,
    ),
}


def _read(path, segment, transposed=False, faulty=False):
    values = np.loadtxt(path)
    if transposed:
        values = values.T
    if values.ndim != 2 or values.shape[1] != len(TAGS):
        raise DatasetError(f"{path} does not hold {len(TAGS)} variables per sample")
    result = pd.DataFrame(values, columns=TAGS)
    start = pd.Timestamp("2000-01-01") + pd.Timedelta(days=3 * segment)
    result.insert(
        0, "timestamp", start + pd.to_timedelta(np.arange(len(result)) * INTERVAL, unit="s")
    )
    result.insert(1, "segment", segment)
    result["attack"] = faulty & (np.arange(len(result)) >= FAULT_START)
    return result


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"The Tennessee Eastman data has one version: {DEFAULT_VERSION}")
    directory = os.path.join(directory, "tep")
    if fetch:
        for name, (sha, size) in FILES.items():
            download(f"{BASE}/{name}", os.path.join(directory, name), sha, size)
    require_files(directory, list(FILES), "Pass --download, or copy the d*.dat files.")
    files = {name: verify(os.path.join(directory, name), sha) for name, (sha, _) in FILES.items()}
    train = _read(os.path.join(directory, TRAIN_FILE), 0, transposed=True).drop(columns="attack")
    tests = [n for n in FILES if n != TRAIN_FILE]
    test = pd.concat(
        [
            _read(os.path.join(directory, n), i, faulty=n != NORMAL_TEST_FILE)
            for i, n in enumerate(tests, start=1)
        ],
        ignore_index=True,
    )
    # Twenty samples (an hour) per window.
    return Dataset(NAME, DEFAULT_VERSION, train, test, {"plant": list(TAGS)}, INTERVAL, 3600, files)
