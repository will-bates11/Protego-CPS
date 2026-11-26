"""
SKAB: the Skoltech Anomaly Benchmark (https://github.com/waico/SKAB), v0.9.

A water circulation testbed with a pump, sampled once a second: motor
vibration, current, voltage and temperature, and the loop's pressure, fluid
temperature and flow. anomaly-free/anomaly-free.csv is the training split;
the 34 experiment files (valve1, valve2 and other) are the test split, each
with one labelled anomaly (the "anomaly" column): valves closed at the pump's
inlet or outlet, leaks, rotor imbalance, cavitation and others. Published by
Skoltech under GPL-3.0. All tags form one stage.

The files are downloaded from the repository and checked against the SHA-256
values below, taken from the published files.
"""

import os

import pandas as pd

from protego_cps.evaluation.datasets import Dataset, DatasetError
from protego_cps.evaluation.datasets.common import (
    check_same_tags,
    download,
    field_names,
    require_files,
    verify,
)

NAME = "skab"
DEFAULT_VERSION = "0.9"
BASE = "https://raw.githubusercontent.com/waico/SKAB/master/data"
TRAIN_FILE = "anomaly-free/anomaly-free.csv"
# file (relative to data/) -> (sha256, bytes)
FILES = {
    "anomaly-free/anomaly-free.csv": (
        "7641a8742957100ef424dd97adfb3eeab27d4d180645fe2b3c49b7f7146ae9a6",
        814703,
    ),
    "valve1/0.csv": (
        "16af3f71313a23dd33d9b7b8065d836d05c3f9257588881cc7fbe07c076d9dc8",
        110346,
    ),
    "valve1/1.csv": (
        "fe4493bf805baef4e6dfb864094275d8cc2ea80a16b3735e2752b18b6aefd812",
        110330,
    ),
    "valve1/10.csv": (
        "ee16be8e4b870c779491e3d1dc9e0ecbfaf29eb013e032abff7a33f2cbbfe2ad",
        110623,
    ),
    "valve1/11.csv": (
        "89660fae4ed5c918db014409bbbc29f498fd99c7e956fab2620d18dea700a973",
        110166,
    ),
    "valve1/12.csv": (
        "90adfa9bc86d4556e6a4ce734436fd5685af79c189cd9828f8df75a7f468ce07",
        110061,
    ),
    "valve1/13.csv": (
        "d6cb6a97437215d3066a87e1fcc5fa4e68017629c043c5315920e3cf1060841c",
        110455,
    ),
    "valve1/14.csv": (
        "5f0bb9bc33c5e6c259263e32e25915c4d24c82b0a94554d48808626da05c1d71",
        110181,
    ),
    "valve1/15.csv": (
        "75cc86ab25d7091eee024739fa06d048753480d5d7d1507077231cab4f1b7a7e",
        111352,
    ),
    "valve1/2.csv": (
        "90492413469261886c8896c327241448df5da73fd7739cabfec8dd82de3c0ce4",
        103507,
    ),
    "valve1/3.csv": (
        "cb6afea108eddfd8447307e405f86bbb764b8d8e9130d7849a46e1303e19b8b2",
        110534,
    ),
    "valve1/4.csv": (
        "983aed9dc09991a57911091373c580e1b86d06aa983cd51678f108fd8d709654",
        105634,
    ),
    "valve1/5.csv": (
        "78974991ec87b7f9b9b6b2944f4b525468a9beb36c59b06cd7650d9a15eca14a",
        111575,
    ),
    "valve1/6.csv": (
        "97469c0e0c9c0e0ee5d30794f1f36c6785df5816a112a8b16c59637e8c894685",
        111676,
    ),
    "valve1/7.csv": (
        "ca2c9c6d6fa302c642acec6fbedac495bd12fececeee0a755d45a54e340e0f30",
        105941,
    ),
    "valve1/8.csv": (
        "0c4afb92248b5b35b4c9d734a91ed8318346901f04579074903730569e60416c",
        110305,
    ),
    "valve1/9.csv": (
        "2aa1ae1b2ff505caecda24802b877dc686924bbbeeb7e7db4faa261efb5ed5bd",
        110586,
    ),
    "valve2/0.csv": (
        "a6670e7a68c7c6ba62c649bd9d350633e80db624578e9529f2b736ced5e32bde",
        109156,
    ),
    "valve2/1.csv": (
        "b35d27f664eb0851ab73e5eb06633404c7eeaf532edff7e40c68eb9379f2012b",
        102680,
    ),
    "valve2/2.csv": (
        "2c3005cf28b88db715b7f4694e826ff252cba4dbb1eba679b040961f80477e60",
        109005,
    ),
    "valve2/3.csv": (
        "86927555d5c523e587d41500bd5dee4e2468289ec1b988ac17755aeae697d7f8",
        96048,
    ),
    "other/1.csv": (
        "3beaf861bdfe9b4f4eff8e7567c1dd3f506fbd0ce667fc9399d04bd2dc70623d",
        70326,
    ),
    "other/10.csv": (
        "72683644f6f17689f619076a66a9ec02cbc0502bd669924c4c33951d1bdad9b0",
        124516,
    ),
    "other/11.csv": (
        "98a2fff3b6516205ae2e12f2dd30d7f08465fe4321a1bd5cf823396985ecb37b",
        112720,
    ),
    "other/12.csv": (
        "b0882efbcf2669223ae78bee61c9f10074a9b2375f0e86b8957ae5ce4aad1e72",
        99534,
    ),
    "other/13.csv": (
        "b3f1da02064d11234836a9fa1a2536bb0d3b6c6998ab60b0b71869b98e94d860",
        87634,
    ),
    "other/14.csv": (
        "c7f361e55397cc9efd4a76b6876111eda79b650d10aeb007342ca5972152eaef",
        85828,
    ),
    "other/2.csv": (
        "951c326bf36366fa7615b8f28d22f80b3878036069a690f42b3e223737a6a8d1",
        73661,
    ),
    "other/3.csv": (
        "f3c19a89f74f62a475c246b9263f161f7a734dd88304de803939cebaa55c7ebd",
        107404,
    ),
    "other/4.csv": (
        "56ca23f4eb61d1347d079eb9a35c60a59b8b64e160c00dd0c2ec69e0df0b2a4b",
        112334,
    ),
    "other/5.csv": (
        "7347b326df3a92c0810c69add0e5621939af7a1c1cb4755081d088e72d36920f",
        108203,
    ),
    "other/6.csv": (
        "eb8f05622a62c855040ea358b87be35fb1a4a3720ba0610569bab384db4b6e04",
        107422,
    ),
    "other/7.csv": (
        "1bee14f49bfc817ba2c335fb427baa71153d8f8ab52e72652f15f74e4b77daec",
        102054,
    ),
    "other/8.csv": (
        "12c138ed99c198e0a7ece886fe01bfd16bbdde206fad6c5d74322b6b9d6488d0",
        107600,
    ),
    "other/9.csv": (
        "11c4514b0bc706acff637fea6707ad9258ac878fe9dff3d0b11d2b618d94d8ea",
        108481,
    ),
}
LABELS = ("anomaly", "changepoint")


def _read(path, segment):
    frame = pd.read_csv(path, sep=";")
    frame.columns = [str(c).strip() for c in frame.columns]
    if "datetime" not in frame:
        raise DatasetError(f"{path} lacks the datetime column")
    result = frame.drop(columns=["datetime", *[c for c in LABELS if c in frame]])
    result.insert(0, "timestamp", pd.to_datetime(frame["datetime"]))
    result.insert(1, "segment", segment)
    result["attack"] = frame["anomaly"].astype(int) == 1 if "anomaly" in frame else False
    return result


def load(directory: str, version: str | None = None, fetch: bool = False) -> Dataset:
    if (version or DEFAULT_VERSION) != DEFAULT_VERSION:
        raise ValueError(f"SKAB has one version: {DEFAULT_VERSION}")
    directory = os.path.join(directory, "skab")
    if fetch:
        for name, (sha, size) in FILES.items():
            download(f"{BASE}/{name}", os.path.join(directory, name), sha, size)
    require_files(directory, list(FILES), "Pass --download, or copy the data folder of SKAB.")
    files = {name: verify(os.path.join(directory, name), sha) for name, (sha, _) in FILES.items()}
    train = _read(os.path.join(directory, TRAIN_FILE), 0).drop(columns="attack")
    tests = [n for n in FILES if n != TRAIN_FILE]
    test = pd.concat(
        [_read(os.path.join(directory, n), i) for i, n in enumerate(tests, start=1)],
        ignore_index=True,
    )
    tags = [c for c in train.columns if c not in ("timestamp", "segment")]
    check_same_tags(tags, test)
    names = field_names(tags)
    # One second between readings, one-minute windows as on HAI.
    return Dataset(
        NAME,
        DEFAULT_VERSION,
        train.rename(columns=names),
        test.rename(columns=names),
        {"pump": [names[t] for t in tags]},
        1.0,
        60,
        files,
    )
