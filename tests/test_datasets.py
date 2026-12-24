"""Public CPS dataset loaders and the evaluation harness (issue #43), on generated fixtures."""

import dataclasses
import gzip
import hashlib
import io
import json
import os
import zipfile

import numpy as np
import pandas as pd
import pytest

from protego_cps.cli import main
from protego_cps.device_classes import parse_device_class_file
from protego_cps.evaluation.dataset_evaluation import (
    class_file,
    evaluate_dataset,
    event_metrics,
    feature_spec,
    model_definitions,
    optional_checks,
)
from protego_cps.evaluation.datasets import (
    DatasetError,
    batadal,
    hai,
    intaset,
    skab,
    swat,
    tep,
    wadi,
)
from protego_cps.evaluation.datasets.common import attack_events, download, field_names
from protego_cps.feature_config import parse_features

DETECTION = {
    "detector": "deviation",
    "contamination": 0.01,
    "random_state": 0,
}
START = pd.Timestamp("2021-01-01 00:00:00")


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# helpers


def test_field_names_are_valid_and_unique():
    names = field_names(["P1_B2004", "P2_24Vdc", "1_AIT_001_PV", " FIT101", "timestamp", "L-T1"])
    assert names == {
        "P1_B2004": "p1_b2004",
        "P2_24Vdc": "p2_24vdc",
        "1_AIT_001_PV": "t1_ait_001_pv",
        " FIT101": "fit101",
        "timestamp": "timestamp_tag",
        "L-T1": "l_t1",
    }
    with pytest.raises(DatasetError, match="map to the field name"):
        field_names(["A_B", "a-b"])


def test_attack_events_stay_within_segments():
    times = pd.date_range(START, periods=6, freq="s")
    test = pd.DataFrame(
        {
            "timestamp": list(times) * 2,
            "segment": [0] * 6 + [1] * 6,
            "attack": [0, 1, 1, 0, 0, 1] + [1, 1, 0, 0, 1, 0],
        }
    ).astype({"attack": bool})
    assert attack_events(test) == [
        (times[1], times[2]),
        (times[5], times[5]),
        (times[0], times[1]),
        (times[4], times[4]),
    ]


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_download_verifies_the_pinned_checksum(tmp_path, monkeypatch):
    data = b"tag,value\n" * 1000
    monkeypatch.setattr("urllib.request.urlopen", lambda url, timeout: _Response(data))
    target = tmp_path / "d" / "file.csv"
    good = hashlib.sha256(data).hexdigest()
    with pytest.raises(DatasetError, match="not the pinned"):
        download("https://example.invalid/file.csv", str(target), "0" * 64, len(data))
    assert not target.exists() and os.listdir(target.parent) == []
    with pytest.raises(DatasetError, match="larger than"):
        download("https://example.invalid/file.csv", str(target), good, len(data) - 1)
    assert not target.exists()
    download("https://example.invalid/file.csv", str(target), good, len(data))
    assert target.read_bytes() == data
    # Present already: verified, not downloaded again.
    monkeypatch.setattr("urllib.request.urlopen", lambda url, timeout: pytest.fail("refetched"))
    download("https://example.invalid/file.csv", str(target), good, len(data))
    target.write_bytes(b"tampered")
    with pytest.raises(DatasetError, match="pinned for it"):
        download("https://example.invalid/file.csv", str(target), good, len(data))


# HAI


def _hai_frame(rows, rng, start, attacks=()):
    """Two stages: P1 with a level, a flow and a constant; P2 with a speed."""
    t = np.arange(rows)
    level = 50 + 5 * np.sin(t / 60) + rng.normal(0, 0.2, rows)
    flow = 10 + 0.5 * np.cos(t / 45) + rng.normal(0, 0.05, rows)
    speed = 1500 + 20 * np.sin(t / 90) + rng.normal(0, 1, rows)
    attack = np.zeros(rows, dtype=int)
    for first, last in attacks:
        level[first : last + 1] += 30
        speed[first : last + 1] -= 400
        attack[first : last + 1] = 1
    return pd.DataFrame(
        {
            "time": pd.date_range(start, periods=rows, freq="s").strftime("%Y-%m-%d %H:%M:%S"),
            "P1_LIT01": level.round(5),
            "P1_FT01": flow.round(5),
            "P1_CONST": 1.0,
            "P2_SIT01": speed.round(5),
            "attack": attack,
            "attack_P1": attack,
            "attack_P2": 0,
            "attack_P3": 0,
        }
    )


@pytest.fixture
def hai_fixture(tmp_path, monkeypatch):
    """A tiny HAI 21.03-format directory, with its checksums pinned."""
    rng = np.random.default_rng(0)
    directory = tmp_path / "data" / "hai-21.03"
    directory.mkdir(parents=True)
    files = {
        "train1.csv.gz": _hai_frame(3000, rng, START),
        "train2.csv.gz": _hai_frame(3000, rng, START + pd.Timedelta(days=1)),
        "test1.csv.gz": _hai_frame(
            3000, rng, START + pd.Timedelta(days=2), attacks=((600, 719), (1800, 1979))
        ),
        "test2.csv.gz": _hai_frame(
            2400, rng, START + pd.Timedelta(days=3), attacks=((1200, 1319),)
        ),
    }
    pinned = {}
    for name, frame in files.items():
        path = directory / name
        with gzip.open(path, "wt") as f:
            frame.to_csv(f, index=False)
        pinned[name] = (_sha(path), path.stat().st_size)
    train = {k: v for k, v in pinned.items() if k.startswith("train")}
    test = {k: v for k, v in pinned.items() if k.startswith("test")}
    layout = hai.VERSIONS["21.03"]._replace(train=train, test=test)
    monkeypatch.setitem(hai.VERSIONS, "21.03", layout)
    return tmp_path / "data"


def test_hai_loader(hai_fixture):
    dataset = hai.load(str(hai_fixture))
    assert (dataset.name, dataset.version) == ("hai", "21.03")
    assert list(dataset.train.columns) == [
        "timestamp",
        "segment",
        "p1_lit01",
        "p1_ft01",
        "p1_const",
        "p2_sit01",
    ]
    assert len(dataset.train) == 6000 and len(dataset.test) == 5400
    assert dataset.stages == {"p1": ["p1_lit01", "p1_ft01", "p1_const"], "p2": ["p2_sit01"]}
    assert int(dataset.test["attack"].sum()) == 120 + 180 + 120
    assert set(dataset.test["segment"]) == {0, 1}
    assert len(attack_events(dataset.test)) == 3
    assert set(dataset.files) == {"train1.csv.gz", "train2.csv.gz", "test1.csv.gz", "test2.csv.gz"}


def test_hai_refuses_a_file_that_does_not_match_its_checksum(hai_fixture):
    path = hai_fixture / "hai-21.03" / "test2.csv.gz"
    path.write_bytes(path.read_bytes()[:-10])
    with pytest.raises(DatasetError, match="SHA-256"):
        hai.load(str(hai_fixture))


def test_hai_reports_missing_files(tmp_path):
    with pytest.raises(DatasetError, match="Pass --download"):
        hai.load(str(tmp_path))
    with pytest.raises(ValueError, match="20.07, 21.03, 22.04, 23.05"):
        hai.load(str(tmp_path), "19.01")


def test_hai_pins_every_published_file():
    for version, layout in hai.VERSIONS.items():
        assert layout.train and layout.test, version
        for name, (sha, size) in {**layout.train, **layout.test}.items():
            assert len(sha) == 64 and int(sha, 16) >= 0 and size > 1_000_000, name
        for label_file in layout.labels.values():
            sha, size = hai.LABEL_FILES[label_file]
            assert len(sha) == 64 and size > 100_000, label_file


def _pin(directory, files, write):
    pinned = {}
    for name, frame in files.items():
        path = directory / name
        write(frame, path)
        pinned[name] = (_sha(path), path.stat().st_size)
    return pinned


def test_hai_semicolon_separated_version(tmp_path, monkeypatch):
    rng = np.random.default_rng(2)
    directory = tmp_path / "hai-20.07"
    directory.mkdir()
    files = {
        "train1.csv.gz": _hai_frame(1200, rng, START),
        "test1.csv.gz": _hai_frame(1200, rng, START + pd.Timedelta(days=1), attacks=((100, 159),)),
    }

    def write(frame, path):
        with gzip.open(path, "wt") as f:
            frame.to_csv(f, index=False, sep=";")

    pinned = _pin(directory, files, write)
    layout = hai.VERSIONS["20.07"]._replace(
        train={"train1.csv.gz": pinned["train1.csv.gz"]},
        test={"test1.csv.gz": pinned["test1.csv.gz"]},
    )
    monkeypatch.setitem(hai.VERSIONS, "20.07", layout)
    dataset = hai.load(str(tmp_path), "20.07")
    assert dataset.stages == {"p1": ["p1_lit01", "p1_ft01", "p1_const"], "p2": ["p2_sit01"]}
    assert int(dataset.test["attack"].sum()) == 60 and len(dataset.train) == 1200


def _labelled_version(tmp_path, monkeypatch, label_times):
    """A 23.05-style directory: readings without labels, labels in separate files."""
    rng = np.random.default_rng(3)
    directory = tmp_path / "hai-23.05"
    directory.mkdir(exist_ok=True)
    frames = {
        "hai-train1.csv": _hai_frame(1200, rng, START),
        "hai-test1.csv": _hai_frame(1200, rng, START + pd.Timedelta(days=1), attacks=((60, 179),)),
    }
    frames = {name: f.rename(columns={"time": "timestamp"}) for name, f in frames.items()}
    test = frames["hai-test1.csv"]
    labels = pd.DataFrame({"timestamp": label_times(test["timestamp"]), "label": test["attack"]})
    readings = {
        name: f.drop(columns=[c for c in f if c.startswith("attack")]) for name, f in frames.items()
    }
    pinned = _pin(directory, readings, lambda f, p: f.to_csv(p, index=False))
    label_pin = _pin(directory, {"label-test1.csv": labels}, lambda f, p: f.to_csv(p, index=False))
    layout = hai.VERSIONS["23.05"]._replace(
        train={"hai-train1.csv": pinned["hai-train1.csv"]},
        test={"hai-test1.csv": pinned["hai-test1.csv"]},
        labels={"hai-test1.csv": "label-test1.csv"},
    )
    monkeypatch.setitem(hai.VERSIONS, "23.05", layout)
    monkeypatch.setitem(hai.LABEL_FILES, "label-test1.csv", label_pin["label-test1.csv"])
    return tmp_path


def test_hai_labels_in_separate_files(tmp_path, monkeypatch):
    path = _labelled_version(tmp_path, monkeypatch, lambda times: times)
    dataset = hai.load(str(path), "23.05")
    assert int(dataset.test["attack"].sum()) == 120
    assert "label-test1.csv" in dataset.files


def test_hai_label_times_written_to_the_minute(tmp_path, monkeypatch):
    # As in 23.05's label-test2.csv: "2021-01-02 0:01".
    def to_minute(times):
        parsed = pd.to_datetime(times)
        return (
            parsed.dt.strftime("%Y-%m-%d ") + parsed.dt.hour.astype(str) + parsed.dt.strftime(":%M")
        )

    path = _labelled_version(tmp_path, monkeypatch, to_minute)
    assert int(hai.load(str(path), "23.05").test["attack"].sum()) == 120


def _haiend_version(tmp_path, monkeypatch, label_shift=0):
    """
    A HAIEnd 23.05-style directory: tags named by block or signal, hours
    written without a leading zero, every file one reading ahead of its labels.
    """
    rng = np.random.default_rng(4)
    directory = tmp_path / "haiend-23.05"
    directory.mkdir(exist_ok=True)
    names = {
        "time": "Timestamp",
        "P1_LIT01": "DM-LIT01",
        "P1_FT01": "1001.2-OUT",
        "P1_CONST": "1001.7-OUT1",
        "P2_SIT01": "GATEOPEN",
    }
    frames = {
        "end-train1.csv": _hai_frame(1200, rng, START),
        "end-test1.csv": _hai_frame(1200, rng, START + pd.Timedelta(days=1), attacks=((60, 179),)),
    }
    test = frames["end-test1.csv"]
    # The label file starts at the second reading and ends one second after the last.
    times = pd.to_datetime(test["time"]) + pd.Timedelta(seconds=1 + label_shift)
    labels = pd.DataFrame(
        {
            "timestamp": times.dt.strftime("%Y-%m-%d %H:%M:%S"),
            "label": test["attack"].shift(-1, fill_value=0),
        }
    )
    readings = {}
    for name, frame in frames.items():
        frame = frame.drop(columns=[c for c in frame if c.startswith("attack")])
        parsed = pd.to_datetime(frame["time"])
        frame["time"] = (
            parsed.dt.strftime("%Y-%m-%d ")
            + parsed.dt.hour.astype(str)
            + parsed.dt.strftime(":%M:%S")
        )
        readings[name] = frame.rename(columns=names)
    pinned = _pin(directory, readings, lambda f, p: f.to_csv(p, index=False))
    label_pin = _pin(directory, {"label-test1.csv": labels}, lambda f, p: f.to_csv(p, index=False))
    layout = hai.VERSIONS["haiend-23.05"]._replace(
        train={"end-train1.csv": pinned["end-train1.csv"]},
        test={"end-test1.csv": pinned["end-test1.csv"]},
        labels={"end-test1.csv": "label-test1.csv"},
    )
    monkeypatch.setitem(hai.VERSIONS, "haiend-23.05", layout)
    monkeypatch.setitem(hai.LABEL_FILES, "label-test1.csv", label_pin["label-test1.csv"])
    return tmp_path


def test_haiend_loader(tmp_path, monkeypatch):
    path = _haiend_version(tmp_path, monkeypatch)
    dataset = hai.load(str(path), "haiend-23.05")
    assert (dataset.name, dataset.version) == ("hai", "haiend-23.05")
    # Stages are the DCS logic blocks; named signals share one.
    assert dataset.stages == {
        "dm": ["dm_lit01", "gateopen"],
        "b1001": ["t1001_2_out", "t1001_7_out1"],
    }
    # The first reading has no label and is left out; the labels follow the readings' times.
    assert len(dataset.train) == 1200 and len(dataset.test) == 1199
    first = START + pd.Timedelta(days=1)
    assert dataset.test["timestamp"].iloc[0] == first + pd.Timedelta(seconds=1)
    attacked = dataset.test.loc[dataset.test["attack"], "timestamp"]
    assert len(attacked) == 120
    assert attacked.iloc[0] == first + pd.Timedelta(seconds=60)
    assert attacked.iloc[-1] == first + pd.Timedelta(seconds=179)
    assert set(dataset.files) == {"end-train1.csv", "end-test1.csv", "label-test1.csv"}


def test_haiend_refuses_labels_that_are_not_one_reading_behind(tmp_path, monkeypatch):
    path = _haiend_version(tmp_path, monkeypatch, label_shift=-1)
    with pytest.raises(DatasetError, match="does not match the rows"):
        hai.load(str(path), "haiend-23.05")


def test_haiend_refuses_a_file_that_does_not_match_its_checksum(tmp_path, monkeypatch):
    path = _haiend_version(tmp_path, monkeypatch)
    with open(path / "haiend-23.05" / "end-test1.csv", "a") as f:
        f.write("2021-01-03 0:00:00,1,1,1,1\n")
    with pytest.raises(DatasetError, match="SHA-256"):
        hai.load(str(path), "haiend-23.05")


def test_haiend_downloads_from_its_own_directory(tmp_path, monkeypatch):
    urls = []

    def fake(url, path, sha, size):
        urls.append(url)

    monkeypatch.setattr(hai, "download", fake)
    with pytest.raises(DatasetError, match="Missing"):
        hai.load(str(tmp_path), "haiend-23.05", fetch=True)
    assert len(urls) == 8
    assert all(url.startswith(f"{hai.LFS}/haiend-23.05/") for url in urls)


def test_hai_refuses_labels_that_do_not_match_the_readings(tmp_path, monkeypatch):
    shifted = _labelled_version(
        tmp_path, monkeypatch, lambda times: pd.to_datetime(times) + pd.Timedelta(seconds=90)
    )
    with pytest.raises(DatasetError, match="does not match the rows"):
        hai.load(str(shifted), "23.05")


# BATADAL, SWaT and WADI formats


def test_batadal_loader(tmp_path):
    directory = tmp_path / "batadal"
    directory.mkdir()
    rng = np.random.default_rng(1)
    times = pd.date_range("2014-01-06", periods=48, freq="h").strftime("%d/%m/%y %H")
    frame = pd.DataFrame(
        {
            "DATETIME": times,
            "L_T1": rng.normal(3, 0.1, 48),
            "F_PU1": rng.normal(90, 1, 48),
            "S_PU1": 1,
            "F_V2": rng.normal(10, 1, 48),
            "P_J280": rng.normal(30, 1, 48),
            "ATT_FLAG": 0,
        }
    )
    frame.to_csv(directory / batadal.TRAIN_FILE, index=False)
    test = frame.copy()
    test["ATT_FLAG"] = [-999] * 20 + [1] * 8 + [-999] * 20
    # The published test file has spaces before its column names.
    test.columns = [f" {c}" if c != "DATETIME" else c for c in test.columns]
    test.to_csv(directory / batadal.TEST_FILE, index=False)
    dataset = batadal.load(str(tmp_path))
    assert dataset.stages == {
        "junctions": ["p_j280"],
        "pumps": ["f_pu1", "s_pu1"],
        "tanks": ["l_t1"],
        "valve": ["f_v2"],
    }
    assert dataset.interval_seconds == 3600 and dataset.window_seconds == 12 * 3600
    assert int(dataset.test["attack"].sum()) == 8
    assert dataset.train["timestamp"].iloc[1] == pd.Timestamp("2014-01-06 01:00")
    assert set(dataset.files) == {batadal.TRAIN_FILE, batadal.TEST_FILE}


def test_batadal_reads_the_organisers_copies_with_pinned_checksums(tmp_path, monkeypatch):
    directory = tmp_path / "batadal"
    directory.mkdir()
    times = pd.date_range("2014-01-06", periods=30, freq="h").strftime("%d/%m/%y %H")
    frame = pd.DataFrame({"DATETIME": times, "L_T1": np.linspace(1, 2, 30), "ATT_FLAG": 0})
    frame.to_csv(directory / "dataset03.csv", index=False)
    frame.assign(ATT_FLAG=[0] * 25 + [1] * 5).to_csv(directory / "dataset04.csv", index=False)
    pinned = {
        name: (_sha(directory / name), (directory / name).stat().st_size)
        for name in ("dataset03.csv", "dataset04.csv")
    }
    monkeypatch.setattr(batadal, "MIRROR_FILES", pinned)
    dataset = batadal.load(str(tmp_path))
    assert int(dataset.test["attack"].sum()) == 5
    assert dataset.files == {name: sha for name, (sha, _) in pinned.items()}
    (directory / "dataset04.csv").write_text("DATETIME,L_T1,ATT_FLAG\n")
    with pytest.raises(DatasetError, match="SHA-256"):
        batadal.load(str(tmp_path))
    with pytest.raises(DatasetError, match="Pass --download"):
        batadal.load(str(tmp_path / "missing"))


def _skab_frame(rows, rng, start, anomaly=None):
    frame = pd.DataFrame(
        {
            "datetime": pd.date_range(start, periods=rows, freq="s").strftime("%Y-%m-%d %H:%M:%S"),
            "Accelerometer1RMS": rng.normal(0.2, 0.01, rows),
            "Current": rng.normal(2.0, 0.1, rows),
            "Volume Flow RateRMS": rng.normal(120, 1, rows),
        }
    )
    if anomaly is not None:
        frame["anomaly"] = 0.0
        frame.loc[anomaly[0] : anomaly[1], "anomaly"] = 1.0
        frame["changepoint"] = 0.0
    return frame


def test_skab_loader(tmp_path, monkeypatch):
    rng = np.random.default_rng(4)
    frames = {
        "anomaly-free/anomaly-free.csv": _skab_frame(300, rng, START),
        "valve1/0.csv": _skab_frame(200, rng, START + pd.Timedelta(days=1), anomaly=(50, 89)),
        "other/1.csv": _skab_frame(200, rng, START + pd.Timedelta(days=2), anomaly=(120, 139)),
    }
    pinned = {}
    for name, frame in frames.items():
        path = tmp_path / "skab" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        frame.to_csv(path, sep=";", index=False)
        pinned[name] = (_sha(path), path.stat().st_size)
    monkeypatch.setattr(skab, "FILES", pinned)
    dataset = skab.load(str(tmp_path))
    assert dataset.stages == {"pump": ["accelerometer1rms", "current", "volume_flow_raterms"]}
    assert len(dataset.train) == 300 and set(dataset.test["segment"]) == {1, 2}
    assert int(dataset.test["attack"].sum()) == 40 + 20
    assert len(attack_events(dataset.test)) == 2
    assert "changepoint" not in dataset.test


def test_tep_loader(tmp_path, monkeypatch):
    rng = np.random.default_rng(5)
    directory = tmp_path / "tep"
    directory.mkdir()
    np.savetxt(directory / "d00.dat", rng.normal(0, 1, (52, 40)))
    np.savetxt(directory / "d00_te.dat", rng.normal(0, 1, (200, 52)))
    np.savetxt(directory / "d01_te.dat", rng.normal(0, 1, (200, 52)))
    pinned = {
        name: (_sha(directory / name), (directory / name).stat().st_size)
        for name in ("d00.dat", "d00_te.dat", "d01_te.dat")
    }
    monkeypatch.setattr(tep, "FILES", pinned)
    dataset = tep.load(str(tmp_path))
    # The training file is stored transposed: 40 samples of 52 variables.
    assert dataset.train.shape == (40, 54)
    assert list(dataset.stages) == ["plant"] and len(dataset.stages["plant"]) == 52
    # The normal test file has no faulty samples; the fault file's start at sample 161.
    test = dataset.test
    assert int(test["attack"].sum()) == 200 - tep.FAULT_START
    assert not test[test["segment"] == 1]["attack"].any()
    assert (test["timestamp"].diff().dropna().dt.total_seconds() > 0).all()
    assert dataset.interval_seconds == 180 and dataset.window_seconds == 3600
    np.savetxt(directory / "d01_te.dat", rng.normal(0, 1, (200, 50)))
    monkeypatch.setitem(tep.FILES, "d01_te.dat", (_sha(directory / "d01_te.dat"), 1))
    with pytest.raises(DatasetError, match="52 variables"):
        tep.load(str(tmp_path))


def _workbook(rows):
    """A minimal .xlsx: text cells through shared strings, numbers as they are."""
    main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    texts: list[str] = []
    lines = []
    for r, row in enumerate(rows, 1):
        cells = []
        for c, value in enumerate(row):
            at = f"{chr(65 + c)}{r}"
            if value is None:
                continue
            if isinstance(value, str):
                texts.append(value)
                cells.append(f'<c r="{at}" t="s"><v>{len(texts) - 1}</v></c>')
            else:
                cells.append(f'<c r="{at}"><v>{value!r}</v></c>')
        lines.append(f'<row r="{r}">{"".join(cells)}</row>')
    shared = "".join(f"<si><t>{text}</t></si>" for text in texts)
    body = io.BytesIO()
    with zipfile.ZipFile(body, "w") as book:
        book.writestr(
            "xl/worksheets/sheet1.xml",
            f'<worksheet xmlns="{main_ns}"><sheetData>{"".join(lines)}</sheetData></worksheet>',
        )
        book.writestr("xl/sharedStrings.xml", f'<sst xmlns="{main_ns}">{shared}</sst>')
    return body.getvalue()


INTASET_HEADER = ["Tank 1", "Tank 2", "Tank 3", "Tank 4", "Pump 1", "Pump 2"]


def _intaset(tmp_path, monkeypatch, train=None, scenario=None):
    rng = np.random.default_rng(6)

    def rows(times, labels=None):
        for k, t in enumerate(times):
            row = [float(t), *(float(v) for v in rng.normal(5, 0.1, 4)), 70.0, 50.0]
            yield row if labels is None else [*row, float(labels[k])]

    # A recording that stalled: one time repeated, then a jump of 27 seconds.
    times = [*np.arange(50) / 10, *[4.9] * 5, *(32 + np.arange(50) / 10)]
    header = [" - Time", *(f" - {name}" for name in INTASET_HEADER)]
    train = train or [header, *rows(times)]
    # Published labels: 1 is normal operation, 0 a sensor fault.
    labels = [1] * 20 + [0] * 10 + [1] * 10
    header = ["Time", *(f"x_{name.replace(' ', '')}" for name in INTASET_HEADER), "Label"]
    scenario = scenario or [header, *rows(np.arange(40) / 10, labels)]
    directory = tmp_path / "intaset"
    directory.mkdir()
    path = directory / "InTaSet.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(intaset.TRAIN_MEMBER, _workbook(train))
        for member in intaset.TEST_MEMBERS:
            archive.writestr(member, _workbook(scenario))
    monkeypatch.setattr(intaset, "FILES", {"InTaSet.zip": (_sha(path), path.stat().st_size)})
    return path


def test_intaset_loader(tmp_path, monkeypatch):
    _intaset(tmp_path, monkeypatch)
    dataset = intaset.load(str(tmp_path))
    tags = ["tank_1", "tank_2", "tank_3", "tank_4", "pump_1", "pump_2"]
    assert dataset.stages == {"tanks": tags}
    # The repeated time is dropped, and nothing spans the jump.
    assert dataset.train.groupby("segment").size().tolist() == [50, 50]
    assert "attack" not in dataset.train
    # Two scenarios of 40 readings, each with one fault of 10.
    test = dataset.test
    assert test.groupby("segment").size().tolist() == [40, 40]
    assert attack_events(test) == [
        (start + pd.Timedelta(seconds=2), start + pd.Timedelta(seconds=2.9))
        for start in test.groupby("segment")["timestamp"].min()
    ]
    assert not test["timestamp"].isin(dataset.train["timestamp"]).any()
    assert dataset.interval_seconds == 0.1 and dataset.window_seconds == 5


def test_intaset_refuses_what_it_does_not_expect(tmp_path, monkeypatch):
    with pytest.raises(DatasetError, match="Missing in"):
        intaset.load(str(tmp_path))
    with pytest.raises(ValueError, match="one version"):
        intaset.load(str(tmp_path), "2")
    path = _intaset(tmp_path, monkeypatch, scenario=[["Time", "x_Tank1"], [0.0, 1.0]])
    with pytest.raises(DatasetError, match="columns"):
        intaset.load(str(tmp_path))
    # The checksum is checked before anything in the file is read.
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(DatasetError, match="SHA-256"):
        intaset.load(str(tmp_path))


def test_intaset_refuses_a_reading_that_is_not_a_number(tmp_path, monkeypatch):
    header = [" - Time", *(f" - {name}" for name in INTASET_HEADER)]
    rows = [header, [0.0, 1.0, 1.0, 1.0, 1.0, 50.0, 50.0], [0.1, 1.0, None, 1.0, 1.0, 50.0, 50.0]]
    _intaset(tmp_path, monkeypatch, train=rows)
    with pytest.raises(DatasetError, match="row 3"):
        intaset.load(str(tmp_path))


def test_new_datasets_pin_every_file():
    assert len(intaset.FILES) == 1
    assert len(skab.FILES) == 35 and len(tep.FILES) == 23
    for name, (sha, size) in {**skab.FILES, **tep.FILES, **intaset.FILES}.items():
        assert len(sha) == 64 and size > 10_000, name


def test_swat_loader(tmp_path):
    directory = tmp_path / "swat"
    directory.mkdir()
    times = pd.date_range("2015-12-28 10:00:00", periods=30, freq="s")
    stamps = [" " + t.strftime("%d/%m/%Y %I:%M:%S %p") for t in times]
    header = " Timestamp,FIT101,LIT101,MV101,AIT201,P601,Normal/Attack\n"
    rows = [
        f"{s},{2.4 + i / 100},{520 + i},2,{251 + i / 10},1,{label}\n"
        for i, (s, label) in enumerate(
            zip(
                stamps,
                ["Normal"] * 20 + ["Attack"] * 5 + ["A ttack"] * 2 + ["Normal"] * 3,
                strict=True,
            )
        )
    ]
    # Spreadsheet exports often keep a title row above the header.
    (directory / swat.TRAIN_FILE).write_text(",,,P1,,,\n" + header + "".join(rows[:20]))
    (directory / swat.TEST_FILE).write_text(header + "".join(rows))
    dataset = swat.load(str(tmp_path))
    assert dataset.stages == {"p1": ["fit101", "lit101", "mv101"], "p2": ["ait201"], "p6": ["p601"]}
    assert int(dataset.test["attack"].sum()) == 7
    assert dataset.test["timestamp"].iloc[0] == pd.Timestamp("2015-12-28 10:00:00")
    assert "iTrust" in dataset.notice
    with pytest.raises(DatasetError, match="request it from iTrust"):
        swat.load(str(tmp_path), fetch=True)


def test_wadi_loader(tmp_path):
    directory = tmp_path / "wadi"
    directory.mkdir()
    prefix = "\\\\WIN-25J4RO10SBF\\LOG_DATA\\SUTD_WADI\\LOG_DATA\\"
    tags = ["1_AIT_001_PV", "2_FIT_001_PV", "3_LT_001_PV"]
    times = pd.date_range("2017-10-09 18:00:00", periods=20, freq="s")
    dates = [f"{t.month}/{t.day}/{t.year}" for t in times]
    clock = [t.strftime("%I:%M:%S.000 %p").lstrip("0") for t in times]
    rows = [
        [i, d, c, 1.0 + i / 100, 0.5, 70 + i]
        for i, (d, c) in enumerate(zip(dates, clock, strict=True))
    ]
    train = pd.DataFrame(rows, columns=["Row", "Date", "Time", *[prefix + t for t in tags]])
    train.to_csv(directory / wadi.TRAIN_FILE, index=False)
    label = "Attack LABLE (1:No Attack, -1:Attack)"
    test = pd.DataFrame(rows, columns=["Row ", "Date ", "Time", *tags])
    test[label] = [1] * 12 + [-1] * 5 + [1] * 3
    with open(directory / wadi.TEST_FILE, "w") as f:
        f.write(",,,,,,\n")
        test.to_csv(f, index=False)
    dataset = wadi.load(str(tmp_path))
    assert dataset.stages == {
        "s1": ["t1_ait_001_pv"],
        "s2": ["t2_fit_001_pv"],
        "s3": ["t3_lt_001_pv"],
    }
    assert int(dataset.test["attack"].sum()) == 5
    assert dataset.train["timestamp"].iloc[0] == pd.Timestamp("2017-10-09 18:00:00")
    assert "iTrust" in dataset.notice


# harness


def test_event_metrics():
    t = pd.Timestamp("2021-01-01 00:00:00")
    minute = pd.Timedelta(minutes=1)

    def finding(start):
        return {
            "window_start": (t + start * minute).isoformat(),
            "window_end": (t + (start + 1) * minute).isoformat(),
        }

    events = [(t + 10 * minute, t + 12 * minute), (t + 30 * minute, t + 31 * minute)]
    # One finding inside the first attack, one in the grace window after the
    # second, two false alarms.
    findings = [finding(11), finding(32), finding(50), finding(70)]
    metrics = event_metrics(findings, events, 60, 1.0)
    assert metrics["attacks_detected"] == 2 and metrics["detection_rate"] == 1.0
    assert metrics["attacks_found"] == [1, 2]
    assert event_metrics(findings[1:], events, 60, 1.0)["attacks_found"] == [2]
    assert metrics["median_seconds_to_detection"] == (120 + 180) / 2
    assert metrics["false_alarms"] == 2 and metrics["false_alarms_per_day"] == 2.0
    assert 0 < metrics["detection_rate_by_chance"] < 0.05
    assert event_metrics([], events, 60, 1.0)["detection_rate"] == 0.0


def test_constant_tags_are_left_out_and_stages_get_their_own_models(hai_fixture):
    dataset = hai.load(str(hai_fixture))
    plant = model_definitions(dataset, "per_record", 20)["plant"]
    assert plant.fields == ("p1_lit01", "p1_ft01", "p2_sit01")
    assert plant.history == ()
    stages = model_definitions(dataset, "per_stage", 20)
    assert {s: d.fields for s, d in stages.items()} == {
        "p1": ("p1_lit01", "p1_ft01"),
        "p2": ("p2_sit01",),
    }
    assert stages["p1"].history == (("rolling_mean", 20), ("rolling_std", 20))
    # The same models, as device classes with their own fields in one deployment (#53).
    assert model_definitions(dataset, "device_classes", 20) == stages
    patterns, class_features = parse_device_class_file(class_file(dataset, 20))
    assert patterns == {"p1": ("p1",), "p2": ("p2",)}
    assert class_features["p2"]["sensor"] == stages["p2"]
    relations = model_definitions(dataset, "relations", 20)
    assert {s: d.fields for s, d in relations.items()} == {s: d.fields for s, d in stages.items()}
    assert relations["p1"].history == ()
    assert relations["p1"].relations == "linear"
    # One model over every stage's tags, each predicted from all the others.
    plant = model_definitions(dataset, "plant_dynamics", 20)
    assert set(plant) == {"plant"}
    assert set(plant["plant"].fields) == {"p1_lit01", "p1_ft01", "p2_sit01"}
    assert plant["plant"].relations == "linear"
    assert plant["plant"].lag_names()


def test_harness_detects_the_injected_attacks(hai_fixture):
    dataset = hai.load(str(hai_fixture))
    report = evaluate_dataset(dataset, DETECTION, {"alpha": "auto"}, train_max_records=4000)
    assert report["dataset"]["attacks"] == 3 and report["dataset"]["test_days"] > 0
    assert set(report["configurations"]) == {
        "per_record",
        "history",
        "per_stage",
        "device_classes",
        "relations",
        "dynamics",
        "dynamics_unchecked",
        "plant_dynamics",
    }
    for name, result in report["configurations"].items():
        events = result["events"]
        assert events["attacks_detected"] == 3, name
        assert events["detection_rate"] > events["detection_rate_by_chance"], name
        assert result["records"]["recall"] > 0.5, name
        # Every injected attack is covered, so eTaPR counts each as detected.
        assert result["records"]["etapr"]["attacks_detected"] == 1.0, name
        assert 0 < result["records"]["etapr"]["f1"] <= 1, name
    assert report["parameters"]["etapr"] == {"theta_p": 0.5, "theta_r": 0.1, "delta": 0.0}
    assert set(report["configurations"]["per_stage"]["models"]) == {"p1", "p2"}
    classes = report["configurations"]["device_classes"]
    assert classes == report["configurations"]["per_stage"]
    assert "cross-layer correlation is not measured" in report["notes"][0]
    # A range alert on every varying tag, without a model (#121): the attacks
    # move the level and the speed far outside what training saw.
    alert = report["range_alert"]
    assert alert["tags"] == 3 and list(alert["margins"]) == ["0.1", "0.25", "0.5"]
    for margin, events in alert["margins"].items():
        assert events["attacks"] == 3 and events["attacks_detected"] == 3, margin
    for margin in ("0.25", "0.5"):
        assert alert["margins"][margin]["false_alarms"] == 0
        assert alert["margins"][margin]["normal_outside_range"] == 0.0
    # The stuck-value check on every varying tag, without a model (#122): the
    # attacks shift readings and hold none still, and neither does normal operation.
    held = report["stuck_values"]
    assert held["tags"] == 3 and list(held["factors"]) == ["2.0", "3.0"]
    for factor, events in held["factors"].items():
        assert events["attacks"] == 3 and events["attacks_detected"] == 0, factor
        assert events["false_alarms"] == 0 and events["normal_stuck"] == 0.0, factor
    # The paired-field check, without a model (#142): no two of these tags
    # follow each other closely enough to be paired.
    paired = report["pair_check"]
    assert paired["tags"] == 3 and paired["pairs"] == 0 and paired["correlation"] == 0.999
    assert list(paired["margins"]) == ["0.5", "1.0"]
    for margin, events in paired["margins"].items():
        assert events["attacks_detected"] == 0 and events["false_alarms"] == 0, margin
        assert events["normal_disagreeing"] == 0.0, margin
    # The cross-check, without a model: the attacks move single tags.
    cross = report["cross_check"]
    assert cross["tags"] == 3 and cross["learned"]
    assert list(cross["margins"]) == ["0.0", "0.5"]
    assert cross["margins"]["0.0"]["attacks_detected"] == 3
    # What an attack changed is an input for 30 records after it, and in the
    # ten-second average: those readings may be flagged, within its grace.
    after = 3 * (30 + 10) / int((~dataset.test["attack"]).sum())
    for margin, events in cross["margins"].items():
        assert events["attacks"] == 3 and events["false_alarms"] == 0, margin
        assert events["normal_unexplained"] <= after, margin


def test_the_cross_check_report_says_when_nothing_could_be_learned(hai_fixture):
    from protego_cps.evaluation.dataset_evaluation import evaluate_cross_check

    dataset = hai.load(str(hai_fixture))
    short = dataclasses.replace(dataset, train=dataset.train.iloc[:200])
    cross = evaluate_cross_check(short, dataset.window_seconds)
    assert not cross["learned"]
    for events in cross["margins"].values():
        assert events["attacks_detected"] == 0 and events["false_alarms"] == 0


def test_the_pair_check_report_finds_a_copy_that_stops_following(hai_fixture):
    import dataclasses

    from protego_cps.evaluation.dataset_evaluation import evaluate_pair_check

    dataset = hai.load(str(hai_fixture))
    rng = np.random.default_rng(8)
    train, test = dataset.train.copy(), dataset.test.copy()
    # The controller's copy of the level, in other units. The attacks shift
    # the level the field reports; the copy keeps what the process did.
    train["p1_lit01_copy"] = 2 * train["p1_lit01"] + 3 + rng.normal(0, 0.01, len(train))
    shift = np.where(test["attack"], 30.0, 0.0)
    test["p1_lit01_copy"] = 2 * (test["p1_lit01"] - shift) + 3 + rng.normal(0, 0.01, len(test))
    stages = {**dataset.stages, "p1": [*dataset.stages["p1"], "p1_lit01_copy"]}
    joined = dataclasses.replace(dataset, train=train, test=test, stages=stages)
    paired = evaluate_pair_check(joined, dataset.window_seconds)
    assert paired["tags"] == 4 and paired["pairs"] == 1
    for events in paired["margins"].values():
        assert events["attacks"] == 3 and events["attacks_detected"] == 3
        assert events["false_alarms"] == 0 and events["normal_disagreeing"] == 0.0


def test_the_stuck_value_report_finds_a_tag_held_still(hai_fixture):
    import dataclasses

    from protego_cps.evaluation.dataset_evaluation import evaluate_stuck_values

    dataset = hai.load(str(hai_fixture))
    test = dataset.test.copy()
    # The first attack now holds the level at one value instead of shifting it.
    first, last = 600, 719
    test.loc[first:last, "p1_lit01"] = test.loc[first, "p1_lit01"]
    held = evaluate_stuck_values(dataclasses.replace(dataset, test=test), dataset.window_seconds)
    for events in held["factors"].values():
        assert events["attacks_detected"] == 1 and events["false_alarms"] == 0
        assert events["normal_stuck"] == 0.0


def test_the_whole_plant_model_is_reported_with_each_optional_check(hai_fixture):
    """The model and a check together, judged as the service would (#160)."""
    report = evaluate_dataset(
        hai.load(str(hai_fixture)),
        DETECTION,
        {"alpha": "auto"},
        train_max_records=4000,
        configurations=("per_record", "plant_dynamics"),
    )
    assert "with_checks" not in report["configurations"]["per_record"]
    model = report["configurations"]["plant_dynamics"]
    combined = model["with_checks"]
    assert {name: part["setting"] for name, part in combined.items()} == {
        "range_alert": 0.25,
        "stuck_values": 2.0,
        "pair_check": 0.5,
        "cross_check": 0.0,
    }
    alone = {
        "range_alert": report["range_alert"]["margins"]["0.25"],
        "stuck_values": report["stuck_values"]["factors"]["2.0"],
        "pair_check": report["pair_check"]["margins"]["0.5"],
        "cross_check": report["cross_check"]["margins"]["0.0"],
    }
    found = set(model["events"]["attacks_found"])
    for name, part in combined.items():
        assert set(part["events"]["attacks_found"]) >= found | set(alone[name]["attacks_found"])
    # No two tags of this plant report the same quantity: the check adds nothing.
    assert report["pair_check"]["pairs"] == 0
    assert combined["pair_check"]["events"] == model["events"]
    for name, value in combined["pair_check"]["records"].items():
        assert value == model["records"][name]


def test_hai_names_each_valves_command_and_position_as_a_pair():
    tags = ["P1_FCV01D", "P1_FCV01Z", "P1_LCV01Z", "P1_FT01", "P1_FT01Z", "P1_PP04D", "P3_LCV01D"]
    assert hai.valve_pairs(tags) == [("P1_FCV01D", "P1_FCV01Z")]


def test_the_whole_plant_model_is_reported_with_the_pairs_a_dataset_names(hai_fixture):
    """A valve that stops following its command, which no correlation would pair (#158)."""
    dataset = hai.load(str(hai_fixture))
    assert dataset.pairs == ()
    rng = np.random.default_rng(8)
    for frame in (dataset.train, dataset.test):
        frame["p1_lcv01d"] = 50 + rng.normal(0, 1, len(frame))
        frame["p1_lcv01z"] = frame["p1_lcv01d"] + rng.normal(0, 0.5, len(frame))
    # Within the valve's own range, for part of the first attack.
    dataset.test.loc[600:640, "p1_lcv01z"] = 51.0
    dataset.test.loc[600:640, "p1_lcv01d"] = 47.5
    dataset.stages["p1"] += ["p1_lcv01d", "p1_lcv01z"]
    dataset = dataclasses.replace(dataset, pairs=(("p1_lcv01d", "p1_lcv01z"),))
    settings = {"train_max_records": 4000, "configurations": ("plant_dynamics",)}
    report = evaluate_dataset(dataset, DETECTION, {"alpha": 1e-9}, **settings)
    named = report["configurations"]["plant_dynamics"]["with_checks"]["named_pairs"]
    assert named["setting"] == 0.5
    assert 1 in named["events"]["attacks_found"]
    # Pairs by correlation at 0.999 are reported as before, without the named one.
    assert report["pair_check"]["pairs"] == 0
    flags = optional_checks(dataset)["named_pairs"].flagged
    assert flags[600:641].all() and flags.sum() == 41


def test_a_check_adds_what_it_flags_to_the_model(hai_fixture):
    from protego_cps.evaluation.dataset_evaluation import CheckFlags, evaluate_configuration

    dataset = hai.load(str(hai_fixture))
    normal = ~dataset.test["attack"].to_numpy(dtype=bool)
    # One record of an attack-free window, which no model would call significant alone.
    flagged = np.zeros(len(dataset.test), dtype=bool)
    flagged[30] = True
    assert normal[:180].all()
    settings = (DETECTION, {"alpha": 1e-9}, dataset.window_seconds, 4000, 20)
    checks = {"range_alert": CheckFlags(0.1, "outside_range", flagged)}
    report = evaluate_configuration(dataset, "plant_dynamics", *settings, checks=checks)
    alone, both = report["events"], report["with_checks"]["range_alert"]["events"]
    assert both["attacks_found"] == alone["attacks_found"]
    assert both["false_alarms"] == alone["false_alarms"] + 1
    assert both["false_alarm_episodes"] == alone["false_alarm_episodes"] + 1
    assert report["with_checks"]["range_alert"]["records"]["fp"] == report["records"]["fp"] + 1
    # A check over every tag belongs to no model of a stage's tags.
    with pytest.raises(ValueError, match="more than one model"):
        evaluate_configuration(dataset, "dynamics", *settings, checks=checks)


INVARIANTS = {
    "invariants": [
        {"name": "level_range", "holds": "p1_lit01 < 60"},
        {"name": "speed_near_1500", "residual": "p2_sit01 - 1500", "for": 5},
        {"name": "flow_rule", "when": "p1_ft01 > 100", "holds": "p1_const == 1"},
    ]
}


def test_the_invariant_report_finds_what_breaks_a_declared_relation(hai_fixture):
    from protego_cps.evaluation.dataset_evaluation import evaluate_invariants

    dataset = hai.load(str(hai_fixture))
    report = evaluate_invariants(dataset, dataset.window_seconds, INVARIANTS)
    assert report["invariants"] == 3
    assert report["attacks"] == 3 and report["attacks_found"] == [1, 2, 3]
    assert report["false_alarms"] == 0 and report["normal_broken"] == 0.0
    training = report["training"]
    assert training["level_range"] == {"tolerance": None, "judged": 6000, "broken": 0}
    # Learned: the swing of the speed in training, widened by a quarter.
    assert 25 < training["speed_near_1500"]["tolerance"] < 35
    assert training["flow_rule"]["judged"] == 0
    # Only the invariants that were broken are listed, each with its attacks.
    assert report["by_invariant"] == {
        "level_range": {"normal_broken": 0, "attack_broken": 420, "attacks": [1, 2, 3]},
        "speed_near_1500": {"normal_broken": 0, "attack_broken": 408, "attacks": [1, 2, 3]},
    }


def test_the_invariant_report_refuses_a_file_naming_an_unknown_tag(hai_fixture):
    from protego_cps.evaluation.dataset_evaluation import evaluate_invariants
    from protego_cps.evaluation.invariants import InvariantError

    dataset = hai.load(str(hai_fixture))
    data = {"invariants": [{"name": "a", "holds": "p9_nope == 1"}]}
    with pytest.raises(InvariantError, match="'p9_nope' is not a field"):
        evaluate_invariants(dataset, dataset.window_seconds, data)


def test_the_whole_plant_model_is_reported_with_the_invariants(hai_fixture):
    """What the rules add to the learned model, measured and not added up by hand (#158)."""
    settings = {"train_max_records": 4000, "configurations": ("per_record", "plant_dynamics")}
    dataset = hai.load(str(hai_fixture))
    # Broken by one normal reading and by no attack.
    row = 30
    assert not dataset.test["attack"].iloc[:180].any()
    dataset.test.loc[row, "p1_const"] = 7.0
    data = {"invariants": [{"name": "constant", "holds": "p1_const < 6"}]}
    report = evaluate_dataset(dataset, DETECTION, {"alpha": 1e-9}, invariants=data, **settings)
    model = report["configurations"]["plant_dynamics"]
    both = model["with_checks"]["invariants"]
    assert report["invariants"]["false_alarm_episodes"] == 1
    assert both["events"]["attacks_found"] == model["events"]["attacks_found"]
    assert both["events"]["false_alarm_episodes"] == model["events"]["false_alarm_episodes"] + 1
    assert both["setting"] == 1
    assert "with_checks" not in report["configurations"]["per_record"]
    without = evaluate_dataset(dataset, DETECTION, {"alpha": 1e-9}, **settings)
    assert "invariants" not in without["configurations"]["plant_dynamics"]["with_checks"]


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_with_an_invariant_file(hai_fixture, tmp_path, capsys):
    path = tmp_path / "invariants.json"
    path.write_text(json.dumps(INVARIANTS), encoding="utf-8")
    argv = ["evaluate", "--dataset", "hai", "--path", str(hai_fixture)]
    argv += ["--train-max-records", "3000", "--config", "per_record"]
    assert main.main([*argv, "--invariants", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["invariants"]["attacks_found"] == [1, 2, 3]
    # Without the option the report has no such part.
    assert main.main(argv) == 0
    assert "invariants" not in json.loads(capsys.readouterr().out)


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_refuses_a_bad_invariant_file(hai_fixture, tmp_path, capsys):
    argv = ["evaluate", "--dataset", "hai", "--path", str(hai_fixture), "--invariants"]
    assert main.main([*argv, str(tmp_path / "missing.json")]) == 2
    assert "Cannot use the invariant file" in capsys.readouterr().err
    path = tmp_path / "invariants.json"
    for text, message in (
        ("{not json", "Cannot use the invariant file"),
        ('{"invariants": [{"name": "a", "holds": "__import__(1)"}]}', "only the functions"),
        ('{"invariants": [{"name": "a", "holds": "p9_nope == 1"}]}', "is not a field"),
        ("[" * 100_000, "Cannot use the invariant file"),
    ):
        path.write_text(text, encoding="utf-8")
        assert main.main([*argv, str(path)]) == 2
        err = capsys.readouterr().err
        assert message in err and "Traceback" not in err
    assert main.main(["evaluate", "--invariants", str(path)]) == 2
    assert "--invariants needs --dataset" in capsys.readouterr().err


def test_a_subset_of_configurations_reports_the_full_runs_numbers(hai_fixture):
    """Each configuration is trained and evaluated on its own (#102)."""
    dataset = hai.load(str(hai_fixture))
    full = evaluate_dataset(dataset, DETECTION, {"alpha": "auto"}, train_max_records=4000)
    for name in ("per_record", "plant_dynamics"):
        alone = evaluate_dataset(
            dataset, DETECTION, {"alpha": "auto"}, train_max_records=4000, configurations=(name,)
        )
        assert list(alone["configurations"]) == [name]
        assert alone["configurations"][name] == full["configurations"][name]
        assert alone["dataset"] == full["dataset"]
        assert alone["parameters"] == full["parameters"]
    with pytest.raises(ValueError, match="Unknown configurations: nope"):
        evaluate_dataset(dataset, DETECTION, {"alpha": "auto"}, configurations=("nope",))


@pytest.mark.parametrize(
    "configuration", ["per_record", "history", "per_stage", "dynamics", "plant_dynamics"]
)
def test_records_built_in_chunks_equal_the_whole(hai_fixture, configuration):
    """Each piece carries the earlier records its history needs (#108)."""
    from protego_cps.evaluation import dataset_evaluation as de

    dataset = hai.load(str(hai_fixture))
    for source, features in model_definitions(dataset, configuration, 20).items():
        for frame in (dataset.train, dataset.test.reset_index(drop=True)):
            whole = de._records(frame, source, features)
            # Pieces smaller than the history (lags up to 30, rolling 20) and
            # boundaries inside and across the dataset's files.
            for size in (7, 25, 1000, 2999, 3001):
                pieces = list(de._chunks(frame, source, features, size))
                assert len(pieces) == -(-len(frame) // size)
                pd.testing.assert_frame_equal(pd.concat(pieces), whole)
            # Sampled in pieces, as the whole was sampled before.
            positions = np.linspace(0, len(whole) - 1, 500).round().astype(int)
            sampled = de._sampled_records(frame, source, features, 500)
            pd.testing.assert_frame_equal(sampled, whole.iloc[positions])
            assert de._sampled_records(frame, source, features, 10**9).equals(whole)


def test_frames_with_missing_readings_are_built_whole(hai_fixture):
    from protego_cps.evaluation import dataset_evaluation as de

    dataset = hai.load(str(hai_fixture))
    source, features = next(iter(model_definitions(dataset, "dynamics", 20).items()))
    frame = dataset.train.copy()
    frame.loc[frame.index[100], features.fields[0]] = np.nan
    (whole,) = de._chunks(frame, source, features, 50)
    pd.testing.assert_frame_equal(whole, de._records(frame, source, features))


def test_reports_do_not_depend_on_the_chunk_size(hai_fixture, monkeypatch):
    from protego_cps.evaluation import dataset_evaluation as de

    dataset = hai.load(str(hai_fixture))
    configurations = ("per_record", "history", "per_stage", "dynamics", "plant_dynamics")
    monkeypatch.setattr(de, "CHUNK_RECORDS", 10**9)
    whole = evaluate_dataset(
        dataset, DETECTION, {"alpha": "auto"}, train_max_records=4000, configurations=configurations
    )
    monkeypatch.setattr(de, "CHUNK_RECORDS", 37)
    chunked = evaluate_dataset(
        dataset, DETECTION, {"alpha": "auto"}, train_max_records=4000, configurations=configurations
    )
    assert chunked == whole


def test_configuration_names_are_one_list():
    from protego_cps.evaluation import dataset_configurations, dataset_evaluation

    assert dataset_evaluation.CONFIGURATIONS is dataset_configurations.CONFIGURATIONS
    # The module docstring describes each.
    for name in dataset_configurations.CONFIGURATIONS:
        assert f"- {name}:" in dataset_evaluation.__doc__


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_runs_the_chosen_configurations_in_report_order(hai_fixture, capsys):
    argv = ["evaluate", "--dataset", "hai", "--path", str(hai_fixture)]
    argv += ["--train-max-records", "3000"]
    argv += ["--config", "relations", "--config", "per_record", "--config", "relations"]
    assert main.main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert list(report["configurations"]) == ["per_record", "relations"]


@pytest.mark.usefixtures("restore_root_logging")
def test_unknown_or_misplaced_configurations_are_refused(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main.main(["evaluate", "--dataset", "hai", "--config", "nope"])
    assert exit_info.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice: 'nope'" in err and "plant_dynamics" in err
    assert main.main(["evaluate", "--config", "per_record"]) == 2
    assert "--config needs --dataset" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_on_a_dataset(hai_fixture, capsys):
    argv = [
        "evaluate",
        "--dataset",
        "hai",
        "--path",
        str(hai_fixture),
        "--train-max-records",
        "3000",
    ]
    assert main.main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["dataset"]["version"] == "21.03"
    assert report["parameters"]["train_max_records"] == 3000


@pytest.mark.usefixtures("restore_root_logging")
def test_evaluate_command_reports_dataset_problems(tmp_path, capsys):
    assert main.main(["evaluate", "--dataset", "batadal", "--path", str(tmp_path)]) == 2
    assert "Pass --download" in capsys.readouterr().err
    assert main.main(["evaluate", "--dataset", "hai", "--history"]) == 2


# Inputs for `evaluate --injected` from a dataset (scripts/injected_inputs.py)


def _injected_inputs():
    import importlib.util
    from pathlib import Path

    script = Path(__file__).parent.parent / "scripts" / "injected_inputs.py"
    spec = importlib.util.spec_from_file_location("injected_inputs", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_injected_inputs_hold_the_last_records_and_a_model_over_every_tag(hai_fixture, tmp_path):
    out = tmp_path / "inputs"
    arguments = ["--dataset", "hai", "--path", str(hai_fixture), "--out", str(out)]
    assert _injected_inputs().main([*arguments, "--last", "2000"]) == 0
    assert sorted(p.name for p in out.iterdir()) == [
        "application.csv",
        "features-per_record.json",
        "features-plant_dynamics.json",
        "network.csv",
        "sensor.csv",
    ]
    train = hai.load(str(hai_fixture)).train
    tags = ["p1_ft01", "p1_lit01", "p2_sit01"]
    sensor = pd.read_csv(out / "sensor.csv", parse_dates=["timestamp"])
    expected = train.tail(2000).reset_index(drop=True)
    assert (sensor["timestamp"] == expected["timestamp"]).all()
    # Written exactly, not rounded.
    assert (sensor[tags].to_numpy() == expected[tags].to_numpy()).all()
    assert "p1_const" not in sensor and set(sensor["source_id"]) == {"plant"}
    for layer in ("network", "application"):
        filler = pd.read_csv(out / f"{layer}.csv", parse_dates=["timestamp"])
        assert set(filler["source_id"]) == {"filler"}
        assert filler["timestamp"].min() == expected["timestamp"].min()
        assert filler["timestamp"].max() == expected["timestamp"].max()
    dynamics = parse_features((out / "features-plant_dynamics.json").read_text())["sensor"]
    values = parse_features((out / "features-per_record.json").read_text())["sensor"]
    dataset = hai.load(str(hai_fixture))
    assert dynamics == model_definitions(dataset, "plant_dynamics", 20)["plant"]
    assert set(values.fields) == set(tags) and not values.history and not values.relations
    # The same inputs again, byte for byte.
    first = {p.name: p.read_bytes() for p in out.iterdir()}
    assert _injected_inputs().main([*arguments, "--last", "2000"]) == 0
    assert {p.name: p.read_bytes() for p in out.iterdir()} == first


def test_injected_inputs_come_from_one_file_of_the_dataset(hai_fixture, tmp_path):
    out = tmp_path / "inputs"
    arguments = ["--dataset", "hai", "--path", str(hai_fixture), "--out", str(out)]
    # The fixture's two training files are a day apart: a gap no event may span.
    assert _injected_inputs().main([*arguments, "--last", "5000"]) == 0
    assert len(pd.read_csv(out / "sensor.csv")) == 3000


def test_injected_inputs_report_a_missing_dataset(tmp_path, capsys):
    arguments = ["--dataset", "hai", "--path", str(tmp_path), "--out", str(tmp_path / "out")]
    assert _injected_inputs().main(arguments) == 2
    assert "Pass --download" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_the_injected_command_runs_on_a_datasets_inputs(hai_fixture, tmp_path):
    import os
    import subprocess
    import sys

    out = tmp_path / "inputs"
    arguments = ["--dataset", "hai", "--path", str(hai_fixture), "--out", str(out)]
    assert _injected_inputs().main(arguments) == 0
    command = "import sys; from protego_cps.cli.main import main; sys.exit(main(sys.argv[1:]))"
    records = [f"--records={layer}={out / layer}.csv" for layer in main.LAYERS]
    result = subprocess.run(
        [sys.executable, "-c", command, "evaluate", "--injected", "--layer=sensor", *records],
        env={
            **os.environ,
            "DB_MOCK": "true",
            "LOG_FILE": "",
            "FEATURES_FILE": str(out / "features-plant_dynamics.json"),
            "CORRELATION_MIN_LAYERS": "1",
            "CORRELATION_WINDOW_SECONDS": "20",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["records"]["sensor"] == {"train": 2100, "test": 900}
    assert report["events"] > 0
    assert {e["source_id"] for e in report["injected"]} == {"plant"}


def test_injected_inputs_refuse_a_last_that_keeps_nothing(hai_fixture, tmp_path, capsys):
    arguments = ["--dataset", "hai", "--path", str(hai_fixture), "--out", str(tmp_path / "out")]
    with pytest.raises(SystemExit) as stopped:
        _injected_inputs().main([*arguments, "--last", "0"])
    assert stopped.value.code == 2
    assert "--last must be at least 1" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_a_configuration_of_several_models_has_no_single_definition():
    with pytest.raises(ValueError, match="No single definition for the configuration 'per_stage'"):
        feature_spec("per_stage", ["a", "b"])
