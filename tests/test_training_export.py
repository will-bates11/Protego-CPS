"""Exported training records keep a model verifiable after pruning (#78)."""

import gzip
import hashlib
import json
import os
import stat

import pytest
from test_provenance import NOW, _history, model_dir  # noqa: F401 (fixture)

from protego_cps import provenance
from protego_cps.cli import main
from protego_cps.detection.anomaly_detection import load_signed_bundle, model_path
from protego_cps.layers import FIELDS


@pytest.fixture
def exported(storage, model_dir, trainer_keys, tmp_path):  # noqa: F811
    """Models trained with their training records exported, then the records pruned."""
    export_dir = tmp_path / "exports"
    _history(storage)
    main.train_models(
        storage,
        main.trainer_signer(),
        now=NOW,
        model_dir=str(model_dir),
        export_dir=str(export_dir),
    )
    storage.clear()
    path = model_path(str(model_dir), "sensor")
    return path, provenance.export_path(str(export_dir), path)


def lines(path):
    with gzip.open(path, "rb") as f:
        return f.read().splitlines(keepends=True)


def rewrite(path, content):
    with gzip.open(path, "wb") as f:
        f.write(b"".join(content))


def run(argv, capsys):
    code = main.main(argv)
    return code, json.loads(capsys.readouterr().out)


# Writing


def test_the_export_is_what_the_signed_digest_covers(exported):
    model, export = exported
    assert os.path.basename(export) == "sensor_model" + provenance.EXPORT_SUFFIX
    keys = main.verification_keys(signer=main.trainer_signer())
    data = load_signed_bundle(model, trusted_keys=keys)["provenance"]["data"]
    content = b"".join(lines(export))
    assert hashlib.sha256(content).hexdigest() == data["sha256"]
    assert len(lines(export)) == data["used"] + 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_the_export_is_readable_by_its_owner_only(exported):
    _, export = exported
    assert stat.S_IMODE(os.stat(export).st_mode) == 0o600


def test_writing_the_same_records_gives_the_same_file(tmp_path, storage):
    _history(storage)
    records = storage.fetch_records("sensor")
    fields = list(FIELDS["sensor"])
    first, second = tmp_path / "a.gz", tmp_path / "b.gz"
    assert provenance.write_training_data(str(first), records, fields) == (
        provenance.write_training_data(str(second), records, fields)
    )
    assert first.read_bytes() == second.read_bytes()
    assert provenance.data_digest(records, fields) == provenance.write_training_data(
        str(first), records, fields
    )


# Using it after pruning


@pytest.mark.usefixtures("restore_root_logging")
def test_verify_model_uses_an_export_after_pruning(exported, capsys):
    model, export = exported
    code, report = run(["verify-model", model], capsys)
    assert code == 3 and report["status"] == "unavailable"
    code, report = run(["verify-model", model, "--training-data", export], capsys)
    assert code == 0 and report["status"] == "unchanged"
    assert "match the model's signed data digest" in report["detail"]


@pytest.mark.usefixtures("restore_root_logging")
def test_reproduce_from_an_export_is_identical(exported, capsys):
    model, export = exported
    code, report = run(["train", "--reproduce", model, "--training-data", export], capsys)
    assert code == 0 and report["status"] == "identical"
    assert report["scores_identical"] and report["calibration_identical"]
    assert report["training_range_identical"] and report["repeats_identical"]


def edited_value(content):
    record = json.loads(content[5])
    record[3][0] = repr(float(record[3][0]) + 0.001)
    return [*content[:5], json.dumps(record, separators=(",", ":")).encode() + b"\n", *content[6:]]


@pytest.mark.usefixtures("restore_root_logging")
@pytest.mark.parametrize(
    ("edit", "reason"),
    [
        (edited_value, "does not match the model's signed data digest"),
        (lambda c: c[:-1], "holds 199 records"),
        (lambda c: [*c, c[-1]], "more than the 200 records"),
        (lambda c: [b"something else\n", *c[1:]], "not a training data export"),
        (lambda c: [c[0], b'["x"]\n', *c[2:]], "malformed"),
    ],
)
def test_an_edited_export_is_refused(exported, capsys, edit, reason):
    model, export = exported
    rewrite(export, edit(lines(export)))
    code, report = run(["verify-model", model, "--training-data", export], capsys)
    assert code == 1 and report["status"] == "invalid"
    assert "is refused" in report["detail"] and reason in report["detail"]
    code, report = run(["train", "--reproduce", model, "--training-data", export], capsys)
    assert code == 1 and report["status"] == "invalid"


@pytest.mark.usefixtures("restore_root_logging")
def test_an_unreadable_or_oversized_export_is_handled(exported, capsys, monkeypatch, tmp_path):
    model, export = exported
    junk = tmp_path / "junk.gz"
    junk.write_bytes(b"not gzip at all")
    code, report = run(["verify-model", model, "--training-data", str(junk)], capsys)
    assert code == 1 and "not a readable gzip file" in report["detail"]
    code, report = run(["verify-model", model, "--training-data", str(tmp_path / "x")], capsys)
    assert code == 3 and report["status"] == "unavailable"
    # Above the header line (29 bytes), below a record's.
    monkeypatch.setattr(provenance, "MAX_LINE_BYTES", 40)
    code, report = run(["verify-model", model, "--training-data", export], capsys)
    assert code == 1 and "too long" in report["detail"]


# Options


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_the_export_is_kept_out_of_the_model_directory(model_dir, capsys):  # noqa: F811
    assert main.main(["train", "--export-training-data", str(model_dir)]) == 2
    assert main.main(["train", "--export-training-data", str(model_dir / "sub")]) == 2
    assert "outside MODEL_DIR" in capsys.readouterr().err


@pytest.mark.usefixtures("restore_root_logging", "trainer_keys")
def test_training_data_needs_reproduce(capsys):
    assert main.main(["train", "--training-data", "x"]) == 2
    assert "--training-data needs --reproduce" in capsys.readouterr().err
