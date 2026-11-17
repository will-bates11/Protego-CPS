"""The image scan's dated exceptions, turned into Grype ignore rules (issue #103)."""

import importlib.util
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "image_scan_exceptions.py"
_spec = importlib.util.spec_from_file_location("image_scan_exceptions", SCRIPT)
assert _spec is not None and _spec.loader is not None
exceptions = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(exceptions)

TODAY = date(2026, 11, 17)
ENTRY = {
    "vulnerability": "CVE-2026-12345",
    "package": "libssl3t64",
    "reason": "No fixed package in Debian 13 yet; the image does not use the affected API",
    "expires": "2026-12-31",
}


def _config(*entries, today=TODAY):
    return exceptions.grype_config(json.dumps({"exceptions": list(entries)}), today)


def test_the_repository_file_is_well_formed():
    # Expiry is the scan's to enforce, not the test suite's: checked as of a
    # date before any exception, so the tests do not start failing on a date.
    text = (ROOT / "security" / "image-scan-exceptions.json").read_text(encoding="utf-8")
    config, expired = exceptions.grype_config(text, date.min)
    assert expired == [] and isinstance(config["ignore"], list)


def test_an_exception_becomes_an_exact_ignore_rule():
    config, expired = _config(ENTRY)
    assert expired == []
    (rule,) = config["ignore"]
    assert rule["vulnerability"] == "CVE-2026-12345"
    assert rule["reason"].endswith("(excepted until 2026-12-31)")
    # Grype matches names as regular expressions: only this package matches.
    name = re.compile(rule["package"]["name"])
    assert name.search("libssl3t64")
    assert not name.search("libssl3t64-dev") and not name.search("xlibssl3t64")
    dotted = _config({**ENTRY, "package": "python3.13"})[0]["ignore"][0]["package"]["name"]
    assert re.search(dotted, "python3.13") and not re.search(dotted, "python3x13")


def test_an_exception_holds_through_its_last_day_and_then_fails():
    assert _config(ENTRY, today=date(2026, 12, 31)) == (_config(ENTRY)[0], [])
    config, expired = _config(ENTRY, today=date(2027, 1, 1))
    assert config["ignore"] == []
    (message,) = expired
    assert "CVE-2026-12345 in libssl3t64 expired after 2026-12-31" in message


def test_github_advisory_ids_are_accepted():
    config, _ = _config({**ENTRY, "vulnerability": "GHSA-xvch-5gv4-984h", "package": "requests"})
    assert config["ignore"][0]["vulnerability"] == "GHSA-xvch-5gv4-984h"


@pytest.mark.parametrize(
    "change, message",
    [
        ({"vulnerability": "cve-2026-12345"}, "must be a CVE or GHSA id"),
        ({"vulnerability": "CVE-2026-1"}, "must be a CVE or GHSA id"),
        ({"vulnerability": ".*"}, "must be a CVE or GHSA id"),
        ({"package": ".*"}, "must be a package name"),
        ({"package": ""}, "must be a package name"),
        ({"package": 3}, "must be a package name"),
        ({"reason": "   "}, "must say why"),
        ({"expires": "2026-02-30"}, "must be a date"),
        ({"expires": "31/12/2026"}, "must be a date"),
        ({"expires": "2026-12-31T00:00"}, "must be a date"),
        ({"expires": 20261231}, "must be a date"),
        ({"note": "extra"}, "exactly the fields"),
    ],
)
def test_malformed_exceptions_are_refused(change, message):
    with pytest.raises(exceptions.ExceptionsError, match=message):
        _config({**ENTRY, **change})


def test_a_missing_field_is_refused():
    entry = {key: value for key, value in ENTRY.items() if key != "reason"}
    with pytest.raises(exceptions.ExceptionsError, match="exactly the fields"):
        _config(entry)


@pytest.mark.parametrize(
    "text, message",
    [
        ("{", "not valid JSON"),
        ("[]", 'only "exceptions"'),
        ('{"exceptions": [], "other": 1}', 'only "exceptions"'),
        ('{"exceptions": {}}', "must be a list"),
    ],
)
def test_a_malformed_file_is_refused(text, message):
    with pytest.raises(exceptions.ExceptionsError, match=message):
        exceptions.grype_config(text, TODAY)


def test_a_repeated_exception_is_refused():
    with pytest.raises(exceptions.ExceptionsError, match="repeats CVE-2026-12345 in libssl3t64"):
        _config(ENTRY, {**ENTRY, "expires": "2027-01-31"})


def _run(path, *args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_command_writes_the_configuration_and_exits_0(tmp_path):
    path = tmp_path / "exceptions.json"
    path.write_text(json.dumps({"exceptions": [ENTRY]}), encoding="utf-8")
    result = _run(path, "--today", "2026-11-17")
    assert result.returncode == 0 and result.stderr == ""
    assert json.loads(result.stdout)["ignore"][0]["vulnerability"] == "CVE-2026-12345"


def test_the_command_fails_on_an_expired_or_malformed_or_missing_file(tmp_path):
    path = tmp_path / "exceptions.json"
    path.write_text(json.dumps({"exceptions": [ENTRY]}), encoding="utf-8")
    expired = _run(path, "--today", "2027-01-01")
    assert expired.returncode == 1 and "expired after 2026-12-31" in expired.stderr
    path.write_text('{"exceptions": [{}]}', encoding="utf-8")
    malformed = _run(path)
    assert malformed.returncode == 1 and "exactly the fields" in malformed.stderr
    assert malformed.stdout == ""
    missing = _run(tmp_path / "absent.json")
    assert missing.returncode == 1 and "cannot be read" in missing.stderr
    path.write_bytes(b"\xff\xfe")
    assert "not UTF-8" in _run(path).stderr
    path.write_bytes(b" " * (exceptions.MAX_FILE_BYTES + 1))
    assert "larger than" in _run(path).stderr
