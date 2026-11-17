"""
Turn the image scan's dated exceptions into Grype ignore rules (issue #103).

`make image-scan` fails on a fixable high or critical vulnerability in the
image. A vulnerability that cannot be fixed yet, or does not apply, can be
excepted in security/image-scan-exceptions.json:

    {
      "exceptions": [
        {
          "vulnerability": "CVE-2026-12345",
          "package": "libexample1",
          "reason": "Why it is accepted, and what would end the exception",
          "expires": "2027-01-31"
        }
      ]
    }

Every field is required. Grype's own ignore rules cannot expire, so this
script checks the file and writes the rules: an exception that has expired
(its last day was before today, UTC) fails the scan until it is renewed or
removed, so none outlives its review. A malformed file fails too.

Usage: image_scan_exceptions.py EXCEPTIONS_FILE [--today YYYY-MM-DD]
Writes the Grype configuration (JSON, which is also YAML) to stdout. Exit 0
when every exception is valid and current, 1 otherwise, with the reasons on
stderr. Standard library only, so it runs before anything is installed.
"""

import argparse
import json
import re
import sys
from datetime import UTC, date, datetime

# CVE and GitHub advisory ids, the forms Grype reports for Debian and Python packages.
VULNERABILITY_ID = re.compile(r"(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})")
# Debian and Python package names.
PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}")
FIELDS = ("vulnerability", "package", "reason", "expires")
MAX_FILE_BYTES = 256 * 1024
MAX_EXCEPTIONS = 500


class ExceptionsError(ValueError):
    """The exceptions file is unusable; the message says why."""


def _entry(index, item, today):
    where = f"exceptions[{index}]"
    if not isinstance(item, dict) or set(item) != set(FIELDS):
        raise ExceptionsError(f"{where} must have exactly the fields {', '.join(FIELDS)}")
    vulnerability, package, reason, expires = (item[name] for name in FIELDS)
    if not isinstance(vulnerability, str) or not VULNERABILITY_ID.fullmatch(vulnerability):
        raise ExceptionsError(f"{where}.vulnerability must be a CVE or GHSA id")
    if not isinstance(package, str) or not PACKAGE_NAME.fullmatch(package):
        raise ExceptionsError(f"{where}.package must be a package name")
    if not isinstance(reason, str) or not reason.strip():
        raise ExceptionsError(f"{where}.reason must say why the vulnerability is accepted")
    try:
        last_day = date.fromisoformat(expires) if isinstance(expires, str) else None
    except ValueError:
        last_day = None
    if last_day is None or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires):
        raise ExceptionsError(f"{where}.expires must be a date, YYYY-MM-DD")
    expired = last_day < today
    return expired, {
        "vulnerability": vulnerability,
        # Grype matches package names as regular expressions: match this one exactly.
        "package": {"name": f"^{re.escape(package)}$"},
        "reason": f"{reason.strip()} (excepted until {expires})",
    }


def grype_config(text: str, today: date) -> tuple[dict, list[str]]:
    """
    Check the exceptions and build Grype's configuration from the current ones.
    :return: (the configuration, a message per expired exception).
    :raises ExceptionsError: If the file is malformed.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ExceptionsError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict) or set(data) != {"exceptions"}:
        raise ExceptionsError('must be an object with only "exceptions"')
    items = data["exceptions"]
    if not isinstance(items, list) or len(items) > MAX_EXCEPTIONS:
        raise ExceptionsError(f'"exceptions" must be a list of at most {MAX_EXCEPTIONS}')
    rules, expired, seen = [], [], set()
    for index, item in enumerate(items):
        is_expired, rule = _entry(index, item, today)
        key = (item["vulnerability"], item["package"])
        if key in seen:
            raise ExceptionsError(f"exceptions[{index}] repeats {key[0]} in {key[1]}")
        seen.add(key)
        if is_expired:
            expired.append(
                f"the exception for {key[0]} in {key[1]} expired after {item['expires']}: "
                "fix the vulnerability, or review the exception and renew it"
            )
        else:
            rules.append(rule)
    return {"ignore": rules}, expired


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    parser.add_argument("exceptions", help="the exceptions file (JSON)")
    parser.add_argument("--today", type=date.fromisoformat, help="the date to check against")
    args = parser.parse_args(argv)
    today = args.today or datetime.now(UTC).date()
    try:
        with open(args.exceptions, "rb") as f:
            raw = f.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise ExceptionsError(f"larger than {MAX_FILE_BYTES} bytes")
        config, expired = grype_config(raw.decode("utf-8"), today)
    except OSError as e:
        print(f"{args.exceptions}: cannot be read ({e.strerror})", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print(f"{args.exceptions}: not UTF-8", file=sys.stderr)
        return 1
    except ExceptionsError as e:
        print(f"{args.exceptions}: {e}", file=sys.stderr)
        return 1
    for message in expired:
        print(f"{args.exceptions}: {message}", file=sys.stderr)
    json.dump(config, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 1 if expired else 0


if __name__ == "__main__":
    sys.exit(main())
