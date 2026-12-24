# Contributing

## Setup

Python 3.11 to 3.15 is supported. Docker is needed for the tests (they start throwaway PostgreSQL and MQTT broker containers), the image checks and the dependency lock. The tests need Linux: on Windows, see "On Windows" below.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On Python 3.11, whose virtual environments come with an old setuptools, also run `pip install --upgrade setuptools`; otherwise the dependency audit in `make check` reports that copy.

## Validation

The Makefile is the source of truth; CI runs the same targets.

| Target | What it runs |
|--------|--------------|
| `make check` | Format check, lint, type check, tests with coverage, dependency audit |
| `make test` | Every test, including the PostgreSQL and MQTT tests against throwaway containers on `127.0.0.1` (ports 55432, 51883, 58883 and 58884), with coverage. A skipped test fails the run |
| `make integration` | Only the PostgreSQL tests, for quick iteration on storage code |
| `make unit` | The tests without Docker; the PostgreSQL and MQTT broker tests are skipped. Only for machines without Docker; it does not replace `make test` |
| `make docker` | Builds the image and checks it runs unprivileged, contains only runtime files and passes the validate, health and evaluate commands |
| `make lock-check` | Fails if `requirements.txt` or `requirements-mqtt.txt` no longer matches `pyproject.toml` |
| `make ci` | `make check`, `make lock-check` and `make docker`: everything CI runs except the image scan |
| `make check-container` | `make check` inside a Linux container, with only Docker needed on the host (see "On Windows") |
| `make ci-container` | `make ci` with `make check-container` in place of `make check` |
| `make image-scan` | After `make docker`: lists the image's packages with Syft and checks them with Grype against its vulnerability database (downloaded from `grype.anchore.io`); fails on a fixable high or critical vulnerability. Not part of `make ci`, since it needs that host; CI runs it on every push and weekly |
| `make format` | Applies the formatter |

Run `make ci` before pushing (on Windows, `make ci-container`). Do not skip, disable or weaken a test or a security check to get a change through; fix the cause, or open an issue explaining why it cannot be fixed yet.

### On Windows

The tests do not all pass when they run directly on Windows: some use Unix paths, file modes, signals or modules, and a skipped test fails the run. Run the gate in a Linux container instead, from Git Bash with Docker Desktop running:

```bash
mingw32-make ci-container
```

`mingw32-make` is GNU Make as MinGW-w64 installs it; any GNU Make works. Python is not needed on the host. The first run builds the development image from `Dockerfile.dev`. Later runs reuse the dependencies installed then until `pyproject.toml` changes; run `docker build --no-cache -f Dockerfile.dev -t protego-cps-dev:ci .` to install the newest allowed versions, as CI does on every run.

A virtual environment on Windows is still useful for an editor, `make format`, `make lint`, `make typecheck` and single test files.

## Sending a change

Fork the repository, make the change on a branch and open a pull request against `main`. For anything larger than a fix, open an issue first, so that the approach is agreed before the work is done. Say in the pull request what the change does and how it was tested. Contributions are accepted under the project's [MIT License](LICENSE).

## Dependencies

Runtime and development dependencies are declared in `pyproject.toml`. The container image installs from `requirements.txt`, a hash-pinned lock generated inside the Python 3.15 image, and the MQTT bridge's image from `requirements-mqtt.txt`, generated the same way:

- After changing dependencies in `pyproject.toml`, run `make lock` and commit both locks.
- `make lock-upgrade` moves every pin to the newest allowed version; run `make ci` afterwards.
- Add a dependency only when the standard library or an existing dependency cannot reasonably do the job.
- The image scanners (`SYFT_IMAGE`, `GRYPE_IMAGE` in the Makefile) are pinned by digest, and Dependabot does not see them. To update them, take a release at least two weeks old, pin its digest, check that Grype's bundled Syft version matches the Syft pin (`docker run --rm <grype image> version`), and run `make docker image-scan`.

### Image scan exceptions

A high or critical vulnerability with a fix fails `make image-scan`; the fix is usually a newer base image (Dependabot proposes base image digests weekly) or a newer package. When a vulnerability cannot be fixed yet, or does not apply to the image, add an exception to `security/image-scan-exceptions.json`:

```json
{"exceptions": [{"vulnerability": "CVE-2026-12345", "package": "libexample1",
                 "reason": "Why it is accepted, and what would end the exception",
                 "expires": "2027-01-31"}]}
```

Every field is required, the vulnerability is a CVE or GHSA id, and the package name is matched exactly. The exception holds through its `expires` day (UTC), after which the scan fails again until it is renewed after review or removed, so keep the date close (a few weeks). The exception and its reason appear in the scan's report.

## Database migrations

The schema is created and changed only by the SQL files in `src/protego_cps/storage/migrations/`.

- Add a new file named `NNNN_short_description.sql` with the next number; never edit a migration that has been pushed.
- Each migration runs in its own transaction under an advisory lock, so do not use statements that cannot run in a transaction (for example `CREATE INDEX CONCURRENTLY`). A failing migration is rolled back completely.
- Keep migrations backwards compatible with existing rows (defaults for new columns) and make them idempotent where PostgreSQL allows (`IF NOT EXISTS`).
- Add or extend an integration test in `tests/test_postgres_storage.py`.
- A migration that adds a table, or a storage method that uses a table in a new way, must also update the grants in `src/protego_cps/storage/roles.sql`, the expected privileges in `tests/test_database_roles.py`, and the checks in `scripts/check-compose-roles.sh`.

## Code

- Treat Kafka messages and all other external input as untrusted, and handle malformed input without stopping long-running processes.
- Never log secrets or message contents.
- Add tests with every change; tests must not need network access unless marked `integration`.
- Keep changes focused; unrelated refactoring belongs in its own change.

## Documentation

Update README.md and the guide the change belongs to (DEPLOYMENT.md for deployment and operations, docs/DETECTION.md for the models and checks, docs/EVALUATION.md and docs/RESULTS.md for measured results), and keep "Status and Known Limitations" in the README accurate: say plainly whether a behaviour is implemented, experimental or planned. Record notable changes under "Unreleased" in CHANGELOG.md.

Do not use the em dash character (U+2014) anywhere in the repository, including commit messages. Check with:

```bash
git grep -n $'\u2014'
```

## Releases

Between releases the version on `main` is the next one with `.dev0`, so that a build of `main` never claims to be a release (alerts in CEF and the provenance of models carry the version). To release version X.Y.Z:

1. In `pyproject.toml`, set the version to X.Y.Z.
2. In `CHANGELOG.md`, rename "Unreleased" to `[X.Y.Z] - <date>` and add an empty "Unreleased" above it. At the end of the file, link `[X.Y.Z]` to its release and compare `[Unreleased]` with `vX.Y.Z`. Update "Supported versions" in `SECURITY.md`.
3. Run `make ci` and `make image-scan`, then commit as "Release X.Y.Z" and push.
4. Tag that commit and push the tag: `git tag -a vX.Y.Z -m "Release X.Y.Z"`, `git push origin vX.Y.Z`.
5. Create the GitHub release from the tag, with the version's section of `CHANGELOG.md` as its text: `gh release create vX.Y.Z --verify-tag --title X.Y.Z --notes-file <file>`.
6. Set the version in `pyproject.toml` to the next one with `.dev0`, commit and push.

Container images are not published.

## Issues

Report bugs and propose features through GitHub issues, with enough detail to act on: what happens, what should happen, how to reproduce, and the affected configuration. Report security problems privately as described in [SECURITY.md](SECURITY.md). Every known problem should be either fixed or tracked in an issue rather than left as a TODO comment.
