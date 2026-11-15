# Local validation gate. CI runs the same targets.
# Requires the development install: pip install -e ".[dev]"

PYTHON ?= python

.PHONY: check ci format-check lint typecheck test unit integration audit docker lock lock-upgrade lock-check format

check: format-check lint typecheck test audit

# Everything CI runs for the current interpreter, including the image build.
ci: check lock-check docker

format-check:
	$(PYTHON) -m ruff format --check .

lint:
	$(PYTHON) -m ruff check .

typecheck:
	$(PYTHON) -m mypy

# The database tests run against a throwaway PostgreSQL container bound to
# 127.0.0.1, removed afterwards whatever the result. Needs Docker.
PG_IMAGE ?= postgres:18.6@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722
PG_TEST_PORT ?= 55432
PG_TEST_CONTAINER = protego-cps-test-pg
PG_TEST_PASSWORD = protego-integration-test

# Runs pytest with $(1) as arguments while the PostgreSQL container is up.
# TEST_NO_SKIPS turns any skipped test into a failure, so a missing database
# can never pass silently.
define with_postgres
@docker rm -f $(PG_TEST_CONTAINER) >/dev/null 2>&1 || true
docker run -d --rm --name $(PG_TEST_CONTAINER) \
	-e POSTGRES_USER=cps_user -e POSTGRES_DB=cps_data -e POSTGRES_PASSWORD=$(PG_TEST_PASSWORD) \
	-p 127.0.0.1:$(PG_TEST_PORT):5432 $(PG_IMAGE) >/dev/null
@ready=0; for i in $$(seq 1 60); do \
	docker exec $(PG_TEST_CONTAINER) pg_isready -h 127.0.0.1 -U cps_user -d cps_data >/dev/null 2>&1 \
		&& ready=1 && break; \
	sleep 1; \
done; \
if [ $$ready -ne 1 ]; then docker rm -f $(PG_TEST_CONTAINER) >/dev/null; echo "PostgreSQL did not start"; exit 1; fi
TEST_NO_SKIPS=1 TEST_DB_HOST=127.0.0.1 TEST_DB_PORT=$(PG_TEST_PORT) TEST_DB_PASSWORD=$(PG_TEST_PASSWORD) \
	$(PYTHON) -m pytest -p no:cacheprovider $(1); \
	status=$$?; docker rm -f $(PG_TEST_CONTAINER) >/dev/null; exit $$status
endef

# Every test, including the database tests, with coverage. Nothing may be skipped.
test:
	$(call with_postgres,--cov --cov-report=term)

# Only the database tests, for quick iteration on storage code.
integration:
	$(call with_postgres,-m integration)

# Tests that need no Docker; the database tests are skipped. Not part of
# `check` or `ci`: use it only where Docker is unavailable.
unit:
	$(PYTHON) -m pytest --cov --cov-report=term

audit:
	$(PYTHON) -m pip_audit --skip-editable
	$(PYTHON) -m pip_audit --strict --disable-pip --require-hashes -r requirements.txt

# requirements.txt pins every runtime and build dependency with hashes for the
# image (Linux, Python 3.14). It is generated inside that image so the pins
# match it on any development platform. DOCKER_LOCK_ARGS passes extra
# `docker run` options, for example a proxy.
LOCK_IMAGE ?= python:3.14.10-slim@sha256:3cabfd7d7aaf394e6040e79fa1eec6ca1c52b74ed9188650472695d9a9326999
PIP_TOOLS_VERSION ?= 7.6.1
DOCKER_LOCK_ARGS ?=
LOCK_COMPILE = pip-compile --quiet --generate-hashes --allow-unsafe --all-build-deps --strip-extras --output-file requirements.txt pyproject.toml
define run_lock
docker run --rm $(DOCKER_LOCK_ARGS) -v "$(CURDIR)":/src:ro $(LOCK_IMAGE) sh -c \
	'pip install --quiet --root-user-action=ignore --disable-pip-version-check pip-tools==$(PIP_TOOLS_VERSION) >/dev/null \
	 && cp -r /src /work && cd /work && rm -rf src/*.egg-info && $(LOCK_COMPILE) $(1) >&2 && cat requirements.txt'
endef

# Regenerate after changing dependencies in pyproject.toml; existing pins are kept.
lock:
	$(call run_lock,) > requirements.txt.new && mv requirements.txt.new requirements.txt

# Move every pin to the newest version pyproject.toml allows.
lock-upgrade:
	$(call run_lock,--upgrade) > requirements.txt.new && mv requirements.txt.new requirements.txt

# Fails when requirements.txt no longer matches pyproject.toml.
lock-check:
	$(call run_lock,) | diff -u requirements.txt - && echo "requirements.txt is in sync"

# Builds the image and checks that it runs as a non-root user, contains only
# the runtime directories in /app, and passes the validate, health and a
# short evaluate run.
docker:
	docker build --build-arg PROTEGO_BUILD_COMMIT="$$(git rev-parse HEAD 2>/dev/null)" -t protego-cps:ci .
	test "$$(docker run --rm protego-cps:ci id -u)" != "0"
	test "$$(docker run --rm protego-cps:ci ls -A /app | tr '\n' ' ')" = "keys logs models stix "
	test "$$(docker run --rm protego-cps:ci stat -c '%u %a' /app/stix)" = "10001 700"
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-validate
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-health --skip-kafka
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps evaluate --windows 20 > /dev/null

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .
