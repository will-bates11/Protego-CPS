# Local validation gate. CI runs the same targets.
# Requires the development install: pip install -e ".[dev]"

PYTHON ?= python

.PHONY: check ci format-check lint test integration audit docker format

check: format-check lint test audit

# Everything CI runs for the current interpreter, including the image build.
ci: check integration docker

format-check:
	$(PYTHON) -m ruff format --check .

lint:
	$(PYTHON) -m ruff check .

test:
	$(PYTHON) -m pytest --cov --cov-report=term

# Runs the integration tests against a throwaway PostgreSQL container bound
# to 127.0.0.1. The container is removed afterwards whatever the result.
PG_IMAGE ?= postgres:18.6@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722
PG_TEST_PORT ?= 55432
PG_TEST_CONTAINER = protego-cps-test-pg
PG_TEST_PASSWORD = protego-integration-test

integration:
	@docker rm -f $(PG_TEST_CONTAINER) >/dev/null 2>&1 || true
	docker run -d --rm --name $(PG_TEST_CONTAINER) \
		-e POSTGRES_USER=cps_user -e POSTGRES_DB=cps_data -e POSTGRES_PASSWORD=$(PG_TEST_PASSWORD) \
		-p 127.0.0.1:$(PG_TEST_PORT):5432 $(PG_IMAGE) >/dev/null
	@for i in $$(seq 1 60); do \
		docker exec $(PG_TEST_CONTAINER) pg_isready -h 127.0.0.1 -U cps_user -d cps_data >/dev/null 2>&1 && break; \
		sleep 1; \
	done
	TEST_DB_HOST=127.0.0.1 TEST_DB_PORT=$(PG_TEST_PORT) TEST_DB_PASSWORD=$(PG_TEST_PASSWORD) \
		$(PYTHON) -m pytest -m integration -p no:cacheprovider; \
		status=$$?; docker rm -f $(PG_TEST_CONTAINER) >/dev/null; exit $$status

audit:
	$(PYTHON) -m pip_audit --skip-editable

# Builds the image and checks that it runs as a non-root user, contains only
# the runtime directories in /app, and passes the validate, health and a
# short evaluate run.
docker:
	docker build -t protego-cps:ci .
	test "$$(docker run --rm protego-cps:ci id -u)" != "0"
	test "$$(docker run --rm protego-cps:ci ls -A /app | tr '\n' ' ')" = "logs models "
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-validate
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-health --skip-kafka
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps evaluate --windows 20 > /dev/null

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .
