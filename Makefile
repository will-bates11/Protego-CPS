# Local validation gate. CI runs the same targets.
# Requires the development install: pip install -e ".[dev]"

PYTHON ?= python

.PHONY: check ci format-check lint test audit docker format

check: format-check lint test audit

# Everything CI runs for the current interpreter, including the image build.
ci: check docker

format-check:
	$(PYTHON) -m ruff format --check .

lint:
	$(PYTHON) -m ruff check .

test:
	$(PYTHON) -m pytest --cov --cov-report=term

audit:
	$(PYTHON) -m pip_audit --skip-editable

# Builds the image and checks that it runs as a non-root user, contains only
# the runtime directories in /app, and passes the validate and health commands.
docker:
	docker build -t protego-cps:ci .
	test "$$(docker run --rm protego-cps:ci id -u)" != "0"
	test "$$(docker run --rm protego-cps:ci ls -A /app | tr '\n' ' ')" = "logs models "
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-validate
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-health

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .
