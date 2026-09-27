# Local validation gate. CI runs the same targets.
# Requires the development install: pip install -e ".[dev]"

PYTHON ?= python

.PHONY: check format-check lint test audit format

check: format-check lint test audit

format-check:
	$(PYTHON) -m ruff format --check .

lint:
	$(PYTHON) -m ruff check .

test:
	$(PYTHON) -m pytest --cov --cov-report=term

audit:
	$(PYTHON) -m pip_audit --skip-editable

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .
