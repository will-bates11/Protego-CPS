# Local validation gate. CI runs the same targets.
# Requires the development install: pip install -e ".[dev]"

PYTHON ?= python

# On Windows, Git's shell would rewrite container paths such as /app to
# Windows ones in the arguments of docker. No effect elsewhere.
export MSYS_NO_PATHCONV = 1

.PHONY: check ci check-container ci-container format-check lint typecheck test unit integration audit docker image-scan lock lock-upgrade lock-check format

check: format-check lint typecheck test audit

# Everything CI runs for the current interpreter, including the image build.
ci: check lock-check docker

# The same gate with the Python checks in a Linux container, for machines the
# tests do not run on directly (Windows). Needs only Docker, a POSIX shell and
# make on the host.
ci-container: check-container lock-check docker

check-container:
	PG_IMAGE=$(PG_IMAGE) MQTT_IMAGE=$(MQTT_IMAGE) sh scripts/check-container.sh

format-check:
	$(PYTHON) -m ruff format --check .

lint:
	$(PYTHON) -m ruff check .

typecheck:
	$(PYTHON) -m mypy

# The database tests run against a throwaway PostgreSQL container bound to
# 127.0.0.1, removed afterwards whatever the result. Needs Docker.
PG_IMAGE ?= postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
PG_TEST_PORT ?= 55432
PG_TEST_CONTAINER = protego-cps-test-pg
PG_TEST_PASSWORD = protego-integration-test

# The MQTT bridge tests (issue #112) run against a throwaway Eclipse Mosquitto
# broker, configured by tests/mqtt_broker.py with test certificates.
MQTT_IMAGE ?= eclipse-mosquitto:2.0.22@sha256:81a6193ae693942a3231cd3ac52875b02b7e3a19da671b2fb4b55cc874c5b279
MQTT_TEST_CONTAINER = protego-cps-test-mqtt
MQTT_TEST_DIR = $(CURDIR)/build/mqtt-test
MQTT_TLS_PORT ?= 58883
MQTT_CERT_PORT ?= 58884
MQTT_PLAIN_PORT ?= 51883

# Runs pytest with $(1) as arguments while the PostgreSQL and MQTT containers
# are up. TEST_NO_SKIPS turns any skipped test into a failure, so a missing
# database or broker can never pass silently.
define with_postgres
@docker rm -f $(PG_TEST_CONTAINER) $(MQTT_TEST_CONTAINER) >/dev/null 2>&1 || true
rm -rf $(MQTT_TEST_DIR) && $(PYTHON) tests/mqtt_broker.py $(MQTT_TEST_DIR)
docker run -d --rm --name $(MQTT_TEST_CONTAINER) -v $(MQTT_TEST_DIR):/mosquitto/config \
	-p 127.0.0.1:$(MQTT_TLS_PORT):8883 -p 127.0.0.1:$(MQTT_CERT_PORT):8884 \
	-p 127.0.0.1:$(MQTT_PLAIN_PORT):1883 $(MQTT_IMAGE) \
	sh -c 'mosquitto_passwd -U /mosquitto/config/passwd && exec mosquitto -c /mosquitto/config/mosquitto.conf' >/dev/null
docker run -d --rm --name $(PG_TEST_CONTAINER) \
	-e POSTGRES_USER=cps_user -e POSTGRES_DB=cps_data -e POSTGRES_PASSWORD=$(PG_TEST_PASSWORD) \
	-p 127.0.0.1:$(PG_TEST_PORT):5432 $(PG_IMAGE) >/dev/null
@ready=0; for i in $$(seq 1 60); do \
	docker exec $(PG_TEST_CONTAINER) pg_isready -h 127.0.0.1 -U cps_user -d cps_data >/dev/null 2>&1 \
		&& ready=1 && break; \
	sleep 1; \
done; \
if [ $$ready -ne 1 ]; then docker rm -f $(PG_TEST_CONTAINER) $(MQTT_TEST_CONTAINER) >/dev/null; echo "PostgreSQL did not start"; exit 1; fi
@ready=0; for i in $$(seq 1 30); do \
	docker logs $(MQTT_TEST_CONTAINER) 2>&1 | grep -q 'running' && ready=1 && break; \
	sleep 1; \
done; \
if [ $$ready -ne 1 ]; then docker logs $(MQTT_TEST_CONTAINER); docker rm -f $(PG_TEST_CONTAINER) $(MQTT_TEST_CONTAINER) >/dev/null; echo "Mosquitto did not start"; exit 1; fi
TEST_NO_SKIPS=1 TEST_DB_HOST=127.0.0.1 TEST_DB_PORT=$(PG_TEST_PORT) TEST_DB_PASSWORD=$(PG_TEST_PASSWORD) \
	TEST_MQTT_HOST=127.0.0.1 TEST_MQTT_DIR=$(MQTT_TEST_DIR) TEST_MQTT_TLS_PORT=$(MQTT_TLS_PORT) \
	TEST_MQTT_CERT_PORT=$(MQTT_CERT_PORT) TEST_MQTT_PLAIN_PORT=$(MQTT_PLAIN_PORT) \
	$(PYTHON) -m pytest -p no:cacheprovider $(1); \
	status=$$?; docker rm -f $(PG_TEST_CONTAINER) $(MQTT_TEST_CONTAINER) >/dev/null; exit $$status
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
	$(PYTHON) -m pip_audit --strict --disable-pip --require-hashes -r requirements-mqtt.txt

# requirements.txt pins every runtime and build dependency with hashes for the
# image (Linux, Python 3.15). It is generated inside that image so the pins
# match it on any development platform. DOCKER_LOCK_ARGS passes extra
# `docker run` options, for example a proxy.
# Only what the build reads is copied: a virtual environment in the repository
# takes minutes to copy from a Windows host.
LOCK_IMAGE ?= python:3.15.3-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
PIP_TOOLS_VERSION ?= 7.6.1
DOCKER_LOCK_ARGS ?=
# $(1): extra pip-compile options; $(2): the lock file. The MQTT bridge's lock
# (requirements-mqtt.txt, the core plus the "mqtt" extra) starts from the
# core's pins, so both pin the core alike.
LOCK_COMPILE = pip-compile --quiet --generate-hashes --allow-unsafe --all-build-deps --strip-extras
define run_lock
docker run --rm $(DOCKER_LOCK_ARGS) -v "$(CURDIR)":/src:ro $(LOCK_IMAGE) sh -c \
	'pip install --quiet --root-user-action=ignore --disable-pip-version-check pip-tools==$(PIP_TOOLS_VERSION) >/dev/null \
	 && mkdir /work && cd /src && cp -r pyproject.toml README.md LICENSE requirements*.txt src /work \
	 && cd /work && rm -rf src/*.egg-info \
	 && { [ -f $(2) ] || cp requirements.txt $(2); } \
	 && $(LOCK_COMPILE) $(1) --output-file $(2) pyproject.toml >&2 && cat $(2)'
endef

# Regenerate after changing dependencies in pyproject.toml; existing pins are kept.
lock:
	$(call run_lock,,requirements.txt) > requirements.txt.new && mv requirements.txt.new requirements.txt
	$(call run_lock,--extra mqtt,requirements-mqtt.txt) > requirements-mqtt.txt.new && mv requirements-mqtt.txt.new requirements-mqtt.txt

# Move every pin to the newest version pyproject.toml allows.
lock-upgrade:
	$(call run_lock,--upgrade,requirements.txt) > requirements.txt.new && mv requirements.txt.new requirements.txt
	rm -f requirements-mqtt.txt
	$(call run_lock,--extra mqtt,requirements-mqtt.txt) > requirements-mqtt.txt.new && mv requirements-mqtt.txt.new requirements-mqtt.txt

# Fails when a lock no longer matches pyproject.toml.
lock-check:
	$(call run_lock,,requirements.txt) | diff -u requirements.txt - && echo "requirements.txt is in sync"
	$(call run_lock,--extra mqtt,requirements-mqtt.txt) | diff -u requirements-mqtt.txt - && echo "requirements-mqtt.txt is in sync"

COMPOSE_CHECK = DB_PASSWORD=x KAFKA_SASL_PASSWORD=x KAFKA_KEYSTORE_PASSWORD=x \
	MQTT_BRIDGE_CONFIG_DIR=./examples/mqtt-bridge
HARDENED = --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges -e DB_MOCK=true -e LOG_FILE=

# Builds the image and checks that it runs as a non-root user, contains only
# the runtime directories in /app, and passes the validate, health and a
# short evaluate run.
docker:
	docker build --build-arg PROTEGO_BUILD_COMMIT="$$(git rev-parse HEAD 2>/dev/null)" -t protego-cps:ci .
	test "$$(docker run --rm protego-cps:ci id -u)" != "0"
	test "$$(docker run --rm protego-cps:ci ls -A /app | tr '\n' ' ')" = "keys logs models state stix "
	test "$$(docker run --rm protego-cps:ci stat -c '%u %a' /app/state /app/stix | sort -u)" = "10001 700"
	test "$$(docker run --rm protego-cps:ci ls /app/keys/db | tr '\n' ' ')" = "detect ingest prune train view "
	test "$$(docker run --rm protego-cps:ci sh -c 'stat -c "%u %a" /app/keys/db/*' | sort -u)" = "10001 700"
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-validate
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-health --skip-kafka
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps evaluate --windows 20 > /dev/null
	# The same with the hardening the compose stack applies (read-only root, no
	# capabilities, no privilege gain), logging to stderr as it does there.
	docker run --rm $(HARDENED) --tmpfs /app/models:uid=10001,gid=10001 protego-cps:ci protego-cps-validate > /dev/null
	docker run --rm $(HARDENED) protego-cps:ci protego-cps-health --skip-kafka > /dev/null
	docker run --rm $(HARDENED) protego-cps:ci protego-cps evaluate --windows 20 > /dev/null
	# The compose files parse in the combinations the documentation gives.
	$(COMPOSE_CHECK) docker compose config > /dev/null
	$(COMPOSE_CHECK) docker compose -f docker-compose.yml -f docker-compose.bridge.yml config > /dev/null
	$(COMPOSE_CHECK) docker compose -f docker-compose.yml -f docker-compose.direct.yml \
		-f docker-compose.bridge.yml -f docker-compose.bridge.direct.yml config > /dev/null
	$(COMPOSE_CHECK) docker compose -f docker-compose.yml -f docker-compose.tls.yml \
		-f docker-compose.monitoring.yml -f docker-compose.bridge.yml \
		-f docker-compose.bridge.tls.yml -f docker-compose.bridge.monitoring.yml config > /dev/null
	# The detection image has no bridge dependencies; the bridge variant has them.
	# The Modbus bridge needs none and runs from the detection image.
	if docker run --rm protego-cps:ci python -c 'import paho'; then exit 1; fi
	docker run --rm -e DB_MOCK=true protego-cps:ci protego-cps-bridge modbus --help > /dev/null
	docker build --build-arg REQUIREMENTS=requirements-mqtt.txt -t protego-cps-bridge:ci .
	test "$$(docker run --rm protego-cps-bridge:ci id -u)" != "0"
	docker run --rm protego-cps-bridge:ci python -c 'import paho.mqtt.client'
	docker run --rm protego-cps-bridge:ci protego-cps-bridge mqtt --help > /dev/null

# Scans the OS and Python packages of the image `make docker` built for
# known vulnerabilities (issue #103): Syft lists them (a software bill of
# materials, also kept as SPDX), and Grype matches them against its
# vulnerability database, downloaded from grype.anchore.io on every run.
# Fails on a fixable high or critical vulnerability not excepted in
# security/image-scan-exceptions.json, on an expired exception, and when the
# database cannot be checked for updates or is more than five days old.
# The report of every vulnerability, fixable or not, is printed and kept in
# build/image-scan/ with the bills of materials. The tools' own version checks
# are off, so the database is the only download. Not part of `ci`, since it
# needs that host; CI runs it on every push and weekly.
SYFT_IMAGE ?= anchore/syft:v1.56.0@sha256:697ae864af1299cfa43c54b161cea3dd65c6d54de82e3dba66ea3dccb3acc313
GRYPE_IMAGE ?= anchore/grype:v0.121.1@sha256:6b06708b036f74b2cd70e94b706b4586af96d1932e6ac46255940b2e39dd44a9
SCAN_DIR = build/image-scan
# The scanners run as the invoking user, so everything they write (temporary
# files, caches, the database, the reports) goes to the mounted directory,
# which that user owns: their images' own directories belong to root.
SCAN_USER ?= $$(id -u):$$(id -g)
SCAN_RUN = docker run --rm --user "$(SCAN_USER)" -v "$(CURDIR)/$(SCAN_DIR)":/scan \
	-e HOME=/scan/home -e TMPDIR=/scan/tmp -e XDG_CACHE_HOME=/scan/cache \
	-e SYFT_CHECK_FOR_APP_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false \
	-e GRYPE_DB_CACHE_DIR=/scan/db -e GRYPE_DB_REQUIRE_UPDATE_CHECK=true -e GRYPE_DB_VALIDATE_AGE=true
image-scan:
	@docker image inspect protego-cps:ci >/dev/null 2>&1 || { echo "No protego-cps:ci image: run make docker first"; exit 1; }
	rm -rf $(SCAN_DIR) && mkdir -p $(SCAN_DIR)/db $(SCAN_DIR)/home $(SCAN_DIR)/tmp $(SCAN_DIR)/cache
	$(PYTHON) scripts/image_scan_exceptions.py security/image-scan-exceptions.json > $(SCAN_DIR)/grype.yaml
	docker save protego-cps:ci -o $(SCAN_DIR)/image.tar
	$(SCAN_RUN) $(SYFT_IMAGE) scan docker-archive:/scan/image.tar --source-name protego-cps \
		-o syft-json=/scan/sbom.syft.json -o spdx-json=/scan/sbom.spdx.json
	rm -rf $(SCAN_DIR)/image.tar $(SCAN_DIR)/tmp/*
	$(SCAN_RUN) $(GRYPE_IMAGE) sbom:/scan/sbom.syft.json -c /scan/grype.yaml \
		-o table=/scan/report.txt -o json=/scan/report.json
	cat $(SCAN_DIR)/report.txt
	$(SCAN_RUN) $(GRYPE_IMAGE) sbom:/scan/sbom.syft.json -c /scan/grype.yaml --only-fixed --fail-on high -o table

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .
