#!/bin/sh
# `make check` in a Linux container (see "On Windows" in CONTRIBUTING.md).
# Needs Docker and a POSIX shell, such as Git Bash; no Python on the host.
# Run it with `make check-container`, which sets the image variables.
#
# The PostgreSQL and MQTT servers share one network namespace with the tests,
# so the tests reach both on 127.0.0.1 as in `make test`, and no port of the
# host is used. Every container is started with --rm: stopping it removes it
# with its volumes.
set -eu

: "${PG_IMAGE:?run this with make check-container}"
: "${MQTT_IMAGE:?run this with make check-container}"
DEV_IMAGE=protego-cps-dev:ci
PG_PASSWORD=protego-integration-test

# Git Bash would rewrite container paths such as /mosquitto to Windows ones.
export MSYS_NO_PATHCONV=1

pg=
mqtt=
stop() {
    status=$?
    trap - EXIT
    for id in $mqtt $pg; do
        docker stop --timeout 5 "$id" >/dev/null || true
    done
    exit "$status"
}
trap stop EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker build -f Dockerfile.dev -t "$DEV_IMAGE" .
docker run --rm "$DEV_IMAGE" make format-check lint typecheck audit

# The image trusts connections from its own loopback address without a
# password unless told otherwise, and there are tests of passwords.
pg=$(docker run -d --rm -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
    -e POSTGRES_USER=cps_user -e POSTGRES_DB=cps_data -e POSTGRES_PASSWORD="$PG_PASSWORD" \
    "$PG_IMAGE")
# The broker waits for its configuration, which the development image writes.
mqtt=$(docker run -d --rm --network "container:$pg" -v /mosquitto/config "$MQTT_IMAGE" sh -c '
    until [ -f /mosquitto/config/ready ]; do sleep 0.2; done
    mosquitto_passwd -U /mosquitto/config/passwd
    exec mosquitto -c /mosquitto/config/mosquitto.conf')
docker run --rm --user 0 --volumes-from "$mqtt" "$DEV_IMAGE" sh -c '
    python tests/mqtt_broker.py /mosquitto/config && touch /mosquitto/config/ready'

ready=0
for _ in $(seq 1 60); do
    if docker exec "$pg" pg_isready -h 127.0.0.1 -U cps_user -d cps_data >/dev/null 2>&1 \
        && docker logs "$mqtt" 2>&1 | grep -q running; then
        ready=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "PostgreSQL or Mosquitto did not start" >&2
    docker logs "$pg" >&2
    docker logs "$mqtt" >&2
    exit 1
fi

docker run --rm --network "container:$pg" --volumes-from "$mqtt:ro" \
    -e TEST_NO_SKIPS=1 \
    -e TEST_DB_HOST=127.0.0.1 -e TEST_DB_PORT=5432 -e TEST_DB_PASSWORD="$PG_PASSWORD" \
    -e TEST_MQTT_HOST=127.0.0.1 -e TEST_MQTT_DIR=/mosquitto/config \
    -e TEST_MQTT_TLS_PORT=8883 -e TEST_MQTT_CERT_PORT=8884 -e TEST_MQTT_PLAIN_PORT=1883 \
    "$DEV_IMAGE" python -m pytest -p no:cacheprovider --cov --cov-report=term
