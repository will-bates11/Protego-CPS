# Base images are pinned by digest for reproducible builds; Dependabot
# proposes updates. Keep both stages on the same image.

# Build stage: install the application into a virtual environment.
FROM python:3.15.3-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /src
# Copy only what the package build needs, so local files such as .env can
# never end up in the image.
COPY requirements.txt requirements-mqtt.txt pyproject.toml README.md LICENSE ./
COPY src ./src
# Every dependency, including the build backend, comes from the hash-pinned
# lock; nothing unpinned is downloaded. REQUIREMENTS=requirements-mqtt.txt
# builds the MQTT bridge's image (the core plus its extra); the default image
# has no bridge dependencies.
ARG REQUIREMENTS=requirements.txt
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --require-hashes -r "$REQUIREMENTS" \
    && /opt/venv/bin/pip install --no-deps --no-build-isolation .

# Runtime stage: unprivileged user, application virtual environment only.
FROM python:3.15.3-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH
# The git commit the image is built from, recorded in the provenance of the
# models it trains; `make docker` passes it, and it is empty otherwise.
ARG PROTEGO_BUILD_COMMIT=""
ENV PROTEGO_BUILD_COMMIT=$PROTEGO_BUILD_COMMIT

RUN useradd --system --uid 10001 --user-group --home-dir /app --shell /usr/sbin/nologin protego

WORKDIR /app
COPY --from=build /opt/venv /opt/venv
# keys/ holds mount points for the model key volumes and the database password
# volumes (keys/db/<service>), and stix/ the mount point for STIX bundle files
# (ALERT_STIX_DIR), and state/ the one for the Modbus bridge's state file; a
# new named volume takes the ownership and mode of the directory it is mounted
# on, so these start out usable by the application user only.
RUN mkdir -p logs models state stix keys/signing keys/trusted \
        keys/db/ingest keys/db/detect keys/db/train keys/db/prune keys/db/view \
    && chown -R protego:protego logs models state stix keys \
    && chmod 700 state stix keys/signing keys/db/ingest keys/db/detect keys/db/train keys/db/prune \
        keys/db/view

USER 10001:10001

# Matches the default command: readiness of the running detection service.
HEALTHCHECK --interval=30s --timeout=15s --start-period=30s --retries=3 \
    CMD ["protego-cps-health", "--service"]

CMD ["protego-cps", "detect"]
