# Base images are pinned by digest for reproducible builds; Dependabot
# proposes updates. Keep both stages on the same image.

# Build stage: install the application into a virtual environment.
FROM python:3.15.0rc3-slim@sha256:a3af3d230522dd52f7f2191b39e1892912dbcb0c8dee22afdec3dc83baf0f549 AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /src
# Copy only what the package build needs, so local files such as .env can
# never end up in the image.
COPY requirements.txt pyproject.toml README.md LICENSE ./
COPY src ./src
# Every dependency, including the build backend, comes from the hash-pinned
# lock; nothing unpinned is downloaded.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --require-hashes -r requirements.txt \
    && /opt/venv/bin/pip install --no-deps --no-build-isolation .

# Runtime stage: unprivileged user, application virtual environment only.
FROM python:3.15.0rc3-slim@sha256:a3af3d230522dd52f7f2191b39e1892912dbcb0c8dee22afdec3dc83baf0f549

ENV PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH

RUN useradd --system --uid 10001 --user-group --home-dir /app --shell /usr/sbin/nologin protego

WORKDIR /app
COPY --from=build /opt/venv /opt/venv
# keys/ holds mount points for the model key volumes; a new named volume takes
# the ownership and mode of the directory it is mounted on, so the private key
# directory starts out readable by the application user only.
RUN mkdir -p logs models keys/signing keys/trusted \
    && chown -R protego:protego logs models keys \
    && chmod 700 keys/signing

USER 10001:10001

# Matches the default command: readiness of the running detection service.
HEALTHCHECK --interval=30s --timeout=15s --start-period=30s --retries=3 \
    CMD ["protego-cps-health", "--service"]

CMD ["protego-cps", "detect"]
