# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.2.x | Yes |
| 0.1.x | No |

Security fixes are made on `main` and released as 0.2.x patch releases until the next minor release.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through GitHub's private vulnerability reporting:

https://github.com/will-bates11/Protego-CPS/security/advisories/new

Include the affected version or commit (`protego-cps --version` prints both in the image), the configuration involved, steps to reproduce and the impact you expect. You should receive an acknowledgement within 7 days. Please allow time for a fix to be released before disclosing the problem publicly.

## Scope

In scope:

- Anything that lets untrusted Kafka messages crash the service, bypass validation or reach the database unsafely
- Loading a model file that was not signed with a key in the deployment's `MODEL_TRUSTED_KEYS_FILE`, or any way for the detection service to obtain signing power
- Any model file, signed or not, that runs code or builds an object outside the allowed types when the detection service loads it
- A database role from `roles.sql`, or a service login created by `protego-cps roles` or the compose stack, that can do more than DEPLOYMENT.md documents
- Exposure of secrets (passwords, keys) in logs, errors, metrics or the container image
- Weaknesses in the container image, the compose files or the Kafka TLS and SASL configuration as documented

Out of scope:

- Detection quality: an attack the models do not detect is a limitation, not a vulnerability (see "Status and Known Limitations" in the README), though reports that show a way to reliably evade detection are welcome as issues
- Deployments that ignore the guidance in DEPLOYMENT.md, for example exposing PostgreSQL, Kafka or the status endpoints to untrusted networks
- The development certificates created by `scripts/gen-dev-certs.sh`, which are not meant for production

## Security model in brief

- Kafka messages are untrusted: each is size-limited, parsed as JSON and validated field by field; invalid messages are logged without their content and skipped.
- Model files are skops files, loaded without pickle and only from an exact list of allowed types, so loading a model cannot run code. They are only loaded after their manifest's Ed25519 signature, their SHA-256 and their signed metadata have been verified. The trainer holds the private key; the detection service holds public keys only and refuses to start with a private key setting, so compromising it does not give the power to create models. Anyone who holds the private key, or can change the trusted keys file, can make the detection service use a model that detects nothing; protect both.
- `roles.sql` gives each service a database role limited to what it uses: the detection service cannot write records, the trainer cannot write findings, and the viewer (`protego-cps findings`, `protego-cps incidents`) can only read findings and incidents. The compose stack runs every service as its own login role; only the one-shot `db-init` holds the owner's credentials.
- The image runs as a non-root user, and the compose stack runs every application container with a read-only root filesystem, no Linux capabilities, `no-new-privileges`, a limit on processes and, for the services and the trainer, a limit on memory (see "Container hardening" in DEPLOYMENT.md); apply the same under any other orchestrator.
- Configuration fails closed: missing secrets, placeholder passwords and invalid values stop the process with a message that never includes secret values.
- The status server exposes readiness and metrics only, with no request input beyond the path, and binds to `127.0.0.1` by default.

## Vulnerability scanning

- **Python dependencies:** `pip-audit` checks the development environment and the hash-pinned `requirements.txt` and `requirements-mqtt.txt` the images install from, in CI and in `make check`.
- **The image:** `make image-scan` lists every package in the built image with Syft (the Debian 13 packages of the base image, the Python packages and the binaries it can identify) and matches them with Grype against its vulnerability database. CI runs it on every push and pull request, and weekly, because new vulnerabilities are published against packages the unchanged image already ships. It fails on a high or critical vulnerability for which a fixed version exists, unless `security/image-scan-exceptions.json` excepts it with a reason and an expiry date; an expired exception fails the scan too. Vulnerabilities without a fix, and lower severities, are reported in the log but do not fail it.
- **The scanners:** Syft and Grype run from their release images, pinned by digest. Grype downloads its database on every run, refuses one more than five days old, and fails when it cannot check for an update, so an unreachable database never passes as a clean scan.
- **Not scanned:** the MQTT bridge's image, which is the same image with the MQTT client added (`pip-audit` covers its Python packages); the images the compose stack pulls (Kafka, PostgreSQL), which their publishers maintain and which are pinned by digest and updated through Dependabot; files that no package manager installed and Syft cannot identify; and the host. A scan finds only vulnerabilities that are known and in Grype's database.
