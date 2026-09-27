# Security Policy

## Supported versions

Protego CPS has not made a release yet. Security fixes are made on `main`.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through GitHub's private vulnerability reporting:

https://github.com/will-bates11/Protego-CPS/security/advisories/new

Include the affected version or commit, the configuration involved, steps to reproduce and the impact you expect. You should receive an acknowledgement within 7 days. Please allow time for a fix to be released before disclosing the problem publicly.

## Scope

In scope:

- Anything that lets untrusted Kafka messages crash the service, bypass validation or reach the database unsafely
- Loading a model file that was not signed with the deployment's `MODEL_SIGNING_KEY`
- Exposure of secrets (passwords, keys) in logs, errors, metrics or the container image
- Weaknesses in the container image, the compose files or the Kafka TLS and SASL configuration as documented

Out of scope:

- Detection quality: an attack the models do not detect is a limitation, not a vulnerability (see "Status and Known Limitations" in the README), though reports that show a way to reliably evade detection are welcome as issues
- Deployments that ignore the guidance in DEPLOYMENT.md, for example exposing PostgreSQL, Kafka or the status endpoints to untrusted networks
- The development certificates created by `scripts/gen-dev-certs.sh`, which are not meant for production

## Security model in brief

- Kafka messages are untrusted: each is size-limited, parsed as JSON and validated field by field; invalid messages are logged without their content and skipped.
- Model files are pickles, so they are only loaded after their HMAC-SHA256 signature has been verified with `MODEL_SIGNING_KEY`. Anyone who holds that key or can write to `MODEL_DIR` with it can run code in the detection service; protect both.
- Configuration fails closed: missing secrets, placeholder passwords and invalid values stop the process with a message that never includes secret values.
- The status server exposes readiness and metrics only, with no request input beyond the path, and binds to `127.0.0.1` by default.
