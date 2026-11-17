"""
Configuration for the MQTT test broker (issue #112): `python tests/mqtt_broker.py DIR`.

Writes into DIR (mounted as /mosquitto/config in an Eclipse Mosquitto
container by `make test`): a test CA and the broker's certificate, a client
certificate for the bridge, a second CA the broker's certificate is not from,
a password file (hashed by mosquitto_passwd when the container starts), and
mosquitto.conf with three listeners:

- 8883: TLS, user name and password;
- 8884: TLS, client certificate required, its common name as the user name;
- 1883: no TLS, user name and password (for the insecure_plaintext setting).

Test material only: keys are unencrypted and readable by the broker's user.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tls_helpers import CertificateAuthority  # noqa: E402

USER = "bridge"
PASSWORD = "bridge-test-password"

CONFIG = """\
per_listener_settings true
persistence false
log_dest stdout

listener 8883
cafile /mosquitto/config/test-ca.pem
certfile /mosquitto/config/broker.pem
keyfile /mosquitto/config/broker.key
allow_anonymous false
password_file /mosquitto/config/passwd

listener 8884
cafile /mosquitto/config/test-ca.pem
certfile /mosquitto/config/broker.pem
keyfile /mosquitto/config/broker.key
require_certificate true
use_identity_as_username true
allow_anonymous false

listener 1883
allow_anonymous false
password_file /mosquitto/config/passwd
"""


def write(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    ca = CertificateAuthority(directory, "Test CA")
    ca.issue("broker", server=True)
    ca.issue("bridge", server=False)
    CertificateAuthority(directory, "Other CA")
    (directory / "passwd").write_text(f"{USER}:{PASSWORD}\n", encoding="utf-8")
    (directory / "mosquitto.conf").write_text(CONFIG, encoding="utf-8")
    for path in directory.iterdir():
        # Read by the broker's own user inside the container.
        path.chmod(0o644)
    directory.chmod(0o755)


if __name__ == "__main__":
    write(Path(sys.argv[1]))
