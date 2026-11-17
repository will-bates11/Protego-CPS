"""
Least-privilege database roles (roles.sql) and the login roles of each service.

roles.sql creates one group role per service and grants it only what that
service uses (see the file). Services connect as login roles that are members
of exactly one group. `protego-cps roles` applies the SQL and creates or
updates those login roles with passwords read from files, generating missing
ones on request. Passwords are hashed with SCRAM-SHA-256 by libpq on the
client, so the server, and any statement log, only ever sees the hash.
"""

import os
import re
import secrets
from dataclasses import dataclass
from importlib import resources

from protego_cps.config.errors import ConfigError

# Service name -> the group role its login is a member of.
GROUPS = {
    "migrate": "protego_migrate",
    "ingest": "protego_ingest",
    "detect": "protego_detect",
    "train": "protego_train",
    "prune": "protego_prune",
    "view": "protego_view",
}
_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")
MIN_PASSWORD_LENGTH = 16
MAX_PASSWORD_BYTES = 1024


def roles_sql() -> str:
    """The packaged roles.sql."""
    return resources.files("protego_cps.storage").joinpath("roles.sql").read_text("utf-8")


@dataclass(frozen=True)
class Login:
    """A service's login role: its name, its one group role, and its password."""

    name: str
    group: str
    password: str = ""

    def __repr__(self) -> str:
        # Never show the password in logs or tracebacks.
        return f"Login(name={self.name!r}, group={self.group!r})"


@dataclass(frozen=True)
class LoginSpec:
    """A --login argument: NAME=SERVICE:PASSWORD_FILE."""

    name: str
    group: str
    password_file: str


def parse_login(text: str) -> LoginSpec:
    """
    Parse NAME=SERVICE:PASSWORD_FILE, for example
    protego_detector=detect:/run/secrets/detector.
    :raises ConfigError: If it is malformed or names an unknown service.
    """
    name, sep, rest = text.partition("=")
    service, sep2, path = rest.partition(":")
    if not sep or not sep2 or not path:
        raise ConfigError(f"--login must be NAME=SERVICE:PASSWORD_FILE, not {text!r}")
    if not _NAME.fullmatch(name) or name in GROUPS.values():
        raise ConfigError(
            f"--login role name {name!r} must be 1 to 63 lowercase letters, digits or _ "
            "and not a group role"
        )
    if service not in GROUPS:
        raise ConfigError(f"--login service {service!r} must be one of {', '.join(GROUPS)}")
    return LoginSpec(name, GROUPS[service], path)


def read_password(path: str, create: bool) -> str:
    """
    Read a login's password from its file, or create the file with a new random
    password (mode 0600, never overwriting) when `create` is set and it is missing.
    :raises ConfigError: If the file is unreadable, empty or too short.
    """
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        if not create:
            raise ConfigError(
                f"Password file {path} does not exist (pass --create-passwords to create it)"
            ) from None
        password = secrets.token_urlsafe(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as e:
            raise ConfigError(f"Cannot create password file {path}: {e.strerror}") from None
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(password + "\n")
        return password
    except OSError as e:
        raise ConfigError(f"Cannot read password file {path}: {e.strerror}") from None
    with os.fdopen(fd, "rb") as f:
        data = f.read(MAX_PASSWORD_BYTES + 1)
    if len(data) > MAX_PASSWORD_BYTES:
        raise ConfigError(f"Password file {path} is larger than {MAX_PASSWORD_BYTES} bytes")
    try:
        password = data.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError:
        raise ConfigError(f"Password file {path} is not UTF-8") from None
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ConfigError(f"Password in {path} must be at least {MIN_PASSWORD_LENGTH} characters")
    return password
