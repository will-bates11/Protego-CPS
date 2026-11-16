"""
protego-cps keygen: create an Ed25519 key pair for signing models.

It needs no configuration, so it runs before any is set (see launcher).
"""

import os
import sys

from protego_cps.config.errors import ConfigError
from protego_cps.model_signing import generate_key_pair, parse_trusted_keys

EXIT_OK = 0
EXIT_CONFIG = 2


def _read_passphrase(path):
    try:
        with open(path, "rb") as f:
            passphrase = f.read(64 * 1024).rstrip(b"\r\n")
    except OSError as e:
        raise ConfigError(f"Cannot read the passphrase file: {e.strerror}") from None
    if not passphrase:
        raise ConfigError("The passphrase file is empty")
    return passphrase


def _create(path, data, mode):
    """Write a new file with the given mode; never overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def cmd_keygen(args):
    passphrase = _read_passphrase(args.passphrase_file) if args.passphrase_file else None
    private_pem, public_pem, key = generate_key_pair(passphrase)
    os.makedirs(args.out, mode=0o700, exist_ok=True)
    private_path = os.path.join(args.out, f"{args.name}.pem")
    public_path = os.path.join(args.out, f"{args.name}.pub.pem")
    existing = [path for path in (private_path, public_path) if os.path.exists(path)]
    if args.if_missing and len(existing) == 2:
        with open(public_path, "rb") as f:
            [key] = parse_trusted_keys(f.read(), public_path)
        print(f"key_id: {key} (already exists: {private_path})")
        return EXIT_OK
    if existing:
        print(f"{existing[0]} already exists; choose another --name or --out", file=sys.stderr)
        return EXIT_CONFIG
    _create(private_path, private_pem, 0o600)
    _create(public_path, public_pem, 0o644)
    print(f"key_id: {key}")
    print(f"private key: {private_path}  (MODEL_SIGNING_KEY_FILE, trainer only)")
    print(f"public key: {public_path}")
    if args.trust:
        fd = os.open(args.trust, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        with os.fdopen(fd, "ab") as f:
            f.write(public_pem)
        with open(args.trust, "rb") as f:
            trusted = parse_trusted_keys(f.read(), args.trust)
        print(f"trusted keys: {args.trust} now holds {len(trusted)} (MODEL_TRUSTED_KEYS_FILE)")
    return EXIT_OK
