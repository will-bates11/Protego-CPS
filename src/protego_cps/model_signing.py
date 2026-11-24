"""
Ed25519 signatures for model manifests.

The trainer signs with a private key; the detection service verifies with
public keys only, so a compromised detector cannot create models that other
detectors accept.

A manifest is signed over the domain string, a newline, and the canonical JSON
of every manifest field except "signature": keys sorted, no insignificant
whitespace, UTF-8, and no floating-point numbers, so that exactly one byte
encoding exists for each manifest. Writers put float values as strings.

A key's id is the first 16 bytes of SHA-256 over its raw 32-byte public key,
in hex.
"""

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import stat
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from protego_cps.config.errors import ConfigError

logger = logging.getLogger(__name__)

MANIFEST_DOMAIN = b"protego-cps.model-manifest.v2"
MANIFEST_VERSION = 2
ALGORITHM = "Ed25519"
SIGNATURE_BYTES = 64
# Key files and trusted key sets are small; bound what is read.
MAX_KEY_FILE_BYTES = 256 * 1024

_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?-----END \1-----", re.DOTALL)


class ModelIntegrityError(Exception):
    """
    A model file failed verification or cannot be verified.
    :ivar reason: Short fixed identifier, used as a metric label.
    """

    def __init__(self, message: str, reason: str = "invalid"):
        super().__init__(message)
        self.reason = reason


class ModelUnreadableError(ModelIntegrityError):
    """
    The operating system would not let the process read a model or manifest
    file (permissions, a directory in its place, a failing disk). Unlike other
    integrity failures it can end without the files changing.
    """


def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).digest()[:16].hex()


def _check_value(value: Any, path: str) -> None:
    if isinstance(value, bool) or value is None or isinstance(value, str | int):
        return
    if isinstance(value, float):
        raise ValueError(f"{path} is a floating-point number; signed fields hold them as strings")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_value(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{path} has a non-string key")
            _check_value(item, f"{path}.{key}")
        return
    raise ValueError(f"{path} has unsupported type {type(value).__name__}")


def canonical_json(value: dict[str, Any]) -> bytes:
    """
    The single byte encoding signed for a manifest.
    :raises ValueError: If a value is a float or not plain JSON.
    """
    _check_value(value, "manifest")
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def signed_message(manifest: dict[str, Any]) -> bytes:
    fields = {k: v for k, v in manifest.items() if k != "signature"}
    return MANIFEST_DOMAIN + b"\n" + canonical_json(fields)


@dataclass(frozen=True)
class Signer:
    """A private key for signing manifests, held only where models are trained."""

    private_key: Ed25519PrivateKey
    key_id: str

    @classmethod
    def from_private_key(cls, private_key: Ed25519PrivateKey) -> "Signer":
        return cls(private_key, key_id(private_key.public_key()))

    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    def sign(self, fields: dict[str, Any]) -> dict[str, Any]:
        """:return: The manifest: the fields with algorithm, key_id and signature added."""
        manifest = {
            **fields,
            "version": MANIFEST_VERSION,
            "algorithm": ALGORITHM,
            "key_id": self.key_id,
        }
        signature = self.private_key.sign(signed_message(manifest))
        manifest["signature"] = base64.b64encode(signature).decode("ascii")
        return manifest

    def __repr__(self) -> str:
        return f"Signer(key_id={self.key_id!r})"


def verify_manifest(manifest: Any, trusted: dict[str, Ed25519PublicKey], name: str) -> None:
    """
    Check a parsed manifest's version, key and signature.
    :param name: The model path, for messages.
    :raises ModelIntegrityError: With the reason v1_manifest, unsupported_manifest,
        untrusted_key or bad_signature.
    """
    if not isinstance(manifest, dict):
        raise ModelIntegrityError(f"Unsupported manifest for {name}", "unsupported_manifest")
    version = manifest.get("version")
    if version == 1:
        raise ModelIntegrityError(
            f"{name} has a version 1 (HMAC) manifest, which is no longer accepted; run "
            "`protego-cps models convert` where models are trained, or retrain (see "
            "DEPLOYMENT.md, Upgrading)",
            "v1_manifest",
        )
    if version != MANIFEST_VERSION or manifest.get("algorithm") != ALGORITHM:
        raise ModelIntegrityError(f"Unsupported manifest for {name}", "unsupported_manifest")
    signer = manifest.get("key_id")
    if not isinstance(signer, str) or signer not in trusted:
        raise ModelIntegrityError(
            f"{name} is signed by key {str(signer)[:32]!r}, which is not in "
            "MODEL_TRUSTED_KEYS_FILE; refusing to load",
            "untrusted_key",
        )
    encoded = manifest.get("signature")
    try:
        if not isinstance(encoded, str):
            raise ValueError("not a string")
        signature = base64.b64decode(encoded, validate=True)
        if len(signature) != SIGNATURE_BYTES:
            raise ValueError("wrong length")
        trusted[signer].verify(signature, signed_message(manifest))
    except (ValueError, binascii.Error, InvalidSignature, RecursionError):
        raise ModelIntegrityError(
            f"Signature mismatch for {name}; refusing to load", "bad_signature"
        ) from None


# Key files


def _read_bounded(path: str, name: str) -> bytes:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_KEY_FILE_BYTES + 1)
    except OSError as e:
        raise ConfigError(f"Cannot read {name}: {e.strerror}") from None
    if len(data) > MAX_KEY_FILE_BYTES:
        raise ConfigError(f"{name} is larger than {MAX_KEY_FILE_BYTES} bytes")
    return data


def check_private_permissions(path: str, name: str) -> None:
    """
    Refuse a private key file that others can access (POSIX only).
    :raises ConfigError: If the group or others have any permission on it.
    """
    if os.name != "posix":
        return
    try:
        mode = os.stat(path).st_mode
    except OSError as e:
        raise ConfigError(f"Cannot read {name}: {e.strerror}") from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(
            f"{name} is accessible to other users (mode {stat.S_IMODE(mode):o}); "
            "restrict it with chmod 600"
        )


def load_signer(path: str, passphrase_path: str | None = None) -> Signer:
    """
    Load the trainer's private key.
    :param path: PKCS#8 PEM Ed25519 private key, optionally encrypted.
    :param passphrase_path: File holding the passphrase of an encrypted key.
    :raises ConfigError: If a file is unreadable or too permissive, or the key is
        not an Ed25519 private key or cannot be decrypted. Messages never include
        key material.
    """
    check_private_permissions(path, "MODEL_SIGNING_KEY_FILE")
    data = _read_bounded(path, "MODEL_SIGNING_KEY_FILE")
    passphrase = None
    if passphrase_path:
        check_private_permissions(passphrase_path, "MODEL_SIGNING_KEY_PASSPHRASE_FILE")
        passphrase = _read_bounded(passphrase_path, "MODEL_SIGNING_KEY_PASSPHRASE_FILE")
        passphrase = passphrase.rstrip(b"\r\n")
        if not passphrase:
            raise ConfigError("MODEL_SIGNING_KEY_PASSPHRASE_FILE is empty")
    if b"-----BEGIN" not in data:
        raise ConfigError(
            "MODEL_SIGNING_KEY_FILE does not hold a PEM private key. It now names an Ed25519 "
            "private key (create one with `protego-cps keygen`); an HMAC secret is only used "
            "by `protego-cps models convert` (see DEPLOYMENT.md, Upgrading)"
        )
    try:
        key = serialization.load_pem_private_key(data, password=passphrase)
    except TypeError:
        if passphrase is None:
            raise ConfigError(
                "MODEL_SIGNING_KEY_FILE is encrypted; set MODEL_SIGNING_KEY_PASSPHRASE_FILE"
            ) from None
        raise ConfigError(
            "MODEL_SIGNING_KEY_FILE is not encrypted, but MODEL_SIGNING_KEY_PASSPHRASE_FILE is set"
        ) from None
    except (ValueError, UnsupportedAlgorithm):
        raise ConfigError(
            "MODEL_SIGNING_KEY_FILE cannot be loaded: not a PEM private key, or the passphrase "
            "is wrong"
        ) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError("MODEL_SIGNING_KEY_FILE must hold an Ed25519 private key")
    return Signer.from_private_key(key)


def parse_trusted_keys(data: bytes, name: str = "MODEL_TRUSTED_KEYS_FILE") -> dict[str, Any]:
    """
    Parse one or more PEM Ed25519 public keys.
    :return: Mapping of key id to public key.
    :raises ConfigError: If the data holds no key, a private key, a key of
        another type, or anything that is not a PEM public key.
    """
    blocks = list(_PEM_BLOCK.finditer(data))
    rest = _PEM_BLOCK.sub(b"", data)
    if rest.strip():
        raise ConfigError(f"{name} holds text outside PEM blocks")
    if not blocks:
        raise ConfigError(f"{name} holds no public key")
    keys: dict[str, Any] = {}
    for block in blocks:
        label = block.group(1).decode("ascii")
        if "PRIVATE" in label:
            raise ConfigError(
                f"{name} holds a private key; the detection service must hold public keys only"
            )
        if label != "PUBLIC KEY":
            raise ConfigError(f"{name} holds a {label} block; only PUBLIC KEY blocks are allowed")
        try:
            key = serialization.load_pem_public_key(block.group(0))
        except (ValueError, UnsupportedAlgorithm):
            raise ConfigError(f"{name} holds a public key that cannot be loaded") from None
        if not isinstance(key, Ed25519PublicKey):
            raise ConfigError(f"{name} holds a public key that is not Ed25519")
        keys[key_id(key)] = key
    return keys


class TrustedKeys:
    """
    The public keys models must be signed with, re-read when the file changes.

    Removing a key from the file revokes it: models it signed are rejected the
    next time the detection service checks its models.
    """

    def __init__(self, path: str | None = None, keys: dict[str, Any] | None = None):
        self.path = path
        self._stamp: tuple[int, int] | None = None
        if keys is not None:
            self.keys = dict(keys)
        elif path is not None:
            # Stat before reading, so a change made in between is seen by refresh().
            try:
                stamp = self._stamp_of(path)
            except OSError as e:
                raise ConfigError(f"Cannot read MODEL_TRUSTED_KEYS_FILE: {e.strerror}") from None
            self.keys = parse_trusted_keys(_read_bounded(path, "MODEL_TRUSTED_KEYS_FILE"))
            self._stamp = stamp
        else:
            raise ValueError("TrustedKeys needs a path or keys")

    @classmethod
    def of(cls, *public_keys: Ed25519PublicKey) -> "TrustedKeys":
        return cls(keys={key_id(k): k for k in public_keys})

    @staticmethod
    def _stamp_of(path: str) -> tuple[int, int]:
        status = os.stat(path)
        return (status.st_mtime_ns, status.st_size)

    def refresh(self) -> bool:
        """
        Re-read the file if it changed.
        :return: True when the set of keys changed. An unreadable or invalid file
            is logged and the current keys are kept.
        """
        if self.path is None:
            return False
        try:
            stamp = self._stamp_of(self.path)
        except OSError as e:
            logger.error("Cannot check MODEL_TRUSTED_KEYS_FILE: %s; keeping %d keys", e, len(self))
            return False
        if stamp == self._stamp:
            return False
        try:
            keys = parse_trusted_keys(_read_bounded(self.path, "MODEL_TRUSTED_KEYS_FILE"))
        except ConfigError as e:
            logger.error("%s; keeping the %d keys already trusted", e, len(self))
            return False
        self._stamp = stamp
        if set(keys) == set(self.keys):
            return False
        logger.warning(
            "Trusted model keys changed: now %s (added %s, removed %s)",
            ", ".join(sorted(keys)),
            ", ".join(sorted(set(keys) - set(self.keys))) or "none",
            ", ".join(sorted(set(self.keys) - set(keys))) or "none",
        )
        self.keys = keys
        return True

    def __contains__(self, item: object) -> bool:
        return item in self.keys

    def __len__(self) -> int:
        return len(self.keys)


def generate_key_pair(passphrase: bytes | None = None) -> tuple[bytes, bytes, str]:
    """:return: (private key PEM, public key PEM, key id)."""
    private_key = Ed25519PrivateKey.generate()
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem, key_id(public_key)
