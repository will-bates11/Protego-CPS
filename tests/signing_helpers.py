"""A model signing key pair shared by the tests."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protego_cps.model_signing import Signer, TrustedKeys

SIGNER = Signer.from_private_key(Ed25519PrivateKey.generate())
TRUSTED = TrustedKeys.of(SIGNER.public_key())
