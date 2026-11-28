"""Asymmetric cryptographic signing (Ed25519) and pluggable KMS/HSM signer interface.

Replaces unkeyed SHA-256 digest checks with verifiable asymmetric signatures so
post-export tampering cannot succeed by merely recomputing hashes.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import domain_sha256, sha256_hex

SIGNATURE_PROTOCOL_PREFIX = b"argus.ed25519.v1"
BUNDLE_SIG_DOMAIN = b"argus.bundle.payload.v1"
APPROVAL_SIG_DOMAIN = b"argus.approval.envelope.v1"
RECEIPT_SIG_DOMAIN = b"argus.audit.receipt.v1"


class CryptoError(ValueError):
    """Raised on invalid keys or cryptographic verification errors."""


def compute_key_id(public_key_pem: bytes) -> str:
    """Derive a deterministic, human-readable key identifier from a public key PEM."""
    pub = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise CryptoError("Only Ed25519 public keys are supported by argus-verify v1")
    raw_pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519:{sha256_hex(raw_pub)[:16]}"


def _signing_input(domain: bytes, digest_hex: str) -> bytes:
    """Build deterministic domain-separated signing message over a 64-hex SHA-256 digest."""
    if len(digest_hex) != 64:
        raise CryptoError("Signed digest must be a 64-character lowercase SHA-256 hex string")
    return domain_sha256(SIGNATURE_PROTOCOL_PREFIX, domain, digest_hex.encode("ascii")).encode("ascii")


@runtime_checkable
class Signer(Protocol):
    """Enterprise signer protocol (compatible with local Ed25519, AWS/GCP KMS, or HSM)."""

    @property
    def key_id(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    def public_key_pem(self) -> bytes: ...

    def sign_digest(self, domain: bytes, digest_hex: str) -> str:
        """Sign a domain-separated SHA-256 hex digest and return URL-safe base64 signature."""
        ...


@dataclass(frozen=True)
class SignatureEnvelope:
    """Detached asymmetric signature metadata embedded in bundles and audit receipts."""

    algorithm: str
    key_id: str
    domain: str
    signed_digest: str
    signature_b64: str

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "domain": self.domain,
            "signed_digest": self.signed_digest,
            "signature_b64": self.signature_b64,
        }


class Ed25519Signer:
    """Local Ed25519 signer backed by `cryptography` (RFC 8032)."""

    algorithm: str = "Ed25519"

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self._public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._key_id = compute_key_id(self._public_pem)

    @classmethod
    def generate(cls) -> Ed25519Signer:
        """Generate a fresh cryptographically random Ed25519 keypair."""
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_pem(cls, pem_bytes: bytes, *, password: bytes | None = None) -> Ed25519Signer:
        key = serialization.load_pem_private_key(pem_bytes, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise CryptoError("Private key PEM must be an Ed25519 key")
        return cls(key)

    @property
    def key_id(self) -> str:
        return self._key_id

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def private_key_pem(self, *, password: bytes | None = None) -> bytes:
        encryption = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )

    def sign_bytes(self, data: bytes) -> bytes:
        """Sign raw protocol bytes directly (RFC 8032 PureEdDSA, e.g., COSE_Sign1 Sig_structure)."""
        return self._private_key.sign(data)

    def sign_digest(self, domain: bytes, digest_hex: str) -> str:
        msg = _signing_input(domain, digest_hex)
        sig = self._private_key.sign(msg)
        return base64.urlsafe_b64encode(sig).decode("ascii")

    def sign_envelope(self, domain: bytes, digest_hex: str) -> SignatureEnvelope:
        return SignatureEnvelope(
            algorithm=self.algorithm,
            key_id=self.key_id,
            domain=domain.decode("ascii"),
            signed_digest=digest_hex,
            signature_b64=self.sign_digest(domain, digest_hex),
        )


def verify_ed25519_signature(
    public_key_pem: bytes,
    domain: bytes,
    digest_hex: str,
    signature_b64: str,
    *,
    expected_key_id: str | None = None,
) -> tuple[bool, str | None]:
    """Verify a detached Ed25519 signature over a domain-separated digest.

    Returns (True, None) on success or (False, reason) on failure.
    """
    try:
        pub = serialization.load_pem_public_key(public_key_pem)
    except Exception as exc:
        return False, f"Invalid public key PEM: {type(exc).__name__}"
    if not isinstance(pub, Ed25519PublicKey):
        return False, "Public key is not an Ed25519 key"

    actual_kid = compute_key_id(public_key_pem)
    if expected_key_id and actual_kid != expected_key_id:
        return False, f"Key ID mismatch: signature claims {expected_key_id}, supplied public key is {actual_kid}"

    try:
        sig_bytes = base64.urlsafe_b64decode(signature_b64.encode("ascii"))
    except Exception:
        return False, "Malformed base64 signature encoding"

    if len(sig_bytes) != 64:
        return False, f"Invalid Ed25519 signature length ({len(sig_bytes)} bytes, expected 64)"

    try:
        msg = _signing_input(domain, digest_hex)
        pub.verify(sig_bytes, msg)
        return True, None
    except InvalidSignature:
        return False, "Ed25519 signature verification failed (tampered payload or wrong key)"
    except CryptoError as exc:
        return False, str(exc)


def verify_ed25519_raw_bytes(
    public_key_pem: bytes,
    message: bytes,
    signature: bytes,
    *,
    expected_key_id: str | None = None,
) -> tuple[bool, str | None]:
    """Verify a raw 64-byte RFC 8032 Ed25519 signature over raw protocol bytes (e.g., COSE_Sign1)."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem)
    except Exception as exc:
        return False, f"Invalid public key PEM: {type(exc).__name__}"
    if not isinstance(pub, Ed25519PublicKey):
        return False, "Public key is not an Ed25519 key"
    actual_kid = compute_key_id(public_key_pem)
    if expected_key_id and actual_kid != expected_key_id:
        return False, f"Key ID mismatch: signature claims {expected_key_id}, supplied public key is {actual_kid}"
    if len(signature) != 64:
        return False, f"Invalid Ed25519 signature length ({len(signature)} bytes, expected 64)"
    try:
        pub.verify(signature, message)
        return True, None
    except InvalidSignature:
        return False, "Ed25519 signature verification failed (tampered payload or wrong key)"
