"""Asymmetric cryptographic signing (Ed25519 + NIST FIPS 204 Hybrid ML-DSA-65) and KMS/HSM signer interface.

Replaces unkeyed SHA-256 digest checks with verifiable asymmetric signatures so
post-export tampering cannot succeed by merely recomputing hashes. Also provides a
Strongly Non-Separable Hybrid `Ed25519 + ML-DSA-65` (`FIPS 204`, NIST Quantum
Security Level 3) signer and verifier backed natively by `cryptography` with zero
extra package dependencies.
"""
from __future__ import annotations

import base64
import importlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import domain_sha256, sha256_hex

SIGNATURE_PROTOCOL_PREFIX = b"argus.ed25519.v1"
HYBRID_PQC_PROTOCOL_PREFIX = b"argus.hybrid.ed25519_mldsa65.v1"
BUNDLE_SIG_DOMAIN = b"argus.bundle.payload.v1"
APPROVAL_SIG_DOMAIN = b"argus.approval.envelope.v1"
RECEIPT_SIG_DOMAIN = b"argus.audit.receipt.v1"
RELEASE_PROVENANCE_SIG_DOMAIN = b"argus.release.provenance.v1"
HYBRID_PQC_ALGORITHM = "Hybrid-Ed25519-ML-DSA-65"
MLDSA65_SIGNATURE_BYTES = 3309
_HEX_LOWER = frozenset("0123456789abcdef")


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
        blocks = _split_private_key_pem_blocks(pem_bytes)
        if len(blocks) != 1:
            raise CryptoError(
                "Ed25519Signer.from_private_pem requires a single Ed25519 PRIVATE KEY PEM block; "
                "use load_any_signer_from_private_pem() for Hybrid Ed25519 + ML-DSA-65 PEM bundles"
            )
        key = serialization.load_pem_private_key(blocks[0], password=password)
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


def _load_mldsa65_types() -> tuple[type[Any], type[Any]] | None:
    """Dynamically probe NIST FIPS 204 ML-DSA-65 support in the installed `cryptography` runtime."""
    try:
        mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
        priv_cls = getattr(mod, "MLDSA65PrivateKey", None)
        pub_cls = getattr(mod, "MLDSA65PublicKey", None)
        if isinstance(priv_cls, type) and isinstance(pub_cls, type):
            return priv_cls, pub_cls
        return None
    except Exception:
        return None


def is_mldsa65_available() -> bool:
    """Return True when the installed `cryptography`/OpenSSL runtime exposes native FIPS 204 ML-DSA-65."""
    return _load_mldsa65_types() is not None


def _require_mldsa65_types() -> tuple[type[Any], type[Any]]:
    types = _load_mldsa65_types()
    if types is None:
        raise CryptoError(
            "Native NIST FIPS 204 ML-DSA-65 requires cryptography>=50 with OpenSSL 3.5+/4.0+ support"
        )
    return types


def _validate_digest_hex(digest_hex: str) -> None:
    if len(digest_hex) != 64 or not all(ch in _HEX_LOWER for ch in digest_hex):
        raise CryptoError("Signed digest must be a 64-character lowercase SHA-256 hex string")


def _ed25519_pub_and_spki_der(public_key_pem: bytes) -> tuple[Ed25519PublicKey, bytes]:
    pub = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise CryptoError("Expected an Ed25519 public key PEM")
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub, spki_der


def _mldsa65_pub_and_spki_der(public_key_pem: bytes) -> tuple[Any, bytes]:
    _, pub_cls = _require_mldsa65_types()
    pub = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(pub, pub_cls):
        raise CryptoError("Expected an ML-DSA-65 (FIPS 204) public key PEM")
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub, spki_der


def compute_mldsa65_key_id(mldsa65_public_key_pem: bytes) -> str:
    """Derive a deterministic, human-readable key identifier from a FIPS 204 ML-DSA-65 SPKI PEM."""
    _, ml_der = _mldsa65_pub_and_spki_der(mldsa65_public_key_pem)
    return f"mldsa65:{sha256_hex(ml_der)[:16]}"


def compute_hybrid_key_id(ed25519_public_key_pem: bytes, mldsa65_public_key_pem: bytes) -> str:
    """Derive a deterministic key identifier committing to both Ed25519 and ML-DSA-65 SPKI keys."""
    _, ed_der = _ed25519_pub_and_spki_der(ed25519_public_key_pem)
    _, ml_der = _mldsa65_pub_and_spki_der(mldsa65_public_key_pem)
    digest = domain_sha256(HYBRID_PQC_PROTOCOL_PREFIX, ed_der, ml_der)
    return f"hybrid-ed25519-mldsa65:{digest[:16]}"


def compute_any_public_key_id(public_key_pem: bytes) -> str:
    """Derive canonical key_id for classical Ed25519, pure ML-DSA-65, or Hybrid SPKI PEM."""
    ed_pem, ml_pem = extract_cose_public_keys(public_key_pem)
    if ed_pem is not None and ml_pem is not None:
        return compute_hybrid_key_id(ed_pem, ml_pem)
    if ed_pem is not None:
        return compute_key_id(ed_pem)
    if ml_pem is not None:
        return compute_mldsa65_key_id(ml_pem)
    raise CryptoError("Public key PEM does not contain a supported Ed25519 or ML-DSA-65 key")


def _hybrid_signing_input(
    domain: bytes,
    digest_hex: str,
    ed25519_spki_der: bytes,
    mldsa65_spki_der: bytes,
) -> bytes:
    """Strongly Non-Separable (SNS) hybrid transcript committing protocol, domain, both SPKI keys, and digest."""
    if not domain:
        raise CryptoError("Hybrid signing domain must be non-empty bytes")
    try:
        domain.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CryptoError("Hybrid signing domain must be valid ASCII bytes") from exc
    _validate_digest_hex(digest_hex)
    return domain_sha256(
        HYBRID_PQC_PROTOCOL_PREFIX,
        domain,
        ed25519_spki_der,
        mldsa65_spki_der,
        digest_hex.encode("ascii"),
    ).encode("ascii")


def _verify_mldsa65_component(ml_pub: Any, ml_sig: bytes, transcript: bytes) -> bool:
    """Verify the NIST FIPS 204 ML-DSA-65 component with explicit protocol context separation."""
    try:
        ml_pub.verify(ml_sig, transcript, context=HYBRID_PQC_PROTOCOL_PREFIX)
        return True
    except InvalidSignature:
        return False


@dataclass(frozen=True)
class HybridSignatureEnvelope:
    """Strongly Non-Separable Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 (Q=3) signature envelope."""

    algorithm: str
    key_id: str
    domain: str
    signed_digest: str
    ed25519_key_id: str
    ed25519_signature_b64: str
    mldsa65_signature_b64: str
    mldsa65_key_id: str | None = None

    def to_dict(self) -> dict[str, str]:
        out = {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "domain": self.domain,
            "signed_digest": self.signed_digest,
            "ed25519_key_id": self.ed25519_key_id,
            "ed25519_signature_b64": self.ed25519_signature_b64,
            "mldsa65_signature_b64": self.mldsa65_signature_b64,
        }
        if self.mldsa65_key_id is not None:
            out["mldsa65_key_id"] = self.mldsa65_key_id
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HybridSignatureEnvelope:
        required = (
            "algorithm",
            "key_id",
            "domain",
            "signed_digest",
            "ed25519_key_id",
            "ed25519_signature_b64",
            "mldsa65_signature_b64",
        )
        extracted: dict[str, str] = {}
        for field in required:
            val = data.get(field)
            if not isinstance(val, str) or not val:
                raise CryptoError(f"HybridSignatureEnvelope missing required string field '{field}'")
            extracted[field] = val
        raw_ml_kid = data.get("mldsa65_key_id")
        if raw_ml_kid is not None:
            if not isinstance(raw_ml_kid, str) or not raw_ml_kid.strip():
                raise CryptoError("HybridSignatureEnvelope field 'mldsa65_key_id' must be a non-empty string")
            ml_kid: str | None = raw_ml_kid
        else:
            ml_kid = None
        return cls(mldsa65_key_id=ml_kid, **extracted)


class HybridEd25519MLDSA65Signer:
    """Strongly Non-Separable Hybrid Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204, Q=3) signer."""

    algorithm: str = HYBRID_PQC_ALGORITHM

    def __init__(self, ed25519_signer: Ed25519Signer, mldsa65_private_key: Any) -> None:
        priv_cls, _ = _require_mldsa65_types()
        if not isinstance(ed25519_signer, Ed25519Signer):
            raise CryptoError("ed25519_signer must be an Ed25519Signer instance")
        if not isinstance(mldsa65_private_key, priv_cls):
            raise CryptoError("mldsa65_private_key must be an MLDSA65PrivateKey instance")
        self._ed25519_signer = ed25519_signer
        self._mldsa65_private_key = mldsa65_private_key
        self._ed25519_public_pem = ed25519_signer.public_key_pem()
        self._mldsa65_public_pem: bytes = mldsa65_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _, self._ed25519_spki_der = _ed25519_pub_and_spki_der(self._ed25519_public_pem)
        _, self._mldsa65_spki_der = _mldsa65_pub_and_spki_der(self._mldsa65_public_pem)
        self._mldsa65_key_id = compute_mldsa65_key_id(self._mldsa65_public_pem)
        self._key_id = compute_hybrid_key_id(self._ed25519_public_pem, self._mldsa65_public_pem)

    @classmethod
    def generate(cls) -> HybridEd25519MLDSA65Signer:
        """Generate a fresh hybrid Ed25519 + ML-DSA-65 (FIPS 204) keypair."""
        priv_cls, _ = _require_mldsa65_types()
        return cls(Ed25519Signer.generate(), priv_cls.generate())

    @classmethod
    def from_private_pems(
        cls,
        ed25519_pem: bytes,
        mldsa65_pem: bytes,
        *,
        password: bytes | None = None,
    ) -> HybridEd25519MLDSA65Signer:
        priv_cls, _ = _require_mldsa65_types()
        ed_signer = Ed25519Signer.from_private_pem(ed25519_pem, password=password)
        ml_blocks = _split_private_key_pem_blocks(mldsa65_pem)
        if len(ml_blocks) != 1:
            raise CryptoError("mldsa65_pem must contain exactly one ML-DSA-65 PRIVATE KEY PEM block")
        ml_key = serialization.load_pem_private_key(ml_blocks[0], password=password)
        if not isinstance(ml_key, priv_cls):
            raise CryptoError("Private key PEM must be an ML-DSA-65 (FIPS 204) key")
        return cls(ed_signer, ml_key)

    @classmethod
    def from_private_pem(
        cls,
        pem_bytes: bytes,
        *,
        password: bytes | None = None,
    ) -> HybridEd25519MLDSA65Signer:
        """Parse a concatenated 2-block Ed25519 + ML-DSA-65 (FIPS 204) PKCS#8 private PEM bundle."""
        priv_cls, _ = _require_mldsa65_types()
        blocks = _split_private_key_pem_blocks(pem_bytes)
        if len(blocks) != 2:
            raise CryptoError(
                f"HybridEd25519MLDSA65Signer.from_private_pem requires 2 PRIVATE KEY blocks, found {len(blocks)}"
            )
        ed_signer: Ed25519Signer | None = None
        ml_key: Any | None = None
        for block in blocks:
            try:
                key = serialization.load_pem_private_key(block, password=password)
            except Exception as exc:
                raise CryptoError(f"Invalid private key PEM block: {type(exc).__name__}") from exc
            if isinstance(key, Ed25519PrivateKey):
                if ed_signer is not None:
                    raise CryptoError("Duplicate Ed25519 private key block in hybrid PEM bundle")
                ed_signer = Ed25519Signer(key)
            elif isinstance(key, priv_cls):
                if ml_key is not None:
                    raise CryptoError("Duplicate ML-DSA-65 private key block in hybrid PEM bundle")
                ml_key = key
            else:
                raise CryptoError(
                    f"Unsupported private key type '{type(key).__name__}' in hybrid PEM bundle"
                )
        if ed_signer is None or ml_key is None:
            raise CryptoError("Hybrid private PEM bundle must contain one Ed25519 and one ML-DSA-65 private key")
        return cls(ed_signer, ml_key)

    def private_key_pem(self, *, password: bytes | None = None) -> bytes:
        """Return concatenated Ed25519 + ML-DSA-65 PKCS#8 private PEM bundle."""
        return self.ed25519_private_key_pem(password=password) + self.mldsa65_private_key_pem(password=password)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def ed25519_key_id(self) -> str:
        return self._ed25519_signer.key_id

    @property
    def mldsa65_key_id(self) -> str:
        return self._mldsa65_key_id

    @property
    def ed25519_signer(self) -> Ed25519Signer:
        return self._ed25519_signer

    def ed25519_public_key_pem(self) -> bytes:
        return self._ed25519_public_pem

    def mldsa65_public_key_pem(self) -> bytes:
        return self._mldsa65_public_pem

    def public_key_pem(self) -> bytes:
        """Return concatenated Ed25519 + ML-DSA-65 SPKI PEM bundle for unified offline verification."""
        return self._ed25519_public_pem + self._mldsa65_public_pem

    def ed25519_private_key_pem(self, *, password: bytes | None = None) -> bytes:
        return self._ed25519_signer.private_key_pem(password=password)

    def mldsa65_private_key_pem(self, *, password: bytes | None = None) -> bytes:
        encryption = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return bytes(
            self._mldsa65_private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=encryption,
            )
        )

    def sign_mldsa65_bytes(self, message: bytes, *, context: bytes = b"") -> bytes:
        """Sign raw protocol bytes with NIST FIPS 204 ML-DSA-65 (e.g., IETF RFC 9964 COSE alg=-49 with ctx=b'')."""
        return bytes(self._mldsa65_private_key.sign(message, context=context))

    def sign_digest(self, domain: bytes, digest_hex: str) -> HybridSignatureEnvelope:
        """Sign a 64-hex SHA-256 digest with both Ed25519 and FIPS 204 ML-DSA-65 over a key-committed transcript."""
        transcript = _hybrid_signing_input(
            domain,
            digest_hex,
            self._ed25519_spki_der,
            self._mldsa65_spki_der,
        )
        ed_sig = self._ed25519_signer.sign_bytes(transcript)
        ml_sig = bytes(self._mldsa65_private_key.sign(transcript, context=HYBRID_PQC_PROTOCOL_PREFIX))
        return HybridSignatureEnvelope(
            algorithm=self.algorithm,
            key_id=self._key_id,
            domain=domain.decode("ascii"),
            signed_digest=digest_hex,
            ed25519_key_id=self._ed25519_signer.key_id,
            ed25519_signature_b64=base64.urlsafe_b64encode(ed_sig).decode("ascii"),
            mldsa65_signature_b64=base64.urlsafe_b64encode(ml_sig).decode("ascii"),
            mldsa65_key_id=self._mldsa65_key_id,
        )


def verify_hybrid_ed25519_mldsa65_signature(
    envelope: HybridSignatureEnvelope | Mapping[str, Any],
    domain: bytes,
    digest_hex: str,
    *,
    ed25519_public_key_pem: bytes,
    mldsa65_public_key_pem: bytes,
    expected_key_id: str | None = None,
) -> tuple[bool, str | None]:
    """Fail-closed AND-combiner verification for Strongly Non-Separable Hybrid Ed25519 + ML-DSA-65 envelopes."""
    if not is_mldsa65_available():
        return False, "Native NIST FIPS 204 ML-DSA-65 runtime unavailable"

    try:
        env = envelope if isinstance(envelope, HybridSignatureEnvelope) else HybridSignatureEnvelope.from_dict(envelope)
    except CryptoError as exc:
        return False, str(exc)

    if env.algorithm != HYBRID_PQC_ALGORITHM:
        return False, f"Algorithm downgrade rejected: expected '{HYBRID_PQC_ALGORITHM}', got {env.algorithm!r}"

    try:
        domain_str = domain.decode("ascii")
        _validate_digest_hex(digest_hex)
    except (UnicodeDecodeError, CryptoError) as exc:
        return False, str(exc)

    if env.domain != domain_str:
        return False, f"Hybrid domain mismatch: envelope claims {env.domain!r}, expected {domain_str!r}"
    if env.signed_digest != digest_hex:
        return False, "Hybrid signed_digest does not match expected target digest"

    try:
        ed_pub, ed_der = _ed25519_pub_and_spki_der(ed25519_public_key_pem)
        ml_pub, ml_der = _mldsa65_pub_and_spki_der(mldsa65_public_key_pem)
    except Exception as exc:
        return False, f"Invalid hybrid public key PEM: {type(exc).__name__}: {exc}"

    actual_ed_kid = compute_key_id(ed25519_public_key_pem)
    actual_ml_kid = compute_mldsa65_key_id(mldsa65_public_key_pem)
    actual_hybrid_kid = compute_hybrid_key_id(ed25519_public_key_pem, mldsa65_public_key_pem)
    if env.ed25519_key_id != actual_ed_kid:
        return False, f"Ed25519 key_id mismatch: envelope={env.ed25519_key_id}, supplied={actual_ed_kid}"
    if env.mldsa65_key_id is not None and env.mldsa65_key_id != actual_ml_kid:
        return False, f"ML-DSA-65 key_id mismatch: envelope={env.mldsa65_key_id}, supplied={actual_ml_kid}"
    if env.key_id != actual_hybrid_kid:
        return False, f"Hybrid key_id mismatch: envelope={env.key_id}, supplied={actual_hybrid_kid}"
    if expected_key_id and actual_hybrid_kid != expected_key_id:
        return False, f"Expected hybrid key_id {expected_key_id}, got {actual_hybrid_kid}"

    try:
        ed_sig = base64.urlsafe_b64decode(env.ed25519_signature_b64.encode("ascii"))
        ml_sig = base64.urlsafe_b64decode(env.mldsa65_signature_b64.encode("ascii"))
    except Exception:
        return False, "Malformed base64url hybrid signature encoding"

    if len(ed_sig) != 64:
        return False, f"Invalid Ed25519 signature length ({len(ed_sig)} bytes, expected 64)"
    if len(ml_sig) != MLDSA65_SIGNATURE_BYTES:
        return False, f"Invalid ML-DSA-65 signature length ({len(ml_sig)} bytes, expected {MLDSA65_SIGNATURE_BYTES})"

    try:
        transcript = _hybrid_signing_input(domain, digest_hex, ed_der, ml_der)
    except CryptoError as exc:
        return False, str(exc)

    try:
        ed_pub.verify(ed_sig, transcript)
    except InvalidSignature:
        return False, "Hybrid Ed25519 classical signature verification failed"

    if not _verify_mldsa65_component(ml_pub, ml_sig, transcript):
        return False, "Hybrid ML-DSA-65 post-quantum signature verification failed"

    return True, None


@runtime_checkable
class HybridSigner(Protocol):
    """Protocol for Strongly Non-Separable Hybrid Ed25519 + FIPS 204 ML-DSA-65 signers (local or split-custody KMS)."""

    @property
    def key_id(self) -> str: ...

    @property
    def ed25519_key_id(self) -> str: ...

    @property
    def mldsa65_key_id(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    def public_key_pem(self) -> bytes: ...

    def sign_digest(self, domain: bytes, digest_hex: str) -> HybridSignatureEnvelope: ...


AnySigner = Signer | HybridEd25519MLDSA65Signer | HybridSigner

_PEM_PUBLIC_BLOCK_RE = re.compile(
    rb"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END PUBLIC KEY-----\r?\n?"
)
_PEM_PRIVATE_BLOCK_RE = re.compile(
    rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END [A-Z0-9 ]*PRIVATE KEY-----\r?\n?"
)


def _split_private_key_pem_blocks(pem_bytes: bytes) -> list[bytes]:
    """Strictly partition a 1- or 2-block PRIVATE KEY PEM payload with zero trailing or interleaved garbage."""
    if not isinstance(pem_bytes, (bytes, bytearray)) or not pem_bytes.strip():
        raise CryptoError("Private key PEM must be non-empty bytes")
    raw = bytes(pem_bytes)
    matches = list(_PEM_PRIVATE_BLOCK_RE.finditer(raw))
    if not matches or len(matches) > 2:
        raise CryptoError(f"Expected 1 or 2 PRIVATE KEY PEM blocks, found {len(matches)}")
    pos = 0
    blocks: list[bytes] = []
    for m in matches:
        if raw[pos : m.start()].strip():
            raise CryptoError("Unexpected trailing or interleaved content in private key PEM bundle")
        block = m.group(0)
        if not block.endswith(b"\n"):
            block += b"\n"
        blocks.append(block)
        pos = m.end()
    if raw[pos:].strip():
        raise CryptoError("Unexpected trailing content after private key PEM bundle")
    return blocks


def load_any_signer_from_private_pem(
    pem_bytes: bytes,
    *,
    password: bytes | None = None,
) -> Ed25519Signer | HybridEd25519MLDSA65Signer:
    """Load either a classical Ed25519Signer (1 block) or HybridEd25519MLDSA65Signer (2 blocks) fail-closed."""
    blocks = _split_private_key_pem_blocks(pem_bytes)
    if len(blocks) == 1:
        return Ed25519Signer.from_private_pem(blocks[0], password=password)
    return HybridEd25519MLDSA65Signer.from_private_pem(pem_bytes, password=password)


def parse_public_key_pem_bundle(public_key_pem: bytes) -> tuple[bytes, bytes | None]:
    """Parse a classical Ed25519 PEM or combined Ed25519 + FIPS 204 ML-DSA-65 SPKI PEM bundle."""
    if not isinstance(public_key_pem, (bytes, bytearray)) or not public_key_pem.strip():
        raise CryptoError("Public key PEM must be non-empty bytes")
    raw = bytes(public_key_pem)
    if b"PRIVATE KEY" in raw:
        raise CryptoError("Private key PEM material is forbidden where a public key PEM is expected")

    matches = list(_PEM_PUBLIC_BLOCK_RE.finditer(raw))
    if not matches or len(matches) > 2:
        raise CryptoError(f"Expected 1 or 2 PUBLIC KEY PEM blocks, found {len(matches)}")

    # Ensure zero non-whitespace garbage outside the matched PEM blocks
    pos = 0
    blocks: list[bytes] = []
    for m in matches:
        if raw[pos : m.start()].strip():
            raise CryptoError("Unexpected trailing or interleaved content in public key PEM bundle")
        block = m.group(0)
        if not block.endswith(b"\n"):
            block += b"\n"
        blocks.append(block)
        pos = m.end()
    if raw[pos:].strip():
        raise CryptoError("Unexpected trailing content after public key PEM bundle")

    ed_pem: bytes | None = None
    ml_pem: bytes | None = None
    ml_types = _load_mldsa65_types()
    ml_pub_cls = ml_types[1] if ml_types is not None else None

    for block in blocks:
        try:
            pub = serialization.load_pem_public_key(block)
        except Exception as exc:
            raise CryptoError(f"Invalid public key PEM block: {type(exc).__name__}") from exc
        if isinstance(pub, Ed25519PublicKey):
            if ed_pem is not None:
                raise CryptoError("Duplicate Ed25519 public key block in PEM bundle")
            ed_pem = block
        elif ml_pub_cls is not None and isinstance(pub, ml_pub_cls):
            if ml_pem is not None:
                raise CryptoError("Duplicate ML-DSA-65 public key block in PEM bundle")
            ml_pem = block
        else:
            raise CryptoError(
                f"Unsupported public key type '{type(pub).__name__}' (expected Ed25519 or ML-DSA-65)"
            )

    if ed_pem is None:
        raise CryptoError("Public key PEM bundle must include an Ed25519 public key")
    return ed_pem, ml_pem


def extract_cose_public_keys(public_key_pem: bytes) -> tuple[bytes | None, bytes | None]:
    """Parse a 1- or 2-block SPKI PEM into `(ed25519_pem, mldsa65_pem)` supporting standalone ML-DSA-65 or Hybrid."""
    if not isinstance(public_key_pem, (bytes, bytearray)) or not public_key_pem.strip():
        raise CryptoError("Public key PEM must be non-empty bytes")
    raw = bytes(public_key_pem)
    if b"PRIVATE KEY" in raw:
        raise CryptoError("Private key PEM material is forbidden where a public key PEM is expected")

    matches = list(_PEM_PUBLIC_BLOCK_RE.finditer(raw))
    if not matches or len(matches) > 2:
        raise CryptoError(f"Expected 1 or 2 PUBLIC KEY PEM blocks, found {len(matches)}")

    pos = 0
    blocks: list[bytes] = []
    for m in matches:
        if raw[pos : m.start()].strip():
            raise CryptoError("Unexpected trailing or interleaved content in public key PEM bundle")
        block = m.group(0)
        if not block.endswith(b"\n"):
            block += b"\n"
        blocks.append(block)
        pos = m.end()
    if raw[pos:].strip():
        raise CryptoError("Unexpected trailing content after public key PEM bundle")

    ed_pem: bytes | None = None
    ml_pem: bytes | None = None
    ml_types = _load_mldsa65_types()
    ml_pub_cls = ml_types[1] if ml_types is not None else None

    for block in blocks:
        try:
            pub = serialization.load_pem_public_key(block)
        except Exception as exc:
            raise CryptoError(f"Invalid public key PEM block: {type(exc).__name__}") from exc
        if isinstance(pub, Ed25519PublicKey):
            if ed_pem is not None:
                raise CryptoError("Duplicate Ed25519 public key block in PEM bundle")
            ed_pem = block
        elif ml_pub_cls is not None and isinstance(pub, ml_pub_cls):
            if ml_pem is not None:
                raise CryptoError("Duplicate ML-DSA-65 public key block in PEM bundle")
            ml_pem = block
        else:
            raise CryptoError(
                f"Unsupported public key type '{type(pub).__name__}' (expected Ed25519 or ML-DSA-65)"
            )
    return ed_pem, ml_pem


def verify_mldsa65_raw_bytes(
    public_key_pem: bytes,
    message: bytes,
    signature: bytes,
    *,
    expected_key_id: str | None = None,
    context: bytes = b"",
) -> tuple[bool, str | None]:
    """Verify a raw 3,309-byte pure NIST FIPS 204 ML-DSA-65 signature (IETF RFC 9964 COSE alg=-49, empty ctx)."""
    if not is_mldsa65_available():
        return False, "Native NIST FIPS 204 ML-DSA-65 runtime unavailable"
    try:
        ed_pem, ml_pem = extract_cose_public_keys(public_key_pem)
    except CryptoError as exc:
        return False, str(exc)
    if ml_pem is None:
        return False, "Public key PEM does not contain an ML-DSA-65 (FIPS 204) public key"
    try:
        ml_pub, _ = _mldsa65_pub_and_spki_der(ml_pem)
    except Exception as exc:
        return False, f"Invalid ML-DSA-65 public key PEM: {type(exc).__name__}"
    actual_ml_kid = compute_mldsa65_key_id(ml_pem)
    allowed_kids = {actual_ml_kid}
    if ed_pem is not None:
        allowed_kids.add(compute_hybrid_key_id(ed_pem, ml_pem))
    if expected_key_id and expected_key_id not in allowed_kids:
        return False, f"Key ID mismatch: signature claims {expected_key_id}, supplied public key is {actual_ml_kid}"
    if len(signature) != MLDSA65_SIGNATURE_BYTES:
        return False, f"Invalid ML-DSA-65 signature length ({len(signature)} bytes, expected {MLDSA65_SIGNATURE_BYTES})"
    try:
        ml_pub.verify(signature, message, context=context)
        return True, None
    except InvalidSignature:
        return False, "ML-DSA-65 (RFC 9964) signature verification failed (tampered payload or wrong key)"


def has_mldsa65_public_key(public_key_pem: bytes) -> bool:
    """Return True iff `public_key_pem` contains a valid NIST FIPS 204 ML-DSA-65 SPKI block."""
    try:
        _, ml_pem = extract_cose_public_keys(public_key_pem)
    except CryptoError:
        return False
    return ml_pem is not None


def resolve_cose_signer_alg_and_kid(signer: Any) -> tuple[int, str]:
    """Select COSE alg (`-49` RFC 9964 ML-DSA-65 or `-8` EdDSA) and `kid` for any ARGUS signer."""
    alg_name = str(getattr(signer, "algorithm", ""))
    if alg_name in ("ML-DSA-65", "Hybrid-Ed25519-ML-DSA-65") and callable(getattr(signer, "sign_mldsa65_bytes", None)):
        kid = str(getattr(signer, "mldsa65_key_id", None) or signer.key_id)
        return -49, kid
    if callable(getattr(signer, "sign_bytes", None)):
        return -8, str(signer.key_id)
    ed_sub = getattr(signer, "ed25519_signer", None)
    if ed_sub is not None and callable(getattr(ed_sub, "sign_bytes", None)):
        return -8, str(ed_sub.key_id)
    raise CryptoError(f"Signer {type(signer).__name__} does not support raw COSE_Sign1 signing")


def sign_cose_sig_structure(alg: int, signer: Any, sig_struct: bytes) -> bytes:
    """Sign a CBOR-encoded COSE `Sig_structure` using RFC 9964 `ML-DSA-65` (`-49`, `ctx=b''`) or `EdDSA` (`-8`)."""
    if alg == -49:
        if not callable(getattr(signer, "sign_mldsa65_bytes", None)):
            raise CryptoError(f"RFC 9964 alg=-49 requires an ML-DSA-65 signer, got {type(signer).__name__}")
        return bytes(signer.sign_mldsa65_bytes(sig_struct, context=b""))
    if alg == -8:
        raw_fn = getattr(signer, "sign_bytes", None)
        if not callable(raw_fn):
            ed_sub = getattr(signer, "ed25519_signer", None)
            raw_fn = getattr(ed_sub, "sign_bytes", None) if ed_sub is not None else None
        if not callable(raw_fn):
            raise CryptoError(f"COSE alg=-8 requires an Ed25519 raw-byte signer, got {type(signer).__name__}")
        return bytes(raw_fn(sig_struct))
    raise CryptoError(f"Unsupported COSE_Sign1 alg={alg!r} (expected -8 EdDSA or -49 ML-DSA-65)")


def serialize_signature_envelope(
    signer: AnySigner,
    domain: bytes,
    digest_hex: str,
) -> dict[str, str]:
    """Sign `digest_hex` under `domain` and return a canonical JSON-safe signature dict.

    Supports both classical RFC 8032 `Ed25519` (`Signer` protocol) and Strongly Non-Separable
    Hybrid `Ed25519 + ML-DSA-65` (`HybridEd25519MLDSA65Signer`).
    """
    if isinstance(signer, HybridEd25519MLDSA65Signer):
        return signer.sign_digest(domain, digest_hex).to_dict()
    sig_val = signer.sign_digest(domain, digest_hex)
    if isinstance(sig_val, HybridSignatureEnvelope):
        return sig_val.to_dict()
    if not isinstance(sig_val, str):
        raise CryptoError(
            f"Unsupported signature return type from signer {type(signer).__name__}: {type(sig_val).__name__}"
        )
    return {
        "algorithm": signer.algorithm,
        "key_id": signer.key_id,
        "domain": domain.decode("ascii"),
        "signed_digest": digest_hex,
        "signature_b64": sig_val,
    }


def verify_any_signature_envelope(
    public_key_pem: bytes,
    domain: bytes,
    digest_hex: str,
    signature_obj: Mapping[str, Any],
    *,
    mldsa65_public_key_pem: bytes | None = None,
) -> tuple[bool, str | None]:
    """Verify either a classical Ed25519 or Hybrid Ed25519 + ML-DSA-65 signature envelope (fail-closed)."""
    if not isinstance(signature_obj, Mapping):
        return False, "Signature envelope must be a JSON object"
    try:
        ed_pem, bundled_ml_pem = parse_public_key_pem_bundle(public_key_pem)
    except CryptoError as exc:
        return False, str(exc)

    if bundled_ml_pem is not None and mldsa65_public_key_pem is not None:
        if bundled_ml_pem.strip() != mldsa65_public_key_pem.strip():
            return False, "Conflicting ML-DSA-65 public keys supplied in bundle PEM and explicit parameter"
    eff_ml_pem = mldsa65_public_key_pem or bundled_ml_pem
    alg = str(signature_obj.get("algorithm") or "")

    # Strict anti-downgrade guard: hybrid public key MUST NOT accept classical-only signature
    if eff_ml_pem is not None and alg != HYBRID_PQC_ALGORITHM:
        return (
            False,
            f"Algorithm downgrade rejected: hybrid public key requires '{HYBRID_PQC_ALGORITHM}', got {alg!r}",
        )

    if alg == HYBRID_PQC_ALGORITHM:
        if eff_ml_pem is None:
            return False, "Hybrid Ed25519 + ML-DSA-65 signature requires ML-DSA-65 public key PEM"
        raw_kid = signature_obj.get("key_id")
        if not isinstance(raw_kid, str) or not raw_kid.strip():
            return False, "Hybrid signature envelope missing required key_id"
        return verify_hybrid_ed25519_mldsa65_signature(
            signature_obj,
            domain,
            digest_hex,
            ed25519_public_key_pem=ed_pem,
            mldsa65_public_key_pem=eff_ml_pem,
            expected_key_id=raw_kid,
        )

    if alg == "Ed25519":
        try:
            domain_str = domain.decode("ascii")
        except UnicodeDecodeError:
            return False, "Signing domain must be valid ASCII"
        if signature_obj.get("domain") is not None and signature_obj.get("domain") != domain_str:
            return False, f"Domain mismatch: signature claims {signature_obj.get('domain')!r}, expected {domain_str!r}"
        if signature_obj.get("signed_digest") != digest_hex:
            return False, "signed_digest mismatch"
        raw_kid = signature_obj.get("key_id")
        if not isinstance(raw_kid, str) or not raw_kid.strip():
            return False, "Ed25519 signature envelope missing required key_id"
        return verify_ed25519_signature(
            ed_pem,
            domain,
            digest_hex,
            str(signature_obj.get("signature_b64", "")),
            expected_key_id=raw_kid,
        )

    return False, f"Unsupported signature algorithm: {alg!r}"


_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")


def _decode_strict_base64url(value: Any, expected_len: int, label: str) -> tuple[bytes | None, str | None]:
    if not isinstance(value, str) or not value or not _BASE64URL_RE.fullmatch(value):
        return None, f"Malformed base64url {label} encoding"
    try:
        decoded = base64.urlsafe_b64decode(value.encode("ascii"))
    except Exception:
        return None, f"Malformed base64url {label} encoding"
    if len(decoded) != expected_len:
        return None, f"Invalid {label} length ({len(decoded)} bytes, expected {expected_len})"
    return decoded, None


def validate_signature_envelope_structure(
    domain: bytes,
    digest_hex: str,
    signature_obj: Mapping[str, Any],
) -> tuple[bool, str | None]:
    """Validate structural integrity of an Ed25519 or Hybrid PQC signature envelope without a public key.

    Rejects unsupported algorithms, cross-domain replay, mismatched `signed_digest`, missing `key_id`,
    and malformed or truncated base64url signatures even when operating in unkeyed structural mode.
    Does NOT assert cryptographic possession of the private key (use `verify_any_signature_envelope`
    with a pinned public key for cryptographic authenticity).
    """
    if not isinstance(signature_obj, Mapping):
        return False, "Signature envelope must be a JSON object"
    try:
        domain_str = domain.decode("ascii")
        _validate_digest_hex(digest_hex)
    except (UnicodeDecodeError, CryptoError) as exc:
        return False, str(exc)

    alg = signature_obj.get("algorithm")
    if alg == "Ed25519":
        raw_kid = signature_obj.get("key_id")
        if not isinstance(raw_kid, str) or not raw_kid.strip():
            return False, "Ed25519 signature envelope missing required key_id"
        if signature_obj.get("domain") != domain_str:
            return False, f"Domain mismatch: signature claims {signature_obj.get('domain')!r}, expected {domain_str!r}"
        if signature_obj.get("signed_digest") != digest_hex:
            return False, "signed_digest mismatch"
        _, b64_err = _decode_strict_base64url(signature_obj.get("signature_b64"), 64, "Ed25519 signature")
        if b64_err is not None:
            return False, b64_err
        return True, None

    if alg == HYBRID_PQC_ALGORITHM:
        try:
            env = HybridSignatureEnvelope.from_dict(signature_obj)
        except CryptoError as exc:
            return False, str(exc)
        if not env.key_id.strip() or not env.ed25519_key_id.strip():
            return False, "Hybrid signature envelope missing required key_id"
        if env.domain != domain_str:
            return False, f"Hybrid domain mismatch: envelope claims {env.domain!r}, expected {domain_str!r}"
        if env.signed_digest != digest_hex:
            return False, "Hybrid signed_digest does not match expected target digest"
        _, ed_err = _decode_strict_base64url(env.ed25519_signature_b64, 64, "Hybrid Ed25519 signature")
        if ed_err is not None:
            return False, ed_err
        _, ml_err = _decode_strict_base64url(
            env.mldsa65_signature_b64, MLDSA65_SIGNATURE_BYTES, "Hybrid ML-DSA-65 signature"
        )
        if ml_err is not None:
            return False, ml_err
        return True, None

    return False, f"Unsupported signature algorithm: {alg!r}"


def verify_certificate_signature_envelope(
    *,
    certificate_label: str,
    domain: bytes,
    expected_digest: str,
    signature_obj: Mapping[str, Any] | None,
    public_key_pem: bytes | None = None,
    allow_unkeyed_structural_only: bool = False,
) -> tuple[bool, list[str]]:
    """Canonical single-authority verifier for signed protocol certificates & attestations.

    Enforces:
      - Fail-closed rejection when `public_key_pem` is supplied on an unsigned certificate;
      - Cryptographic Ed25519 / Hybrid PQC verification + anti-downgrade + `signed_digest`
        equality when `public_key_pem` is supplied;
      - Structural envelope validation (`validate_signature_envelope_structure`) when a
        signed certificate is checked without `public_key_pem` (requiring explicit
        `allow_unkeyed_structural_only=True` to pass without a pinned key).
    """
    errors: list[str] = []
    if public_key_pem is not None:
        if signature_obj is None:
            errors.append(f"{certificate_label} is unsigned, but public_key_pem was provided")
        else:
            ok_sig, sig_err = verify_any_signature_envelope(
                public_key_pem,
                domain,
                expected_digest,
                signature_obj,
            )
            if not ok_sig or signature_obj.get("signed_digest") != expected_digest:
                errors.append(
                    f"{certificate_label} signature invalid: {sig_err or 'signed_digest mismatch'}"
                )
    elif signature_obj is not None:
        ok_struct, struct_err = validate_signature_envelope_structure(
            domain,
            expected_digest,
            signature_obj,
        )
        if not ok_struct:
            errors.append(f"{certificate_label} signature structure invalid: {struct_err}")
        elif not allow_unkeyed_structural_only:
            errors.append(f"public_key_pem required to verify signed {certificate_label}")
    return len(errors) == 0, errors
