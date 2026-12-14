"""Federated Threshold-Witness SCITT Counter-Signing & Verifiable Interbank Directory (`argus_verify/federation.py`).

Eliminates single-operator split-view (equivocation) trust bottlenecks across IETF SCITT
(`RFC 9942` / `RFC 9943`) transparency logs, FinCEN Section `314(b)` (`31 CFR § 1010.540`)
voluntary information-sharing revocations, and `STATUTORY_FLOOR` bank policy anchoring — strictly
within `argus-verify`'s 4 core PyPI dependencies and 6 locked CBOM cryptographic primitives:

  1. **C2SP `tlog-checkpoint` & `cosignature/v1` Stateful Anti-Equivocation Witness (`SCITTWitness`):**
     - Verifies the log's `SignedTreeHead` signature BEFORE any equivocation check so unauthenticated
       callers can never frame an honest log.
     - Persists monotonic `(tree_size, root_hash, sth)` state atomically (`0o600` temp + `os.replace`
       under `RLock`), verifies RFC 9162 `ConsistencyProof` on every growth step, idempotently
       refreshes timestamps on identical `(tree_size, root_hash)`, and emits an independently
       verifiable cryptographic `EquivocationProof` (containing BOTH conflicting log-signed STHs)
       on rollbacks, same-size divergent roots, or failed consistency proofs.
     - Natively supports `Ed25519Signer`, `HybridEd25519MLDSA65Signer` (`FIPS 204`), `AWSKMSSigner`,
       `AzureKeyVaultSigner`, `HttpEnclaveSigner`, and `SplitCustodyHybridSigner`.

  2. **SPKI-Disjoint Sybil-Resistant Threshold Quorum (`WitnessQuorumPolicy`, `verify_witness_quorum`):**
     - Enforces `k-of-n` distinct witnesses with per-component SPKI DER fingerprinting (`Ed25519` and
       `ML-DSA-65`) so neither full key reuse nor partial-hybrid key splitting can double-count.
     - Supports `require_pqc_hybrid=True` anti-downgrade enforcement and witness timestamp bounds.

  3. **C2SP `tlog-witness` HTTP Protocol (`dispatch_witness_http_add_checkpoint`, `RemoteHTTPWitnessClient`):**
     - Returns HTTP `200` (cosignature + C2SP note), `409 Conflict` (`expected_old_size` + `X-Tlog-Size`),
       `403 Forbidden` (cryptographic `EquivocationProof`), and `400 Bad Request` (invalid STH).
     - Client reuses `argus_verify/kms.py`'s socket-pinned anti-SSRF guard blocking `169.254.0.0/16`
       IMDS, link-local addresses, redirects, and non-loopback plaintext HTTP.

  4. **100% Offline Verifiable Zero-PII Interbank Directory (`FederatedComplianceDirectory`):**
     - Anchors `REGISTER_314B_PARTICIPANT`, `REVOKE_314B_PARTICIPANT`, and `ANCHOR_STATUTORY_FLOOR`
       entries into a witness-quorum-cosigned `TransparencyLog` committing cumulative
       `revoked_notice_ids` + `active_revocations_digest` on every leaf.
     - Every `FederatedDirectoryProof` binds BOTH the target entry leaf AND the unique head leaf
       (`leaf_index == sth.tree_size - 1`) under the exact same witness-quorum-cosigned `STH`,
       preventing append-only revocation-hiding attacks 100% offline with zero central SaaS trust.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import ssl
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization

from .canonical import (
    atomic_write_bytes,
    atomic_write_secret_bytes,
    canonical_digest,
    canonical_json,
    cross_process_file_lock,
    domain_sha256,
    loads_strict_json,
    parse_utc_timestamp,
    sha256_hex,
)
from .crypto import (
    HYBRID_PQC_ALGORITHM,
    RECEIPT_SIG_DOMAIN,
    AnySigner,
    CryptoError,
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    _ed25519_pub_and_spki_der,
    _mldsa65_pub_and_spki_der,
    parse_public_key_pem_bundle,
    serialize_signature_envelope,
    verify_any_signature_envelope,
    verify_ed25519_raw_bytes,
)
from .interbank import (
    Section314bInquiry,
    Section314bParticipantCert,
    Section314bResponse,
    verify_314b_exchange,
)
from .kms import (
    DEFAULT_KMS_TIMEOUT_S,
    MAX_KMS_RESPONSE_BYTES,
    KMSError,
    _PinnedHTTPSConnection,
    _resolve_pinned_kms_ip,
)
from .policy import BankPolicyPack
from .transparency import (
    ConsistencyProof,
    InclusionProof,
    SignedTreeHead,
    TransparencyLog,
    compute_merkle_root,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_signed_tree_head,
)
from .trust_root import InstitutionalTrustRoot, verify_institutional_trust_root

FEDERATION_PROTOCOL_VERSION = "argus-federated-scitt-v1"
FEDERATION_WITNESS_COSIG_DOMAIN = b"argus.scitt.witness.cosig.v1"
FEDERATION_WITNESS_SIG_DOMAIN = b"argus.scitt.witness.sig.v1"
FEDERATION_EQUIVOCATION_DOMAIN = b"argus.scitt.equivocation.v1"
FEDERATION_DIRECTORY_ENTRY_DOMAIN = b"argus.federation.directory.v1"
FEDERATED_DRIFT_TELEMETRY_DOMAIN = b"argus.federation.drift_telemetry.v1"
FEDERATED_DRIFT_TELEMETRY_SIG_DOMAIN = b"argus.federation.drift_telemetry.sig.v1"
C2SP_TILES_MANIFEST_DOMAIN = b"argus.c2sp.tiles.v1"
SUPERSESSION_INDEX_DOMAIN = b"argus.federation.supersession.v1"
SUPERSESSION_INDEX_SIG_DOMAIN = b"argus.federation.supersession.sig.v1"

DEFAULT_MIN_K_ANONYMITY: int = 25
HARD_MIN_K_ANONYMITY_FLOOR: int = 10
ZERO_PII_DRIFT_BUCKET_NAMES: tuple[str, ...] = (
    "under_50pct",
    "band_50_to_80pct",
    "near_miss_80_to_95pct",
    "near_miss_95_to_100pct",
    "at_or_above_100pct",
)
FORBIDDEN_ZERO_PII_TELEMETRY_KEYS: frozenset[str] = frozenset({
    "sar_count",
    "sar_filed_count",
    "sar_rate",
    "mlro_override_count",
    "override_count",
    "override_rate",
    "subject_id",
    "subject_ids",
    "entity_id",
    "entity_ids",
    "account_id",
    "account_ids",
    "tx_id",
    "tx_ids",
    "transaction_ids",
    "salts",
    "salts_json",
    "bsa_id",
    "bsa_document_number",
    "narrative",
    "customer_name",
    "tin",
    "ssn",
    "wallet_address",
    "ip_address",
    "private_key",
})
_FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = (
    "sar_",
    "salt",
    "override",
    "subject_id",
    "account_id",
    "entity_id",
    "tx_id",
    "narrative",
    "private_key",
)

EquivocationKind = Literal[
    "TREE_SIZE_ROLLBACK",
    "SAME_SIZE_ROOT_CONFLICT",
    "CONSISTENCY_PROOF_FAILURE",
]
DirectoryEntryType = Literal[
    "REGISTER_314B_PARTICIPANT",
    "REVOKE_314B_PARTICIPANT",
    "ANCHOR_STATUTORY_FLOOR",
    "PUBLISH_ZERO_PII_DRIFT_TELEMETRY",
]


class FederationError(ValueError):
    """Fail-closed error raised on invalid witness, quorum, or federated directory inputs."""


class FederationPrivacyError(FederationError):
    """Raised fail-closed when federated telemetry violates k-anonymity or 31 U.S.C. 5318(g)(2) zero-PII/zero-SAR rules."""


class WitnessConflictError(FederationError):
    """Raised when a witness's persisted tree_size does not match the caller's old_size (HTTP 409)."""

    def __init__(self, expected_old_size: int, message: str) -> None:
        super().__init__(message)
        self.expected_old_size = expected_old_size


class FederationEquivocationError(FederationError):
    """Raised when cryptographic split-view log malfeasance is detected (HTTP 403)."""

    def __init__(self, equivocation_proof: EquivocationProof, message: str) -> None:
        super().__init__(message)
        self.equivocation_proof = equivocation_proof


# ─────────────────────────────────────────────────────────────────────────────
# SPKI Component Fingerprinting & C2SP Checkpoint / cosignature/v1 Formatting
# ─────────────────────────────────────────────────────────────────────────────


def _validate_single_line_id(value: str, label: str) -> str:
    clean = value.strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\t", " ", "\x00")):
        raise FederationError(f"{label} must be a non-empty token without whitespace or control characters")
    return clean


def extract_public_key_spki_hashes(public_key_pem: bytes) -> frozenset[str]:
    """Extract canonical SHA-256 SPKI DER component hashes (Ed25519 and optional FIPS 204 ML-DSA-65)."""
    try:
        ed_pem, ml_pem = parse_public_key_pem_bundle(public_key_pem)
        _, ed_der = _ed25519_pub_and_spki_der(ed_pem)
    except CryptoError as exc:
        raise FederationError(f"Invalid public key PEM: {exc}") from None
    out: set[str] = {f"ed25519:{sha256_hex(ed_der)}"}
    if ml_pem is not None:
        try:
            _, ml_der = _mldsa65_pub_and_spki_der(ml_pem)
        except CryptoError as exc:
            raise FederationError(f"Invalid ML-DSA-65 public key PEM: {exc}") from None
        out.add(f"mldsa65:{sha256_hex(ml_der)}")
    return frozenset(out)


def has_pqc_hybrid_public_key(public_key_pem: bytes) -> bool:
    """Return True if the public key PEM bundle commits to both Ed25519 and FIPS 204 ML-DSA-65."""
    _, ml_pem = parse_public_key_pem_bundle(public_key_pem)
    return ml_pem is not None


def compute_c2sp_witness_key_hash4(witness_id: str, ed25519_public_key_pem: bytes) -> bytes:
    """Compute the C2SP `tlog-cosignature` 4-byte witness key ID: SHA-256(name || '\\n' || 0x04 || raw_pub)[:4]."""
    wid = _validate_single_line_id(witness_id, "witness_id")
    ed_pub, _ = _ed25519_pub_and_spki_der(ed25519_public_key_pem)
    raw_pub = ed_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(wid.encode("utf-8") + b"\n\x04" + raw_pub).digest()[:4]


def format_c2sp_checkpoint(sth: SignedTreeHead) -> str:
    """Format a `SignedTreeHead` as a canonical 3-line C2SP `tlog-checkpoint` body."""
    origin = _validate_single_line_id(sth.log_id, "sth.log_id")
    if isinstance(sth.tree_size, bool) or sth.tree_size < 0:
        raise FederationError(f"Invalid tree_size in SignedTreeHead: {sth.tree_size!r}")
    try:
        root_bytes = bytes.fromhex(sth.root_hash)
    except ValueError:
        raise FederationError("SignedTreeHead.root_hash must be valid 64-char hex") from None
    if len(root_bytes) != 32:
        raise FederationError(f"SignedTreeHead.root_hash must decode to 32 bytes, got {len(root_bytes)}")
    root_b64 = base64.b64encode(root_bytes).decode("ascii")
    return f"{origin}\n{sth.tree_size}\n{root_b64}\n"


def parse_c2sp_checkpoint(checkpoint_text: str) -> tuple[str, int, str]:
    """Parse a canonical 3-line C2SP `tlog-checkpoint` body into `(log_id, tree_size, root_hash_hex)`."""
    if not checkpoint_text.endswith("\n"):
        raise FederationError("C2SP checkpoint must be LF-terminated")
    lines = checkpoint_text[:-1].split("\n")
    if len(lines) != 3:
        raise FederationError(f"C2SP checkpoint must have exactly 3 lines, found {len(lines)}")
    origin = _validate_single_line_id(lines[0], "checkpoint origin")
    if not lines[1].isdigit():
        raise FederationError(f"C2SP checkpoint tree_size must be ASCII decimal, got {lines[1]!r}")
    tree_size = int(lines[1])
    try:
        root_bytes = base64.b64decode(lines[2].encode("ascii"), validate=True)
    except Exception:
        raise FederationError("C2SP checkpoint root hash is not valid RFC 4648 base64") from None
    if len(root_bytes) != 32:
        raise FederationError(f"C2SP checkpoint root hash must decode to 32 bytes, got {len(root_bytes)}")
    return origin, tree_size, root_bytes.hex()


def format_c2sp_cosignature_v1_input(sth: SignedTreeHead, *, cosigned_at_unix: int) -> bytes:
    """Format the exact C2SP `cosignature/v1` signed byte stream (`cosignature/v1\\ntime <unix>\\n<checkpoint>`)."""
    if isinstance(cosigned_at_unix, bool) or not isinstance(cosigned_at_unix, int) or cosigned_at_unix < 0:
        raise FederationError(f"cosigned_at_unix must be a non-negative integer, got {cosigned_at_unix!r}")
    cp = format_c2sp_checkpoint(sth)
    return f"cosignature/v1\ntime {cosigned_at_unix}\n{cp}".encode()


def format_c2sp_cosignature_note_line(
    witness_id: str,
    ed25519_public_key_pem: bytes,
    raw_ed25519_sig: bytes,
) -> str:
    """Format an interoperable C2SP signed-note witness line: `— <witness_id> <base64(key_hash4 || sig64)>\\n`."""
    wid = _validate_single_line_id(witness_id, "witness_id")
    if len(raw_ed25519_sig) != 64:
        raise FederationError(f"Expected 64-byte Ed25519 signature, got {len(raw_ed25519_sig)}")
    kh4 = compute_c2sp_witness_key_hash4(wid, ed25519_public_key_pem)
    payload_b64 = base64.b64encode(kh4 + raw_ed25519_sig).decode("ascii")
    return f"\u2014 {wid} {payload_b64}\n"


def verify_c2sp_cosignature_note_line(
    note_line: str,
    *,
    witness_id: str,
    ed25519_public_key_pem: bytes,
    cosig_v1_bytes: bytes,
) -> tuple[bool, str | None]:
    """Verify an interoperable C2SP `cosignature/v1` signed-note line against `ed25519_public_key_pem`."""
    stripped = note_line.rstrip("\n")
    if not stripped.startswith("\u2014 "):
        return False, "C2SP note line must start with em-dash + space"
    rest = stripped[2:]
    parts = rest.split(" ")
    if len(parts) != 2:
        return False, "C2SP note line must contain exactly '<witness_id> <base64>'"
    line_wid, payload_b64 = parts
    if line_wid != witness_id:
        return False, f"C2SP note witness_id mismatch: {line_wid!r} != {witness_id!r}"
    try:
        raw = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except Exception:
        return False, "Malformed base64 payload in C2SP note line"
    if len(raw) != 68:
        return False, f"Invalid C2SP note signature payload length ({len(raw)} bytes, expected 68)"
    expected_kh4 = compute_c2sp_witness_key_hash4(witness_id, ed25519_public_key_pem)
    if raw[:4] != expected_kh4:
        return False, "C2SP witness 4-byte key hash mismatch"
    return verify_ed25519_raw_bytes(ed25519_public_key_pem, cosig_v1_bytes, raw[4:])


# ─────────────────────────────────────────────────────────────────────────────
# Witness Cosignature, Checkpoint State & Cryptographic Equivocation Proof
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class WitnessCosignature:
    """Signed C2SP `cosignature/v1` + ARGUS Ed25519/FIPS 204 Hybrid witness attestation over an STH."""

    witness_id: str
    log_id: str
    tree_size: int
    root_hash: str
    cosigned_at_unix: int
    checkpoint_text: str
    cosig_digest: str
    signature: dict[str, str]
    c2sp_note_line: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "witness_id": self.witness_id,
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "cosigned_at_unix": self.cosigned_at_unix,
            "checkpoint_text": self.checkpoint_text,
            "cosig_digest": self.cosig_digest,
            "signature": dict(self.signature),
        }
        if self.c2sp_note_line is not None:
            out["c2sp_note_line"] = self.c2sp_note_line
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WitnessCosignature:
        raw_sig = data.get("signature")
        if not isinstance(raw_sig, Mapping):
            raise FederationError("WitnessCosignature missing signature object")
        raw_note = data.get("c2sp_note_line")
        return cls(
            witness_id=str(data["witness_id"]),
            log_id=str(data["log_id"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            cosigned_at_unix=int(data["cosigned_at_unix"]),
            checkpoint_text=str(data["checkpoint_text"]),
            cosig_digest=str(data["cosig_digest"]),
            signature={str(k): str(v) for k, v in raw_sig.items()},
            c2sp_note_line=str(raw_note) if raw_note is not None else None,
        )


def verify_witness_cosignature(
    cosig: WitnessCosignature | Mapping[str, Any],
    sth: SignedTreeHead,
    witness_public_key_pem: bytes,
    *,
    expected_witness_id: str | None = None,
) -> tuple[bool, str | None]:
    """Independently verify a `WitnessCosignature` (envelope + optional C2SP raw note) against `sth`."""
    try:
        obj = cosig if isinstance(cosig, WitnessCosignature) else WitnessCosignature.from_dict(cosig)
        expected_cp = format_c2sp_checkpoint(sth)
        cosig_v1_bytes = format_c2sp_cosignature_v1_input(sth, cosigned_at_unix=obj.cosigned_at_unix)
    except Exception as exc:
        return False, f"Malformed WitnessCosignature or STH: {exc}"

    if expected_witness_id is not None and obj.witness_id != expected_witness_id:
        return False, f"Witness ID mismatch: {obj.witness_id!r} != {expected_witness_id!r}"
    if obj.log_id != sth.log_id or obj.tree_size != sth.tree_size or obj.root_hash != sth.root_hash:
        return False, "WitnessCosignature tree metadata does not match SignedTreeHead"
    if obj.checkpoint_text != expected_cp:
        return False, "WitnessCosignature checkpoint_text does not match canonical C2SP checkpoint"

    expected_digest = domain_sha256(FEDERATION_WITNESS_COSIG_DOMAIN, cosig_v1_bytes)
    if obj.cosig_digest != expected_digest:
        return False, "WitnessCosignature cosig_digest mismatch"

    ok_sig, err_sig = verify_any_signature_envelope(
        witness_public_key_pem,
        FEDERATION_WITNESS_SIG_DOMAIN,
        expected_digest,
        obj.signature,
    )
    if not ok_sig:
        return False, f"Witness signature invalid: {err_sig}"

    if obj.c2sp_note_line is not None:
        try:
            ed_pem, _ = parse_public_key_pem_bundle(witness_public_key_pem)
        except CryptoError as exc:
            return False, str(exc)
        ok_note, err_note = verify_c2sp_cosignature_note_line(
            obj.c2sp_note_line,
            witness_id=obj.witness_id,
            ed25519_public_key_pem=ed_pem,
            cosig_v1_bytes=cosig_v1_bytes,
        )
        if not ok_note:
            return False, f"C2SP cosignature note line invalid: {err_note}"

    return True, None


@dataclass(frozen=True)
class WitnessCheckpointState:
    """Monotonic persisted witness view for a single transparency log."""

    log_id: str
    tree_size: int
    root_hash: str
    sth: SignedTreeHead
    last_cosigned_at_unix: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "sth": self.sth.to_dict(),
            "last_cosigned_at_unix": self.last_cosigned_at_unix,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WitnessCheckpointState:
        raw_sth = data.get("sth")
        if not isinstance(raw_sth, Mapping):
            raise FederationError("WitnessCheckpointState missing sth")
        sth = SignedTreeHead.from_dict(dict(raw_sth))
        state = cls(
            log_id=str(data["log_id"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            sth=sth,
            last_cosigned_at_unix=int(data["last_cosigned_at_unix"]),
        )
        if state.log_id != sth.log_id or state.tree_size != sth.tree_size or state.root_hash != sth.root_hash:
            raise FederationError("Persisted WitnessCheckpointState is inconsistent with embedded STH")
        return state


@dataclass(frozen=True)
class EquivocationProof:
    """Self-contained cryptographic proof of transparency-log split-view / rollback malfeasance."""

    proof_version: str
    violation_kind: EquivocationKind
    witness_id: str
    log_id: str
    detected_at_utc: str
    prior_sth: SignedTreeHead
    conflicting_sth: SignedTreeHead
    consistency_proof: dict[str, Any] | None
    proof_digest: str
    witness_signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "proof_version": self.proof_version,
            "violation_kind": self.violation_kind,
            "witness_id": self.witness_id,
            "log_id": self.log_id,
            "detected_at_utc": self.detected_at_utc,
            "prior_sth": self.prior_sth.to_dict(),
            "conflicting_sth": self.conflicting_sth.to_dict(),
            "consistency_proof": self.consistency_proof,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["proof_digest"] = self.proof_digest
        if self.witness_signature is not None:
            out["witness_signature"] = dict(self.witness_signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EquivocationProof:
        kind = str(data["violation_kind"])
        if kind not in ("TREE_SIZE_ROLLBACK", "SAME_SIZE_ROOT_CONFLICT", "CONSISTENCY_PROOF_FAILURE"):
            raise FederationError(f"Unsupported EquivocationProof violation_kind: {kind!r}")
        raw_prior = data.get("prior_sth")
        raw_conf = data.get("conflicting_sth")
        if not isinstance(raw_prior, Mapping) or not isinstance(raw_conf, Mapping):
            raise FederationError("EquivocationProof requires both prior_sth and conflicting_sth")
        raw_cp = data.get("consistency_proof")
        raw_wsig = data.get("witness_signature")
        return cls(
            proof_version=str(data["proof_version"]),
            violation_kind=kind,  # type: ignore[arg-type]
            witness_id=str(data["witness_id"]),
            log_id=str(data["log_id"]),
            detected_at_utc=str(data["detected_at_utc"]),
            prior_sth=SignedTreeHead.from_dict(dict(raw_prior)),
            conflicting_sth=SignedTreeHead.from_dict(dict(raw_conf)),
            consistency_proof=dict(raw_cp) if isinstance(raw_cp, Mapping) else None,
            proof_digest=str(data["proof_digest"]),
            witness_signature={str(k): str(v) for k, v in raw_wsig.items()} if isinstance(raw_wsig, Mapping) else None,
        )


def verify_equivocation_proof(
    proof: EquivocationProof | Mapping[str, Any],
    *,
    log_public_key_pem: bytes,
    witness_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify cryptographic proof that a transparency log equivocated or rolled back."""
    errors: list[str] = []
    try:
        obj = proof if isinstance(proof, EquivocationProof) else EquivocationProof.from_dict(proof)
    except Exception as exc:
        return False, [f"Malformed EquivocationProof: {exc}"]

    if obj.proof_version != FEDERATION_PROTOCOL_VERSION:
        errors.append(f"Unsupported EquivocationProof version: {obj.proof_version!r}")

    recomputed = canonical_digest(obj.body_dict(), domain=FEDERATION_EQUIVOCATION_DOMAIN)
    if obj.proof_digest != recomputed:
        errors.append("EquivocationProof digest mismatch")

    if obj.prior_sth.log_id != obj.log_id or obj.conflicting_sth.log_id != obj.log_id:
        errors.append("EquivocationProof STH log_id mismatch")

    ok1, err1 = verify_signed_tree_head(obj.prior_sth, log_public_key_pem)
    if not ok1:
        errors.append(f"Invalid prior_sth log signature: {err1}")
    ok2, err2 = verify_signed_tree_head(obj.conflicting_sth, log_public_key_pem)
    if not ok2:
        errors.append(f"Invalid conflicting_sth log signature: {err2}")

    if obj.violation_kind == "TREE_SIZE_ROLLBACK":
        if not (obj.conflicting_sth.tree_size < obj.prior_sth.tree_size):
            errors.append("TREE_SIZE_ROLLBACK requires conflicting_sth.tree_size < prior_sth.tree_size")
    elif obj.violation_kind == "SAME_SIZE_ROOT_CONFLICT":
        if not (
            obj.conflicting_sth.tree_size == obj.prior_sth.tree_size
            and obj.conflicting_sth.root_hash != obj.prior_sth.root_hash
        ):
            errors.append(
                "SAME_SIZE_ROOT_CONFLICT requires equal tree_size with distinct root_hash values"
            )
    elif obj.violation_kind == "CONSISTENCY_PROOF_FAILURE":
        if not (obj.conflicting_sth.tree_size > obj.prior_sth.tree_size):
            errors.append("CONSISTENCY_PROOF_FAILURE requires conflicting_sth.tree_size > prior_sth.tree_size")
        elif obj.consistency_proof is None:
            errors.append("CONSISTENCY_PROOF_FAILURE requires attached failed consistency_proof")
        else:
            try:
                cp = ConsistencyProof.from_dict(obj.consistency_proof)
            except Exception as exc:
                errors.append(f"Malformed attached consistency_proof: {exc}")
            else:
                ok_cons, _ = verify_consistency_proof(
                    obj.prior_sth, obj.conflicting_sth, cp, log_public_key_pem
                )
                if ok_cons:
                    errors.append(
                        "Invalid EquivocationProof: attached consistency_proof actually verifies cleanly"
                    )

    if witness_public_key_pem is not None:
        if obj.witness_signature is None:
            errors.append("EquivocationProof missing witness_signature while witness_public_key_pem was supplied")
        else:
            ok_w, err_w = verify_any_signature_envelope(
                witness_public_key_pem,
                FEDERATION_WITNESS_SIG_DOMAIN,
                recomputed,
                obj.witness_signature,
            )
            if not ok_w:
                errors.append(f"EquivocationProof witness_signature invalid: {err_w}")

    return len(errors) == 0, errors


# ─────────────────────────────────────────────────────────────────────────────
# Stateful Crash-Safe Anti-Equivocation SCITT Witness
# ─────────────────────────────────────────────────────────────────────────────


class SCITTWitness:
    """Stateful C2SP `tlog-witness` counter-signer enforcing strict RFC 9162 monotonicity."""

    def __init__(
        self,
        witness_id: str,
        signer: AnySigner,
        *,
        state_path: Path | None = None,
    ) -> None:
        self.witness_id = _validate_single_line_id(witness_id, "witness_id")
        self._signer: AnySigner = signer
        self._state_path = state_path
        self._state_lock_path = (
            state_path.with_name(f"{state_path.name}.lock") if state_path is not None else None
        )
        self._lock = threading.RLock()
        self._states: dict[str, WitnessCheckpointState] = {}
        if self._state_path is not None:
            with self._cross_process_state_lock():
                self._load_state_from_disk()

    def _cross_process_state_lock(self) -> contextlib.AbstractContextManager[None]:
        if self._state_lock_path is not None:
            return cross_process_file_lock(self._state_lock_path)
        return contextlib.nullcontext()

    @property
    def signer(self) -> AnySigner:
        return self._signer

    @property
    def public_key_pem(self) -> bytes:
        return self._signer.public_key_pem()

    def descriptor(
        self,
        *,
        operator_name: str = "",
        endpoint_url: str | None = None,
    ) -> WitnessDescriptor:
        return WitnessDescriptor(
            witness_id=self.witness_id,
            public_key_pem=self.public_key_pem.decode("utf-8"),
            operator_name=operator_name,
            endpoint_url=endpoint_url,
        )

    def get_state(self, log_id: str) -> WitnessCheckpointState | None:
        with self._lock, self._cross_process_state_lock():
            if self._state_path is not None:
                self._load_state_from_disk()
            return self._states.get(log_id)

    def _load_state_from_disk(self) -> None:
        assert self._state_path is not None
        if not self._state_path.exists():
            return
        try:
            raw = loads_strict_json(self._state_path.read_bytes())
        except Exception as exc:
            raise FederationError(f"Corrupt witness state file {self._state_path}: {exc}") from None
        if not isinstance(raw, dict) or raw.get("witness_id") != self.witness_id:
            raise FederationError(
                f"Witness state file {self._state_path} belongs to a different witness_id"
            )
        logs_map = raw.get("logs")
        if not isinstance(logs_map, dict):
            raise FederationError(f"Witness state file {self._state_path} missing 'logs' map")
        loaded: dict[str, WitnessCheckpointState] = {}
        for lid, entry in logs_map.items():
            st = WitnessCheckpointState.from_dict(entry)
            if st.log_id != lid:
                raise FederationError(f"Witness state key {lid!r} does not match state.log_id {st.log_id!r}")
            loaded[lid] = st
        self._states = loaded

    def _persist_state_atomic(self) -> None:
        if self._state_path is None:
            return
        payload = {
            "protocol_version": FEDERATION_PROTOCOL_VERSION,
            "witness_id": self.witness_id,
            "logs": {lid: st.to_dict() for lid, st in sorted(self._states.items())},
        }
        encoded = canonical_json(payload) + b"\n"
        atomic_write_secret_bytes(self._state_path, encoded, fsync=True)

    def _build_equivocation_proof(
        self,
        *,
        kind: EquivocationKind,
        prior_sth: SignedTreeHead,
        conflicting_sth: SignedTreeHead,
        consistency_proof_dict: dict[str, Any] | None = None,
        detected_at_utc: str | None = None,
    ) -> EquivocationProof:
        ts = detected_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        body: dict[str, Any] = {
            "proof_version": FEDERATION_PROTOCOL_VERSION,
            "violation_kind": kind,
            "witness_id": self.witness_id,
            "log_id": prior_sth.log_id,
            "detected_at_utc": ts,
            "prior_sth": prior_sth.to_dict(),
            "conflicting_sth": conflicting_sth.to_dict(),
            "consistency_proof": consistency_proof_dict,
        }
        digest = canonical_digest(body, domain=FEDERATION_EQUIVOCATION_DOMAIN)
        wsig = serialize_signature_envelope(self._signer, FEDERATION_WITNESS_SIG_DOMAIN, digest)
        return EquivocationProof(
            proof_version=FEDERATION_PROTOCOL_VERSION,
            violation_kind=kind,
            witness_id=self.witness_id,
            log_id=prior_sth.log_id,
            detected_at_utc=ts,
            prior_sth=prior_sth,
            conflicting_sth=conflicting_sth,
            consistency_proof=consistency_proof_dict,
            proof_digest=digest,
            witness_signature=wsig,
        )

    def _sign_sth(self, sth: SignedTreeHead, *, cosigned_at_unix: int) -> WitnessCosignature:
        cp_text = format_c2sp_checkpoint(sth)
        cosig_v1_bytes = format_c2sp_cosignature_v1_input(sth, cosigned_at_unix=cosigned_at_unix)
        cosig_digest = domain_sha256(FEDERATION_WITNESS_COSIG_DOMAIN, cosig_v1_bytes)
        sig_env = serialize_signature_envelope(self._signer, FEDERATION_WITNESS_SIG_DOMAIN, cosig_digest)
        note_line: str | None = None
        if isinstance(self._signer, Ed25519Signer):
            raw_sig = self._signer.sign_bytes(cosig_v1_bytes)
            note_line = format_c2sp_cosignature_note_line(
                self.witness_id, self._signer.public_key_pem(), raw_sig
            )
        elif isinstance(self._signer, HybridEd25519MLDSA65Signer):
            raw_sig = self._signer.ed25519_signer.sign_bytes(cosig_v1_bytes)
            note_line = format_c2sp_cosignature_note_line(
                self.witness_id, self._signer.ed25519_public_key_pem(), raw_sig
            )
        return WitnessCosignature(
            witness_id=self.witness_id,
            log_id=sth.log_id,
            tree_size=sth.tree_size,
            root_hash=sth.root_hash,
            cosigned_at_unix=cosigned_at_unix,
            checkpoint_text=cp_text,
            cosig_digest=cosig_digest,
            signature=sig_env,
            c2sp_note_line=note_line,
        )

    def cosign_sth(
        self,
        new_sth: SignedTreeHead,
        *,
        log_public_key_pem: bytes,
        old_size: int = 0,
        consistency_proof: ConsistencyProof | None = None,
        cosigned_at_unix: int | None = None,
        detected_at_utc: str | None = None,
    ) -> WitnessCosignature:
        """Verify log STH + RFC 9162 monotonic consistency and emit a signed C2SP cosignature."""
        ok_sth, err_sth = verify_signed_tree_head(new_sth, log_public_key_pem)
        if not ok_sth:
            raise FederationError(f"SignedTreeHead signature verification failed: {err_sth}")
        if new_sth.tree_size <= 0:
            raise FederationError("Witness refuses to cosign empty tree_size <= 0 checkpoint")
        if isinstance(old_size, bool) or old_size < 0:
            raise FederationError(f"old_size must be a non-negative integer, got {old_size!r}")

        ts_unix = int(time.time()) if cosigned_at_unix is None else int(cosigned_at_unix)
        with self._lock, self._cross_process_state_lock():
            if self._state_path is not None:
                self._load_state_from_disk()
            prior = self._states.get(new_sth.log_id)
            if prior is None:
                if old_size != 0:
                    raise WitnessConflictError(
                        0,
                        f"Witness '{self.witness_id}' has no prior state for log '{new_sth.log_id}' "
                        f"(expected old_size=0, got {old_size})",
                    )
                self._states[new_sth.log_id] = WitnessCheckpointState(
                    log_id=new_sth.log_id,
                    tree_size=new_sth.tree_size,
                    root_hash=new_sth.root_hash,
                    sth=new_sth,
                    last_cosigned_at_unix=ts_unix,
                )
                self._persist_state_atomic()
                return self._sign_sth(new_sth, cosigned_at_unix=ts_unix)

            if new_sth.tree_size < prior.tree_size:
                eq_proof = self._build_equivocation_proof(
                    kind="TREE_SIZE_ROLLBACK",
                    prior_sth=prior.sth,
                    conflicting_sth=new_sth,
                    detected_at_utc=detected_at_utc,
                )
                raise FederationEquivocationError(
                    eq_proof,
                    f"Log rollback detected on '{new_sth.log_id}': tree_size {new_sth.tree_size} < persisted {prior.tree_size}",
                )

            if new_sth.tree_size == prior.tree_size:
                if new_sth.root_hash != prior.root_hash:
                    eq_proof = self._build_equivocation_proof(
                        kind="SAME_SIZE_ROOT_CONFLICT",
                        prior_sth=prior.sth,
                        conflicting_sth=new_sth,
                        detected_at_utc=detected_at_utc,
                    )
                    raise FederationEquivocationError(
                        eq_proof,
                        f"Split-view equivocation on '{new_sth.log_id}' at tree_size={prior.tree_size}: conflicting roots",
                    )
                # Idempotent refresh on identical (tree_size, root_hash)
                self._states[new_sth.log_id] = WitnessCheckpointState(
                    log_id=prior.log_id,
                    tree_size=prior.tree_size,
                    root_hash=prior.root_hash,
                    sth=prior.sth,
                    last_cosigned_at_unix=max(prior.last_cosigned_at_unix, ts_unix),
                )
                self._persist_state_atomic()
                return self._sign_sth(new_sth, cosigned_at_unix=ts_unix)

            # Growth step: new_sth.tree_size > prior.tree_size
            if old_size != prior.tree_size:
                raise WitnessConflictError(
                    prior.tree_size,
                    f"Stale old_size={old_size} for log '{new_sth.log_id}': witness is at tree_size={prior.tree_size}",
                )
            if consistency_proof is None:
                raise FederationError(
                    f"RFC 9162 ConsistencyProof required to advance log '{new_sth.log_id}' "
                    f"from {prior.tree_size} to {new_sth.tree_size}"
                )
            ok_cons, err_cons = verify_consistency_proof(
                prior.sth, new_sth, consistency_proof, log_public_key_pem
            )
            if not ok_cons:
                eq_proof = self._build_equivocation_proof(
                    kind="CONSISTENCY_PROOF_FAILURE",
                    prior_sth=prior.sth,
                    conflicting_sth=new_sth,
                    consistency_proof_dict=consistency_proof.to_dict(),
                    detected_at_utc=detected_at_utc,
                )
                raise FederationEquivocationError(
                    eq_proof,
                    f"Log consistency proof failed on '{new_sth.log_id}' ({prior.tree_size} -> {new_sth.tree_size}): {err_cons}",
                )

            self._states[new_sth.log_id] = WitnessCheckpointState(
                log_id=new_sth.log_id,
                tree_size=new_sth.tree_size,
                root_hash=new_sth.root_hash,
                sth=new_sth,
                last_cosigned_at_unix=ts_unix,
            )
            self._persist_state_atomic()
            return self._sign_sth(new_sth, cosigned_at_unix=ts_unix)


# ─────────────────────────────────────────────────────────────────────────────
# SPKI-Disjoint Sybil-Resistant Threshold Quorum Policy & Verifier
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class WitnessDescriptor:
    """Registered consortium / regulator witness identity and pinned public key PEM."""

    witness_id: str
    public_key_pem: str
    operator_name: str = ""
    endpoint_url: str | None = None

    def __post_init__(self) -> None:
        _validate_single_line_id(self.witness_id, "witness_id")
        pem_bytes = self.public_key_pem.encode("utf-8")
        extract_public_key_spki_hashes(pem_bytes)

    def spki_component_hashes(self) -> frozenset[str]:
        return extract_public_key_spki_hashes(self.public_key_pem.encode("utf-8"))

    def is_pqc_hybrid(self) -> bool:
        return has_pqc_hybrid_public_key(self.public_key_pem.encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "witness_id": self.witness_id,
            "public_key_pem": self.public_key_pem.strip(),
            "operator_name": self.operator_name,
        }
        if self.endpoint_url is not None:
            out["endpoint_url"] = self.endpoint_url
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WitnessDescriptor:
        raw_ep = data.get("endpoint_url")
        return cls(
            witness_id=str(data["witness_id"]),
            public_key_pem=str(data["public_key_pem"]),
            operator_name=str(data.get("operator_name") or ""),
            endpoint_url=str(raw_ep) if raw_ep is not None else None,
        )


@dataclass(frozen=True)
class WitnessQuorumPolicy:
    """Sybil-resistant `k-of-n` C2SP witness quorum policy with pairwise-disjoint SPKI enforcement."""

    policy_id: str
    threshold: int
    witnesses: tuple[WitnessDescriptor, ...]
    require_pqc_hybrid: bool = False

    def __post_init__(self) -> None:
        _validate_single_line_id(self.policy_id, "policy_id")
        if not self.witnesses:
            raise FederationError("WitnessQuorumPolicy requires at least one WitnessDescriptor")
        if isinstance(self.threshold, bool) or self.threshold < 1 or self.threshold > len(self.witnesses):
            raise FederationError(
                f"WitnessQuorumPolicy threshold must satisfy 1 <= threshold <= {len(self.witnesses)}, got {self.threshold!r}"
            )
        seen_ids: set[str] = set()
        seen_spki: set[str] = set()
        pqc_count = 0
        for w in self.witnesses:
            if w.witness_id in seen_ids:
                raise FederationError(f"Duplicate witness_id in WitnessQuorumPolicy: {w.witness_id!r}")
            seen_ids.add(w.witness_id)
            comp = w.spki_component_hashes()
            if comp & seen_spki:
                raise FederationError(
                    f"Sybil witness key reuse rejected in WitnessQuorumPolicy '{self.policy_id}': "
                    f"witness '{w.witness_id}' shares an Ed25519 or ML-DSA-65 SPKI key with another witness"
                )
            seen_spki.update(comp)
            if w.is_pqc_hybrid():
                pqc_count += 1
        if self.require_pqc_hybrid and pqc_count < self.threshold:
            raise FederationError(
                f"WitnessQuorumPolicy '{self.policy_id}' requires {self.threshold} FIPS 204 hybrid witnesses, "
                f"but only {pqc_count} configured"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "threshold": self.threshold,
            "require_pqc_hybrid": self.require_pqc_hybrid,
            "witnesses": [w.to_dict() for w in sorted(self.witnesses, key=lambda x: x.witness_id)],
        }

    def policy_digest(self) -> str:
        return canonical_digest(
            {"record_type": "WITNESS_QUORUM_POLICY", **self.to_dict()},
            domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WitnessQuorumPolicy:
        raw_w = data.get("witnesses")
        if not isinstance(raw_w, Sequence) or isinstance(raw_w, (str, bytes)):
            raise FederationError("WitnessQuorumPolicy requires 'witnesses' list")
        return cls(
            policy_id=str(data["policy_id"]),
            threshold=int(data["threshold"]),
            witnesses=tuple(WitnessDescriptor.from_dict(item) for item in raw_w),
            require_pqc_hybrid=bool(data.get("require_pqc_hybrid", False)),
        )


def verify_witness_quorum(
    sth: SignedTreeHead,
    cosignatures: Sequence[WitnessCosignature | Mapping[str, Any]],
    policy: WitnessQuorumPolicy,
    *,
    log_public_key_pem: bytes,
    reference_time_unix: int | None = None,
    max_skew_seconds: int | None = None,
    min_cosigned_at_unix: int | None = None,
) -> tuple[bool, list[str], list[str]]:
    """Verify a `k-of-n` SPKI-disjoint witness quorum over a log-signed `SignedTreeHead`."""
    errors: list[str] = []
    ok_sth, err_sth = verify_signed_tree_head(sth, log_public_key_pem)
    if not ok_sth:
        return False, [], [f"SignedTreeHead signature invalid: {err_sth}"]

    roster = {w.witness_id: w for w in policy.witnesses}
    counted_ids: list[str] = []
    seen_ids: set[str] = set()
    seen_spki: set[str] = set()

    for idx, raw_cosig in enumerate(cosignatures):
        try:
            cosig = (
                raw_cosig
                if isinstance(raw_cosig, WitnessCosignature)
                else WitnessCosignature.from_dict(raw_cosig)
            )
        except Exception as exc:
            errors.append(f"cosignature[{idx}] malformed: {exc}")
            continue

        desc = roster.get(cosig.witness_id)
        if desc is None:
            errors.append(f"cosignature[{idx}] witness_id {cosig.witness_id!r} not in pinned quorum policy")
            continue
        if cosig.witness_id in seen_ids:
            errors.append(f"Duplicate cosignature for witness_id {cosig.witness_id!r} ignored")
            continue

        comp_hashes = desc.spki_component_hashes()
        if comp_hashes & seen_spki:
            errors.append(
                f"Sybil key collision detected for witness {cosig.witness_id!r}: overlapping SPKI component"
            )
            continue

        if policy.require_pqc_hybrid and cosig.signature.get("algorithm") != HYBRID_PQC_ALGORITHM:
            errors.append(
                f"PQC anti-downgrade rejected witness {cosig.witness_id!r}: expected {HYBRID_PQC_ALGORITHM}"
            )
            continue

        ok_c, err_c = verify_witness_cosignature(
            cosig,
            sth,
            desc.public_key_pem.encode("utf-8"),
            expected_witness_id=desc.witness_id,
        )
        if not ok_c:
            errors.append(f"Witness {cosig.witness_id!r} verification failed: {err_c}")
            continue

        if min_cosigned_at_unix is not None and cosig.cosigned_at_unix < min_cosigned_at_unix:
            errors.append(
                f"Stale witness cosignature from {cosig.witness_id!r}: "
                f"cosigned_at_unix={cosig.cosigned_at_unix} < min={min_cosigned_at_unix}"
            )
            continue

        if reference_time_unix is not None and max_skew_seconds is not None:
            if abs(cosig.cosigned_at_unix - reference_time_unix) > max_skew_seconds:
                errors.append(
                    f"Witness {cosig.witness_id!r} timestamp skew exceeds max_skew_seconds={max_skew_seconds}"
                )
                continue

        seen_ids.add(cosig.witness_id)
        seen_spki.update(comp_hashes)
        counted_ids.append(cosig.witness_id)

    if len(counted_ids) < policy.threshold:
        errors.append(
            f"Under-quorum checkpoint: verified {len(counted_ids)} distinct witnesses, "
            f"required >= {policy.threshold} ({policy.policy_id})"
        )
        return False, counted_ids, errors

    return True, counted_ids, []


# ─────────────────────────────────────────────────────────────────────────────
# C2SP `tlog-witness` HTTP Protocol (Server Dispatch + Socket-Pinned Client)
# ─────────────────────────────────────────────────────────────────────────────


def dispatch_witness_http_add_checkpoint(
    witness: SCITTWitness,
    body: Mapping[str, Any],
    *,
    trusted_log_keys: Mapping[str, bytes],
    cosigned_at_unix: int | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Dispatch a C2SP `tlog-witness` `add-checkpoint` request returning `(http_status, headers, json_body)`."""
    if not isinstance(body, Mapping):
        return 400, {}, {"error": "INVALID_CHECKPOINT_REQUEST", "detail": "Request body must be a JSON object"}
    raw_sth = body.get("sth")
    if not isinstance(raw_sth, Mapping):
        return 400, {}, {"error": "INVALID_CHECKPOINT_REQUEST", "detail": "Missing 'sth' object"}
    try:
        sth = SignedTreeHead.from_dict(dict(raw_sth))
        raw_old = body.get("old_size", 0)
        if isinstance(raw_old, bool):
            raise FederationError("old_size cannot be a boolean")
        old_size = int(raw_old)
        raw_cp = body.get("consistency_proof")
        cons_proof = ConsistencyProof.from_dict(dict(raw_cp)) if isinstance(raw_cp, Mapping) else None
    except Exception as exc:
        return 400, {}, {"error": "INVALID_CHECKPOINT_REQUEST", "detail": f"Malformed checkpoint payload: {exc}"}

    log_pub = trusted_log_keys.get(sth.log_id)
    if log_pub is None:
        return 400, {}, {"error": "UNKNOWN_LOG_ID", "detail": f"Untrusted or unknown log_id {sth.log_id!r}"}

    try:
        cosig = witness.cosign_sth(
            sth,
            log_public_key_pem=log_pub,
            old_size=old_size,
            consistency_proof=cons_proof,
            cosigned_at_unix=cosigned_at_unix,
        )
    except WitnessConflictError as exc:
        return (
            409,
            {"X-Tlog-Size": str(exc.expected_old_size)},
            {
                "error": "OLD_SIZE_MISMATCH",
                "expected_old_size": exc.expected_old_size,
                "detail": str(exc),
            },
        )
    except FederationEquivocationError as exc:
        return (
            403,
            {},
            {
                "error": "LOG_EQUIVOCATION_DETECTED",
                "detail": str(exc),
                "equivocation_proof": exc.equivocation_proof.to_dict(),
            },
        )
    except FederationError as exc:
        return 400, {}, {"error": "INVALID_CHECKPOINT_REQUEST", "detail": str(exc)}

    note_text = cosig.checkpoint_text
    if cosig.c2sp_note_line is not None:
        note_text = f"{cosig.checkpoint_text}\n{cosig.c2sp_note_line}"
    return (
        200,
        {"X-Tlog-Size": str(cosig.tree_size)},
        {
            "witness_id": witness.witness_id,
            "cosignature": cosig.to_dict(),
            "c2sp_checkpoint_note": note_text,
        },
    )


def _witness_post_json_status(
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
    allow_private_network: bool = False,
    allow_insecure_loopback_http: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, Any]]:
    """Socket-pinned, zero-redirect, bounded-body HTTP POST reusing `argus_verify.kms` SSRF guards."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise FederationError(f"Unsupported witness URL scheme {scheme!r} (https:// or loopback http:// only)")
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        pinned_ip = _resolve_pinned_kms_ip(
            hostname,
            port,
            scheme=scheme,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )
    except KMSError as exc:
        raise FederationError(str(exc)) from None

    body_bytes = canonical_json(dict(payload))
    path_and_query = parsed.path or "/"
    if parsed.query:
        path_and_query = f"{path_and_query}?{parsed.query}"

    clean_headers: dict[str, str] = {"Content-Type": "application/json"}
    if headers:
        for k, v in headers.items():
            if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
                raise FederationError(f"Forbidden control character in HTTP header {k!r}")
            clean_headers[k] = v
    if "Host" not in clean_headers and "host" not in clean_headers:
        default_port = 443 if scheme == "https" else 80
        clean_headers["Host"] = hostname if port == default_port else f"{hostname}:{port}"
    clean_headers["Content-Length"] = str(len(body_bytes))

    deadline = time.monotonic() + max(0.5, float(timeout_s))
    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        conn = _PinnedHTTPSConnection(pinned_ip, hostname, port, timeout=timeout_s, context=ctx)
    else:
        conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout_s)

    try:
        conn.request("POST", path_and_query, body=body_bytes, headers=clean_headers)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise FederationError(f"Witness endpoint attempted HTTP redirect ({resp.status}); redirects forbidden")
        chunks: list[bytes] = []
        total = 0
        while True:
            if time.monotonic() > deadline:
                raise FederationError(f"Witness request exceeded wall-clock deadline ({timeout_s}s)")
            chunk = resp.read(16384)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_KMS_RESPONSE_BYTES:
                raise FederationError(f"Witness response exceeded {MAX_KMS_RESPONSE_BYTES} bytes")
            chunks.append(chunk)
        raw_resp = b"".join(chunks)
        status_code = int(resp.status)
    except FederationError:
        raise
    except OSError as exc:
        raise FederationError(f"Witness transport error: {type(exc).__name__}: {exc}") from None
    finally:
        conn.close()

    try:
        parsed_json = loads_strict_json(raw_resp)
    except Exception as exc:
        raise FederationError(f"Malformed JSON from witness (HTTP {status_code}): {exc}") from None
    if not isinstance(parsed_json, dict):
        raise FederationError(f"Witness JSON root must be an object (HTTP {status_code})")
    return status_code, parsed_json


class RemoteHTTPWitnessClient:
    """Hardened socket-pinned anti-SSRF HTTP client for remote C2SP `tlog-witness` endpoints."""

    def __init__(
        self,
        *,
        witness_id: str,
        endpoint_url: str,
        witness_public_key_pem: bytes,
        bearer_token: str | None = None,
        timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
        allow_private_network: bool = False,
        allow_insecure_loopback_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.witness_id = _validate_single_line_id(witness_id, "witness_id")
        self.endpoint_url = endpoint_url.strip()
        extract_public_key_spki_hashes(witness_public_key_pem)
        self._witness_pub_pem = bytes(witness_public_key_pem)
        self._bearer_token = bearer_token
        self._timeout_s = timeout_s
        self._allow_private_network = allow_private_network
        self._allow_insecure_loopback_http = allow_insecure_loopback_http
        self._ssl_context = ssl_context

    @property
    def public_key_pem(self) -> bytes:
        return self._witness_pub_pem

    def descriptor(self, *, operator_name: str = "") -> WitnessDescriptor:
        return WitnessDescriptor(
            witness_id=self.witness_id,
            public_key_pem=self._witness_pub_pem.decode("utf-8"),
            operator_name=operator_name,
            endpoint_url=self.endpoint_url,
        )

    def submit_checkpoint(
        self,
        new_sth: SignedTreeHead,
        *,
        log_public_key_pem: bytes,
        old_size: int = 0,
        consistency_proof: ConsistencyProof | None = None,
    ) -> WitnessCosignature:
        """POST a checkpoint to a remote witness and verify its returned cosignature or EquivocationProof."""
        req_body: dict[str, Any] = {
            "old_size": int(old_size),
            "sth": new_sth.to_dict(),
        }
        if consistency_proof is not None:
            req_body["consistency_proof"] = consistency_proof.to_dict()
        hdrs: dict[str, str] = {}
        if self._bearer_token:
            hdrs["Authorization"] = f"Bearer {self._bearer_token}"

        status_code, resp_json = _witness_post_json_status(
            self.endpoint_url,
            req_body,
            headers=hdrs,
            timeout_s=self._timeout_s,
            allow_private_network=self._allow_private_network,
            allow_insecure_loopback_http=self._allow_insecure_loopback_http,
            ssl_context=self._ssl_context,
        )
        if status_code == 200:
            raw_cosig = resp_json.get("cosignature")
            if not isinstance(raw_cosig, Mapping):
                raise FederationError("Witness HTTP 200 response missing 'cosignature'")
            cosig = WitnessCosignature.from_dict(raw_cosig)
            ok_c, err_c = verify_witness_cosignature(
                cosig,
                new_sth,
                self._witness_pub_pem,
                expected_witness_id=self.witness_id,
            )
            if not ok_c:
                raise FederationError(f"Remote witness '{self.witness_id}' returned invalid cosignature: {err_c}")
            return cosig

        if status_code == 409:
            exp_size = int(resp_json.get("expected_old_size", 0))
            raise WitnessConflictError(
                exp_size,
                f"Remote witness '{self.witness_id}' returned 409 Conflict (expected_old_size={exp_size})",
            )

        if status_code == 403 and isinstance(resp_json.get("equivocation_proof"), Mapping):
            eq_proof = EquivocationProof.from_dict(resp_json["equivocation_proof"])
            ok_eq, eq_errs = verify_equivocation_proof(
                eq_proof,
                log_public_key_pem=log_public_key_pem,
                witness_public_key_pem=self._witness_pub_pem,
            )
            if not ok_eq:
                raise FederationError(
                    f"Remote witness '{self.witness_id}' returned HTTP 403 with unverifiable EquivocationProof: {eq_errs}"
                )
            raise FederationEquivocationError(
                eq_proof,
                f"Remote witness '{self.witness_id}' proved log equivocation ({eq_proof.violation_kind})",
            )

        raise FederationError(
            f"Remote witness '{self.witness_id}' rejected checkpoint (HTTP {status_code}): {resp_json.get('detail', resp_json)}"
        )


def collect_quorum_cosignatures(
    tlog: TransparencyLog,
    sth: SignedTreeHead,
    witnesses: Sequence[SCITTWitness | RemoteHTTPWitnessClient],
    *,
    cosigned_at_unix: int | None = None,
) -> list[WitnessCosignature]:
    """Collect witness cosignatures across local/remote witnesses with automatic HTTP 409 consistency sync."""
    log_pub = tlog.signer.public_key_pem()
    collected: list[WitnessCosignature] = []
    for w in witnesses:
        if isinstance(w, SCITTWitness):
            prior = w.get_state(sth.log_id)
            old_sz = prior.tree_size if prior is not None else 0
            cp = tlog.consistency_proof(old_sz, second_sth=sth) if 0 < old_sz < sth.tree_size else None
            collected.append(
                w.cosign_sth(
                    sth,
                    log_public_key_pem=log_pub,
                    old_size=old_sz,
                    consistency_proof=cp,
                    cosigned_at_unix=cosigned_at_unix,
                )
            )
        else:
            try:
                cosig = w.submit_checkpoint(sth, log_public_key_pem=log_pub, old_size=0)
            except WitnessConflictError as conflict:
                old_sz = conflict.expected_old_size
                cp = tlog.consistency_proof(old_sz, second_sth=sth) if 0 < old_sz < sth.tree_size else None
                cosig = w.submit_checkpoint(
                    sth,
                    log_public_key_pem=log_pub,
                    old_size=old_sz,
                    consistency_proof=cp,
                )
            collected.append(cosig)
    return collected


# ─────────────────────────────────────────────────────────────────────────────
# Verifiable Zero-PII Offline Interbank Directory (314(b) + STATUTORY_FLOOR)
# ─────────────────────────────────────────────────────────────────────────────


def _compute_revocations_digest(revoked_notice_ids: Sequence[str]) -> str:
    canonical_list = sorted(set(str(x).strip() for x in revoked_notice_ids if str(x).strip()))
    return canonical_digest(
        {"record_type": "ACTIVE_REVOCATIONS_SET", "revoked_notice_ids": canonical_list},
        domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN,
    )


def extract_statutory_floor_fingerprints(policy_pack: BankPolicyPack) -> dict[str, Any]:
    """Compute canonical digests of every enabled `STATUTORY_FLOOR` PolicyRule and UBOSubsetRule."""
    rule_digests: dict[str, str] = {}
    for rule in sorted(policy_pack.rules, key=lambda r: r.rule_id):
        if rule.enabled and rule.effect == "STATUTORY_FLOOR":
            rule_digests[rule.rule_id] = canonical_digest(
                {
                    "record_type": "STATUTORY_FLOOR_RULE",
                    "rule_id": rule.rule_id,
                    "effect": rule.effect,
                    "currency": rule.currency,
                    "condition": rule.condition.model_dump(mode="json"),
                },
                domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN,
            )
    ubo_digests: dict[str, str] = {}
    for ur in sorted(policy_pack.ubo_subset_rules, key=lambda u: u.rule_id):
        if ur.enabled and ur.effect == "STATUTORY_FLOOR":
            ubo_digests[ur.rule_id] = canonical_digest(
                {
                    "record_type": "STATUTORY_FLOOR_UBO_RULE",
                    **ur.model_dump(mode="json", exclude={"description", "citation"}),
                },
                domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN,
            )
    combined = {
        "policy_id": policy_pack.policy_id,
        "policy_version": policy_pack.policy_version,
        "policy_digest": policy_pack.policy_digest(),
        "statutory_floor_rule_digests": rule_digests,
        "statutory_floor_ubo_digests": ubo_digests,
    }
    combined["statutory_floors_digest"] = canonical_digest(
        {
            "record_type": "STATUTORY_FLOOR_BUNDLE",
            "statutory_floor_rule_digests": rule_digests,
            "statutory_floor_ubo_digests": ubo_digests,
        },
        domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN,
    )
    return combined


def _build_directory_leaf(
    *,
    entry_type: DirectoryEntryType,
    sequence_index: int,
    recorded_at_utc: str,
    payload: dict[str, Any],
    revoked_notice_ids: Sequence[str],
) -> dict[str, Any]:
    sorted_rev = sorted(set(str(x).strip() for x in revoked_notice_ids if str(x).strip()))
    rev_digest = _compute_revocations_digest(sorted_rev)
    body: dict[str, Any] = {
        "record_type": "DIRECTORY_LEAF",
        "protocol_version": FEDERATION_PROTOCOL_VERSION,
        "entry_type": entry_type,
        "sequence_index": sequence_index,
        "recorded_at_utc": recorded_at_utc,
        "payload": payload,
        "revoked_notice_ids": sorted_rev,
        "active_revocations_digest": rev_digest,
    }
    entry_digest = canonical_digest(body, domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN)
    return {**body, "entry_digest": entry_digest}


def _verify_directory_leaf_integrity(leaf: Mapping[str, Any], *, expected_index: int) -> list[str]:
    errs: list[str] = []
    if leaf.get("record_type") != "DIRECTORY_LEAF":
        errs.append("Directory leaf record_type must be 'DIRECTORY_LEAF'")
    if leaf.get("protocol_version") != FEDERATION_PROTOCOL_VERSION:
        errs.append(f"Unsupported directory leaf protocol_version: {leaf.get('protocol_version')!r}")
    if leaf.get("sequence_index") != expected_index:
        errs.append(
            f"Directory leaf sequence_index {leaf.get('sequence_index')!r} != Merkle leaf_index {expected_index}"
        )
    raw_rev = leaf.get("revoked_notice_ids")
    if not isinstance(raw_rev, list):
        errs.append("Directory leaf revoked_notice_ids must be a list")
    else:
        exp_rev_digest = _compute_revocations_digest([str(x) for x in raw_rev])
        if leaf.get("active_revocations_digest") != exp_rev_digest:
            errs.append("Directory leaf active_revocations_digest mismatch")
    body_without_digest = {k: v for k, v in leaf.items() if k != "entry_digest"}
    recomputed = canonical_digest(body_without_digest, domain=FEDERATION_DIRECTORY_ENTRY_DOMAIN)
    if leaf.get("entry_digest") != recomputed:
        errs.append("Directory leaf entry_digest mismatch")
    return errs


@dataclass(frozen=True)
class FederatedDirectoryProof:
    """100% offline-verifiable witness-quorum-cosigned directory proof binding target + head revocation state."""

    protocol_version: str
    log_id: str
    log_public_key_pem: str
    entry_leaf: dict[str, Any]
    entry_inclusion_proof: InclusionProof
    latest_state_leaf: dict[str, Any]
    latest_state_inclusion_proof: InclusionProof
    sth: SignedTreeHead
    witness_cosignatures: tuple[WitnessCosignature, ...]
    quorum_policy: WitnessQuorumPolicy

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "log_id": self.log_id,
            "log_public_key_pem": self.log_public_key_pem.strip(),
            "entry_leaf": dict(self.entry_leaf),
            "entry_inclusion_proof": self.entry_inclusion_proof.to_dict(),
            "latest_state_leaf": dict(self.latest_state_leaf),
            "latest_state_inclusion_proof": self.latest_state_inclusion_proof.to_dict(),
            "sth": self.sth.to_dict(),
            "witness_cosignatures": [c.to_dict() for c in self.witness_cosignatures],
            "quorum_policy": self.quorum_policy.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FederatedDirectoryProof:
        raw_entry = data.get("entry_leaf")
        raw_latest = data.get("latest_state_leaf")
        raw_ep = data.get("entry_inclusion_proof")
        raw_lp = data.get("latest_state_inclusion_proof")
        raw_sth = data.get("sth")
        raw_cosigs = data.get("witness_cosignatures")
        raw_pol = data.get("quorum_policy")
        if (
            not isinstance(raw_entry, Mapping)
            or not isinstance(raw_latest, Mapping)
            or not isinstance(raw_ep, Mapping)
            or not isinstance(raw_lp, Mapping)
            or not isinstance(raw_sth, Mapping)
            or not isinstance(raw_cosigs, Sequence)
            or isinstance(raw_cosigs, (str, bytes))
            or not isinstance(raw_pol, Mapping)
        ):
            raise FederationError("Malformed FederatedDirectoryProof structure")
        return cls(
            protocol_version=str(data["protocol_version"]),
            log_id=str(data["log_id"]),
            log_public_key_pem=str(data["log_public_key_pem"]),
            entry_leaf=dict(raw_entry),
            entry_inclusion_proof=InclusionProof.from_dict(dict(raw_ep)),
            latest_state_leaf=dict(raw_latest),
            latest_state_inclusion_proof=InclusionProof.from_dict(dict(raw_lp)),
            sth=SignedTreeHead.from_dict(dict(raw_sth)),
            witness_cosignatures=tuple(WitnessCosignature.from_dict(c) for c in raw_cosigs),
            quorum_policy=WitnessQuorumPolicy.from_dict(raw_pol),
        )


class FederatedComplianceDirectory:
    """Zero-PII verifiable interbank directory anchoring 314(b) certs, revocations, and STATUTORY_FLOOR rules."""

    def __init__(self, transparency_log: TransparencyLog) -> None:
        self._log = transparency_log
        self._lock = threading.RLock()
        self._leaves: list[dict[str, Any]] = []
        self._revoked_notice_ids: set[str] = set()
        self._rehydrate_from_store()

    @property
    def transparency_log(self) -> TransparencyLog:
        return self._log

    @property
    def log_id(self) -> str:
        return self._log.log_id

    @property
    def log_public_key_pem(self) -> bytes:
        return self._log.signer.public_key_pem()

    @property
    def revoked_notice_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._revoked_notice_ids)

    def _rehydrate_from_store(self) -> None:
        entries = self._log.store.load_entries()
        for idx, raw in enumerate(entries):
            parsed = loads_strict_json(raw)
            if not isinstance(parsed, dict):
                raise FederationError(f"Corrupt directory leaf at index {idx}")
            self._leaves.append(parsed)
            for nid in parsed.get("revoked_notice_ids", ()):
                self._revoked_notice_ids.add(str(nid))

    def register_314b_participant(
        self,
        cert: Section314bParticipantCert,
        *,
        timestamp_utc: str | None = None,
    ) -> tuple[int, dict[str, Any], InclusionProof]:
        """Anchor a zero-PII FinCEN Section 314(b) participant public-key certificate into the directory."""
        ts = timestamp_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        parse_utc_timestamp(ts)
        with self._lock:
            seq = len(self._leaves)
            payload = {
                "institution_id": cert.institution_id,
                "institution_name": cert.institution_name,
                "fincen_314b_notice_id": cert.fincen_314b_notice_id,
                "valid_from_utc": cert.valid_from_utc,
                "expires_at_utc": cert.expires_at_utc,
                "public_key_pem": cert.public_key_pem.strip(),
                "cert_digest": cert.cert_digest,
            }
            leaf = _build_directory_leaf(
                entry_type="REGISTER_314B_PARTICIPANT",
                sequence_index=seq,
                recorded_at_utc=ts,
                payload=payload,
                revoked_notice_ids=sorted(self._revoked_notice_ids),
            )
            _, proof = self._log.append_digest_leaf(leaf, timestamp_utc=ts)
            self._leaves.append(leaf)
            return seq, leaf, proof

    def revoke_314b_participant(
        self,
        fincen_314b_notice_id: str,
        *,
        institution_id: str,
        reason: str = "FINCEN_314B_WITHDRAWAL_OR_REVOCATION",
        revoked_at_utc: str | None = None,
    ) -> tuple[int, dict[str, Any], InclusionProof]:
        """Append an immutable Section 314(b) revocation notice updating cumulative `revoked_notice_ids`."""
        nid = fincen_314b_notice_id.strip()
        iid = institution_id.strip()
        if not nid or not iid:
            raise FederationError("revoke_314b_participant requires non-empty fincen_314b_notice_id and institution_id")
        ts = revoked_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        parse_utc_timestamp(ts)
        with self._lock:
            seq = len(self._leaves)
            updated_rev = set(self._revoked_notice_ids)
            updated_rev.add(nid)
            payload = {
                "institution_id": iid,
                "fincen_314b_notice_id": nid,
                "reason": reason.strip() or "REVOKED",
                "revoked_at_utc": ts,
            }
            leaf = _build_directory_leaf(
                entry_type="REVOKE_314B_PARTICIPANT",
                sequence_index=seq,
                recorded_at_utc=ts,
                payload=payload,
                revoked_notice_ids=sorted(updated_rev),
            )
            _, proof = self._log.append_digest_leaf(leaf, timestamp_utc=ts)
            self._revoked_notice_ids = updated_rev
            self._leaves.append(leaf)
            return seq, leaf, proof

    def anchor_statutory_floor_pack(
        self,
        institution_id: str,
        policy_pack: BankPolicyPack,
        *,
        anchored_at_utc: str | None = None,
    ) -> tuple[int, dict[str, Any], InclusionProof]:
        """Anchor every enabled `STATUTORY_FLOOR` PolicyRule & UBOSubsetRule digest of a BankPolicyPack."""
        iid = institution_id.strip()
        if not iid:
            raise FederationError("anchor_statutory_floor_pack requires non-empty institution_id")
        fp = extract_statutory_floor_fingerprints(policy_pack)
        if not fp["statutory_floor_rule_digests"] and not fp["statutory_floor_ubo_digests"]:
            raise FederationError(
                f"Policy pack '{policy_pack.policy_id}' has zero enabled STATUTORY_FLOOR rules to anchor"
            )
        ts = anchored_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        parse_utc_timestamp(ts)
        with self._lock:
            seq = len(self._leaves)
            payload = {
                "institution_id": iid,
                **fp,
            }
            leaf = _build_directory_leaf(
                entry_type="ANCHOR_STATUTORY_FLOOR",
                sequence_index=seq,
                recorded_at_utc=ts,
                payload=payload,
                revoked_notice_ids=sorted(self._revoked_notice_ids),
            )
            _, proof = self._log.append_digest_leaf(leaf, timestamp_utc=ts)
            self._leaves.append(leaf)
            return seq, leaf, proof

    def publish_zero_pii_drift_telemetry(
        self,
        telemetry: ZeroPiiDriftTelemetryPayload | Mapping[str, Any],
        *,
        min_k_anonymity: int = DEFAULT_MIN_K_ANONYMITY,
        recorded_at_utc: str | None = None,
    ) -> tuple[int, dict[str, Any], InclusionProof]:
        """Anchor a k-anonymous, zero-PII, zero-SAR-count institutional drift snapshot into the directory."""
        obj = (
            telemetry
            if isinstance(telemetry, ZeroPiiDriftTelemetryPayload)
            else ZeroPiiDriftTelemetryPayload.from_dict(telemetry)
        )
        ok_tel, tel_errs = verify_zero_pii_drift_telemetry_payload(
            obj,
            min_k_anonymity=min_k_anonymity,
        )
        if not ok_tel:
            raise FederationPrivacyError("; ".join(tel_errs))
        ts = recorded_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        parse_utc_timestamp(ts)
        with self._lock:
            seq = len(self._leaves)
            leaf = _build_directory_leaf(
                entry_type="PUBLISH_ZERO_PII_DRIFT_TELEMETRY",
                sequence_index=seq,
                recorded_at_utc=ts,
                payload=obj.to_dict(),
                revoked_notice_ids=sorted(self._revoked_notice_ids),
            )
            _, proof = self._log.append_digest_leaf(leaf, timestamp_utc=ts)
            self._leaves.append(leaf)
            return seq, leaf, proof

    def _inclusion_proof_at_sth(self, leaf_index: int, sth: SignedTreeHead) -> InclusionProof:
        from .transparency import build_inclusion_path

        hashes = self._log._leaf_hashes()
        if len(hashes) != sth.tree_size:
            raise FederationError("TransparencyLog size diverged from target STH")
        audit_nodes = build_inclusion_path(hashes, leaf_index)
        return InclusionProof(
            log_id=self._log.log_id,
            leaf_index=leaf_index,
            tree_size=sth.tree_size,
            leaf_hash=hashes[leaf_index].hex(),
            audit_path=[h.hex() for h in audit_nodes],
            sth=sth,
            cose_receipt_bytes=None,
        )

    def export_directory_proof(
        self,
        entry_index: int,
        *,
        witnesses: Sequence[SCITTWitness | RemoteHTTPWitnessClient],
        quorum_policy: WitnessQuorumPolicy,
        cosigned_at_unix: int | None = None,
        timestamp_utc: str | None = None,
    ) -> FederatedDirectoryProof:
        """Export a 100% offline-verifiable proof binding `entry_index` + head leaf `tree_size - 1` under quorum STH."""
        with self._lock:
            n = len(self._leaves)
            if not (0 <= entry_index < n):
                raise FederationError(f"entry_index {entry_index} out of bounds for directory size {n}")
            sth = self._log.current_sth(timestamp_utc=timestamp_utc)
            entry_leaf = dict(self._leaves[entry_index])
            latest_index = n - 1
            latest_leaf = dict(self._leaves[latest_index])
            entry_proof = self._inclusion_proof_at_sth(entry_index, sth)
            latest_proof = (
                entry_proof if entry_index == latest_index else self._inclusion_proof_at_sth(latest_index, sth)
            )
            cosigs = collect_quorum_cosignatures(
                self._log,
                sth,
                witnesses,
                cosigned_at_unix=cosigned_at_unix,
            )
            return FederatedDirectoryProof(
                protocol_version=FEDERATION_PROTOCOL_VERSION,
                log_id=self._log.log_id,
                log_public_key_pem=self.log_public_key_pem.decode("utf-8"),
                entry_leaf=entry_leaf,
                entry_inclusion_proof=entry_proof,
                latest_state_leaf=latest_leaf,
                latest_state_inclusion_proof=latest_proof,
                sth=sth,
                witness_cosignatures=tuple(cosigs),
                quorum_policy=quorum_policy,
            )


def verify_federated_directory_proof(
    proof: FederatedDirectoryProof | Mapping[str, Any],
    *,
    expected_quorum_policy: WitnessQuorumPolicy | None = None,
    expected_log_public_key_pem: bytes | None = None,
    min_tree_size: int = 0,
    reference_time_unix: int | None = None,
    max_checkpoint_age_seconds: int | None = None,
    max_skew_seconds: int | None = None,
) -> tuple[bool, list[str]]:
    """Verify a `FederatedDirectoryProof` 100% offline against pinned quorum policy, log key, and head leaf."""
    errors: list[str] = []
    try:
        obj = proof if isinstance(proof, FederatedDirectoryProof) else FederatedDirectoryProof.from_dict(proof)
    except Exception as exc:
        return False, [f"Malformed FederatedDirectoryProof: {exc}"]

    if obj.protocol_version != FEDERATION_PROTOCOL_VERSION:
        errors.append(f"Unsupported FederatedDirectoryProof protocol_version: {obj.protocol_version!r}")

    if expected_quorum_policy is not None:
        if obj.quorum_policy.policy_digest() != expected_quorum_policy.policy_digest():
            errors.append(
                "Quorum policy substitution rejected: proof quorum_policy digest does not match expected_quorum_policy"
            )
    eff_policy = expected_quorum_policy if expected_quorum_policy is not None else obj.quorum_policy

    proof_log_pub = obj.log_public_key_pem.encode("utf-8")
    if expected_log_public_key_pem is not None:
        try:
            if extract_public_key_spki_hashes(proof_log_pub) != extract_public_key_spki_hashes(
                expected_log_public_key_pem
            ):
                errors.append(
                    "Log public key substitution rejected: proof log_public_key_pem does not match expected key"
                )
        except FederationError as exc:
            errors.append(str(exc))
        eff_log_pub = expected_log_public_key_pem
    else:
        eff_log_pub = proof_log_pub

    if obj.sth.log_id != obj.log_id:
        errors.append("FederatedDirectoryProof log_id does not match sth.log_id")
    if obj.sth.tree_size < min_tree_size:
        errors.append(
            f"Stale checkpoint rejected: sth.tree_size={obj.sth.tree_size} < min_tree_size={min_tree_size}"
        )

    min_cosig_unix: int | None = None
    if reference_time_unix is not None and max_checkpoint_age_seconds is not None:
        min_cosig_unix = reference_time_unix - max_checkpoint_age_seconds

    ok_q, _, q_errs = verify_witness_quorum(
        obj.sth,
        obj.witness_cosignatures,
        eff_policy,
        log_public_key_pem=eff_log_pub,
        reference_time_unix=reference_time_unix,
        max_skew_seconds=max_skew_seconds,
        min_cosigned_at_unix=min_cosig_unix,
    )
    if not ok_q:
        errors.extend(q_errs)

    if obj.entry_inclusion_proof.sth != obj.sth:
        errors.append("entry_inclusion_proof STH does not match quorum-cosigned STH")
    ok_ep, err_ep = verify_inclusion_proof(
        canonical_json(obj.entry_leaf), obj.entry_inclusion_proof, eff_log_pub
    )
    if not ok_ep:
        errors.append(f"entry_inclusion_proof failed: {err_ep}")
    errors.extend(
        _verify_directory_leaf_integrity(obj.entry_leaf, expected_index=obj.entry_inclusion_proof.leaf_index)
    )

    # Mandatory head-leaf state verification prevents hiding subsequent revocations in append-only trees
    if obj.latest_state_inclusion_proof.sth != obj.sth:
        errors.append("latest_state_inclusion_proof STH does not match quorum-cosigned STH")
    if obj.latest_state_inclusion_proof.leaf_index != obj.sth.tree_size - 1:
        errors.append(
            f"Head-leaf pinning violated: latest_state_inclusion_proof.leaf_index="
            f"{obj.latest_state_inclusion_proof.leaf_index} != sth.tree_size - 1 ({obj.sth.tree_size - 1})"
        )
    ok_lp, err_lp = verify_inclusion_proof(
        canonical_json(obj.latest_state_leaf), obj.latest_state_inclusion_proof, eff_log_pub
    )
    if not ok_lp:
        errors.append(f"latest_state_inclusion_proof failed: {err_lp}")
    errors.extend(
        _verify_directory_leaf_integrity(
            obj.latest_state_leaf, expected_index=obj.latest_state_inclusion_proof.leaf_index
        )
    )

    return len(errors) == 0, errors


def verify_federated_314b_exchange(
    *,
    inquiry: Section314bInquiry | Mapping[str, Any],
    requester_cert: Section314bParticipantCert | Mapping[str, Any],
    responder_cert: Section314bParticipantCert | Mapping[str, Any],
    requester_directory_proof: FederatedDirectoryProof | Mapping[str, Any],
    responder_directory_proof: FederatedDirectoryProof | Mapping[str, Any],
    expected_quorum_policy: WitnessQuorumPolicy,
    expected_log_public_key_pem: bytes,
    response: Section314bResponse | Mapping[str, Any] | None = None,
    log_public_key_pem: bytes | None = None,
    min_tree_size: int = 0,
    max_checkpoint_age_seconds: int | None = None,
    max_skew_seconds: int | None = None,
) -> tuple[bool, list[str]]:
    """Verify a Section 314(b) exchange + quorum-cosigned registration binding + offline non-revocation."""
    errors: list[str] = []

    ok_314b, errs_314b = verify_314b_exchange(
        inquiry,
        response,
        requester_cert=requester_cert,
        responder_cert=responder_cert,
        log_public_key_pem=log_public_key_pem,
    )
    if not ok_314b:
        errors.extend(errs_314b)

    try:
        inq_obj = inquiry if isinstance(inquiry, Section314bInquiry) else Section314bInquiry.from_dict(inquiry)
        req_c = (
            requester_cert
            if isinstance(requester_cert, Section314bParticipantCert)
            else Section314bParticipantCert.from_dict(requester_cert)
        )
        resp_c = (
            responder_cert
            if isinstance(responder_cert, Section314bParticipantCert)
            else Section314bParticipantCert.from_dict(responder_cert)
        )
        req_p = (
            requester_directory_proof
            if isinstance(requester_directory_proof, FederatedDirectoryProof)
            else FederatedDirectoryProof.from_dict(requester_directory_proof)
        )
        resp_p = (
            responder_directory_proof
            if isinstance(responder_directory_proof, FederatedDirectoryProof)
            else FederatedDirectoryProof.from_dict(responder_directory_proof)
        )
    except Exception as exc:
        errors.append(f"Malformed federated Section 314(b) payload: {exc}")
        return False, errors

    ref_unix: int | None = None
    if max_checkpoint_age_seconds is not None or max_skew_seconds is not None:
        ref_unix = int(parse_utc_timestamp(inq_obj.issued_at_utc).timestamp())

    for role_label, cert_obj, dir_proof in (
        ("requester", req_c, req_p),
        ("responder", resp_c, resp_p),
    ):
        ok_dp, dp_errs = verify_federated_directory_proof(
            dir_proof,
            expected_quorum_policy=expected_quorum_policy,
            expected_log_public_key_pem=expected_log_public_key_pem,
            min_tree_size=min_tree_size,
            reference_time_unix=ref_unix,
            max_checkpoint_age_seconds=max_checkpoint_age_seconds,
            max_skew_seconds=max_skew_seconds,
        )
        if not ok_dp:
            errors.extend(f"{role_label} directory proof: {e}" for e in dp_errs)
            continue

        if dir_proof.entry_leaf.get("entry_type") != "REGISTER_314B_PARTICIPANT":
            errors.append(f"{role_label} directory proof entry_type must be REGISTER_314B_PARTICIPANT")
            continue
        payload = dir_proof.entry_leaf.get("payload")
        if not isinstance(payload, Mapping):
            errors.append(f"{role_label} directory leaf missing payload")
            continue
        if (
            payload.get("cert_digest") != cert_obj.cert_digest
            or payload.get("institution_id") != cert_obj.institution_id
            or payload.get("fincen_314b_notice_id") != cert_obj.fincen_314b_notice_id
            or str(payload.get("public_key_pem", "")).strip() != cert_obj.public_key_pem.strip()
        ):
            errors.append(
                f"{role_label} Section314bParticipantCert does not match quorum-anchored directory registration"
            )

    all_revoked: set[str] = set()
    for latest_leaf in (req_p.latest_state_leaf, resp_p.latest_state_leaf):
        raw_rev = latest_leaf.get("revoked_notice_ids")
        if isinstance(raw_rev, list):
            all_revoked.update(str(x) for x in raw_rev)

    if req_c.fincen_314b_notice_id in all_revoked:
        errors.append(
            f"31 CFR 1010.540(b)(3) revocation block: requester notice '{req_c.fincen_314b_notice_id}' "
            f"is revoked in quorum-verified directory"
        )
    if resp_c.fincen_314b_notice_id in all_revoked:
        errors.append(
            f"31 CFR 1010.540(b)(3) revocation block: responder notice '{resp_c.fincen_314b_notice_id}' "
            f"is revoked in quorum-verified directory"
        )

    return len(errors) == 0, errors


def verify_federated_statutory_floors(
    candidate_policy_pack: BankPolicyPack,
    *,
    institution_id: str,
    floor_directory_proof: FederatedDirectoryProof | Mapping[str, Any],
    expected_quorum_policy: WitnessQuorumPolicy,
    expected_log_public_key_pem: bytes,
    min_tree_size: int = 0,
) -> tuple[bool, list[str]]:
    """Verify a candidate `BankPolicyPack` preserves every quorum-anchored `STATUTORY_FLOOR` rule intact."""
    errors: list[str] = []
    ok_dp, dp_errs = verify_federated_directory_proof(
        floor_directory_proof,
        expected_quorum_policy=expected_quorum_policy,
        expected_log_public_key_pem=expected_log_public_key_pem,
        min_tree_size=min_tree_size,
    )
    if not ok_dp:
        return False, dp_errs

    proof_obj = (
        floor_directory_proof
        if isinstance(floor_directory_proof, FederatedDirectoryProof)
        else FederatedDirectoryProof.from_dict(floor_directory_proof)
    )
    if proof_obj.entry_leaf.get("entry_type") != "ANCHOR_STATUTORY_FLOOR":
        return False, ["Directory proof entry_type must be ANCHOR_STATUTORY_FLOOR"]
    payload = proof_obj.entry_leaf.get("payload")
    if not isinstance(payload, Mapping):
        return False, ["Anchored statutory floor leaf missing payload"]
    if str(payload.get("institution_id", "")).strip() != institution_id.strip():
        return False, [
            f"Anchored statutory floor institution_id mismatch: "
            f"{payload.get('institution_id')!r} != {institution_id!r}"
        ]

    anchored_rules = payload.get("statutory_floor_rule_digests")
    anchored_ubos = payload.get("statutory_floor_ubo_digests")
    if not isinstance(anchored_rules, Mapping) or not isinstance(anchored_ubos, Mapping):
        return False, ["Anchored statutory floor payload missing rule digest maps"]

    cand_fp = extract_statutory_floor_fingerprints(candidate_policy_pack)
    cand_rules: dict[str, str] = cand_fp["statutory_floor_rule_digests"]
    cand_ubos: dict[str, str] = cand_fp["statutory_floor_ubo_digests"]

    for rule_id, expected_digest in sorted(anchored_rules.items()):
        actual_digest = cand_rules.get(str(rule_id))
        if actual_digest != str(expected_digest):
            errors.append(
                f"STATUTORY_FLOOR drift detected on rule '{rule_id}': rule deleted, disabled, downgraded, "
                f"or modified relative to witness-quorum-anchored floor"
            )

    for ubo_id, expected_digest in sorted(anchored_ubos.items()):
        actual_digest = cand_ubos.get(str(ubo_id))
        if actual_digest != str(expected_digest):
            errors.append(
                f"STATUTORY_FLOOR UBO subset drift detected on rule '{ubo_id}': rule deleted, disabled, "
                f"downgraded, or modified relative to witness-quorum-anchored floor"
            )

    return len(errors) == 0, errors


# ─────────────────────────────────────────────────────────────────────────────
# Zero-Server Static C2SP `tlog-tiles` Export & O(log N) Offline Tile Verifier
# ─────────────────────────────────────────────────────────────────────────────


def _encode_c2sp_tile_index(index: int) -> str:
    """Encode a non-negative C2SP tile index into base-1000 path segments (`000`, `x001/234`)."""
    if isinstance(index, bool) or index < 0:
        raise FederationError(f"C2SP tile index must be a non-negative integer, got {index!r}")
    parts: list[str] = [f"{index % 1000:03d}"]
    rem = index // 1000
    while rem > 0:
        parts.append(f"x{rem % 1000:03d}")
        rem //= 1000
    parts.reverse()
    return "/".join(parts)


def format_c2sp_tile_path(
    level: int | Literal["data"],
    index: int,
    *,
    partial_width: int = 0,
    tile_width: int = 256,
) -> str:
    """Format a canonical relative `c2sp.org/tlog-tiles` path (`tile/<L>/<idx>[.p/<W>]`)."""
    encoded_idx = _encode_c2sp_tile_index(index)
    lvl_seg = "data" if level == "data" else str(int(level))
    base = f"tile/{lvl_seg}/{encoded_idx}"
    if partial_width > 0 and partial_width < tile_width:
        return f"{base}.p/{partial_width}"
    return base


@dataclass(frozen=True)
class C2SPTileExportManifest:
    """Static `c2sp.org/tlog-tiles` archive manifest for `$0.00/mo` zero-DB transparency hosting."""

    manifest_version: str
    log_id: str
    tree_size: int
    root_hash: str
    tile_height: int
    tile_width: int
    checkpoint_sha256: str
    tile_file_digests: dict[str, str]
    sth: SignedTreeHead
    witness_cosignatures: tuple[WitnessCosignature, ...]
    manifest_digest: str

    def body_dict(self) -> dict[str, Any]:
        return {
            "manifest_version": self.manifest_version,
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "tile_height": self.tile_height,
            "tile_width": self.tile_width,
            "checkpoint_sha256": self.checkpoint_sha256,
            "tile_file_digests": dict(sorted(self.tile_file_digests.items())),
            "sth": self.sth.to_dict(),
            "witness_cosignatures": [c.to_dict() for c in self.witness_cosignatures],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["manifest_digest"] = self.manifest_digest
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> C2SPTileExportManifest:
        raw_sth = data.get("sth")
        if not isinstance(raw_sth, Mapping):
            raise FederationError("C2SPTileExportManifest missing sth object")
        raw_digests = data.get("tile_file_digests")
        if not isinstance(raw_digests, Mapping):
            raise FederationError("C2SPTileExportManifest missing tile_file_digests map")
        raw_cosigs = data.get("witness_cosignatures") or []
        cosigs = tuple(
            c if isinstance(c, WitnessCosignature) else WitnessCosignature.from_dict(c)
            for c in raw_cosigs
        )
        obj = cls(
            manifest_version=str(data["manifest_version"]),
            log_id=str(data["log_id"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            tile_height=int(data["tile_height"]),
            tile_width=int(data["tile_width"]),
            checkpoint_sha256=str(data["checkpoint_sha256"]),
            tile_file_digests={str(k): str(v) for k, v in raw_digests.items()},
            sth=SignedTreeHead.from_dict(raw_sth),
            witness_cosignatures=cosigs,
            manifest_digest=str(data["manifest_digest"]),
        )
        expected = canonical_digest(obj.body_dict(), domain=C2SP_TILES_MANIFEST_DOMAIN)
        if obj.manifest_digest != expected:
            raise FederationError("C2SPTileExportManifest digest mismatch")
        return obj


@dataclass(frozen=True)
class SupersessionEdge:
    """Verified zero-PII SCITT lineage edge proving `parent` was superseded by `successor` (`rev + 1`)."""

    parent_bundle_id: str | None
    parent_payload_digest: str
    parent_leaf_index: int
    parent_revision_number: int
    successor_bundle_id: str
    successor_payload_digest: str
    successor_leaf_index: int
    successor_revision_number: int
    compiler_key_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_bundle_id": self.parent_bundle_id,
            "parent_payload_digest": self.parent_payload_digest,
            "parent_leaf_index": self.parent_leaf_index,
            "parent_revision_number": self.parent_revision_number,
            "successor_bundle_id": self.successor_bundle_id,
            "successor_payload_digest": self.successor_payload_digest,
            "successor_leaf_index": self.successor_leaf_index,
            "successor_revision_number": self.successor_revision_number,
            "compiler_key_id": self.compiler_key_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SupersessionEdge:
        pbid = data.get("parent_bundle_id")
        return cls(
            parent_bundle_id=str(pbid) if isinstance(pbid, str) and pbid.strip() else None,
            parent_payload_digest=str(data["parent_payload_digest"]),
            parent_leaf_index=int(data["parent_leaf_index"]),
            parent_revision_number=int(data["parent_revision_number"]),
            successor_bundle_id=str(data["successor_bundle_id"]),
            successor_payload_digest=str(data["successor_payload_digest"]),
            successor_leaf_index=int(data["successor_leaf_index"]),
            successor_revision_number=int(data["successor_revision_number"]),
            compiler_key_id=str(data["compiler_key_id"]),
        )


@dataclass(frozen=True)
class VerifiableSupersessionIndex:
    """STH-bound, log-signed zero-PII supersession map defeating offline stale-revision presentation attacks."""

    index_version: str
    log_id: str
    tree_size: int
    root_hash: str
    sth: SignedTreeHead
    edges: tuple[SupersessionEdge, ...]
    rejected_lineage_anomalies: tuple[str, ...]
    bsa_tipping_off_redacted: bool
    index_digest: str
    log_signature: dict[str, str]

    def body_dict(self) -> dict[str, Any]:
        return {
            "index_version": self.index_version,
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "sth": self.sth.to_dict(),
            "edges": [e.to_dict() for e in self.edges],
            "rejected_lineage_anomalies": list(self.rejected_lineage_anomalies),
            "bsa_tipping_off_redacted": self.bsa_tipping_off_redacted,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["index_digest"] = self.index_digest
        out["log_signature"] = dict(self.log_signature)
        return out

    def find_successor(
        self,
        *,
        bundle_id: str | None = None,
        payload_digest: str | None = None,
    ) -> SupersessionEdge | None:
        """Return the superseding edge if `bundle_id` or `payload_digest` has been superseded."""
        for edge in self.edges:
            if payload_digest is not None and edge.parent_payload_digest == payload_digest:
                return edge
            if bundle_id is not None and edge.parent_bundle_id is not None and edge.parent_bundle_id == bundle_id:
                return edge
        return None

    def is_superseded(
        self,
        *,
        bundle_id: str | None = None,
        payload_digest: str | None = None,
    ) -> bool:
        return self.find_successor(bundle_id=bundle_id, payload_digest=payload_digest) is not None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerifiableSupersessionIndex:
        raw_sth = data.get("sth")
        if not isinstance(raw_sth, Mapping):
            raise FederationError("VerifiableSupersessionIndex missing sth object")
        raw_sig = data.get("log_signature")
        if not isinstance(raw_sig, Mapping):
            raise FederationError("VerifiableSupersessionIndex missing log_signature")
        raw_edges = data.get("edges")
        if not isinstance(raw_edges, list):
            raise FederationError("VerifiableSupersessionIndex missing edges list")
        raw_anom = data.get("rejected_lineage_anomalies") or []
        return cls(
            index_version=str(data["index_version"]),
            log_id=str(data["log_id"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            sth=SignedTreeHead.from_dict(raw_sth),
            edges=tuple(SupersessionEdge.from_dict(e) for e in raw_edges),
            rejected_lineage_anomalies=tuple(str(a) for a in raw_anom),
            bsa_tipping_off_redacted=bool(data.get("bsa_tipping_off_redacted", True)),
            index_digest=str(data["index_digest"]),
            log_signature={str(k): str(v) for k, v in raw_sig.items()},
        )


def build_verifiable_supersession_index(
    log: TransparencyLog,
    *,
    compiler_public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    evaluation_time_utc: str | None = None,
    timestamp_utc: str | None = None,
    entries_override: Sequence[bytes] | None = None,
    sth_override: SignedTreeHead | None = None,
) -> VerifiableSupersessionIndex:
    """Fold zero-PII SCITT `audit_receipt` leaves into an STH-bound, log-signed VerifiableSupersessionIndex."""
    entries = list(entries_override) if entries_override is not None else log.store.load_entries()
    sth = sth_override or log.current_sth(timestamp_utc=timestamp_utc)
    if sth.tree_size != len(entries):
        raise FederationError(
            f"TransparencyLog STH tree_size ({sth.tree_size}) != loaded entry count ({len(entries)})"
        )
    if trust_root is not None:
        ok_tr, tr_errs = verify_institutional_trust_root(trust_root, require_root_key_if_signed=False)
        if not ok_tr:
            raise FederationError(f"Invalid InstitutionalTrustRoot for supersession index: {'; '.join(tr_errs)}")

    valid_by_payload: dict[str, dict[str, Any]] = {}
    parsed_receipts: list[tuple[int, dict[str, Any]]] = []
    anomalies: list[str] = []

    for leaf_idx, raw_leaf in enumerate(entries):
        try:
            obj = loads_strict_json(raw_leaf)
        except Exception:
            continue
        if not isinstance(obj, dict) or not str(obj.get("receipt_version") or "").startswith("argus-audit-receipt-"):
            continue
        rec_body = {k: v for k, v in obj.items() if k not in ("receipt_digest", "receipt_signature")}
        rec_sig = obj.get("receipt_signature")
        try:
            rec_digest = canonical_digest(rec_body, domain=RECEIPT_SIG_DOMAIN)
        except Exception:
            rec_digest = ""
        claims_parent = obj.get("parent_bundle_digest") is not None
        if not rec_digest or obj.get("receipt_digest") != rec_digest or not isinstance(rec_sig, Mapping):
            if claims_parent:
                anomalies.append(f"leaf[{leaf_idx}]: rejected unsigned/tampered supersession receipt")
            continue
        sig_dict = {str(k): str(v) for k, v in rec_sig.items()}
        sig_ok = True
        if trust_root is not None:
            tv = trust_root.verify_role_signature(
                sig_dict,
                required_role="COMPILER",
                domain=RECEIPT_SIG_DOMAIN,
                signed_digest=rec_digest,
                trusted_scitt_timestamp_utc=sth.timestamp_utc,
                evaluation_time_utc=evaluation_time_utc,
            )
            if not tv.verified:
                sig_ok = False
        elif compiler_public_key_pem is not None:
            ok_rs, _ = verify_any_signature_envelope(
                compiler_public_key_pem,
                RECEIPT_SIG_DOMAIN,
                rec_digest,
                sig_dict,
            )
            if not ok_rs:
                sig_ok = False
        if not sig_ok:
            if claims_parent:
                anomalies.append(f"leaf[{leaf_idx}]: rejected unauthorized COMPILER signature on supersession claim")
            continue
        bid = str(obj.get("bundle_id") or "").strip()
        pdig = str(obj.get("payload_digest") or "").strip()
        rev_raw = obj.get("revision_number", 1)
        rev = int(rev_raw) if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 1 else 1
        if not bid or not pdig:
            continue
        entry_meta = {
            "leaf_index": leaf_idx,
            "bundle_id": bid,
            "payload_digest": pdig,
            "revision_number": rev,
            "parent_bundle_digest": obj.get("parent_bundle_digest"),
            "supersedes_bundle_id": obj.get("supersedes_bundle_id"),
            "compiler_key_id": str(obj.get("compiler_key_id") or sig_dict.get("key_id") or ""),
        }
        valid_by_payload.setdefault(pdig, entry_meta)
        parsed_receipts.append((leaf_idx, entry_meta))

    edges: list[SupersessionEdge] = []
    seen_parents: set[str] = set()
    for leaf_idx, rec in parsed_receipts:
        parent_dig = rec.get("parent_bundle_digest")
        if not isinstance(parent_dig, str) or not parent_dig.strip():
            continue
        parent_meta = valid_by_payload.get(parent_dig)
        if parent_meta is None:
            anomalies.append(
                f"leaf[{leaf_idx}] ({rec['bundle_id']}): parent_bundle_digest {parent_dig[:16]} not found in verified log"
            )
            continue
        if parent_meta["leaf_index"] >= leaf_idx:
            anomalies.append(
                f"leaf[{leaf_idx}] ({rec['bundle_id']}): non-monotonic parent_leaf_index {parent_meta['leaf_index']}"
            )
            continue
        if rec["revision_number"] <= parent_meta["revision_number"]:
            anomalies.append(
                f"leaf[{leaf_idx}] ({rec['bundle_id']}): revision_number {rec['revision_number']} <= parent {parent_meta['revision_number']}"
            )
            continue
        declared_parent_bid = rec.get("supersedes_bundle_id")
        if (
            isinstance(declared_parent_bid, str)
            and declared_parent_bid.strip()
            and declared_parent_bid.strip() != parent_meta["bundle_id"]
        ):
            anomalies.append(
                f"leaf[{leaf_idx}] ({rec['bundle_id']}): supersedes_bundle_id mismatch with parent_bundle_digest"
            )
            continue
        if parent_dig in seen_parents:
            anomalies.append(
                f"leaf[{leaf_idx}] ({rec['bundle_id']}): conflicting second supersession of parent {parent_dig[:16]}"
            )
            continue
        seen_parents.add(parent_dig)
        edges.append(
            SupersessionEdge(
                parent_bundle_id=parent_meta["bundle_id"],
                parent_payload_digest=parent_dig,
                parent_leaf_index=int(parent_meta["leaf_index"]),
                parent_revision_number=int(parent_meta["revision_number"]),
                successor_bundle_id=str(rec["bundle_id"]),
                successor_payload_digest=str(rec["payload_digest"]),
                successor_leaf_index=leaf_idx,
                successor_revision_number=int(rec["revision_number"]),
                compiler_key_id=str(rec["compiler_key_id"]),
            )
        )

    edges.sort(key=lambda e: (e.parent_leaf_index, e.successor_leaf_index, e.parent_payload_digest))
    body: dict[str, Any] = {
        "index_version": "argus-supersession-index-v1",
        "log_id": sth.log_id,
        "tree_size": sth.tree_size,
        "root_hash": sth.root_hash,
        "sth": sth.to_dict(),
        "edges": [e.to_dict() for e in edges],
        "rejected_lineage_anomalies": sorted(anomalies),
        "bsa_tipping_off_redacted": True,
    }
    idx_digest = canonical_digest(body, domain=SUPERSESSION_INDEX_DOMAIN)
    sig_env = serialize_signature_envelope(log.signer, SUPERSESSION_INDEX_SIG_DOMAIN, idx_digest)
    return VerifiableSupersessionIndex(
        index_version="argus-supersession-index-v1",
        log_id=sth.log_id,
        tree_size=sth.tree_size,
        root_hash=sth.root_hash,
        sth=sth,
        edges=tuple(edges),
        rejected_lineage_anomalies=tuple(sorted(anomalies)),
        bsa_tipping_off_redacted=True,
        index_digest=idx_digest,
        log_signature=sig_env,
    )


def verify_verifiable_supersession_index(
    index: VerifiableSupersessionIndex | Mapping[str, Any],
    *,
    log_public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    expected_log_id: str | None = None,
    evaluation_time_utc: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify STH binding, digest integrity, monotonic lineage edges, and SCITT_LOG signature on a supersession index."""
    errors: list[str] = []
    try:
        obj = (
            index
            if isinstance(index, VerifiableSupersessionIndex)
            else VerifiableSupersessionIndex.from_dict(index)
        )
    except Exception as exc:
        return False, [f"Malformed VerifiableSupersessionIndex: {exc}"]

    if expected_log_id is not None and obj.log_id != expected_log_id:
        errors.append(f"Supersession index log_id ({obj.log_id!r}) != expected ({expected_log_id!r})")
    if (obj.log_id, obj.tree_size, obj.root_hash) != (obj.sth.log_id, obj.sth.tree_size, obj.sth.root_hash):
        errors.append("Supersession index header diverges from embedded SignedTreeHead")

    recomputed = canonical_digest(obj.body_dict(), domain=SUPERSESSION_INDEX_DOMAIN)
    if recomputed != obj.index_digest:
        errors.append("VerifiableSupersessionIndex index_digest mismatch")

    eff_log_pub = log_public_key_pem
    if eff_log_pub is None and trust_root is not None:
        log_rec, log_ver = trust_root.resolve_key_for_role(
            "SCITT_LOG",
            key_id=obj.sth.key_id,
            trusted_scitt_timestamp_utc=obj.sth.timestamp_utc,
            evaluation_time_utc=evaluation_time_utc,
        )
        if log_ver.verified and log_rec is not None:
            eff_log_pub = log_rec.public_key_bytes()
        else:
            errors.append(
                f"InstitutionalTrustRoot rejected SCITT_LOG key for supersession index [{log_ver.code}]"
            )
    if eff_log_pub is None:
        errors.append("log_public_key_pem or trust_root required to verify VerifiableSupersessionIndex")
    else:
        ok_sth, err_sth = verify_signed_tree_head(obj.sth, eff_log_pub)
        if not ok_sth:
            errors.append(f"Supersession index SignedTreeHead invalid: {err_sth}")
        ok_sig, err_sig = verify_any_signature_envelope(
            eff_log_pub,
            SUPERSESSION_INDEX_SIG_DOMAIN,
            recomputed,
            obj.log_signature,
        )
        if not ok_sig or obj.log_signature.get("signed_digest") != recomputed:
            errors.append(f"Supersession index log_signature invalid: {err_sig or 'signed_digest mismatch'}")

    for edge in obj.edges:
        if not (0 <= edge.parent_leaf_index < edge.successor_leaf_index < obj.tree_size):
            errors.append(
                f"Supersession edge leaf indices out of monotonic bounds: "
                f"{edge.parent_leaf_index} -> {edge.successor_leaf_index} (tree_size={obj.tree_size})"
            )
        if edge.successor_revision_number <= edge.parent_revision_number:
            errors.append(
                f"Supersession edge revision_number not strictly increasing: "
                f"{edge.parent_revision_number} -> {edge.successor_revision_number}"
            )
    return len(errors) == 0, errors


def export_c2sp_tiles(
    log: TransparencyLog,
    out_dir: Path,
    *,
    tile_height: int = 8,
    cosignatures: Sequence[WitnessCosignature] = (),
    timestamp_utc: str | None = None,
    include_supersession_index: bool = True,
    compiler_public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    evaluation_time_utc: str | None = None,
) -> C2SPTileExportManifest:
    """Export a `TransparencyLog` into static, CDN-cacheable `c2sp.org/tlog-tiles` files + cosigned checkpoint."""
    if isinstance(tile_height, bool) or not (1 <= tile_height <= 8):
        raise FederationError(f"tile_height must be in 1..8, got {tile_height!r}")
    tile_width = 1 << tile_height
    entries = log.store.load_entries()
    if not entries:
        raise FederationError("Cannot export C2SP tiles for an empty TransparencyLog")
    leaf_hashes = [merkle_leaf_hash(e) for e in entries]
    sth = log.current_sth(timestamp_utc=timestamp_utc)
    if sth.tree_size != len(entries) or sth.root_hash != compute_merkle_root(leaf_hashes).hex():
        raise FederationError("TransparencyLog state changed concurrently during tile export")

    out_dir.mkdir(parents=True, exist_ok=True)
    tile_digests: dict[str, str] = {}

    def _write_tile(rel_path: str, payload: bytes) -> None:
        dest = out_dir / rel_path
        atomic_write_bytes(dest, payload, mode=0o644, fsync=True)
        tile_digests[rel_path] = sha256_hex(payload)

    # 1. Data tiles (canonical single-line LF-delimited leaf records)
    for idx in range(0, len(entries), tile_width):
        chunk = entries[idx : idx + tile_width]
        tile_idx = idx // tile_width
        partial = len(chunk) if len(chunk) < tile_width else 0
        rel = format_c2sp_tile_path("data", tile_idx, partial_width=partial, tile_width=tile_width)
        _write_tile(rel, b"\n".join(chunk) + b"\n")

    # 2. Hash tiles across levels L = 0, 1, ... (complete 2**(L*H) subtrees per level)
    level = 0
    level_hashes = list(leaf_hashes)
    while level_hashes:
        for idx in range(0, len(level_hashes), tile_width):
            h_chunk = level_hashes[idx : idx + tile_width]
            tile_idx = idx // tile_width
            partial = len(h_chunk) if len(h_chunk) < tile_width else 0
            rel = format_c2sp_tile_path(level, tile_idx, partial_width=partial, tile_width=tile_width)
            _write_tile(rel, b"".join(h_chunk))
        # Build next level from complete `tile_width`-sized subtrees only
        next_level: list[bytes] = []
        for idx in range(0, len(level_hashes) - tile_width + 1, tile_width):
            next_level.append(compute_merkle_root(level_hashes[idx : idx + tile_width]))
        level_hashes = next_level
        level += 1

    # 2b. Optional STH-bound VerifiableSupersessionIndex (zero-PII offline stale-revision defense)
    if include_supersession_index:
        sup_index = build_verifiable_supersession_index(
            log,
            compiler_public_key_pem=compiler_public_key_pem,
            trust_root=trust_root,
            evaluation_time_utc=evaluation_time_utc,
            entries_override=entries,
            sth_override=sth,
        )
        _write_tile("supersession_index.json", canonical_json(sup_index.to_dict()))

    # 3. Canonical C2SP checkpoint + optional witness signed-note cosignature lines
    cp_body = format_c2sp_checkpoint(sth)
    note_lines: list[str] = []
    for cosig in cosignatures:
        if cosig.log_id != sth.log_id or cosig.tree_size != sth.tree_size or cosig.root_hash != sth.root_hash:
            raise FederationError(
                f"WitnessCosignature from '{cosig.witness_id}' does not match exported STH ({sth.tree_size})"
            )
        if cosig.c2sp_note_line:
            note_lines.append(cosig.c2sp_note_line.rstrip("\n") + "\n")
    checkpoint_bytes = (cp_body + "\n" + "".join(note_lines) if note_lines else cp_body).encode("utf-8")
    cp_sha = sha256_hex(checkpoint_bytes)

    body = {
        "manifest_version": "argus-c2sp-tiles-v1",
        "log_id": sth.log_id,
        "tree_size": sth.tree_size,
        "root_hash": sth.root_hash,
        "tile_height": tile_height,
        "tile_width": tile_width,
        "checkpoint_sha256": cp_sha,
        "tile_file_digests": dict(sorted(tile_digests.items())),
        "sth": sth.to_dict(),
        "witness_cosignatures": [c.to_dict() for c in cosignatures],
    }
    manifest_digest = canonical_digest(body, domain=C2SP_TILES_MANIFEST_DOMAIN)
    manifest = C2SPTileExportManifest(
        manifest_version="argus-c2sp-tiles-v1",
        log_id=sth.log_id,
        tree_size=sth.tree_size,
        root_hash=sth.root_hash,
        tile_height=tile_height,
        tile_width=tile_width,
        checkpoint_sha256=cp_sha,
        tile_file_digests=dict(sorted(tile_digests.items())),
        sth=sth,
        witness_cosignatures=tuple(cosignatures),
        manifest_digest=manifest_digest,
    )
    # Publish checkpoint & manifest atomically LAST after all data/hash tiles are durable on disk.
    atomic_write_bytes(out_dir / "checkpoint", checkpoint_bytes, mode=0o644, fsync=True)
    atomic_write_bytes(out_dir / "tile_manifest.json", canonical_json(manifest.to_dict()), mode=0o644, fsync=True)
    return manifest


def verify_c2sp_tile_inclusion(
    tile_dir: Path,
    leaf_bytes: bytes,
    *,
    leaf_index: int,
    log_public_key_pem: bytes,
    quorum_policy: WitnessQuorumPolicy | None = None,
    expected_log_id: str | None = None,
    check_not_superseded: bool = False,
) -> tuple[bool, list[str]]:
    """Verify leaf inclusion purely from O(log N) static `c2sp.org/tlog-tiles` files, STH & optional witness quorum."""
    errors: list[str] = []
    base_dir = tile_dir.resolve()
    manifest_path = base_dir / "tile_manifest.json"
    checkpoint_path = base_dir / "checkpoint"
    if not manifest_path.is_file() or not checkpoint_path.is_file():
        return False, ["Static tile directory missing tile_manifest.json or checkpoint"]

    try:
        manifest_raw = manifest_path.read_bytes()
        manifest_dict = loads_strict_json(manifest_raw)
        if canonical_json(manifest_dict) != manifest_raw:
            errors.append("tile_manifest.json is not canonical RFC-8785")
        manifest = C2SPTileExportManifest.from_dict(manifest_dict)
    except Exception as exc:
        return False, [f"Malformed tile_manifest.json: {exc}"]

    if expected_log_id is not None and manifest.log_id != expected_log_id:
        errors.append(f"Tile manifest log_id ({manifest.log_id!r}) != expected ({expected_log_id!r})")
    if not (1 <= manifest.tile_height <= 8) or manifest.tile_width != (1 << manifest.tile_height):
        return False, [f"Invalid tile_height/tile_width ({manifest.tile_height}/{manifest.tile_width})"]
    if isinstance(leaf_index, bool) or not (0 <= leaf_index < manifest.tree_size):
        return False, [f"leaf_index {leaf_index} out of bounds for tile tree_size {manifest.tree_size}"]

    cp_bytes = checkpoint_path.read_bytes()
    if sha256_hex(cp_bytes) != manifest.checkpoint_sha256:
        errors.append("Static checkpoint file SHA-256 diverges from tile_manifest.json")
    cp_text = cp_bytes.decode("utf-8", errors="replace")
    cp_head = cp_text.split("\n\n", 1)[0].rstrip("\n") + "\n"
    try:
        cp_origin, cp_size, cp_root = parse_c2sp_checkpoint(cp_head)
    except FederationError as exc:
        return False, [f"Malformed C2SP checkpoint: {exc}"]
    if (cp_origin, cp_size, cp_root) != (manifest.sth.log_id, manifest.sth.tree_size, manifest.sth.root_hash):
        errors.append("Split-brain detected: static checkpoint header diverges from SignedTreeHead")

    ok_sth, err_sth = verify_signed_tree_head(manifest.sth, log_public_key_pem)
    if not ok_sth:
        errors.append(f"Tile archive SignedTreeHead signature invalid: {err_sth}")

    if quorum_policy is not None:
        ok_q, _, q_errs = verify_witness_quorum(
            manifest.sth,
            manifest.witness_cosignatures,
            quorum_policy,
            log_public_key_pem=log_public_key_pem,
        )
        if not ok_q:
            errors.extend(q_errs)

    tile_width = manifest.tile_width
    tile_height = manifest.tile_height
    tree_size = manifest.tree_size
    tile_cache: dict[tuple[int, int], list[bytes]] = {}

    def _safe_read_tile(rel_path: str) -> bytes | None:
        candidate = (base_dir / rel_path).resolve()
        if not candidate.is_relative_to(base_dir) or not candidate.is_file():
            errors.append(f"Missing or unsafe static tile file: {rel_path}")
            return None
        raw = candidate.read_bytes()
        pinned = manifest.tile_file_digests.get(rel_path)
        if pinned is not None and sha256_hex(raw) != pinned:
            errors.append(f"Static tile hash mismatch (tampered tile): {rel_path}")
            return None
        return raw

    def _load_hash_tile(level: int, tile_idx: int) -> list[bytes] | None:
        key = (level, tile_idx)
        if key in tile_cache:
            return tile_cache[key]
        level_count = tree_size >> (level * tile_height)
        remaining = level_count - tile_idx * tile_width
        if remaining <= 0:
            errors.append(f"Out-of-bounds hash tile lookup level={level}, index={tile_idx}")
            return None
        expected_w = min(tile_width, remaining)
        partial = expected_w if expected_w < tile_width else 0
        rel = format_c2sp_tile_path(level, tile_idx, partial_width=partial, tile_width=tile_width)
        raw = _safe_read_tile(rel)
        if raw is None:
            return None
        if len(raw) != expected_w * 32:
            errors.append(f"Corrupted hash tile byte length in {rel}: {len(raw)} != {expected_w * 32}")
            return None
        hashes = [raw[i : i + 32] for i in range(0, len(raw), 32)]
        tile_cache[key] = hashes
        return hashes

    # Verify leaf bytes against static data tile and level-0 hash tile
    data_tile_idx = leaf_index // tile_width
    data_expected_w = min(tile_width, tree_size - data_tile_idx * tile_width)
    data_rel = format_c2sp_tile_path(
        "data",
        data_tile_idx,
        partial_width=data_expected_w if data_expected_w < tile_width else 0,
        tile_width=tile_width,
    )
    data_raw = _safe_read_tile(data_rel)
    if data_raw is not None:
        if not data_raw.endswith(b"\n"):
            errors.append(f"Unterminated static data tile: {data_rel}")
        else:
            data_lines = data_raw[:-1].split(b"\n")
            offset = leaf_index % tile_width
            if len(data_lines) != data_expected_w or data_lines[offset] != leaf_bytes:
                errors.append(f"Static data tile entry mismatch at leaf_index={leaf_index} in {data_rel}")

    target_leaf_hash = merkle_leaf_hash(leaf_bytes)
    l0_tile = _load_hash_tile(0, leaf_index // tile_width)
    if l0_tile is not None and l0_tile[leaf_index % tile_width] != target_leaf_hash:
        errors.append(f"Level-0 hash tile mismatch for leaf_index={leaf_index}")

    # Reconstruct exact RFC 9162 Merkle root reading strictly O(log N) static tiles
    def _subtree_root(start: int, end: int) -> bytes | None:
        size = end - start
        if size <= 0:
            return None
        # Check whether [start, end) is a complete power-of-(2^H) subtree NOT containing leaf_index
        if not (start <= leaf_index < end) and (size & (size - 1)) == 0:
            bits = size.bit_length() - 1
            if bits % tile_height == 0 and (start % size) == 0:
                lvl = bits // tile_height
                pos = start >> bits
                tile_hashes = _load_hash_tile(lvl, pos // tile_width)
                if tile_hashes is None:
                    return None
                return tile_hashes[pos % tile_width]
        if size == 1:
            if start == leaf_index:
                return target_leaf_hash
            tile_hashes = _load_hash_tile(0, start // tile_width)
            if tile_hashes is None:
                return None
            return tile_hashes[start % tile_width]
        k = 1 << ((size - 1).bit_length() - 1)
        left_h = _subtree_root(start, start + k)
        right_h = _subtree_root(start + k, end)
        if left_h is None or right_h is None:
            return None
        return merkle_node_hash(left_h, right_h)

    reconstructed_root = _subtree_root(0, tree_size)
    if reconstructed_root is None or reconstructed_root.hex() != manifest.sth.root_hash:
        errors.append("O(log N) static tile Merkle root reconstruction does not match SignedTreeHead root_hash")

    if check_not_superseded:
        sup_raw = _safe_read_tile("supersession_index.json")
        if sup_raw is None:
            errors.append("Static tile directory missing supersession_index.json for freshness verification")
        else:
            try:
                sup_dict = loads_strict_json(sup_raw)
                sup_obj = VerifiableSupersessionIndex.from_dict(sup_dict)
                ok_sup, sup_errs = verify_verifiable_supersession_index(
                    sup_obj,
                    log_public_key_pem=log_public_key_pem,
                    expected_log_id=manifest.log_id,
                )
                if not ok_sup:
                    errors.extend(sup_errs)
                elif (sup_obj.tree_size, sup_obj.root_hash) != (manifest.tree_size, manifest.root_hash):
                    errors.append("supersession_index.json STH diverges from tile_manifest.json")
                else:
                    leaf_obj = loads_strict_json(leaf_bytes)
                    if isinstance(leaf_obj, Mapping):
                        succ = sup_obj.find_successor(
                            bundle_id=str(leaf_obj.get("bundle_id") or "") or None,
                            payload_digest=str(leaf_obj.get("payload_digest") or "") or None,
                        )
                        if succ is not None:
                            errors.append(
                                f"BUNDLE_SUPERSEDED_BY_NEWER_REVISION: leaf[{leaf_index}] superseded by "
                                f"bundle '{succ.successor_bundle_id}' (rev {succ.successor_revision_number}, "
                                f"leaf[{succ.successor_leaf_index}])"
                            )
            except Exception as exc:
                errors.append(f"Malformed supersession_index.json: {exc}")

    return len(errors) == 0, errors


# ── Post-TMNL Zero-PII k-Anonymous Federated Drift Telemetry (31 U.S.C. 5318(g)(2) Safe) ──


def _scan_forbidden_telemetry_keys(obj: Any, *, path: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for raw_k, val in obj.items():
            k = str(raw_k).strip().lower()
            cur = f"{path}.{k}" if path else k
            if k in FORBIDDEN_ZERO_PII_TELEMETRY_KEYS or any(sub in k for sub in _FORBIDDEN_KEY_SUBSTRINGS):
                hits.append(cur)
            hits.extend(_scan_forbidden_telemetry_keys(val, path=cur))
    elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes)):
        for idx, elem in enumerate(obj):
            hits.extend(_scan_forbidden_telemetry_keys(elem, path=f"{path}[{idx}]"))
    return hits


def validate_zero_pii_drift_payload(
    payload: Mapping[str, Any],
    *,
    min_k_anonymity: int = DEFAULT_MIN_K_ANONYMITY,
) -> None:
    """Fail-closed privacy & k-anonymity firewall rejecting PII, IDs, SAR counts, and small cohorts."""
    from decimal import Decimal

    if isinstance(min_k_anonymity, bool) or min_k_anonymity < HARD_MIN_K_ANONYMITY_FLOOR:
        raise FederationPrivacyError(
            f"min_k_anonymity must be >= {HARD_MIN_K_ANONYMITY_FLOOR}, got {min_k_anonymity!r}"
        )

    # 1. Structurally forbid any SAR-existence, MLRO-override, salt, or entity/tx identifier keys (M261 target)
    forbidden_hits = _scan_forbidden_telemetry_keys(payload)
    if forbidden_hits:
        raise FederationPrivacyError(
            f"31 U.S.C. 5318(g)(2) / GDPR zero-PII violation: forbidden telemetry key(s) detected: {forbidden_hits}"
        )

    subj_cnt = payload.get("cohort_subject_count")
    tx_cnt = payload.get("cohort_tx_count")
    if isinstance(subj_cnt, bool) or not isinstance(subj_cnt, int) or isinstance(tx_cnt, bool) or not isinstance(tx_cnt, int):
        raise FederationPrivacyError("cohort_subject_count and cohort_tx_count must be positive integers")
    # 2. Enforce k-anonymity minimum cohort floor (M260 target)
    if subj_cnt < min_k_anonymity or tx_cnt < min_k_anonymity:
        raise FederationPrivacyError(
            f"k-anonymity suppression violation: cohort_subject_count={subj_cnt}, cohort_tx_count={tx_cnt} "
            f"below minimum cohort floor {min_k_anonymity}"
        )

    inst_id = str(payload.get("institution_id") or "").strip()
    if not inst_id:
        raise FederationPrivacyError("Zero-PII drift telemetry requires non-empty institution_id")

    ws = parse_utc_timestamp(str(payload.get("window_start_utc") or ""))
    we = parse_utc_timestamp(str(payload.get("window_end_utc") or ""))
    if ws > we:
        raise FederationPrivacyError("Zero-PII drift telemetry window_start_utc > window_end_utc")

    raw_thresh = str(payload.get("threshold_usd") or "").strip()
    try:
        thresh_dec = Decimal(raw_thresh)
    except Exception as exc:
        raise FederationPrivacyError(f"Invalid threshold_usd: {raw_thresh!r}") from exc
    if not thresh_dec.is_finite() or thresh_dec <= 0:
        raise FederationPrivacyError(f"threshold_usd must be positive, got {raw_thresh!r}")

    raw_fx = str(payload.get("max_fx_divergence_ratio") or "").strip()
    try:
        fx_dec = Decimal(raw_fx)
    except Exception as exc:
        raise FederationPrivacyError(f"Invalid max_fx_divergence_ratio: {raw_fx!r}") from exc
    if not fx_dec.is_finite() or fx_dec < 0:
        raise FederationPrivacyError(f"max_fx_divergence_ratio must be non-negative, got {raw_fx!r}")

    raw_shares = payload.get("bucket_shares")
    if not isinstance(raw_shares, Mapping):
        raise FederationPrivacyError("bucket_shares must be a mapping of 5 normalized decimal shares")
    if set(raw_shares.keys()) != set(ZERO_PII_DRIFT_BUCKET_NAMES):
        raise FederationPrivacyError(
            f"bucket_shares keys must match {list(ZERO_PII_DRIFT_BUCKET_NAMES)}, got {sorted(raw_shares.keys())}"
        )
    share_sum = Decimal("0")
    for bname in ZERO_PII_DRIFT_BUCKET_NAMES:
        raw_v = raw_shares[bname]
        if isinstance(raw_v, float):
            raise FederationPrivacyError(f"bucket_shares[{bname!r}] must be plain decimal string, not binary float")
        try:
            dval = Decimal(str(raw_v).strip())
        except Exception as exc:
            raise FederationPrivacyError(f"Invalid decimal share for {bname!r}: {raw_v!r}") from exc
        if not dval.is_finite() or dval < 0 or dval > 1:
            raise FederationPrivacyError(f"bucket_shares[{bname!r}] out of [0, 1]: {raw_v!r}")
        share_sum += dval
    if share_sum < Decimal("0.9990") or share_sum > Decimal("1.0010"):
        raise FederationPrivacyError(
            f"Normalized bucket_shares must sum to 1.0000 (+/-0.0010), got {share_sum}"
        )


@dataclass(frozen=True)
class ZeroPiiDriftTelemetryPayload:
    """Signed, k-anonymous, zero-PII/zero-SAR-count aggregate drift telemetry for federated consensus."""

    institution_id: str
    window_start_utc: str
    window_end_utc: str
    cohort_subject_count: int
    cohort_tx_count: int
    threshold_usd: str
    bucket_shares: dict[str, str]
    max_fx_divergence_ratio: str
    published_at_utc: str
    publisher_public_key_pem: str
    telemetry_digest: str
    publisher_signature: dict[str, str]

    def body_dict(self) -> dict[str, Any]:
        return {
            "record_type": "ZERO_PII_DRIFT_TELEMETRY",
            "institution_id": self.institution_id,
            "window_start_utc": self.window_start_utc,
            "window_end_utc": self.window_end_utc,
            "cohort_subject_count": self.cohort_subject_count,
            "cohort_tx_count": self.cohort_tx_count,
            "threshold_usd": self.threshold_usd,
            "bucket_shares": {k: self.bucket_shares[k] for k in ZERO_PII_DRIFT_BUCKET_NAMES},
            "max_fx_divergence_ratio": self.max_fx_divergence_ratio,
            "published_at_utc": self.published_at_utc,
            "publisher_public_key_pem": self.publisher_public_key_pem.strip(),
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["telemetry_digest"] = self.telemetry_digest
        out["publisher_signature"] = dict(self.publisher_signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ZeroPiiDriftTelemetryPayload:
        validate_zero_pii_drift_payload(data, min_k_anonymity=HARD_MIN_K_ANONYMITY_FLOOR)
        raw_shares = data["bucket_shares"]
        raw_sig = data.get("publisher_signature")
        if not isinstance(raw_sig, Mapping):
            raise FederationPrivacyError("ZeroPiiDriftTelemetryPayload missing publisher_signature")
        return cls(
            institution_id=str(data["institution_id"]).strip(),
            window_start_utc=str(data["window_start_utc"]).strip(),
            window_end_utc=str(data["window_end_utc"]).strip(),
            cohort_subject_count=int(data["cohort_subject_count"]),
            cohort_tx_count=int(data["cohort_tx_count"]),
            threshold_usd=str(data["threshold_usd"]).strip(),
            bucket_shares={k: str(raw_shares[k]).strip() for k in ZERO_PII_DRIFT_BUCKET_NAMES},
            max_fx_divergence_ratio=str(data["max_fx_divergence_ratio"]).strip(),
            published_at_utc=str(data["published_at_utc"]).strip(),
            publisher_public_key_pem=str(data["publisher_public_key_pem"]).strip(),
            telemetry_digest=str(data["telemetry_digest"]).strip(),
            publisher_signature={str(k): str(v) for k, v in raw_sig.items()},
        )


def build_zero_pii_drift_telemetry(
    *,
    institution_id: str,
    window_start_utc: str,
    window_end_utc: str,
    cohort_subject_count: int,
    cohort_tx_count: int,
    threshold_usd: str,
    bucket_counts: Mapping[str, int],
    max_fx_divergence_ratio: str,
    signer: AnySigner,
    min_k_anonymity: int = DEFAULT_MIN_K_ANONYMITY,
    published_at_utc: str | None = None,
) -> ZeroPiiDriftTelemetryPayload:
    """Convert raw institutional bucket counts into a signed, k-anonymous, zero-PII normalized telemetry record."""
    from decimal import ROUND_HALF_UP, Decimal

    ts = published_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    parse_utc_timestamp(ts)
    total_cnt = sum(int(bucket_counts.get(k, 0)) for k in ZERO_PII_DRIFT_BUCKET_NAMES)
    if total_cnt <= 0 or total_cnt != cohort_tx_count:
        raise FederationPrivacyError(
            f"Sum of bucket_counts ({total_cnt}) must equal positive cohort_tx_count ({cohort_tx_count})"
        )
    shares: dict[str, str] = {}
    for k in ZERO_PII_DRIFT_BUCKET_NAMES:
        cnt = int(bucket_counts.get(k, 0))
        if cnt < 0:
            raise FederationPrivacyError(f"Negative bucket count for {k!r}: {cnt}")
        ratio = (Decimal(cnt) / Decimal(total_cnt)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
        shares[k] = str(ratio)

    pub_pem = signer.public_key_pem().decode("utf-8").strip()
    body = {
        "record_type": "ZERO_PII_DRIFT_TELEMETRY",
        "institution_id": institution_id.strip(),
        "window_start_utc": window_start_utc.strip(),
        "window_end_utc": window_end_utc.strip(),
        "cohort_subject_count": cohort_subject_count,
        "cohort_tx_count": cohort_tx_count,
        "threshold_usd": threshold_usd.strip(),
        "bucket_shares": shares,
        "max_fx_divergence_ratio": max_fx_divergence_ratio.strip(),
        "published_at_utc": ts,
        "publisher_public_key_pem": pub_pem,
    }
    validate_zero_pii_drift_payload(body, min_k_anonymity=min_k_anonymity)
    tel_digest = canonical_digest(body, domain=FEDERATED_DRIFT_TELEMETRY_DOMAIN)
    sig_env = serialize_signature_envelope(signer, FEDERATED_DRIFT_TELEMETRY_SIG_DOMAIN, tel_digest)
    return ZeroPiiDriftTelemetryPayload(
        institution_id=institution_id.strip(),
        window_start_utc=window_start_utc.strip(),
        window_end_utc=window_end_utc.strip(),
        cohort_subject_count=cohort_subject_count,
        cohort_tx_count=cohort_tx_count,
        threshold_usd=threshold_usd.strip(),
        bucket_shares=shares,
        max_fx_divergence_ratio=max_fx_divergence_ratio.strip(),
        published_at_utc=ts,
        publisher_public_key_pem=pub_pem,
        telemetry_digest=tel_digest,
        publisher_signature=sig_env,
    )


def verify_zero_pii_drift_telemetry_payload(
    telemetry: ZeroPiiDriftTelemetryPayload | Mapping[str, Any],
    *,
    min_k_anonymity: int = DEFAULT_MIN_K_ANONYMITY,
) -> tuple[bool, list[str]]:
    """Verify privacy compliance, k-anonymity floor, digest integrity, and publisher signature."""
    errors: list[str] = []
    raw_map: Mapping[str, Any] = telemetry.to_dict() if isinstance(telemetry, ZeroPiiDriftTelemetryPayload) else telemetry
    try:
        validate_zero_pii_drift_payload(raw_map, min_k_anonymity=min_k_anonymity)
        obj = (
            telemetry
            if isinstance(telemetry, ZeroPiiDriftTelemetryPayload)
            else ZeroPiiDriftTelemetryPayload.from_dict(raw_map)
        )
    except FederationError as exc:
        return False, [str(exc)]
    except Exception as exc:
        return False, [f"Malformed ZeroPiiDriftTelemetryPayload: {exc}"]

    recomputed = canonical_digest(obj.body_dict(), domain=FEDERATED_DRIFT_TELEMETRY_DOMAIN)
    if recomputed != obj.telemetry_digest:
        errors.append("ZeroPiiDriftTelemetryPayload telemetry_digest mismatch")
    ok_sig, err_sig = verify_any_signature_envelope(
        obj.publisher_public_key_pem.encode("utf-8"),
        FEDERATED_DRIFT_TELEMETRY_SIG_DOMAIN,
        recomputed,
        obj.publisher_signature,
    )
    if not ok_sig or obj.publisher_signature.get("signed_digest") != recomputed:
        errors.append(f"ZeroPiiDriftTelemetryPayload publisher_signature invalid: {err_sig or 'signed_digest mismatch'}")
    return len(errors) == 0, errors
