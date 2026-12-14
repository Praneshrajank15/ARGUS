"""Salted Field-Level Merkle Selective Disclosure & Audience-Scoped Tipping-Off Firewall.

Aligned with IETF `draft-jangra-scitt-digest-evidence`, `31 U.S.C. § 5318(g)(2)`, and FinCEN
USA PATRIOT Act Section 314(b) (`31 CFR § 1010.540`):
  Every attribute of a sealed investigation bundle is committed independently with a fresh
  256-bit cryptographic salt using HMAC-SHA256(salt, canonical_json({field, value})) and
  aggregated into an RFC 9162 Merkle root (`field_merkle_root`).

  Audience-Scoped Tipping-Off Boundary (Fail-Closed):
  - `PUBLIC_SCITT_VERIFIER`: integrity & reconciliation proofs ONLY (zero PII, zero amounts,
    zero SAR existence/disposition).
  - `SECTION_314B_PARTNER`: underlying verification/typology/volume indicators permitted under
    Section 314(b) safe harbor, STRICTLY FORBIDDING `disposition`, `classification`, `subject_id`,
    and `case_id` so SAR existence or filing intent can NEVER be unlawfully disclosed.
  - `JOINT_SAR_COFILER`: permits `disposition`/`classification` ONLY when bound to an explicit
    64-hex co-signed `joint_sar_agreement_digest`.
  - `INTERNAL_MRM_VALIDATOR` / `SOVEREIGN_EXAMINER`: full 14-field statutory examiner scope.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from .canonical import (
    AtomicWriteConflictError,
    atomic_write_secret_bytes,
    canonical_digest,
    canonical_json,
    cross_process_file_lock,
    loads_strict_json,
    parse_utc_timestamp,
    uuid7_from_digest,
)
from .confidentiality import assert_zero_privileged_material
from .cose_scitt import inspect_cose_inclusion_metadata, verify_cose_inclusion_receipt
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .transparency import (
    InclusionProof,
    TransparencyLog,
    build_inclusion_path,
    compute_merkle_root,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_inclusion_proof,
)
from .trust_root import InstitutionalTrustRoot, verify_institutional_trust_root

SD_COMMITMENT_DOMAIN = b"argus.sd.field.v1\x00"
SD_IDEM_SEED_DOMAIN = b"argus.sd.idem_seed.v1"
VAULT_LEGAL_HOLD_DOMAIN = b"argus.vault.legal_hold.v1"
VAULT_LEGAL_HOLD_SIG_DOMAIN = b"argus.vault.legal_hold.sig.v1"
CRYPTO_SHRED_CERT_DOMAIN = b"argus.vault.shred_cert.v1"
CRYPTO_SHRED_CERT_SIG_DOMAIN = b"argus.vault.shred_cert.sig.v1"

DEFAULT_STATUTORY_RETENTION_DAYS: int = 1825  # 5 years (31 CFR § 1010.430(d) & EU AMLR Art. 76(1))
MAX_AMLR_EXTENDED_HOLD_DAYS: int = 3650  # 5 + 5 years (EU AMLR Art. 76(2))
_SAFE_VAULT_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_STORAGE_ERASURE_LIMITS = (
    "In-place zero-byte overwrite + fsync + unlink destroys application-accessible 256-bit salts "
    "so SaltedClaimTree openings cannot be reconstructed while preserving historical SCITT Merkle trees. "
    "On copy-on-write filesystems or wear-leveled SSDs, full physical media sanitization additionally "
    "requires encrypted-at-rest volume keys (LUKS/BitLocker/KMS envelope rotation)."
)

DisclosureAudience = Literal[
    "PUBLIC_SCITT_VERIFIER",
    "SECTION_314B_PARTNER",
    "JOINT_SAR_COFILER",
    "INTERNAL_MRM_VALIDATOR",
    "SOVEREIGN_EXAMINER",
]

SAR_EXISTENCE_PRIVILEGED_FIELDS: frozenset[str] = frozenset({"disposition", "classification"})

AUDIENCE_ALLOWED_FIELDS: Mapping[str, frozenset[str]] = {
    "PUBLIC_SCITT_VERIFIER": frozenset({
        "bundle_id",
        "reconciliation_status",
        "verification_status",
        "claims_checked",
        "ledger_digest",
        "policy_digest",
        "payload_digest",
    }),
    "SECTION_314B_PARTNER": frozenset({
        "bundle_id",
        "reconciliation_status",
        "verification_status",
        "claims_checked",
        "computed_totals_by_currency",
        "ledger_digest",
        "policy_digest",
        "payload_digest",
        "typologies",
        "proposer_model",
    }),
    "JOINT_SAR_COFILER": frozenset({
        "bundle_id",
        "case_id",
        "subject_id",
        "disposition",
        "classification",
        "typologies",
        "reconciliation_status",
        "verification_status",
        "claims_checked",
        "computed_totals_by_currency",
        "ledger_digest",
        "policy_digest",
        "payload_digest",
        "proposer_model",
    }),
    "INTERNAL_MRM_VALIDATOR": frozenset({
        "bundle_id",
        "case_id",
        "subject_id",
        "disposition",
        "classification",
        "typologies",
        "reconciliation_status",
        "verification_status",
        "claims_checked",
        "computed_totals_by_currency",
        "ledger_digest",
        "policy_digest",
        "payload_digest",
        "proposer_model",
    }),
    "SOVEREIGN_EXAMINER": frozenset({
        "bundle_id",
        "case_id",
        "subject_id",
        "disposition",
        "classification",
        "typologies",
        "reconciliation_status",
        "verification_status",
        "claims_checked",
        "computed_totals_by_currency",
        "ledger_digest",
        "policy_digest",
        "payload_digest",
        "proposer_model",
    }),
}


class TippingOffViolationError(ValueError):
    """Raised fail-closed when a selective disclosure violates 31 U.S.C. § 5318(g)(2) audience rules."""


class CustodianSaltConflictError(ValueError):
    """Raised fail-closed when a second seal attempts to overwrite existing custodian salts with a divergent Merkle root."""


class PrematureCryptoShredError(ValueError):
    """Raised fail-closed when crypto-shredding is attempted before statutory retention expiry or under an active LegalHold."""


def derive_enclave_idempotency_salt_seed(
    enclave_secret: bytes,
    *,
    endpoint: str,
    idempotency_key: str,
    request_digest: str,
) -> bytes:
    """Derive a deterministic 256-bit `salt_seed` via HMAC-SHA256 for crash-convergent idempotent retries.

    External observers without `enclave_secret` cannot distinguish derived per-field salts from uniform
    256-bit CSPRNG entropy (`31 U.S.C. § 5318(g)(2)`), while retrying an interrupted idempotent commit
    recomputes the exact committed `field_merkle_root` and `audit_receipt` leaf.
    """
    if not isinstance(enclave_secret, (bytes, bytearray)) or len(enclave_secret) < 32:
        raise ValueError("enclave_secret must be at least 32 bytes (256 bits)")
    ep = endpoint.strip()
    key = idempotency_key.strip()
    rd = request_digest.strip()
    if not ep or not key or not rd:
        raise ValueError("endpoint, idempotency_key, and request_digest must be non-empty")
    msg = SD_IDEM_SEED_DOMAIN + b"\x00" + canonical_json({
        "endpoint": ep,
        "idempotency_key": key,
        "request_digest": rd,
    })
    return hmac.new(bytes(enclave_secret), msg, hashlib.sha256).digest()


def validate_audience_disclosure_fields(
    reveal_fields: Sequence[str],
    *,
    audience: DisclosureAudience,
    joint_sar_agreement_digest: str | None = None,
) -> None:
    """Enforce fail-closed 31 U.S.C. § 5318(g)(2) & FinCEN 314(b) field allowlist for `audience`."""
    allowed = AUDIENCE_ALLOWED_FIELDS.get(audience)
    if allowed is None:
        raise TippingOffViolationError(f"Unsupported DisclosureAudience: {audience!r}")
    if audience == "JOINT_SAR_COFILER":
        if (
            not joint_sar_agreement_digest
            or len(joint_sar_agreement_digest) != 64
            or any(c not in "0123456789abcdef" for c in joint_sar_agreement_digest)
        ):
            raise TippingOffViolationError(
                "31 U.S.C. § 5318(g)(2): JOINT_SAR_COFILER audience requires a valid 64-hex "
                "joint_sar_agreement_digest proving an active Joint SAR co-filing agreement"
            )
    forbidden = sorted(set(reveal_fields) - allowed)
    if forbidden:
        sar_hit = sorted(set(forbidden) & SAR_EXISTENCE_PRIVILEGED_FIELDS)
        if sar_hit:
            raise TippingOffViolationError(
                f"31 U.S.C. § 5318(g)(2) tipping-off violation blocked: field(s) {sar_hit} "
                f"reveal SAR existence/filing status and are strictly forbidden for audience {audience!r}"
            )
        raise TippingOffViolationError(
            f"Audience scope violation for {audience!r}: field(s) {forbidden} are outside allowed scope"
        )


def _field_commitment_bytes(field_name: str, value: Any, salt_hex: str) -> bytes:
    """Compute salted HMAC-SHA256 commitment over a canonical (field, value) pair."""
    salt_bytes = bytes.fromhex(salt_hex)
    msg = SD_COMMITMENT_DOMAIN + canonical_json({"field": field_name, "value": value})
    return hmac.new(salt_bytes, msg, hashlib.sha256).digest()


@dataclass(frozen=True)
class SaltedFieldLeaf:
    index: int
    field_name: str
    value: Any
    salt_hex: str
    commitment_hex: str


@dataclass(frozen=True)
class SaltedClaimTree:
    """Full privileged salted Merkle commitment tree stored inside the sealed bundle only."""

    field_merkle_root: str
    leaves: list[SaltedFieldLeaf]

    def to_salts_dict(self) -> dict[str, Any]:
        return {
            "sd_version": "argus-sd-merkle-v1",
            "field_merkle_root": self.field_merkle_root,
            "fields": [
                {
                    "index": lf.index,
                    "field_name": lf.field_name,
                    "value": lf.value,
                    "salt_hex": lf.salt_hex,
                    "commitment_hex": lf.commitment_hex,
                }
                for lf in self.leaves
            ],
        }

    @classmethod
    def from_salts_dict(cls, data: dict[str, Any]) -> SaltedClaimTree:
        leaves = [
            SaltedFieldLeaf(
                index=int(item["index"]),
                field_name=str(item["field_name"]),
                value=item["value"],
                salt_hex=str(item["salt_hex"]),
                commitment_hex=str(item["commitment_hex"]),
            )
            for item in data["fields"]
        ]
        return cls(field_merkle_root=str(data["field_merkle_root"]), leaves=leaves)

    @classmethod
    def build(
        cls,
        claims: dict[str, Any],
        *,
        deterministic_salts: dict[str, str] | None = None,
        salt_seed: bytes | None = None,
    ) -> SaltedClaimTree:
        """Build a salted RFC 9162 Merkle commitment tree over sorted claim field names."""
        if not claims:
            raise ValueError("SaltedClaimTree requires at least one claim field")
        if salt_seed is not None and len(salt_seed) < 32:
            raise ValueError("SaltedClaimTree salt_seed must be at least 32 bytes (256 bits)")
        leaves: list[SaltedFieldLeaf] = []
        leaf_hashes: list[bytes] = []
        for idx, fname in enumerate(sorted(claims)):
            val = claims[fname]
            if deterministic_salts and fname in deterministic_salts:
                salt_hex = deterministic_salts[fname]
            elif salt_seed is not None:
                salt_hex = hmac.new(
                    salt_seed,
                    SD_COMMITMENT_DOMAIN + b":salt:" + fname.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
            else:
                salt_hex = secrets.token_hex(32)
            comm = _field_commitment_bytes(fname, val, salt_hex)
            lhash = merkle_leaf_hash(comm)
            leaves.append(
                SaltedFieldLeaf(
                    index=idx,
                    field_name=fname,
                    value=val,
                    salt_hex=salt_hex,
                    commitment_hex=comm.hex(),
                )
            )
            leaf_hashes.append(lhash)
        root_hex = compute_merkle_root(leaf_hashes).hex()
        return cls(field_merkle_root=root_hex, leaves=leaves)

    def deterministic_salt_map(self) -> dict[str, str]:
        """Return `{field_name: salt_hex}` for exact crash-recovery reconstruction of this claim tree."""
        return {lf.field_name: lf.salt_hex for lf in self.leaves}

    def verify_matches_claims(self, claims: Mapping[str, Any]) -> bool:
        """Return True iff this claim tree is cryptographically valid and commits the exact canonical `claims`."""
        ok_tree, _ = verify_salted_claim_tree(self, expected_total_fields=len(claims))
        if not ok_tree:
            return False
        expected_names = sorted(claims)
        if [lf.field_name for lf in self.leaves] != expected_names:
            return False
        return all(canonical_json(lf.value) == canonical_json(claims[lf.field_name]) for lf in self.leaves)


@dataclass(frozen=True)
class DisclosedFieldProof:
    index: int
    field_name: str
    value: Any
    salt_hex: str
    audit_path: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "field_name": self.field_name,
            "value": self.value,
            "salt_hex": self.salt_hex,
            "audit_path": list(self.audit_path),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DisclosedFieldProof:
        return cls(
            index=int(data["index"]),
            field_name=str(data["field_name"]),
            value=data["value"],
            salt_hex=str(data["salt_hex"]),
            audit_path=list(data["audit_path"]),
        )


@dataclass(frozen=True)
class SelectiveDisclosureProof:
    """Privacy-preserving proof disclosing ONLY requested fields while keeping all others hidden."""

    bundle_id: str
    field_merkle_root: str
    total_committed_fields: int
    disclosed_fields: list[DisclosedFieldProof]
    scitt_leaf_payload: dict[str, Any] | None = None
    scitt_inclusion_proof: InclusionProof | None = None
    scitt_cose_receipt_b64: str | None = None
    audience: DisclosureAudience | None = None
    joint_sar_agreement_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "sd_proof_version": "argus-sd-proof-v1",
            "bundle_id": self.bundle_id,
            "field_merkle_root": self.field_merkle_root,
            "total_committed_fields": self.total_committed_fields,
            "disclosed_fields": [d.to_dict() for d in self.disclosed_fields],
            "scitt_leaf_payload": self.scitt_leaf_payload,
            "scitt_inclusion_proof": self.scitt_inclusion_proof.to_dict() if self.scitt_inclusion_proof else None,
        }
        if self.scitt_cose_receipt_b64 is not None:
            out["scitt_cose_receipt_b64"] = self.scitt_cose_receipt_b64
        if self.audience is not None:
            out["audience"] = self.audience
        if self.joint_sar_agreement_digest is not None:
            out["joint_sar_agreement_digest"] = self.joint_sar_agreement_digest
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SelectiveDisclosureProof:
        raw_aud = data.get("audience")
        aud_val: DisclosureAudience | None = None
        if raw_aud is not None:
            aud_s = str(raw_aud)
            if aud_s == "PUBLIC_SCITT_VERIFIER":
                aud_val = "PUBLIC_SCITT_VERIFIER"
            elif aud_s == "SECTION_314B_PARTNER":
                aud_val = "SECTION_314B_PARTNER"
            elif aud_s == "JOINT_SAR_COFILER":
                aud_val = "JOINT_SAR_COFILER"
            elif aud_s == "INTERNAL_MRM_VALIDATOR":
                aud_val = "INTERNAL_MRM_VALIDATOR"
            elif aud_s == "SOVEREIGN_EXAMINER":
                aud_val = "SOVEREIGN_EXAMINER"
            else:
                raise TippingOffViolationError(f"Unsupported SelectiveDisclosureProof audience: {aud_s!r}")
        raw_joint = data.get("joint_sar_agreement_digest")
        return cls(
            bundle_id=str(data["bundle_id"]),
            field_merkle_root=str(data["field_merkle_root"]),
            total_committed_fields=int(data["total_committed_fields"]),
            disclosed_fields=[DisclosedFieldProof.from_dict(x) for x in data["disclosed_fields"]],
            scitt_leaf_payload=data.get("scitt_leaf_payload"),
            scitt_inclusion_proof=(
                InclusionProof.from_dict(data["scitt_inclusion_proof"])
                if data.get("scitt_inclusion_proof")
                else None
            ),
            scitt_cose_receipt_b64=(
                str(data["scitt_cose_receipt_b64"])
                if data.get("scitt_cose_receipt_b64")
                else None
            ),
            audience=aud_val,
            joint_sar_agreement_digest=str(raw_joint) if raw_joint is not None else None,
        )


def verify_salted_claim_tree(
    tree: SaltedClaimTree,
    *,
    expected_field_root: str | None = None,
    expected_total_fields: int | None = None,
) -> tuple[bool, list[str]]:
    """Independently recompute every salted leaf commitment and Merkle root of a sealed SaltedClaimTree."""
    errors: list[str] = []
    if not tree.leaves:
        errors.append("SaltedClaimTree contains zero leaves")
        return False, errors
    if expected_total_fields is not None and len(tree.leaves) != expected_total_fields:
        errors.append(
            f"SaltedClaimTree leaf count ({len(tree.leaves)}) does not match expected total_committed_fields ({expected_total_fields})"
        )
    seen_names: set[str] = set()
    leaf_hashes: list[bytes] = []
    for expected_idx, lf in enumerate(tree.leaves):
        if lf.index != expected_idx:
            errors.append(f"SaltedClaimTree non-contiguous leaf index {lf.index} (expected {expected_idx})")
        if lf.field_name in seen_names:
            errors.append(f"SaltedClaimTree duplicate field_name '{lf.field_name}'")
        seen_names.add(lf.field_name)
        try:
            comm = _field_commitment_bytes(lf.field_name, lf.value, lf.salt_hex)
        except Exception as exc:
            errors.append(f"SaltedClaimTree field '{lf.field_name}' malformed commitment/salt: {exc}")
            continue
        if comm.hex() != lf.commitment_hex:
            errors.append(f"SaltedClaimTree commitment mismatch for field '{lf.field_name}'")
        leaf_hashes.append(merkle_leaf_hash(comm))
    if len(leaf_hashes) == len(tree.leaves):
        recomputed_root = compute_merkle_root(leaf_hashes).hex()
        if recomputed_root != tree.field_merkle_root:
            errors.append("SaltedClaimTree field_merkle_root does not match recomputed RFC 9162 root")
        if expected_field_root is not None and recomputed_root != expected_field_root:
            errors.append("SaltedClaimTree recomputed root does not match expected field_merkle_root")
    return len(errors) == 0, errors


def create_selective_disclosure(
    bundle_id: str,
    claim_tree: SaltedClaimTree,
    reveal_fields: list[str],
    *,
    scitt_leaf_payload: dict[str, Any] | None = None,
    scitt_inclusion_proof: InclusionProof | None = None,
    scitt_cose_receipt_bytes: bytes | None = None,
    audience: DisclosureAudience | None = None,
    joint_sar_agreement_digest: str | None = None,
) -> SelectiveDisclosureProof:
    """Create a cryptographic disclosure revealing ONLY `reveal_fields` from a sealed claim tree."""
    if not reveal_fields:
        raise ValueError("reveal_fields must contain at least one field name")
    if len(reveal_fields) != len(set(reveal_fields)):
        raise ValueError("Duplicate field names are forbidden in reveal_fields")
    if audience is not None:
        validate_audience_disclosure_fields(
            reveal_fields,
            audience=audience,
            joint_sar_agreement_digest=joint_sar_agreement_digest,
        )
    by_name = {lf.field_name: lf for lf in claim_tree.leaves}
    missing = [f for f in reveal_fields if f not in by_name]
    if missing:
        raise ValueError(f"Requested disclosure field(s) not in claim tree: {missing}")

    leaf_hashes = [merkle_leaf_hash(bytes.fromhex(lf.commitment_hex)) for lf in claim_tree.leaves]
    disclosed: list[DisclosedFieldProof] = []
    for fname in reveal_fields:
        lf = by_name[fname]
        path = [h.hex() for h in build_inclusion_path(leaf_hashes, lf.index)]
        disclosed.append(
            DisclosedFieldProof(
                index=lf.index,
                field_name=lf.field_name,
                value=lf.value,
                salt_hex=lf.salt_hex,
                audit_path=path,
            )
        )

    effective_cose = scitt_cose_receipt_bytes or (
        scitt_inclusion_proof.cose_receipt_bytes if scitt_inclusion_proof is not None else None
    )
    return SelectiveDisclosureProof(
        bundle_id=bundle_id,
        field_merkle_root=claim_tree.field_merkle_root,
        total_committed_fields=len(claim_tree.leaves),
        disclosed_fields=disclosed,
        scitt_leaf_payload=scitt_leaf_payload,
        scitt_inclusion_proof=scitt_inclusion_proof,
        scitt_cose_receipt_b64=(
            base64.b64encode(effective_cose).decode("ascii") if effective_cose is not None else None
        ),
        audience=audience,
        joint_sar_agreement_digest=joint_sar_agreement_digest,
    )


def _verify_leaf_path(leaf_hash: bytes, leaf_index: int, tree_size: int, audit_path: list[str], expected_root_hex: str) -> bool:
    if not (0 <= leaf_index < tree_size):
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    try:
        nodes = [bytes.fromhex(h) for h in audit_path]
    except ValueError:
        return False
    for p in nodes:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = merkle_node_hash(p, r)
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == expected_root_hex


def verify_selective_disclosure(
    proof: SelectiveDisclosureProof,
    *,
    expected_field_root: str | None = None,
    expected_total_fields: int | None = None,
    log_public_key_pem: bytes | None = None,
    expected_log_id: str | None = None,
    expected_audience: DisclosureAudience | None = None,
) -> tuple[bool, list[str]]:
    """Verify every selectively disclosed field against the sealed Merkle root, audience policy, and SCITT log."""
    errors: list[str] = []
    effective_audience = expected_audience or proof.audience
    if expected_audience is not None and proof.audience is not None and proof.audience != expected_audience:
        errors.append(
            f"Selective disclosure audience mismatch: proof declares {proof.audience!r}, "
            f"expected {expected_audience!r}"
        )
    if effective_audience is not None:
        try:
            validate_audience_disclosure_fields(
                [df.field_name for df in proof.disclosed_fields],
                audience=effective_audience,
                joint_sar_agreement_digest=proof.joint_sar_agreement_digest,
            )
        except TippingOffViolationError as exc:
            errors.append(str(exc))
    target_root = expected_field_root or proof.field_merkle_root
    if expected_field_root and proof.field_merkle_root != expected_field_root:
        errors.append("Selective disclosure field_merkle_root does not match expected_field_root")

    if proof.total_committed_fields < 1:
        errors.append("Selective disclosure total_committed_fields must be >= 1")
    if expected_total_fields is not None and proof.total_committed_fields != expected_total_fields:
        errors.append(
            f"Selective disclosure total_committed_fields ({proof.total_committed_fields}) "
            f"does not match expected ({expected_total_fields})"
        )
    if not proof.disclosed_fields:
        errors.append("Selective disclosure proof contains zero disclosed fields")
    elif proof.total_committed_fields >= 1 and len(proof.disclosed_fields) > proof.total_committed_fields:
        errors.append("Selective disclosure contains more disclosed fields than total_committed_fields")

    seen_indices: set[int] = set()
    seen_names: set[str] = set()
    for df in proof.disclosed_fields:
        if df.index in seen_indices or df.field_name in seen_names:
            errors.append(
                f"Duplicate selective disclosure entry rejected (index={df.index}, field='{df.field_name}')"
            )
            continue
        seen_indices.add(df.index)
        seen_names.add(df.field_name)
        try:
            comm = _field_commitment_bytes(df.field_name, df.value, df.salt_hex)
        except Exception as exc:
            errors.append(f"Field '{df.field_name}' malformed commitment/salt: {exc}")
            continue
        lhash = merkle_leaf_hash(comm)
        if not _verify_leaf_path(lhash, df.index, proof.total_committed_fields, df.audit_path, target_root):
            errors.append(
                f"Field '{df.field_name}' Merkle inclusion failed (tampered value, salt, or sibling path)"
            )

    if proof.scitt_leaf_payload is not None:
        if proof.scitt_leaf_payload.get("field_merkle_root") != target_root:
            errors.append("SCITT leaf payload field_merkle_root does not bind this selective disclosure tree")
        leaf_total = proof.scitt_leaf_payload.get("total_committed_fields")
        if type(leaf_total) is not int or leaf_total != proof.total_committed_fields:
            errors.append(
                f"SCITT leaf payload total_committed_fields ({leaf_total!r}) does not bind proof total_committed_fields ({proof.total_committed_fields})"
            )

    has_scitt = proof.scitt_inclusion_proof is not None or proof.scitt_cose_receipt_b64 is not None
    if has_scitt:
        if proof.scitt_leaf_payload is None:
            errors.append("SCITT inclusion proof present without scitt_leaf_payload")
        elif log_public_key_pem is None:
            errors.append("log_public_key_pem required to verify attached SCITT Transparency Log receipt")
        else:
            leaf_bytes = canonical_json(proof.scitt_leaf_payload)
            if proof.scitt_inclusion_proof is not None:
                if expected_log_id is not None and proof.scitt_inclusion_proof.log_id != expected_log_id:
                    errors.append(
                        f"SCITT JSON inclusion proof log_id ({proof.scitt_inclusion_proof.log_id}) does not match expected ({expected_log_id})"
                    )
                ok_log, err_log = verify_inclusion_proof(
                    leaf_bytes,
                    proof.scitt_inclusion_proof,
                    log_public_key_pem,
                )
                if not ok_log:
                    errors.append(f"SCITT Transparency Log inclusion verification failed: {err_log}")
            if proof.scitt_cose_receipt_b64 is not None:
                try:
                    cose_raw = base64.b64decode(proof.scitt_cose_receipt_b64)
                    ok_cose, err_cose = verify_cose_inclusion_receipt(
                        leaf_bytes,
                        cose_raw,
                        log_public_key_pem,
                        expected_log_id=expected_log_id,
                    )
                    if not ok_cose:
                        errors.append(f"SCITT RFC 9942 COSE inclusion verification failed: {err_cose}")
                    elif proof.scitt_inclusion_proof is not None:
                        cmeta = inspect_cose_inclusion_metadata(cose_raw)
                        if cmeta is None or (
                            cmeta[0] != proof.scitt_inclusion_proof.log_id
                            or cmeta[1] != proof.scitt_inclusion_proof.tree_size
                            or cmeta[2] != proof.scitt_inclusion_proof.leaf_index
                        ):
                            errors.append(
                                "Dual-receipt split-brain detected in selective disclosure: COSE and JSON receipts disagree"
                            )
                except Exception as exc:
                    errors.append(f"Malformed SCITT COSE receipt base64: {exc}")

    return len(errors) == 0, errors


# ─────────────────────────────────────────────────────────────────────────────
# Transatlantic Statutory Retention, Signed Legal Holds & Verifiable Crypto-Shredding
# (31 CFR § 1010.430 / 31 U.S.C. § 5318(g)(2) x EU AMLR Reg (EU) 2024/1624 Art. 76–77)
# ─────────────────────────────────────────────────────────────────────────────


def _validate_safe_vault_bundle_id(bundle_id: str) -> str:
    if not isinstance(bundle_id, str) or not _SAFE_VAULT_BUNDLE_ID_RE.fullmatch(bundle_id) or ".." in bundle_id:
        raise ValueError("Invalid bundle_id for custodian salt vault access")
    return bundle_id


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class LegalHoldRecord:
    """Signed immutable legal-hold placement or release governing a custodian salt vault entry."""

    hold_version: str
    hold_id: str
    bundle_id: str
    field_merkle_root: str
    action: Literal["PLACE", "RELEASE"]
    authority: str
    reason: str
    effective_at_utc: str
    expires_at_utc: str | None
    hold_digest: str
    signature: dict[str, str]

    def body_dict(self) -> dict[str, Any]:
        return {
            "hold_version": self.hold_version,
            "hold_id": self.hold_id,
            "bundle_id": self.bundle_id,
            "field_merkle_root": self.field_merkle_root,
            "action": self.action,
            "authority": self.authority,
            "reason": self.reason,
            "effective_at_utc": self.effective_at_utc,
            "expires_at_utc": self.expires_at_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["hold_digest"] = self.hold_digest
        out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LegalHoldRecord:
        act = str(data["action"]).strip().upper()
        if act not in ("PLACE", "RELEASE"):
            raise ValueError(f"Unsupported LegalHoldRecord action: {act!r}")
        raw_sig = data.get("signature")
        if not isinstance(raw_sig, Mapping):
            raise ValueError("LegalHoldRecord missing signature envelope")
        action_lit: Literal["PLACE", "RELEASE"] = "PLACE" if act == "PLACE" else "RELEASE"
        exp = data.get("expires_at_utc")
        return cls(
            hold_version=str(data.get("hold_version") or "argus-legal-hold-v1"),
            hold_id=str(data["hold_id"]).strip(),
            bundle_id=_validate_safe_vault_bundle_id(str(data["bundle_id"]).strip()),
            field_merkle_root=str(data["field_merkle_root"]).strip(),
            action=action_lit,
            authority=str(data["authority"]).strip(),
            reason=str(data["reason"]).strip(),
            effective_at_utc=_iso_utc(parse_utc_timestamp(str(data["effective_at_utc"]))),
            expires_at_utc=_iso_utc(parse_utc_timestamp(str(exp))) if exp is not None else None,
            hold_digest=str(data["hold_digest"]).strip(),
            signature={str(k): str(v) for k, v in raw_sig.items()},
        )


def sign_legal_hold_record(
    *,
    hold_id: str,
    bundle_id: str,
    field_merkle_root: str,
    action: Literal["PLACE", "RELEASE"],
    authority: str,
    reason: str,
    signer: AnySigner,
    effective_at_utc: str | None = None,
    expires_at_utc: str | None = None,
) -> LegalHoldRecord:
    """Create and sign a canonical `LegalHoldRecord` blocking or releasing custodian salt crypto-shredding."""
    safe_bid = _validate_safe_vault_bundle_id(bundle_id)
    hid = hold_id.strip()
    auth = authority.strip()
    rsn = reason.strip()
    fmr = field_merkle_root.strip()
    if not hid or not auth or not rsn or len(fmr) != 64:
        raise ValueError("LegalHoldRecord requires non-empty hold_id, authority, reason, and 64-hex field_merkle_root")
    if action not in ("PLACE", "RELEASE"):
        raise ValueError(f"Unsupported LegalHoldRecord action: {action!r}")
    eff_dt = parse_utc_timestamp(effective_at_utc) if effective_at_utc else datetime.now(UTC)
    exp_iso: str | None = None
    if expires_at_utc is not None:
        exp_dt = parse_utc_timestamp(expires_at_utc)
        if exp_dt <= eff_dt:
            raise ValueError("LegalHoldRecord expires_at_utc must be strictly after effective_at_utc")
        exp_iso = _iso_utc(exp_dt)
    eff_iso = _iso_utc(eff_dt)
    body: dict[str, Any] = {
        "hold_version": "argus-legal-hold-v1",
        "hold_id": hid,
        "bundle_id": safe_bid,
        "field_merkle_root": fmr,
        "action": action,
        "authority": auth,
        "reason": rsn,
        "effective_at_utc": eff_iso,
        "expires_at_utc": exp_iso,
    }
    h_digest = canonical_digest(body, domain=VAULT_LEGAL_HOLD_DOMAIN)
    sig_env = serialize_signature_envelope(signer, VAULT_LEGAL_HOLD_SIG_DOMAIN, h_digest)
    return LegalHoldRecord(
        hold_version="argus-legal-hold-v1",
        hold_id=hid,
        bundle_id=safe_bid,
        field_merkle_root=fmr,
        action=action,
        authority=auth,
        reason=rsn,
        effective_at_utc=eff_iso,
        expires_at_utc=exp_iso,
        hold_digest=h_digest,
        signature=sig_env,
    )


def verify_legal_hold_record(
    record: LegalHoldRecord | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    evaluation_time_utc: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify digest integrity and authorized signer (`GOVERNANCE_ROOT`/`MLRO_REVIEWER` or pinned key) on a LegalHoldRecord."""
    errors: list[str] = []
    try:
        obj = record if isinstance(record, LegalHoldRecord) else LegalHoldRecord.from_dict(record)
    except Exception as exc:
        return False, [f"Malformed LegalHoldRecord: {exc}"]
    recomputed = canonical_digest(obj.body_dict(), domain=VAULT_LEGAL_HOLD_DOMAIN)
    if recomputed != obj.hold_digest:
        errors.append("LegalHoldRecord hold_digest mismatch")
    if public_key_pem is None and trust_root is None:
        errors.append("public_key_pem or trust_root required to verify LegalHoldRecord signature")
        return False, errors
    if public_key_pem is not None:
        ok_sig, err_sig = verify_any_signature_envelope(
            public_key_pem,
            VAULT_LEGAL_HOLD_SIG_DOMAIN,
            recomputed,
            obj.signature,
        )
        if not ok_sig or obj.signature.get("signed_digest") != recomputed:
            errors.append(f"LegalHoldRecord signature invalid: {err_sig or 'signed_digest mismatch'}")
    if trust_root is not None:
        ok_tr, tr_errs = verify_institutional_trust_root(trust_root, require_root_key_if_signed=False)
        if not ok_tr:
            errors.extend(f"Invalid InstitutionalTrustRoot: {e}" for e in tr_errs)
        else:
            ok_role = False
            role_details: list[str] = []
            for role_name in ("GOVERNANCE_ROOT", "MLRO_REVIEWER"):
                tv = trust_root.verify_role_signature(
                    obj.signature,
                    required_role=role_name,
                    domain=VAULT_LEGAL_HOLD_SIG_DOMAIN,
                    signed_digest=recomputed,
                    self_asserted_timestamp_utc=obj.effective_at_utc,
                    evaluation_time_utc=evaluation_time_utc,
                )
                if tv.verified:
                    ok_role = True
                    break
                role_details.append(f"{role_name}:{tv.code}")
            if not ok_role:
                errors.append(
                    f"InstitutionalTrustRoot rejected LegalHoldRecord signer ({', '.join(role_details)})"
                )
    return len(errors) == 0, errors


@dataclass(frozen=True)
class VaultRetentionStatus:
    """Deterministic retention & legal-hold evaluation snapshot for a custodian salt entry."""

    bundle_id: str
    field_merkle_root: str
    sealed_at_utc: str
    retention_until_utc: str
    evaluation_time_utc: str
    active_hold_ids: tuple[str, ...]
    released_hold_ids: tuple[str, ...]
    shredded: bool
    shred_certificate_id: str | None
    eligible_for_shredding: bool
    blocking_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "field_merkle_root": self.field_merkle_root,
            "sealed_at_utc": self.sealed_at_utc,
            "retention_until_utc": self.retention_until_utc,
            "evaluation_time_utc": self.evaluation_time_utc,
            "active_hold_ids": list(self.active_hold_ids),
            "released_hold_ids": list(self.released_hold_ids),
            "shredded": self.shredded,
            "shred_certificate_id": self.shred_certificate_id,
            "eligible_for_shredding": self.eligible_for_shredding,
            "blocking_reasons": list(self.blocking_reasons),
        }


@dataclass(frozen=True)
class CryptoShreddingCertificate:
    """Zero-PII, SCITT-anchorable certificate proving lawful post-retention destruction of 256-bit custodian salts."""

    certificate_version: str
    certificate_id: str
    bundle_id: str
    field_merkle_root: str
    total_shredded_fields: int
    sealed_at_utc: str
    retention_until_utc: str
    shredded_at_utc: str
    cleared_legal_hold_digests: tuple[str, ...]
    zero_overwrite_bytes: int
    simulated_clock: bool
    bsa_tipping_off_redacted: bool
    storage_erasure_limits: str
    certificate_digest: str
    signature: dict[str, str]
    scitt_inclusion_proof: InclusionProof | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "certificate_version": self.certificate_version,
            "bundle_id": self.bundle_id,
            "field_merkle_root": self.field_merkle_root,
            "total_shredded_fields": self.total_shredded_fields,
            "sealed_at_utc": self.sealed_at_utc,
            "retention_until_utc": self.retention_until_utc,
            "shredded_at_utc": self.shredded_at_utc,
            "cleared_legal_hold_digests": list(self.cleared_legal_hold_digests),
            "zero_overwrite_bytes": self.zero_overwrite_bytes,
            "simulated_clock": self.simulated_clock,
            "bsa_tipping_off_redacted": self.bsa_tipping_off_redacted,
            "storage_erasure_limits": self.storage_erasure_limits,
        }

    def scitt_leaf_dict(self) -> dict[str, Any]:
        """Return the deterministic zero-PII SCITT leaf payload (excluding inclusion proof itself)."""
        return {
            **self.body_dict(),
            "certificate_id": self.certificate_id,
            "certificate_digest": self.certificate_digest,
            "signature": dict(self.signature),
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.scitt_leaf_dict()
        if self.scitt_inclusion_proof is not None:
            out["scitt_inclusion_proof"] = self.scitt_inclusion_proof.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CryptoShreddingCertificate:
        raw_sig = data.get("signature")
        if not isinstance(raw_sig, Mapping):
            raise ValueError("CryptoShreddingCertificate missing signature envelope")
        raw_inc = data.get("scitt_inclusion_proof")
        inc = InclusionProof.from_dict(dict(raw_inc)) if isinstance(raw_inc, Mapping) else None
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            bundle_id=_validate_safe_vault_bundle_id(str(data["bundle_id"])),
            field_merkle_root=str(data["field_merkle_root"]),
            total_shredded_fields=int(data["total_shredded_fields"]),
            sealed_at_utc=str(data["sealed_at_utc"]),
            retention_until_utc=str(data["retention_until_utc"]),
            shredded_at_utc=str(data["shredded_at_utc"]),
            cleared_legal_hold_digests=tuple(str(x) for x in (data.get("cleared_legal_hold_digests") or ())),
            zero_overwrite_bytes=int(data["zero_overwrite_bytes"]),
            simulated_clock=bool(data.get("simulated_clock", False)),
            bsa_tipping_off_redacted=bool(data.get("bsa_tipping_off_redacted", True)),
            storage_erasure_limits=str(data.get("storage_erasure_limits") or ""),
            certificate_digest=str(data["certificate_digest"]),
            signature={str(k): str(v) for k, v in raw_sig.items()},
            scitt_inclusion_proof=inc,
        )


def verify_crypto_shredding_certificate(
    certificate: CryptoShreddingCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    expected_log_id: str | None = None,
    evaluation_time_utc: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify a zero-PII `CryptoShreddingCertificate` offline (confidentiality, retention horizon, signature, SCITT)."""
    errors: list[str] = []
    raw_map: Mapping[str, Any] = certificate.to_dict() if isinstance(certificate, CryptoShreddingCertificate) else certificate
    try:
        assert_zero_privileged_material(raw_map, context="crypto shredding certificate")
        obj = (
            certificate
            if isinstance(certificate, CryptoShreddingCertificate)
            else CryptoShreddingCertificate.from_dict(raw_map)
        )
    except Exception as exc:
        return False, [f"CryptoShreddingCertificate validation failed: {exc}"]

    if not obj.bsa_tipping_off_redacted:
        errors.append("CryptoShreddingCertificate must assert bsa_tipping_off_redacted=True")
    if obj.total_shredded_fields < 1 or obj.zero_overwrite_bytes < 1:
        errors.append("CryptoShreddingCertificate must record positive total_shredded_fields and zero_overwrite_bytes")
    try:
        sealed_dt = parse_utc_timestamp(obj.sealed_at_utc)
        ret_dt = parse_utc_timestamp(obj.retention_until_utc)
        shred_dt = parse_utc_timestamp(obj.shredded_at_utc)
        if ret_dt < sealed_dt:
            errors.append("CryptoShreddingCertificate retention_until_utc precedes sealed_at_utc")
        if shred_dt < ret_dt:
            errors.append(
                f"CryptoShreddingCertificate shredded_at_utc ({obj.shredded_at_utc}) precedes "
                f"retention_until_utc ({obj.retention_until_utc})"
            )
    except Exception as exc:
        errors.append(f"Invalid UTC timestamp in CryptoShreddingCertificate: {exc}")

    recomputed = canonical_digest(obj.body_dict(), domain=CRYPTO_SHRED_CERT_DOMAIN)
    if recomputed != obj.certificate_digest:
        errors.append("CryptoShreddingCertificate certificate_digest mismatch")

    if public_key_pem is None and trust_root is None:
        errors.append("public_key_pem or trust_root required to verify CryptoShreddingCertificate")
    else:
        if public_key_pem is not None:
            ok_sig, err_sig = verify_any_signature_envelope(
                public_key_pem,
                CRYPTO_SHRED_CERT_SIG_DOMAIN,
                recomputed,
                obj.signature,
            )
            if not ok_sig or obj.signature.get("signed_digest") != recomputed:
                errors.append(f"CryptoShreddingCertificate signature invalid: {err_sig or 'signed_digest mismatch'}")
        if trust_root is not None:
            ok_tr, tr_errs = verify_institutional_trust_root(trust_root, require_root_key_if_signed=False)
            if not ok_tr:
                errors.extend(f"Invalid InstitutionalTrustRoot: {e}" for e in tr_errs)
            else:
                ok_role = False
                for role_name in ("GOVERNANCE_ROOT", "MLRO_REVIEWER", "COMPILER"):
                    tv = trust_root.verify_role_signature(
                        obj.signature,
                        required_role=role_name,
                        domain=CRYPTO_SHRED_CERT_SIG_DOMAIN,
                        signed_digest=recomputed,
                        trusted_scitt_timestamp_utc=(
                            obj.scitt_inclusion_proof.sth.timestamp_utc
                            if obj.scitt_inclusion_proof is not None
                            else None
                        ),
                        self_asserted_timestamp_utc=obj.shredded_at_utc,
                        evaluation_time_utc=evaluation_time_utc,
                    )
                    if tv.verified:
                        ok_role = True
                        break
                if not ok_role:
                    errors.append("InstitutionalTrustRoot rejected CryptoShreddingCertificate signer")

    if obj.scitt_inclusion_proof is not None:
        eff_log_pub = log_public_key_pem
        if eff_log_pub is None and trust_root is not None:
            lrec, lver = trust_root.resolve_key_for_role(
                "SCITT_LOG",
                key_id=obj.scitt_inclusion_proof.sth.key_id,
                trusted_scitt_timestamp_utc=obj.scitt_inclusion_proof.sth.timestamp_utc,
                evaluation_time_utc=evaluation_time_utc,
            )
            if lver.verified and lrec is not None:
                eff_log_pub = lrec.public_key_bytes()
        if eff_log_pub is None:
            errors.append("log_public_key_pem or trust_root required to verify attached SCITT inclusion proof")
        else:
            if expected_log_id is not None and obj.scitt_inclusion_proof.log_id != expected_log_id:
                errors.append(
                    f"CryptoShreddingCertificate SCITT log_id ({obj.scitt_inclusion_proof.log_id}) != expected ({expected_log_id})"
                )
            ok_inc, err_inc = verify_inclusion_proof(
                canonical_json(obj.scitt_leaf_dict()),
                obj.scitt_inclusion_proof,
                eff_log_pub,
            )
            if not ok_inc:
                errors.append(f"CryptoShreddingCertificate SCITT inclusion proof invalid: {err_inc}")

    return len(errors) == 0, errors


class CustodianVaultManager:
    """Statutory 5-year BSA / EU AMLR Art. 76–77 custodian salt vault with LegalHold & verifiable crypto-shredding."""

    def __init__(
        self,
        vault_dir: Path,
        *,
        default_retention_days: int = DEFAULT_STATUTORY_RETENTION_DAYS,
    ) -> None:
        if isinstance(default_retention_days, bool) or default_retention_days < 1:
            raise ValueError(f"default_retention_days must be >= 1, got {default_retention_days!r}")
        self.vault_dir = vault_dir
        self.default_retention_days = int(default_retention_days)
        self.vault_dir.mkdir(parents=True, exist_ok=True)

    def _paths(self, bundle_id: str) -> tuple[str, Path, Path, Path, Path]:
        safe_id = _validate_safe_vault_bundle_id(bundle_id)
        return (
            safe_id,
            self.vault_dir / f"{safe_id}.salts.json",
            self.vault_dir / f"{safe_id}.vault_meta.json",
            self.vault_dir / f"{safe_id}.shred_cert.json",
            self.vault_dir / f".{safe_id}.salts.lock",
        )

    def _ensure_meta_locked(
        self,
        safe_id: str,
        salts_path: Path,
        meta_path: Path,
        *,
        sealed_at_utc: str | None = None,
        retention_days: int | None = None,
        salts_obj_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if meta_path.is_file():
            loaded = loads_strict_json(meta_path.read_bytes())
            if isinstance(loaded, dict):
                return loaded
            raise ValueError(f"Corrupted vault metadata file for bundle_id '{safe_id}'")
        if salts_obj_override is not None:
            salts_obj = salts_obj_override
        elif salts_path.is_file():
            raw_obj = loads_strict_json(salts_path.read_bytes())
            if not isinstance(raw_obj, Mapping):
                raise ValueError(f"Malformed salts.json for bundle_id '{safe_id}'")
            salts_obj = raw_obj
        else:
            raise FileNotFoundError(f"Custodian salts vault entry not found for bundle_id '{safe_id}'")
        tree = SaltedClaimTree.from_salts_dict(dict(salts_obj))
        sealed_dt = parse_utc_timestamp(sealed_at_utc) if sealed_at_utc else datetime.now(UTC)
        rdays = self.default_retention_days if retention_days is None else int(retention_days)
        if rdays < 1:
            raise ValueError("retention_days must be >= 1")
        ret_dt = sealed_dt + timedelta(days=rdays)
        meta: dict[str, Any] = {
            "meta_version": "argus-vault-meta-v1",
            "bundle_id": safe_id,
            "field_merkle_root": tree.field_merkle_root,
            "total_committed_fields": len(tree.leaves),
            "sealed_at_utc": _iso_utc(sealed_dt),
            "retention_days": rdays,
            "retention_until_utc": _iso_utc(ret_dt),
            "legal_holds": [],
            "shredded": False,
            "shred_certificate_id": None,
        }
        atomic_write_secret_bytes(meta_path, canonical_json(meta) + b"\n", fsync=True)
        return meta

    def seal_salts(
        self,
        bundle_id: str,
        salts_bytes: bytes,
        *,
        sealed_at_utc: str | None = None,
        retention_days: int | None = None,
    ) -> Path:
        """Write-once seal `<bundle_id>.salts.json` (`0o600` + fsync) and pin statutory retention metadata."""
        safe_id, salts_path, meta_path, shred_path, lock_path = self._paths(bundle_id)
        incoming_obj = loads_strict_json(salts_bytes)
        if not isinstance(incoming_obj, dict):
            raise ValueError("salts_bytes must decode to a canonical JSON object")
        incoming_root = str(incoming_obj.get("field_merkle_root") or "")
        with cross_process_file_lock(lock_path):
            if shred_path.is_file():
                raise CustodianSaltConflictError(
                    f"Custodian salt entry for bundle_id '{safe_id}' was already permanently crypto-shredded"
                )
            if salts_path.is_file():
                existing_raw = salts_path.read_bytes()
                if existing_raw == salts_bytes:
                    self._ensure_meta_locked(
                        safe_id,
                        salts_path,
                        meta_path,
                        sealed_at_utc=sealed_at_utc,
                        retention_days=retention_days,
                        salts_obj_override=incoming_obj,
                    )
                    return salts_path
                existing_obj = loads_strict_json(existing_raw)
                existing_root = (
                    str(existing_obj.get("field_merkle_root") or "") if isinstance(existing_obj, dict) else ""
                )
                raise CustodianSaltConflictError(
                    f"Write-once custodian salt conflict for bundle_id '{safe_id}': refusing to overwrite "
                    f"existing field_merkle_root={existing_root[:16]} with divergent {incoming_root[:16]}"
                )
            try:
                written = atomic_write_secret_bytes(salts_path, salts_bytes, fsync=True, refuse_overwrite=True)
            except AtomicWriteConflictError as exc:
                raise CustodianSaltConflictError(
                    f"Concurrent write-once custodian salt collision for bundle_id '{safe_id}'"
                ) from exc
            self._ensure_meta_locked(
                safe_id,
                salts_path,
                meta_path,
                sealed_at_utc=sealed_at_utc,
                retention_days=retention_days,
                salts_obj_override=incoming_obj,
            )
            return written

    def _compute_status_from_meta(
        self,
        meta: Mapping[str, Any],
        *,
        eval_dt: datetime,
    ) -> tuple[VaultRetentionStatus, list[str]]:
        active_holds: dict[str, str] = {}
        released_holds: set[str] = set()
        cleared_digests: list[str] = []
        raw_holds = meta.get("legal_holds") or []
        for item in raw_holds:
            if not isinstance(item, Mapping):
                continue
            hid = str(item.get("hold_id") or "").strip()
            act = str(item.get("action") or "").upper()
            hdig = str(item.get("hold_digest") or "").strip()
            if not hid:
                continue
            if act == "PLACE":
                exp_s = item.get("expires_at_utc")
                if exp_s is not None and parse_utc_timestamp(str(exp_s)) <= eval_dt:
                    released_holds.add(hid)
                    if hdig:
                        cleared_digests.append(hdig)
                else:
                    active_holds[hid] = hdig
                    released_holds.discard(hid)
            elif act == "RELEASE":
                active_holds.pop(hid, None)
                released_holds.add(hid)
                if hdig:
                    cleared_digests.append(hdig)

        ret_dt = parse_utc_timestamp(str(meta["retention_until_utc"]))
        shredded = bool(meta.get("shredded", False))
        blocking: list[str] = []
        if shredded:
            blocking.append("ALREADY_CRYPTO_SHREDDED")
        if eval_dt < ret_dt:
            blocking.append(f"STATUTORY_RETENTION_ACTIVE_UNTIL:{meta['retention_until_utc']}")
        if active_holds:
            blocking.append(f"ACTIVE_LEGAL_HOLD:{','.join(sorted(active_holds))}")

        status = VaultRetentionStatus(
            bundle_id=str(meta["bundle_id"]),
            field_merkle_root=str(meta["field_merkle_root"]),
            sealed_at_utc=str(meta["sealed_at_utc"]),
            retention_until_utc=str(meta["retention_until_utc"]),
            evaluation_time_utc=_iso_utc(eval_dt),
            active_hold_ids=tuple(sorted(active_holds)),
            released_hold_ids=tuple(sorted(released_holds)),
            shredded=shredded,
            shred_certificate_id=(
                str(meta["shred_certificate_id"]) if meta.get("shred_certificate_id") else None
            ),
            eligible_for_shredding=(not shredded and len(blocking) == 0),
            blocking_reasons=tuple(blocking),
        )
        return status, sorted(set(cleared_digests))

    def apply_legal_hold(
        self,
        record: LegalHoldRecord | Mapping[str, Any],
        *,
        public_key_pem: bytes | None = None,
        trust_root: InstitutionalTrustRoot | None = None,
        evaluation_time_utc: str | None = None,
    ) -> VaultRetentionStatus:
        """Verify and persist a signed `LegalHoldRecord` (`PLACE` or `RELEASE`) onto a custodian vault entry."""
        ok_hold, hold_errs = verify_legal_hold_record(
            record,
            public_key_pem=public_key_pem,
            trust_root=trust_root,
            evaluation_time_utc=evaluation_time_utc,
        )
        if not ok_hold:
            raise ValueError(f"Invalid LegalHoldRecord: {'; '.join(hold_errs)}")
        obj = record if isinstance(record, LegalHoldRecord) else LegalHoldRecord.from_dict(record)
        safe_id, salts_path, meta_path, shred_path, lock_path = self._paths(obj.bundle_id)
        eval_dt = parse_utc_timestamp(evaluation_time_utc) if evaluation_time_utc else datetime.now(UTC)
        with cross_process_file_lock(lock_path):
            if shred_path.is_file():
                raise PrematureCryptoShredError(
                    f"Cannot apply LegalHold '{obj.hold_id}': bundle '{safe_id}' was already crypto-shredded"
                )
            meta = self._ensure_meta_locked(safe_id, salts_path, meta_path)
            if obj.field_merkle_root != meta["field_merkle_root"]:
                raise ValueError(
                    f"LegalHoldRecord field_merkle_root ({obj.field_merkle_root[:16]}) does not match "
                    f"vault entry ({str(meta['field_merkle_root'])[:16]})"
                )
            holds = list(meta.get("legal_holds") or [])
            if not any(isinstance(h, Mapping) and h.get("hold_digest") == obj.hold_digest for h in holds):
                holds.append(obj.to_dict())
                meta["legal_holds"] = holds
                atomic_write_secret_bytes(meta_path, canonical_json(meta) + b"\n", fsync=True)
            status, _ = self._compute_status_from_meta(meta, eval_dt=eval_dt)
            return status

    def inspect_retention_status(
        self,
        bundle_id: str,
        *,
        evaluation_time_utc: str | None = None,
    ) -> VaultRetentionStatus:
        """Inspect statutory retention expiry, active legal holds, and shredding eligibility."""
        safe_id, salts_path, meta_path, _shred_path, lock_path = self._paths(bundle_id)
        eval_dt = parse_utc_timestamp(evaluation_time_utc) if evaluation_time_utc else datetime.now(UTC)
        with cross_process_file_lock(lock_path):
            meta = self._ensure_meta_locked(safe_id, salts_path, meta_path)
            status, _ = self._compute_status_from_meta(meta, eval_dt=eval_dt)
            return status

    def load_shred_certificate(self, bundle_id: str) -> CryptoShreddingCertificate | None:
        """Return the persisted `CryptoShreddingCertificate` for `bundle_id` if already shredded, else None."""
        _safe_id, _salts_path, _meta_path, shred_path, _lock_path = self._paths(bundle_id)
        if not shred_path.is_file():
            return None
        raw = loads_strict_json(shred_path.read_bytes())
        if not isinstance(raw, Mapping):
            raise ValueError(f"Corrupted shred certificate for bundle_id '{bundle_id}'")
        return CryptoShreddingCertificate.from_dict(raw)

    def shred_expired_salts(
        self,
        bundle_id: str,
        *,
        signer: AnySigner,
        evaluation_time_utc: str | None = None,
        transparency_log: TransparencyLog | None = None,
        enforce_wall_clock_floor: bool = True,
        allow_simulated_clock: bool = False,
    ) -> CryptoShreddingCertificate:
        """Destroy expired custodian salts fail-closed and emit a signed zero-PII `CryptoShreddingCertificate`."""
        safe_id, salts_path, meta_path, shred_path, lock_path = self._paths(bundle_id)
        now_dt = datetime.now(UTC)
        eval_dt = parse_utc_timestamp(evaluation_time_utc) if evaluation_time_utc is not None else now_dt

        # Anti-clock-manipulation guard (M326 target): forbid future-dated evaluation_time_utc unless simulated clock is explicitly recorded
        if enforce_wall_clock_floor and not allow_simulated_clock:
            if eval_dt > now_dt + timedelta(minutes=5):
                raise PrematureCryptoShredError(
                    f"Refusing future-skewed evaluation_time_utc ({_iso_utc(eval_dt)}) ahead of wall clock "
                    f"({_iso_utc(now_dt)}); premature crypto-shredding via clock manipulation blocked"
                )

        with cross_process_file_lock(lock_path):
            if shred_path.is_file():
                existing = self.load_shred_certificate(safe_id)
                assert existing is not None
                return existing
            if not salts_path.is_file():
                raise FileNotFoundError(f"Custodian salts vault entry not found for bundle_id '{safe_id}'")
            meta = self._ensure_meta_locked(safe_id, salts_path, meta_path)
            status, cleared_digests = self._compute_status_from_meta(meta, eval_dt=eval_dt)

            ret_dt = parse_utc_timestamp(status.retention_until_utc)
            # Statutory 5-year BSA / EU AMLR retention floor guard (M324 target)
            if eval_dt < ret_dt:
                raise PrematureCryptoShredError(
                    f"Statutory 5-year BSA/AMLR retention floor blocks crypto-shredding of '{safe_id}' "
                    f"until {status.retention_until_utc} (evaluated at {_iso_utc(eval_dt)})"
                )
            # Active signed LegalHold lock guard (M325 target)
            if status.active_hold_ids:
                raise PrematureCryptoShredError(
                    f"Active signed LegalHoldRecord(s) {list(status.active_hold_ids)} block "
                    f"crypto-shredding of '{safe_id}'"
                )

            salts_raw = salts_path.read_bytes()
            salts_obj = loads_strict_json(salts_raw)
            if not isinstance(salts_obj, Mapping):
                raise ValueError(f"Corrupted salts.json for bundle_id '{safe_id}'")
            tree = SaltedClaimTree.from_salts_dict(dict(salts_obj))
            if tree.field_merkle_root != status.field_merkle_root:
                raise CustodianSaltConflictError(
                    f"Vault metadata field_merkle_root mismatch before shredding '{safe_id}'"
                )

            # In-place zero-byte overwrite + fsync + unlink (defense-in-depth over encrypted volumes)
            n_bytes = len(salts_raw)
            with salts_path.open("r+b") as fh:
                fh.seek(0)
                fh.write(b"\x00" * n_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            salts_path.unlink()

            shred_iso = _iso_utc(eval_dt)
            body: dict[str, Any] = {
                "certificate_version": "argus-crypto-shred-v1",
                "bundle_id": safe_id,
                "field_merkle_root": status.field_merkle_root,
                "total_shredded_fields": len(tree.leaves),
                "sealed_at_utc": status.sealed_at_utc,
                "retention_until_utc": status.retention_until_utc,
                "shredded_at_utc": shred_iso,
                "cleared_legal_hold_digests": cleared_digests,
                "zero_overwrite_bytes": n_bytes,
                "simulated_clock": bool(allow_simulated_clock),
                "bsa_tipping_off_redacted": True,
                "storage_erasure_limits": _STORAGE_ERASURE_LIMITS,
            }
            cert_digest = canonical_digest(body, domain=CRYPTO_SHRED_CERT_DOMAIN)
            cert_id = uuid7_from_digest(shred_iso, cert_digest)
            sig_env = serialize_signature_envelope(signer, CRYPTO_SHRED_CERT_SIG_DOMAIN, cert_digest)
            cert_draft = CryptoShreddingCertificate(
                certificate_version="argus-crypto-shred-v1",
                certificate_id=cert_id,
                bundle_id=safe_id,
                field_merkle_root=status.field_merkle_root,
                total_shredded_fields=len(tree.leaves),
                sealed_at_utc=status.sealed_at_utc,
                retention_until_utc=status.retention_until_utc,
                shredded_at_utc=shred_iso,
                cleared_legal_hold_digests=tuple(cleared_digests),
                zero_overwrite_bytes=n_bytes,
                simulated_clock=bool(allow_simulated_clock),
                bsa_tipping_off_redacted=True,
                storage_erasure_limits=_STORAGE_ERASURE_LIMITS,
                certificate_digest=cert_digest,
                signature=sig_env,
                scitt_inclusion_proof=None,
            )
            assert_zero_privileged_material(cert_draft.to_dict(), context="crypto shredding certificate")

            inc_proof: InclusionProof | None = None
            if transparency_log is not None:
                _, inc_proof = transparency_log.append_digest_leaf(
                    cert_draft.scitt_leaf_dict(),
                    timestamp_utc=shred_iso,
                    deduplicate_identical_leaf=True,
                )
            cert = CryptoShreddingCertificate(
                certificate_version=cert_draft.certificate_version,
                certificate_id=cert_draft.certificate_id,
                bundle_id=cert_draft.bundle_id,
                field_merkle_root=cert_draft.field_merkle_root,
                total_shredded_fields=cert_draft.total_shredded_fields,
                sealed_at_utc=cert_draft.sealed_at_utc,
                retention_until_utc=cert_draft.retention_until_utc,
                shredded_at_utc=cert_draft.shredded_at_utc,
                cleared_legal_hold_digests=cert_draft.cleared_legal_hold_digests,
                zero_overwrite_bytes=cert_draft.zero_overwrite_bytes,
                simulated_clock=cert_draft.simulated_clock,
                bsa_tipping_off_redacted=cert_draft.bsa_tipping_off_redacted,
                storage_erasure_limits=cert_draft.storage_erasure_limits,
                certificate_digest=cert_draft.certificate_digest,
                signature=cert_draft.signature,
                scitt_inclusion_proof=inc_proof,
            )
            atomic_write_secret_bytes(shred_path, canonical_json(cert.to_dict()) + b"\n", fsync=True)
            meta["shredded"] = True
            meta["shred_certificate_id"] = cert.certificate_id
            meta["shredded_at_utc"] = shred_iso
            atomic_write_secret_bytes(meta_path, canonical_json(meta) + b"\n", fsync=True)
            return cert
