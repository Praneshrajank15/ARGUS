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
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from .canonical import canonical_json
from .cose_scitt import inspect_cose_inclusion_metadata, verify_cose_inclusion_receipt
from .transparency import (
    InclusionProof,
    build_inclusion_path,
    compute_merkle_root,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_inclusion_proof,
)

SD_COMMITMENT_DOMAIN = b"argus.sd.field.v1\x00"
SD_IDEM_SEED_DOMAIN = b"argus.sd.idem_seed.v1"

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
