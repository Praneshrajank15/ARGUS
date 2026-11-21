"""Salted Field-Level Merkle Selective Disclosure (BSA Tipping-Off & Section 314(b) Safe).

Aligned with IETF `draft-jangra-scitt-digest-evidence`:
  Every attribute of a sealed investigation bundle is committed independently with a
  fresh 256-bit cryptographic salt using HMAC-SHA256(salt, canonical_json({field, value}))
  and aggregated into an RFC 9162 Merkle root (`field_merkle_root`).

  A compliance team can reveal ONLY authorized non-PII fields (e.g., `reconciliation_status`,
  `verification_status`, `disposition`, `claims_checked`) to an OCC examiner, internal MRM
  validator, or Section 314(b) partner bank with cryptographic Merkle inclusion proofs
  against the timestamped SCITT Transparency Log—without exposing PII or unlawfully
  confirming SAR existence under 31 U.S.C. § 5318(g)(2).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_json
from .transparency import (
    InclusionProof,
    build_inclusion_path,
    compute_merkle_root,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_inclusion_proof,
)

SD_COMMITMENT_DOMAIN = b"argus.sd.field.v1\x00"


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
    def build(cls, claims: dict[str, Any], *, deterministic_salts: dict[str, str] | None = None) -> SaltedClaimTree:
        """Build a salted RFC 9162 Merkle commitment tree over sorted claim field names."""
        if not claims:
            raise ValueError("SaltedClaimTree requires at least one claim field")
        leaves: list[SaltedFieldLeaf] = []
        leaf_hashes: list[bytes] = []
        for idx, fname in enumerate(sorted(claims)):
            val = claims[fname]
            salt_hex = (deterministic_salts or {}).get(fname) or secrets.token_hex(32)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "sd_proof_version": "argus-sd-proof-v1",
            "bundle_id": self.bundle_id,
            "field_merkle_root": self.field_merkle_root,
            "total_committed_fields": self.total_committed_fields,
            "disclosed_fields": [d.to_dict() for d in self.disclosed_fields],
            "scitt_leaf_payload": self.scitt_leaf_payload,
            "scitt_inclusion_proof": self.scitt_inclusion_proof.to_dict() if self.scitt_inclusion_proof else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SelectiveDisclosureProof:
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
        )


def create_selective_disclosure(
    bundle_id: str,
    claim_tree: SaltedClaimTree,
    reveal_fields: list[str],
    *,
    scitt_leaf_payload: dict[str, Any] | None = None,
    scitt_inclusion_proof: InclusionProof | None = None,
) -> SelectiveDisclosureProof:
    """Create a cryptographic disclosure revealing ONLY `reveal_fields` from a sealed claim tree."""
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

    return SelectiveDisclosureProof(
        bundle_id=bundle_id,
        field_merkle_root=claim_tree.field_merkle_root,
        total_committed_fields=len(claim_tree.leaves),
        disclosed_fields=disclosed,
        scitt_leaf_payload=scitt_leaf_payload,
        scitt_inclusion_proof=scitt_inclusion_proof,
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
    log_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Verify every selectively disclosed field against the sealed Merkle root (and optional SCITT Transparency Log)."""
    errors: list[str] = []
    target_root = expected_field_root or proof.field_merkle_root
    if expected_field_root and proof.field_merkle_root != expected_field_root:
        errors.append("Selective disclosure field_merkle_root does not match expected_field_root")

    if not proof.disclosed_fields:
        errors.append("Selective disclosure proof contains zero disclosed fields")

    for df in proof.disclosed_fields:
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

    if proof.scitt_inclusion_proof is not None:
        if proof.scitt_leaf_payload is None:
            errors.append("SCITT inclusion proof present without scitt_leaf_payload")
        elif proof.scitt_leaf_payload.get("field_merkle_root") != target_root:
            errors.append("SCITT leaf payload field_merkle_root does not bind this selective disclosure tree")
        elif log_public_key_pem is None:
            errors.append("log_public_key_pem required to verify attached SCITT Transparency Log receipt")
        else:
            ok_log, err_log = verify_inclusion_proof(
                canonical_json(proof.scitt_leaf_payload),
                proof.scitt_inclusion_proof,
                log_public_key_pem,
            )
            if not ok_log:
                errors.append(f"SCITT Transparency Log inclusion verification failed: {err_log}")

    return len(errors) == 0, errors
