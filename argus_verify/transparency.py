"""IETF SCITT (RFC 9942 / RFC 9943) & RFC 9162 Append-Only Merkle Transparency Log.

Prevents silent deletion, reordering, or backdating of compliance decisions
(including autonomous `AUTO_DISPOSITION_NO_SAR` alert closures and daily FBO
reconciliation attestations) using second-preimage-resistant Merkle trees,
Ed25519 Signed Tree Heads (STHs), O(log N) inclusion proofs, and RFC 9162
Section 2.1.4.2 append-only consistency proofs.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .canonical import canonical_json, domain_sha256
from .crypto import Signer, verify_ed25519_signature

STH_DIGEST_DOMAIN = b"argus.scitt.sth.v1"
STH_SIG_DOMAIN = b"argus.scitt.sth.sig.v1"
RECEIPT_LEAF_DOMAIN = b"argus.scitt.leaf.v1"


class TransparencyError(ValueError):
    """Raised on invalid Merkle tree proofs or log tampering."""


def merkle_leaf_hash(leaf_bytes: bytes) -> bytes:
    """RFC 9162 leaf hash: SHA-256(0x00 || leaf_bytes)."""
    return hashlib.sha256(b"\x00" + leaf_bytes).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 9162 interior node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n < 2:
        raise TransparencyError("n must be >= 2")
    return 1 << ((n - 1).bit_length() - 1)


def compute_merkle_root(leaf_hashes: list[bytes]) -> bytes:
    """Compute exact RFC 9162 Merkle Tree Hash (MTH) over ordered leaf hashes."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return merkle_node_hash(compute_merkle_root(leaf_hashes[:k]), compute_merkle_root(leaf_hashes[k:]))


def build_inclusion_path(leaf_hashes: list[bytes], leaf_index: int) -> list[bytes]:
    """Build exact RFC 9162 Section 2.1.1 Merkle audit path for leaf_index."""
    n = len(leaf_hashes)
    if not (0 <= leaf_index < n):
        raise TransparencyError(f"leaf_index {leaf_index} out of bounds for tree_size {n}")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        return [*build_inclusion_path(leaf_hashes[:k], leaf_index), compute_merkle_root(leaf_hashes[k:])]
    return [*build_inclusion_path(leaf_hashes[k:], leaf_index - k), compute_merkle_root(leaf_hashes[:k])]


def build_consistency_path(leaf_hashes: list[bytes], first_size: int) -> list[bytes]:
    """Build exact RFC 9162 Section 2.1.3 consistency proof between first_size and len(leaf_hashes)."""
    second_size = len(leaf_hashes)
    if not (0 < first_size <= second_size):
        raise TransparencyError(f"Invalid consistency sizes: first={first_size}, second={second_size}")

    def _subproof(m: int, sub: list[bytes], complete: bool) -> list[bytes]:
        n = len(sub)
        if m == n:
            return [] if complete else [compute_merkle_root(sub)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return [*_subproof(m, sub[:k], complete), compute_merkle_root(sub[k:])]
        return [*_subproof(m - k, sub[k:], False), compute_merkle_root(sub[:k])]

    return _subproof(first_size, leaf_hashes, True)


@dataclass(frozen=True)
class SignedTreeHead:
    """Ed25519-signed Merkle Transparency Log checkpoint (RFC 9162 / SCITT)."""

    log_id: str
    tree_size: int
    root_hash: str
    timestamp_utc: str
    key_id: str
    signature_b64: str

    def body_dict(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "timestamp_utc": self.timestamp_utc,
            "key_id": self.key_id,
        }

    def body_digest(self) -> str:
        return domain_sha256(STH_DIGEST_DOMAIN, canonical_json(self.body_dict()))

    def to_dict(self) -> dict[str, Any]:
        return {**self.body_dict(), "signature_b64": self.signature_b64}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedTreeHead:
        return cls(
            log_id=str(data["log_id"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            timestamp_utc=str(data["timestamp_utc"]),
            key_id=str(data["key_id"]),
            signature_b64=str(data["signature_b64"]),
        )


@dataclass(frozen=True)
class InclusionProof:
    """SCITT / RFC 9162 receipt proving a leaf exists at leaf_index in an append-only log."""

    log_id: str
    leaf_index: int
    tree_size: int
    leaf_hash: str
    audit_path: list[str]
    sth: SignedTreeHead

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_profile": "argus-scitt-merkle-v1",
            "log_id": self.log_id,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash": self.leaf_hash,
            "audit_path": list(self.audit_path),
            "sth": self.sth.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InclusionProof:
        return cls(
            log_id=str(data["log_id"]),
            leaf_index=int(data["leaf_index"]),
            tree_size=int(data["tree_size"]),
            leaf_hash=str(data["leaf_hash"]),
            audit_path=list(data["audit_path"]),
            sth=SignedTreeHead.from_dict(data["sth"]),
        )


@dataclass(frozen=True)
class ConsistencyProof:
    """RFC 9162 proof that an older SignedTreeHead is a strict prefix of a newer one."""

    log_id: str
    first_size: int
    second_size: int
    first_root: str
    second_root: str
    consistency_path: list[str]
    second_sth: SignedTreeHead

    def to_dict(self) -> dict[str, Any]:
        return {
            "proof_type": "rfc9162-consistency-v1",
            "log_id": self.log_id,
            "first_size": self.first_size,
            "second_size": self.second_size,
            "first_root": self.first_root,
            "second_root": self.second_root,
            "consistency_path": list(self.consistency_path),
            "second_sth": self.second_sth.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConsistencyProof:
        return cls(
            log_id=str(data["log_id"]),
            first_size=int(data["first_size"]),
            second_size=int(data["second_size"]),
            first_root=str(data["first_root"]),
            second_root=str(data["second_root"]),
            consistency_path=list(data["consistency_path"]),
            second_sth=SignedTreeHead.from_dict(data["second_sth"]),
        )


def verify_signed_tree_head(sth: SignedTreeHead, log_public_key_pem: bytes) -> tuple[bool, str | None]:
    """Verify the Ed25519 signature on a SignedTreeHead."""
    return verify_ed25519_signature(
        log_public_key_pem,
        STH_SIG_DOMAIN,
        sth.body_digest(),
        sth.signature_b64,
        expected_key_id=sth.key_id,
    )


def verify_inclusion_proof(
    leaf_bytes: bytes,
    proof: InclusionProof,
    log_public_key_pem: bytes,
) -> tuple[bool, str | None]:
    """Independently verify an RFC 9162 inclusion proof and SignedTreeHead Ed25519 signature."""
    ok_sth, err_sth = verify_signed_tree_head(proof.sth, log_public_key_pem)
    if not ok_sth:
        return False, f"Invalid SignedTreeHead signature: {err_sth}"
    if proof.tree_size != proof.sth.tree_size or proof.log_id != proof.sth.log_id:
        return False, "Inclusion proof metadata does not match SignedTreeHead"
    if not (0 <= proof.leaf_index < proof.tree_size):
        return False, f"leaf_index {proof.leaf_index} out of bounds for tree_size {proof.tree_size}"

    computed_leaf = merkle_leaf_hash(leaf_bytes)
    if computed_leaf.hex() != proof.leaf_hash:
        return False, "Supplied leaf bytes do not match proof.leaf_hash"

    fn = proof.leaf_index
    sn = proof.tree_size - 1
    r = computed_leaf
    try:
        path_nodes = [bytes.fromhex(h) for h in proof.audit_path]
    except ValueError:
        return False, "Malformed hex node in audit_path"

    for p in path_nodes:
        if sn == 0:
            return False, "Audit path contains extraneous nodes"
        if (fn & 1) == 1 or fn == sn:
            r = merkle_node_hash(p, r)
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return False, "Audit path ended prematurely before reaching root"
    if r.hex() != proof.sth.root_hash:
        return False, f"Computed root {r.hex()[:16]} does not match SignedTreeHead root {proof.sth.root_hash[:16]}"
    return True, None


def verify_consistency_proof(
    first_sth: SignedTreeHead,
    second_sth: SignedTreeHead,
    proof: ConsistencyProof,
    log_public_key_pem: bytes,
) -> tuple[bool, str | None]:
    """Verify RFC 9162 append-only consistency between two SignedTreeHeads (catches log truncation/equivocation)."""
    ok1, err1 = verify_signed_tree_head(first_sth, log_public_key_pem)
    if not ok1:
        return False, f"Invalid first STH signature: {err1}"
    ok2, err2 = verify_signed_tree_head(second_sth, log_public_key_pem)
    if not ok2:
        return False, f"Invalid second STH signature: {err2}"
    if first_sth.log_id != second_sth.log_id or proof.log_id != first_sth.log_id:
        return False, "Log ID mismatch between STHs and consistency proof"
    if proof.first_size != first_sth.tree_size or proof.second_size != second_sth.tree_size:
        return False, "Tree size mismatch between STHs and consistency proof"
    if proof.first_root != first_sth.root_hash or proof.second_root != second_sth.root_hash:
        return False, "Root hash mismatch between STHs and consistency proof"

    first_size = first_sth.tree_size
    second_size = second_sth.tree_size
    if first_size <= 0 or first_size > second_size:
        return False, f"Invalid tree sizes for consistency: {first_size} -> {second_size}"
    if first_size == second_size:
        if proof.consistency_path or first_sth.root_hash != second_sth.root_hash:
            return False, "Equivocation detected: same tree size has different root or non-empty proof"
        return True, None

    try:
        first_root_bytes = bytes.fromhex(first_sth.root_hash)
        second_root_bytes = bytes.fromhex(second_sth.root_hash)
        nodes = [bytes.fromhex(h) for h in proof.consistency_path]
    except ValueError:
        return False, "Malformed hex hash in consistency proof"

    if not nodes:
        return False, "Consistency path cannot be empty when second_size > first_size"

    if (first_size & (first_size - 1)) == 0:
        nodes = [first_root_bytes, *nodes]

    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]
    for c in nodes[1:]:
        if sn == 0:
            return False, "Consistency path contains extraneous nodes"
        if (fn & 1) == 1 or fn == sn:
            fr = merkle_node_hash(c, fr)
            sr = merkle_node_hash(c, sr)
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node_hash(sr, c)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return False, "Consistency path terminated prematurely"
    if fr != first_root_bytes:
        return False, "Log equivocation / historical modification detected (first root mismatch)"
    if sr != second_root_bytes:
        return False, "Consistency proof failed to reconstruct second tree root"
    return True, None


@runtime_checkable
class LogStore(Protocol):
    """Pluggable append-only backing store (in-memory, local JSONL, or enterprise WORM/Postgres)."""

    def load_entries(self) -> list[bytes]: ...
    def append_entry(self, entry_bytes: bytes) -> int: ...


class MemoryLogStore:
    def __init__(self) -> None:
        self._entries: list[bytes] = []

    def load_entries(self) -> list[bytes]:
        return list(self._entries)

    def append_entry(self, entry_bytes: bytes) -> int:
        idx = len(self._entries)
        self._entries.append(entry_bytes)
        return idx


class JsonlFileLogStore:
    """Append-only file-backed NDJSON store for local & CLI SCITT Transparency Logs."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def load_entries(self) -> list[bytes]:
        if not self.path.exists():
            return []
        entries: list[bytes] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped:
                entries.append(stripped.encode("utf-8"))
        return entries

    def append_entry(self, entry_bytes: bytes) -> int:
        existing = self.load_entries()
        with self.path.open("ab") as fh:
            fh.write(entry_bytes + b"\n")
        return len(existing)


class TransparencyLog:
    """IETF SCITT-aligned append-only Merkle Transparency Log storing digest-only receipts."""

    def __init__(self, log_id: str, signer: Signer, store: LogStore | None = None) -> None:
        self.log_id = log_id
        self.signer = signer
        self.store: LogStore = store or MemoryLogStore()

    def _leaf_hashes(self) -> list[bytes]:
        return [merkle_leaf_hash(entry) for entry in self.store.load_entries()]

    @property
    def tree_size(self) -> int:
        return len(self.store.load_entries())

    def current_sth(self, *, timestamp_utc: str | None = None) -> SignedTreeHead:
        hashes = self._leaf_hashes()
        root_hex = compute_merkle_root(hashes).hex()
        ts = timestamp_utc or datetime.now(UTC).isoformat()
        body = {
            "log_id": self.log_id,
            "tree_size": len(hashes),
            "root_hash": root_hex,
            "timestamp_utc": ts,
            "key_id": self.signer.key_id,
        }
        digest = domain_sha256(STH_DIGEST_DOMAIN, canonical_json(body))
        sig = self.signer.sign_digest(STH_SIG_DOMAIN, digest)
        return SignedTreeHead(
            log_id=self.log_id,
            tree_size=len(hashes),
            root_hash=root_hex,
            timestamp_utc=ts,
            key_id=self.signer.key_id,
            signature_b64=sig,
        )

    def append_digest_leaf(self, leaf_payload: dict[str, Any], *, timestamp_utc: str | None = None) -> tuple[bytes, InclusionProof]:
        """Append a canonical digest-only leaf (zero PII) and return (leaf_bytes, InclusionProof)."""
        leaf_bytes = canonical_json(leaf_payload)
        leaf_index = self.store.append_entry(leaf_bytes)
        hashes = self._leaf_hashes()
        sth = self.current_sth(timestamp_utc=timestamp_utc)
        audit_path = [h.hex() for h in build_inclusion_path(hashes, leaf_index)]
        proof = InclusionProof(
            log_id=self.log_id,
            leaf_index=leaf_index,
            tree_size=len(hashes),
            leaf_hash=hashes[leaf_index].hex(),
            audit_path=audit_path,
            sth=sth,
        )
        return leaf_bytes, proof

    def consistency_proof(self, first_size: int, *, second_sth: SignedTreeHead | None = None) -> ConsistencyProof:
        """Generate an RFC 9162 consistency proof from an earlier tree_size up to the current tree."""
        hashes = self._leaf_hashes()
        sth2 = second_sth or self.current_sth()
        if sth2.tree_size != len(hashes):
            raise TransparencyError("Supplied second_sth does not match current store size")
        first_root = compute_merkle_root(hashes[:first_size]).hex()
        path = [h.hex() for h in build_consistency_path(hashes, first_size)]
        return ConsistencyProof(
            log_id=self.log_id,
            first_size=first_size,
            second_size=len(hashes),
            first_root=first_root,
            second_root=sth2.root_hash,
            consistency_path=path,
            second_sth=sth2,
        )
