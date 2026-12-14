"""IETF SCITT (RFC 9942 / RFC 9943) & RFC 9162 Append-Only Merkle Transparency Log.

Prevents silent deletion, reordering, or backdating of compliance decisions
(including autonomous `AUTO_DISPOSITION_NO_SAR` alert closures and daily FBO
reconciliation attestations) using second-preimage-resistant Merkle trees,
Ed25519 Signed Tree Heads (STHs), O(log N) inclusion proofs, and RFC 9162
Section 2.1.4.2 append-only consistency proofs.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import threading
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .canonical import (
    atomic_write_bytes,
    canonical_json,
    cross_process_file_lock,
    domain_sha256,
    loads_strict_json,
)
from .cose_scitt import (
    encode_cose_consistency_receipt,
    encode_cose_inclusion_receipt,
)
from .crypto import (
    AnySigner,
    CryptoError,
    has_mldsa65_public_key,
    resolve_cose_signer_alg_and_kid,
    serialize_signature_envelope,
    verify_any_signature_envelope,
    verify_ed25519_signature,
)

STH_DIGEST_DOMAIN = b"argus.scitt.sth.v1"
STH_SIG_DOMAIN = b"argus.scitt.sth.sig.v1"
RECEIPT_LEAF_DOMAIN = b"argus.scitt.leaf.v1"


class TransparencyError(ValueError):
    """Raised on invalid Merkle tree proofs or log tampering."""


class TornLogRecordError(TransparencyError):
    """Raised when a JSONL transparency log ends with an unterminated or torn crash record."""

    def __init__(
        self,
        message: str,
        *,
        valid_entries: int,
        torn_offset: int,
        torn_byte_length: int,
    ) -> None:
        super().__init__(message)
        self.valid_entries = valid_entries
        self.torn_offset = torn_offset
        self.torn_byte_length = torn_byte_length


_EMPTY_MERKLE_ROOT: bytes = hashlib.sha256(b"").digest()


class _IncrementalMerkleTree:
    """O(log N) cached dyadic interior-node RFC 9162 Merkle tree (100% bit-identical to MTH)."""

    def __init__(self) -> None:
        # levels[0] stores 32-byte leaf hashes; levels[k] stores complete 2^k subtree hashes.
        self._levels: list[list[bytes]] = []
        self._leaf_hash_to_index: dict[bytes, int] = {}

    @property
    def size(self) -> int:
        return len(self._levels[0]) if self._levels else 0

    def reset(self) -> None:
        self._levels.clear()
        self._leaf_hash_to_index.clear()

    def leaf_at(self, index: int) -> bytes:
        return self._levels[0][index]

    def find_leaf_hash_index(self, leaf_hash: bytes) -> int | None:
        """O(1) lookup of the first leaf index matching `leaf_hash` (for idempotent crash recovery)."""
        return self._leaf_hash_to_index.get(leaf_hash)

    def append_leaf_hash(self, leaf_hash: bytes) -> int:
        if not self._levels:
            self._levels.append([])
        idx = len(self._levels[0])
        self._levels[0].append(leaf_hash)
        self._leaf_hash_to_index.setdefault(leaf_hash, idx)
        lvl = 0
        while True:
            cur = self._levels[lvl]
            count = len(cur)
            if count & 1:
                break
            parent_hash = merkle_node_hash(cur[count - 2], cur[count - 1])
            lvl += 1
            if lvl == len(self._levels):
                self._levels.append([])
            self._levels[lvl].append(parent_hash)
        return idx

    def extend_leaf_hashes(self, hashes: list[bytes]) -> None:
        for h in hashes:
            self.append_leaf_hash(h)

    def subtree_root(self, start: int, length: int) -> bytes:
        """Compute MTH(D[start : start + length]) in O(log N) for any dyadic-aligned start."""
        if length == 0:
            return _EMPTY_MERKLE_ROOT
        if (length & (length - 1)) == 0:
            lvl = length.bit_length() - 1
            return self._levels[lvl][start >> lvl]
        k = _largest_power_of_two_less_than(length)
        lvl = k.bit_length() - 1
        return merkle_node_hash(
            self._levels[lvl][start >> lvl],
            self.subtree_root(start + k, length - k),
        )

    def root(self, tree_size: int | None = None) -> bytes:
        n = self.size if tree_size is None else tree_size
        if not (0 <= n <= self.size):
            raise TransparencyError(f"Requested Merkle root size {n} out of bounds for size {self.size}")
        return self.subtree_root(0, n)

    def inclusion_path(self, leaf_index: int, tree_size: int | None = None) -> list[bytes]:
        n = self.size if tree_size is None else tree_size
        if not (0 <= leaf_index < n <= self.size):
            raise TransparencyError(f"leaf_index {leaf_index} out of bounds for tree_size {n}")
        path: list[bytes] = []

        def _walk(start: int, length: int, rel_idx: int) -> None:
            if length == 1:
                return
            k = _largest_power_of_two_less_than(length)
            lvl = k.bit_length() - 1
            if rel_idx < k:
                _walk(start, k, rel_idx)
                path.append(self.subtree_root(start + k, length - k))
            else:
                _walk(start + k, length - k, rel_idx - k)
                path.append(self._levels[lvl][start >> lvl])

        _walk(0, n, leaf_index)
        return path

    def consistency_path(self, first_size: int, second_size: int | None = None) -> list[bytes]:
        n2 = self.size if second_size is None else second_size
        if not (0 < first_size <= n2 <= self.size):
            raise TransparencyError(f"Invalid consistency sizes: first={first_size}, second={n2}")
        path: list[bytes] = []

        def _subproof(m: int, start: int, length: int, complete: bool) -> None:
            if m == length:
                if not complete:
                    path.append(self.subtree_root(start, length))
                return
            k = _largest_power_of_two_less_than(length)
            lvl = k.bit_length() - 1
            if m <= k:
                _subproof(m, start, k, complete)
                path.append(self.subtree_root(start + k, length - k))
            else:
                _subproof(m - k, start + k, length - k, False)
                path.append(self._levels[lvl][start >> lvl])

        _subproof(first_size, 0, n2, True)
        return path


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
    """Ed25519 or FIPS 204 Hybrid-signed Merkle Transparency Log checkpoint (RFC 9162 / SCITT)."""

    log_id: str
    tree_size: int
    root_hash: str
    timestamp_utc: str
    key_id: str
    signature_b64: str
    signature_envelope: dict[str, str] | None = None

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
        out: dict[str, Any] = {**self.body_dict(), "signature_b64": self.signature_b64}
        if self.signature_envelope is not None:
            out["signature_envelope"] = dict(self.signature_envelope)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignedTreeHead:
        raw_env = data.get("signature_envelope")
        sig_env: dict[str, str] | None = (
            {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, Mapping) else None
        )
        return cls(
            log_id=str(data["log_id"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            timestamp_utc=str(data["timestamp_utc"]),
            key_id=str(data["key_id"]),
            signature_b64=str(data.get("signature_b64", "")),
            signature_envelope=sig_env,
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
    cose_receipt_bytes: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "receipt_profile": "argus-scitt-merkle-v1",
            "log_id": self.log_id,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash": self.leaf_hash,
            "audit_path": list(self.audit_path),
            "sth": self.sth.to_dict(),
        }
        if self.cose_receipt_bytes is not None:
            out["cose_receipt_b64"] = base64.b64encode(self.cose_receipt_bytes).decode("ascii")
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InclusionProof:
        cose_b64 = data.get("cose_receipt_b64")
        return cls(
            log_id=str(data["log_id"]),
            leaf_index=int(data["leaf_index"]),
            tree_size=int(data["tree_size"]),
            leaf_hash=str(data["leaf_hash"]),
            audit_path=list(data["audit_path"]),
            sth=SignedTreeHead.from_dict(data["sth"]),
            cose_receipt_bytes=base64.b64decode(str(cose_b64)) if cose_b64 else None,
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
    cose_receipt_bytes: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "proof_type": "rfc9162-consistency-v1",
            "log_id": self.log_id,
            "first_size": self.first_size,
            "second_size": self.second_size,
            "first_root": self.first_root,
            "second_root": self.second_root,
            "consistency_path": list(self.consistency_path),
            "second_sth": self.second_sth.to_dict(),
        }
        if self.cose_receipt_bytes is not None:
            out["cose_receipt_b64"] = base64.b64encode(self.cose_receipt_bytes).decode("ascii")
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConsistencyProof:
        cose_b64 = data.get("cose_receipt_b64")
        return cls(
            log_id=str(data["log_id"]),
            first_size=int(data["first_size"]),
            second_size=int(data["second_size"]),
            first_root=str(data["first_root"]),
            second_root=str(data["second_root"]),
            consistency_path=list(data["consistency_path"]),
            second_sth=SignedTreeHead.from_dict(data["second_sth"]),
            cose_receipt_bytes=base64.b64decode(str(cose_b64)) if cose_b64 else None,
        )


def verify_signed_tree_head(sth: SignedTreeHead, log_public_key_pem: bytes) -> tuple[bool, str | None]:
    """Verify the Ed25519 or FIPS 204 Hybrid signature on a SignedTreeHead (anti-downgrade fail-closed)."""
    if sth.signature_envelope is not None:
        env_kid = sth.signature_envelope.get("key_id")
        if env_kid != sth.key_id:
            return False, f"SignedTreeHead key_id mismatch ({sth.key_id!r} != {env_kid!r})"
        return verify_any_signature_envelope(
            log_public_key_pem,
            STH_SIG_DOMAIN,
            sth.body_digest(),
            sth.signature_envelope,
        )
    if has_mldsa65_public_key(log_public_key_pem):
        return False, "SignedTreeHead PQC downgrade rejected: hybrid/ML-DSA-65 log key requires signature_envelope"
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
    def __init__(self, *, max_entries: int | None = None) -> None:
        if max_entries is not None and max_entries < 1:
            raise TransparencyError("MemoryLogStore max_entries must be >= 1")
        self._lock = threading.RLock()
        self._max_entries = max_entries
        self._entries: list[bytes] = []
        self._leaf_hashes: list[bytes] = []

    def load_entries(self) -> list[bytes]:
        with self._lock:
            return list(self._entries)

    def leaf_hashes(self) -> list[bytes]:
        with self._lock:
            return list(self._leaf_hashes)

    def leaf_hashes_from(self, start_index: int) -> list[bytes]:
        with self._lock:
            return list(self._leaf_hashes[start_index:])

    def leaf_hash_at(self, index: int) -> bytes:
        with self._lock:
            return self._leaf_hashes[index]

    def entry_count(self) -> int:
        with self._lock:
            return len(self._entries)

    def append_entry(self, entry_bytes: bytes) -> int:
        with self._lock:
            if self._max_entries is not None and len(self._entries) >= self._max_entries:
                raise TransparencyError(
                    f"MemoryLogStore capacity limit reached ({self._max_entries} entries)"
                )
            idx = len(self._entries)
            self._entries.append(entry_bytes)
            self._leaf_hashes.append(merkle_leaf_hash(entry_bytes))
            return idx


_JSONL_PATH_LOCKS_GUARD = threading.Lock()
_JSONL_PATH_LOCKS: dict[Path, threading.RLock] = {}


def _get_jsonl_path_lock(path: Path) -> threading.RLock:
    resolved = path.resolve()
    with _JSONL_PATH_LOCKS_GUARD:
        lock = _JSONL_PATH_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _JSONL_PATH_LOCKS[resolved] = lock
        return lock


@contextlib.contextmanager
def _advisory_file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process advisory file lock on a companion .lock file (never locks the data file against readers)."""
    with cross_process_file_lock(lock_path):
        yield


class JsonlFileLogStore:
    """Thread-safe O(1) append-only crash-safe NDJSON store for local, CLI & sidecar SCITT Logs."""

    def __init__(self, path: Path, *, fsync: bool = True) -> None:
        self.path = path
        self._fsync = fsync
        self._lock = _get_jsonl_path_lock(path)
        self._lock_path = path.with_name(f"{path.name}.lock")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._entries: list[bytes] | None = None
        self._hashes: list[bytes] | None = None
        self._offset: int = 0
        self._rolling_sha256: bytes = hashlib.sha256(b"").digest()

    @staticmethod
    def _validate_jsonl_entry(entry_bytes: bytes) -> None:
        if not entry_bytes or b"\n" in entry_bytes or b"\r" in entry_bytes:
            raise TransparencyError("JSONL transparency leaf bytes must be non-empty single-line records without raw newlines")
        try:
            parsed = loads_strict_json(entry_bytes)
        except Exception as exc:
            raise TransparencyError(f"Corrupted or non-JSON transparency log entry: {exc}") from None
        if not isinstance(parsed, dict):
            raise TransparencyError("JSONL transparency log entry must decode to a JSON object")

    def _advance_rolling_hash(self, record: bytes) -> None:
        self._rolling_sha256 = hashlib.sha256(self._rolling_sha256 + record).digest()

    def _sync_from_disk(self) -> None:
        if not self.path.exists():
            if self._entries is not None and self._offset > 0:
                raise TransparencyError(f"Append-only JSONL log disappeared/truncated on disk: {self.path}")
            self._entries = []
            self._hashes = []
            self._offset = 0
            self._rolling_sha256 = hashlib.sha256(b"").digest()
            return
        cur_size = self.path.stat().st_size
        if self._entries is None:
            self._entries = []
            self._hashes = []
            self._offset = 0
            self._rolling_sha256 = hashlib.sha256(b"").digest()
        elif cur_size < self._offset:
            raise TransparencyError(
                f"Append-only JSONL log truncated on disk ({cur_size} < {self._offset}): {self.path}"
            )
        if cur_size == self._offset:
            return
        assert self._hashes is not None
        with self.path.open("rb") as fh:
            fh.seek(self._offset)
            tail = fh.read(cur_size - self._offset)
        if not tail.endswith(b"\n"):
            last_nl = tail.rfind(b"\n")
            valid_prefix_bytes = tail[: last_nl + 1] if last_nl != -1 else b""
            valid_new_count = valid_prefix_bytes.count(b"\n")
            torn_offset = self._offset + len(valid_prefix_bytes)
            torn_len = cur_size - torn_offset
            raise TornLogRecordError(
                f"Torn or unterminated JSONL log record on disk: {self.path} "
                f"(valid_entries={len(self._entries) + valid_new_count}, torn_offset={torn_offset}, torn_bytes={torn_len})",
                valid_entries=len(self._entries) + valid_new_count,
                torn_offset=torn_offset,
                torn_byte_length=torn_len,
            )
        new_entries: list[bytes] = []
        new_hashes: list[bytes] = []
        new_rolling = self._rolling_sha256
        for raw_line in tail[:-1].split(b"\n"):
            self._validate_jsonl_entry(raw_line)
            new_entries.append(raw_line)
            new_hashes.append(merkle_leaf_hash(raw_line))
            new_rolling = hashlib.sha256(new_rolling + raw_line + b"\n").digest()
        self._entries.extend(new_entries)
        self._hashes.extend(new_hashes)
        self._rolling_sha256 = new_rolling
        self._offset = cur_size

    def recover_torn_tail(
        self,
        *,
        expected_sth: SignedTreeHead,
        log_public_key_pem: bytes,
    ) -> dict[str, Any]:
        """Recover from an uncommitted mid-write torn JSONL tail ONLY after verifying the intact prefix against a signed STH.

        Never silently truncates committed SCITT history: fails closed if `expected_sth` signature is invalid,
        if `expected_sth.tree_size != valid_prefix_entries`, or if the intact prefix Merkle root differs from
        `expected_sth.root_hash`. Quarantines the torn suffix bytes to `<path>.torn.<ts>.bak` before `fsync`-truncating.
        """
        ok_sth, err_sth = verify_signed_tree_head(expected_sth, log_public_key_pem)
        if not ok_sth:
            raise TransparencyError(f"Cannot recover torn log tail: invalid expected_sth signature ({err_sth})")
        with self._lock, _advisory_file_lock(self._lock_path):
            if not self.path.exists():
                raise TransparencyError(f"Cannot recover torn log tail: file does not exist: {self.path}")
            raw = self.path.read_bytes()
            if not raw or raw.endswith(b"\n"):
                self._sync_from_disk()
                assert self._hashes is not None
                actual_root = compute_merkle_root(self._hashes).hex()
                if len(self._hashes) != expected_sth.tree_size or actual_root != expected_sth.root_hash:
                    raise TransparencyError(
                        f"Log has no torn tail, but state ({len(self._hashes)}, {actual_root[:16]}) "
                        f"does not match expected_sth ({expected_sth.tree_size}, {expected_sth.root_hash[:16]})"
                    )
                return {
                    "recovered": False,
                    "status": "CLEAN_NO_TORN_TAIL",
                    "log_path": str(self.path),
                    "verified_tree_size": len(self._hashes),
                    "verified_root_hash": actual_root,
                    "quarantined_bytes": 0,
                    "quarantine_path": None,
                }
            last_nl = raw.rfind(b"\n")
            prefix_bytes = raw[: last_nl + 1] if last_nl != -1 else b""
            torn_bytes = raw[len(prefix_bytes) :]
            prefix_lines = prefix_bytes[:-1].split(b"\n") if prefix_bytes else []
            prefix_hashes: list[bytes] = []
            for line in prefix_lines:
                self._validate_jsonl_entry(line)
                prefix_hashes.append(merkle_leaf_hash(line))
            if len(prefix_hashes) != expected_sth.tree_size:
                raise TransparencyError(
                    f"Refusing torn-tail recovery (anti-equivocation rollback protection): "
                    f"intact prefix has {len(prefix_hashes)} entries, expected_sth requires tree_size={expected_sth.tree_size}"
                )
            prefix_root = compute_merkle_root(prefix_hashes).hex()
            if prefix_root != expected_sth.root_hash:
                raise TransparencyError(
                    f"Refusing torn-tail recovery: intact prefix Merkle root {prefix_root[:16]} "
                    f"does not match expected_sth root {expected_sth.root_hash[:16]}"
                )
            ts_slug = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            quarantine_path = self.path.with_name(f"{self.path.name}.torn.{ts_slug}.bak")
            atomic_write_bytes(quarantine_path, torn_bytes, fsync=True)
            with self.path.open("r+b") as fh:
                fh.truncate(len(prefix_bytes))
                fh.flush()
                if self._fsync:
                    os.fsync(fh.fileno())
            self._entries = None
            self._hashes = None
            self._offset = 0
            self._rolling_sha256 = hashlib.sha256(b"").digest()
            self._sync_from_disk()
            return {
                "recovered": True,
                "status": "TORN_TAIL_QUARANTINED_AND_RECOVERED",
                "log_path": str(self.path),
                "verified_tree_size": len(prefix_hashes),
                "verified_root_hash": prefix_root,
                "quarantined_bytes": len(torn_bytes),
                "quarantine_path": str(quarantine_path),
            }

    def verify_disk_integrity(self) -> tuple[bool, str | None]:
        """Re-stream the full JSONL file on disk to detect same-size in-place byte tampering."""
        with self._lock, _advisory_file_lock(self._lock_path):
            try:
                self._sync_from_disk()
            except TransparencyError as exc:
                return False, str(exc)
            if not self.path.exists():
                return (True, None) if self._offset == 0 else (False, "Log file missing on disk")
            raw = self.path.read_bytes()
            if len(raw) != self._offset:
                return False, f"Log file size mismatch ({len(raw)} != {self._offset})"
            if raw and not raw.endswith(b"\n"):
                return False, "Torn or unterminated JSONL log file on disk"
            recomputed = hashlib.sha256(b"").digest()
            lines = raw[:-1].split(b"\n") if raw else []
            assert self._hashes is not None
            if len(lines) != len(self._hashes):
                return False, f"Log line count mismatch ({len(lines)} != {len(self._hashes)})"
            for idx, line in enumerate(lines):
                if merkle_leaf_hash(line) != self._hashes[idx]:
                    return False, f"In-place disk tampering detected at JSONL leaf index {idx}"
                recomputed = hashlib.sha256(recomputed + line + b"\n").digest()
            if recomputed != self._rolling_sha256:
                return False, "Rolling prefix SHA-256 mismatch on JSONL log file"
            return True, None

    def load_entries(self) -> list[bytes]:
        with self._lock, _advisory_file_lock(self._lock_path):
            self._sync_from_disk()
            assert self._entries is not None
            return list(self._entries)

    def leaf_hashes(self) -> list[bytes]:
        with self._lock, _advisory_file_lock(self._lock_path):
            self._sync_from_disk()
            assert self._hashes is not None
            return list(self._hashes)

    def leaf_hashes_from(self, start_index: int) -> list[bytes]:
        with self._lock, _advisory_file_lock(self._lock_path):
            self._sync_from_disk()
            assert self._hashes is not None
            return list(self._hashes[start_index:])

    def leaf_hash_at(self, index: int) -> bytes:
        with self._lock, _advisory_file_lock(self._lock_path):
            self._sync_from_disk()
            assert self._hashes is not None
            return self._hashes[index]

    def entry_count(self) -> int:
        with self._lock, _advisory_file_lock(self._lock_path):
            self._sync_from_disk()
            assert self._entries is not None
            return len(self._entries)

    def append_entry_idempotent(self, entry_bytes: bytes) -> tuple[int, bool]:
        """Atomically append `entry_bytes` or return `(existing_index, False)` under cross-process file lock."""
        with self._lock, _advisory_file_lock(self._lock_path):
            self._validate_jsonl_entry(entry_bytes)
            self._sync_from_disk()
            assert self._entries is not None and self._hashes is not None
            cand_hash = merkle_leaf_hash(entry_bytes)
            for existing_idx, existing_hash in enumerate(self._hashes):
                if existing_hash == cand_hash and self._entries[existing_idx] == entry_bytes:
                    return existing_idx, False
            idx = len(self._entries)
            pre_offset = self._offset
            record = entry_bytes + b"\n"
            mode = "r+b" if self.path.exists() else "wb"
            with self.path.open(mode) as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() != pre_offset:
                    raise TransparencyError(
                        f"Concurrent external modification detected on JSONL log ({fh.tell()} != {pre_offset}): {self.path}"
                    )
                try:
                    fh.write(record)
                    fh.flush()
                    if self._fsync:
                        os.fsync(fh.fileno())
                except BaseException:
                    with contextlib.suppress(OSError):
                        fh.seek(pre_offset)
                        fh.truncate(pre_offset)
                        fh.flush()
                        if self._fsync:
                            os.fsync(fh.fileno())
                    raise
            self._entries.append(entry_bytes)
            self._hashes.append(cand_hash)
            self._advance_rolling_hash(record)
            self._offset = pre_offset + len(record)
            return idx, True

    def append_entry(self, entry_bytes: bytes) -> int:
        with self._lock, _advisory_file_lock(self._lock_path):
            self._validate_jsonl_entry(entry_bytes)
            self._sync_from_disk()
            assert self._entries is not None and self._hashes is not None
            idx = len(self._entries)
            pre_offset = self._offset
            record = entry_bytes + b"\n"
            mode = "r+b" if self.path.exists() else "wb"
            with self.path.open(mode) as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() != pre_offset:
                    raise TransparencyError(
                        f"Concurrent external modification detected on JSONL log ({fh.tell()} != {pre_offset}): {self.path}"
                    )
                try:
                    fh.write(record)
                    fh.flush()
                    if self._fsync:
                        os.fsync(fh.fileno())
                except BaseException:
                    with contextlib.suppress(OSError):
                        fh.seek(pre_offset)
                        fh.truncate(pre_offset)
                        fh.flush()
                        if self._fsync:
                            os.fsync(fh.fileno())
                    raise
            self._entries.append(entry_bytes)
            self._hashes.append(merkle_leaf_hash(entry_bytes))
            self._advance_rolling_hash(record)
            self._offset = pre_offset + len(record)
            return idx


class TransparencyLog:
    """Thread-safe IETF SCITT (RFC 9942 / RFC 9943 / RFC 9964) append-only Merkle Transparency Log."""

    def __init__(self, log_id: str, signer: AnySigner, store: LogStore | None = None) -> None:
        self.log_id = log_id
        self.signer: AnySigner = signer
        self.store: LogStore = store or MemoryLogStore()
        self._lock = threading.RLock()
        self._merkle = _IncrementalMerkleTree()

    def _can_sign_cose(self) -> bool:
        try:
            resolve_cose_signer_alg_and_kid(self.signer)
            return True
        except CryptoError:
            return False

    def _leaf_hashes(self) -> list[bytes]:
        if isinstance(self.store, (MemoryLogStore, JsonlFileLogStore)):
            return self.store.leaf_hashes()
        return [merkle_leaf_hash(entry) for entry in self.store.load_entries()]

    def _sync_merkle_tree(self) -> int:
        """Synchronize the O(log N) incremental Merkle cache with the backing store in O(delta * log N)."""
        if isinstance(self.store, (MemoryLogStore, JsonlFileLogStore)):
            cached = self._merkle.size
            count = self.store.entry_count()
            if count < cached:
                raise TransparencyError(
                    f"Backing LogStore truncated from {cached} to {count} entries"
                )
            if count > cached:
                if cached > 0 and self.store.leaf_hash_at(cached - 1) != self._merkle.leaf_at(cached - 1):
                    self._merkle.reset()
                    self._merkle.extend_leaf_hashes(self.store.leaf_hashes())
                else:
                    self._merkle.extend_leaf_hashes(self.store.leaf_hashes_from(cached))
            return count
        hashes = [merkle_leaf_hash(entry) for entry in self.store.load_entries()]
        cached = self._merkle.size
        if len(hashes) < cached:
            raise TransparencyError(f"Backing LogStore truncated from {cached} to {len(hashes)} entries")
        if len(hashes) > cached:
            if cached > 0 and hashes[cached - 1] != self._merkle.leaf_at(cached - 1):
                self._merkle.reset()
                self._merkle.extend_leaf_hashes(hashes)
            else:
                self._merkle.extend_leaf_hashes(hashes[cached:])
        return len(hashes)

    @property
    def tree_size(self) -> int:
        with self._lock:
            if isinstance(self.store, (MemoryLogStore, JsonlFileLogStore)):
                return self.store.entry_count()
            return len(self.store.load_entries())

    def _sth_from_root(
        self,
        tree_size: int,
        root_hex: str,
        *,
        timestamp_utc: str | None = None,
    ) -> SignedTreeHead:
        ts = timestamp_utc or datetime.now(UTC).isoformat()
        body = {
            "log_id": self.log_id,
            "tree_size": tree_size,
            "root_hash": root_hex,
            "timestamp_utc": ts,
            "key_id": self.signer.key_id,
        }
        digest = domain_sha256(STH_DIGEST_DOMAIN, canonical_json(body))
        sig_env = serialize_signature_envelope(self.signer, STH_SIG_DOMAIN, digest)
        if sig_env.get("algorithm") == "Ed25519":
            return SignedTreeHead(
                log_id=self.log_id,
                tree_size=tree_size,
                root_hash=root_hex,
                timestamp_utc=ts,
                key_id=self.signer.key_id,
                signature_b64=sig_env["signature_b64"],
                signature_envelope=None,
            )
        return SignedTreeHead(
            log_id=self.log_id,
            tree_size=tree_size,
            root_hash=root_hex,
            timestamp_utc=ts,
            key_id=self.signer.key_id,
            signature_b64=sig_env.get("ed25519_signature_b64", ""),
            signature_envelope=sig_env,
        )

    def _sth_from_hashes(self, hashes: list[bytes], *, timestamp_utc: str | None = None) -> SignedTreeHead:
        return self._sth_from_root(len(hashes), compute_merkle_root(hashes).hex(), timestamp_utc=timestamp_utc)

    def current_sth(self, *, timestamp_utc: str | None = None) -> SignedTreeHead:
        with self._lock:
            size = self._sync_merkle_tree()
            return self._sth_from_root(size, self._merkle.root(size).hex(), timestamp_utc=timestamp_utc)

    def _build_inclusion_proof_locked(
        self,
        leaf_index: int,
        size: int,
        *,
        timestamp_utc: str | None = None,
    ) -> InclusionProof:
        root_bytes = self._merkle.root(size)
        sth = self._sth_from_root(size, root_bytes.hex(), timestamp_utc=timestamp_utc)
        audit_nodes = self._merkle.inclusion_path(leaf_index, size)
        cose_bytes: bytes | None = None
        if self._can_sign_cose():
            cose_bytes = encode_cose_inclusion_receipt(
                self.signer,
                log_id=self.log_id,
                tree_size=size,
                leaf_index=leaf_index,
                root_hash_bytes=root_bytes,
                audit_path_bytes=audit_nodes,
                timestamp_utc=sth.timestamp_utc,
            )
        return InclusionProof(
            log_id=self.log_id,
            leaf_index=leaf_index,
            tree_size=size,
            leaf_hash=self._merkle.leaf_at(leaf_index).hex(),
            audit_path=[h.hex() for h in audit_nodes],
            sth=sth,
            cose_receipt_bytes=cose_bytes,
        )

    def inclusion_proof(
        self,
        leaf_index: int,
        *,
        timestamp_utc: str | None = None,
    ) -> InclusionProof:
        """Build an RFC 9162 + RFC 9942/9964 COSE inclusion proof for an existing leaf index."""
        with self._lock:
            size = self._sync_merkle_tree()
            if not (0 <= leaf_index < size):
                raise TransparencyError(f"leaf_index {leaf_index} out of bounds for tree_size {size}")
            return self._build_inclusion_proof_locked(leaf_index, size, timestamp_utc=timestamp_utc)

    def append_digest_leaf(
        self,
        leaf_payload: dict[str, Any],
        *,
        timestamp_utc: str | None = None,
        deduplicate_identical_leaf: bool = False,
    ) -> tuple[bytes, InclusionProof]:
        """Atomically append a canonical digest-only leaf (zero PII) and return (leaf_bytes, InclusionProof + COSE).

        When `deduplicate_identical_leaf=True` (idempotent crash-retry mode), if the exact canonical leaf bytes
        were already committed at leaf `#k`, returns the inclusion proof for `#k` without appending a duplicate leaf.
        """
        leaf_bytes = canonical_json(leaf_payload)
        with self._lock:
            if deduplicate_identical_leaf:
                if isinstance(self.store, JsonlFileLogStore):
                    leaf_index, _ = self.store.append_entry_idempotent(leaf_bytes)
                    size = self._sync_merkle_tree()
                    return leaf_bytes, self._build_inclusion_proof_locked(
                        leaf_index, size, timestamp_utc=timestamp_utc
                    )
                size = self._sync_merkle_tree()
                existing_idx = self._merkle.find_leaf_hash_index(merkle_leaf_hash(leaf_bytes))
                if existing_idx is not None:
                    return leaf_bytes, self._build_inclusion_proof_locked(
                        existing_idx, size, timestamp_utc=timestamp_utc
                    )
            leaf_index = self.store.append_entry(leaf_bytes)
            size = self._sync_merkle_tree()
            return leaf_bytes, self._build_inclusion_proof_locked(leaf_index, size, timestamp_utc=timestamp_utc)

    def consistency_proof(self, first_size: int, *, second_sth: SignedTreeHead | None = None) -> ConsistencyProof:
        """Generate an RFC 9162 consistency proof (+ RFC 9942/9964 COSE receipt) from an earlier tree_size."""
        with self._lock:
            size = self._sync_merkle_tree()
            actual_root_bytes = self._merkle.root(size)
            actual_root = actual_root_bytes.hex()
            sth2 = second_sth or self._sth_from_root(size, actual_root)
            if sth2.tree_size != size:
                raise TransparencyError("Supplied second_sth does not match current store size")
            if sth2.root_hash != actual_root:
                raise TransparencyError("Supplied second_sth root_hash does not match current store Merkle root")
            first_root = self._merkle.root(first_size).hex()
            path_nodes = self._merkle.consistency_path(first_size, size)
            cose_bytes: bytes | None = None
            if self._can_sign_cose():
                cose_bytes = encode_cose_consistency_receipt(
                    self.signer,
                    log_id=self.log_id,
                    first_size=first_size,
                    second_size=size,
                    second_root_bytes=actual_root_bytes,
                    consistency_path_bytes=path_nodes,
                    timestamp_utc=sth2.timestamp_utc,
                )
            return ConsistencyProof(
                log_id=self.log_id,
                first_size=first_size,
                second_size=size,
                first_root=first_root,
                second_root=sth2.root_hash,
                consistency_path=[h.hex() for h in path_nodes],
                second_sth=sth2,
                cose_receipt_bytes=cose_bytes,
            )
