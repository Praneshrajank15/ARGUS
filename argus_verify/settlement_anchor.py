"""Layer-2/0 Multi-Rail External Settlement & Upstream ETL Completeness Prover (`pi_SETTLE`).

Closes the upstream pre-warehouse trust boundary between authoritative external payment/blockchain
settlement rails and raw SQL warehouses + `CanonicalLedger`, with $0.00 LLM tokens and ZERO new
core PyPI dependencies (pure Python stdlib + `cryptography`):

  1. Pure-Python Keccak-256 (`0x01` pad), strict canonical RLP codec, and Ethereum `EIP-2718`
     Receipt Merkle Patricia Trie (`receiptsRoot`) inclusion verifier extracting exact `Decimal`
     `ERC-20 Transfer(address,address,uint256)` events (`USDC` / `PYUSD` 6-decimal `GENIUS Act`
     rails) and rejecting reverted (`status == 0`) or unanchored RPC claims fail-closed.
  2. Fedwire 22-character `IMAD` / `OMAD` (`CCYYMMDD` + 8-char endpoint + 6-digit sequence)
     continuity prover catching silent ETL sequence gaps and duplicate clearing references.
  3. 4-Way Upstream ETL-to-Warehouse-to-Ledger Reconciler (`prove_upstream_settlement_completeness`)
     cross-verifying ISO 20022 `camt.053`, `pacs.008`, `pacs.004` returns, Fedwire IMAD windows,
     and verified `EIP-2718` EVM receipts against optional read-only SQLite warehouse rows AND
     `CanonicalLedger`—catching dropped rows, phantom unanchored rows, `event_type` mislabeling
     (`pacs.004` return ingested as `TRANSFER`), amount/currency mutations, and `event_at` /
     `RelationshipRecord.valid_from` clock drift—sealed in an Ed25519-signed
     `SettlementAnchorCertificate` (`argus.settlement.anchor.v1`).
"""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any, Literal

from .adapters.iso20022 import (
    Camt029ResolutionBatch,
    Camt053Statement,
    Camt056RecallBatch,
    Pacs002StatusBatch,
    Pacs004Batch,
)
from .canonical import (
    canonical_digest,
    decimal_string,
    parse_utc_timestamp,
    uuid7_from_digest,
)
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    validate_signature_envelope_structure,
    verify_any_signature_envelope,
)
from .ledger import CanonicalLedger

SETTLEMENT_ANCHOR_VERSION = "argus-settlement-anchor-v1"
SETTLEMENT_ANCHOR_DIGEST_DOMAIN = b"argus.settlement.anchor.v1"
SETTLEMENT_ANCHOR_SIG_DOMAIN = b"argus.settlement.anchor.sig.v1"

ERC20_TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
MAX_RLP_DEPTH: int = 32
MAX_MATERIALIZED_MISSING_IMADS: int = 256

SettlementStatus = Literal["VERIFIED", "FAILED"]

_IMAD_22_RE = re.compile(r"^([0-9]{8})([A-Z0-9]{8})([0-9]{6})$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_EVM_HASH32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")

_MASK64 = (1 << 64) - 1

_KECCAK_RC: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)


def _build_keccak_rotations() -> tuple[tuple[int, ...], ...]:
    rot = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        rot[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return tuple(tuple(row) for row in rot)


_KECCAK_ROT: tuple[tuple[int, ...], ...] = _build_keccak_rotations()


class SettlementAnchorError(ValueError):
    """Raised on malformed RLP, invalid Merkle Patricia Trie proof, or settlement anchor config errors."""


def _rol64(val: int, shift: int) -> int:
    if shift == 0:
        return val & _MASK64
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    """In-place Keccak-f[1600] 24-round permutation over 25 64-bit lanes (index = x + 5*y)."""
    for rc in _KECCAK_RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x + 5 * y] ^= dx

        # Rho & Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(state[x + 5 * y], _KECCAK_ROT[x][y])

        # Chi
        for y in range(5):
            row_off = 5 * y
            for x in range(5):
                state[x + row_off] = b[x + row_off] ^ ((~b[((x + 1) % 5) + row_off] & _MASK64) & b[((x + 2) % 5) + row_off])

        # Iota
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (original Keccak sponge pad `0x01`, distinct from NIST SHA3-256 `0x06`)."""
    rate = 136  # 1088 bits = 17 lanes
    state = [0] * 25
    mv = memoryview(data)
    offset = 0
    n = len(data)
    while offset + rate <= n:
        block = mv[offset : offset + rate]
        for i in range(17):
            state[i] ^= int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
        _keccak_f1600(state)
        offset += rate

    tail = bytearray(rate)
    rem = n - offset
    if rem:
        tail[:rem] = data[offset:]
    tail[rem] ^= 0x01
    tail[rate - 1] ^= 0x80
    for i in range(17):
        state[i] ^= int.from_bytes(tail[8 * i : 8 * (i + 1)], "little")
    _keccak_f1600(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


# ── Strict Canonical RLP Codec (Ethereum Yellow Paper Appendix B) ────────────


RlpItem = bytes | list[Any]


def rlp_encode_uint(value: int) -> bytes:
    """Encode a non-negative integer into minimal big-endian bytes (0 -> b''), then RLP-encode."""
    if isinstance(value, bool) or value < 0:
        raise SettlementAnchorError(f"RLP integer must be non-negative int, got {value!r}")
    if value == 0:
        return rlp_encode(b"")
    length = (value.bit_length() + 7) // 8
    return rlp_encode(value.to_bytes(length, "big"))


def _rlp_encode_len(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([length + offset])
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([len(len_bytes) + offset + 55]) + len_bytes


def rlp_encode(item: bytes | Sequence[Any]) -> bytes:
    """Encode bytes or nested lists into canonical Ethereum RLP bytes."""
    if isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        return _rlp_encode_len(len(raw), 0x80) + raw
    if isinstance(item, (list, tuple)):
        body = b"".join(rlp_encode(elem) for elem in item)
        return _rlp_encode_len(len(body), 0xC0) + body
    raise SettlementAnchorError(f"Unsupported RLP item type: {type(item).__name__}")


def _rlp_decode_at(buf: bytes, pos: int, *, depth: int = 0) -> tuple[RlpItem, int]:
    if depth > MAX_RLP_DEPTH:
        raise SettlementAnchorError(f"RLP nesting depth exceeds maximum ({MAX_RLP_DEPTH})")
    if pos >= len(buf):
        raise SettlementAnchorError("Truncated RLP payload")
    prefix = buf[pos]
    if prefix < 0x80:
        return bytes([prefix]), pos + 1
    if prefix <= 0xB7:
        str_len = prefix - 0x80
        start = pos + 1
        end = start + str_len
        if end > len(buf):
            raise SettlementAnchorError("Truncated RLP short byte string")
        payload = buf[start:end]
        if str_len == 1 and payload[0] < 0x80:
            raise SettlementAnchorError("Non-canonical RLP single-byte encoding")
        return payload, end
    if prefix <= 0xBF:
        len_of_len = prefix - 0xB7
        len_start = pos + 1
        len_end = len_start + len_of_len
        if len_end > len(buf):
            raise SettlementAnchorError("Truncated RLP long byte string length")
        len_bytes = buf[len_start:len_end]
        if len_bytes[0] == 0:
            raise SettlementAnchorError("Non-canonical RLP leading zero in length")
        str_len = int.from_bytes(len_bytes, "big")
        if str_len < 56:
            raise SettlementAnchorError("Non-canonical RLP long prefix for short byte string")
        end = len_end + str_len
        if end > len(buf):
            raise SettlementAnchorError("Truncated RLP long byte string payload")
        return buf[len_end:end], end
    if prefix <= 0xF7:
        list_len = prefix - 0xC0
        start = pos + 1
        end = start + list_len
        if end > len(buf):
            raise SettlementAnchorError("Truncated RLP short list")
        items: list[RlpItem] = []
        cur = start
        while cur < end:
            elem, cur = _rlp_decode_at(buf, cur, depth=depth + 1)
            items.append(elem)
        if cur != end:
            raise SettlementAnchorError("RLP list boundary mismatch")
        return items, end
    len_of_len = prefix - 0xF7
    len_start = pos + 1
    len_end = len_start + len_of_len
    if len_end > len(buf):
        raise SettlementAnchorError("Truncated RLP long list length")
    len_bytes = buf[len_start:len_end]
    if len_bytes[0] == 0:
        raise SettlementAnchorError("Non-canonical RLP leading zero in list length")
    list_len = int.from_bytes(len_bytes, "big")
    if list_len < 56:
        raise SettlementAnchorError("Non-canonical RLP long prefix for short list")
    end = len_end + list_len
    if end > len(buf):
        raise SettlementAnchorError("Truncated RLP long list payload")
    items = []
    cur = len_end
    while cur < end:
        elem, cur = _rlp_decode_at(buf, cur, depth=depth + 1)
        items.append(elem)
    if cur != end:
        raise SettlementAnchorError("RLP long list boundary mismatch")
    return items, end


def rlp_decode(data: bytes) -> RlpItem:
    """Decode canonical Ethereum RLP bytes, failing closed on trailing bytes or non-canonical encodings."""
    if not data:
        raise SettlementAnchorError("Empty RLP payload")
    item, end = _rlp_decode_at(data, 0)
    if end != len(data):
        raise SettlementAnchorError(f"Trailing {len(data) - end} byte(s) after RLP payload")
    return item


# ── Ethereum Merkle Patricia Trie (MPT) & EIP-2718 Receipt Proofs ────────────


def _bytes_to_nibbles(raw: bytes) -> tuple[int, ...]:
    out: list[int] = []
    for b in raw:
        out.append(b >> 4)
        out.append(b & 0x0F)
    return tuple(out)


def _hp_encode(nibbles: Sequence[int], *, is_leaf: bool) -> bytes:
    flag = 2 if is_leaf else 0
    if len(nibbles) % 2 == 1:
        packed = [flag + 1, *nibbles]
    else:
        packed = [flag, 0, *nibbles]
    return bytes((packed[i] << 4) | packed[i + 1] for i in range(0, len(packed), 2))


def _hp_decode(encoded: bytes) -> tuple[tuple[int, ...], bool]:
    if not encoded:
        raise SettlementAnchorError("Empty MPT compact hex-prefix path")
    nibbles = _bytes_to_nibbles(encoded)
    prefix = nibbles[0]
    if prefix > 3:
        raise SettlementAnchorError(f"Invalid MPT hex-prefix flag nibble: {prefix}")
    is_leaf = prefix >= 2
    is_odd = (prefix % 2) == 1
    if is_odd:
        return nibbles[1:], is_leaf
    if nibbles[1] != 0:
        raise SettlementAnchorError("Invalid non-zero padding nibble in even MPT hex-prefix path")
    return nibbles[2:], is_leaf


def _common_prefix_len(a: Sequence[int], b: Sequence[int]) -> int:
    limit = min(len(a), len(b))
    i = 0
    while i < limit and a[i] == b[i]:
        i += 1
    return i


@dataclass
class _MptLeaf:
    path: tuple[int, ...]
    value: bytes


@dataclass
class _MptExtension:
    path: tuple[int, ...]
    child: _MptNode


@dataclass
class _MptBranch:
    children: list[_MptNode | None]
    value: bytes = b""


_MptNode = _MptLeaf | _MptExtension | _MptBranch


def _mpt_insert(node: _MptNode | None, key: tuple[int, ...], value: bytes) -> _MptNode:
    if node is None:
        return _MptLeaf(path=key, value=value)
    if isinstance(node, _MptLeaf):
        if node.path == key:
            return _MptLeaf(path=key, value=value)
        cp = _common_prefix_len(node.path, key)
        branch = _MptBranch(children=[None] * 16)
        if cp == len(node.path):
            branch.value = node.value
        else:
            branch.children[node.path[cp]] = _MptLeaf(path=node.path[cp + 1 :], value=node.value)
        if cp == len(key):
            branch.value = value
        else:
            branch.children[key[cp]] = _MptLeaf(path=key[cp + 1 :], value=value)
        return _MptExtension(path=key[:cp], child=branch) if cp > 0 else branch
    if isinstance(node, _MptExtension):
        cp = _common_prefix_len(node.path, key)
        if cp == len(node.path):
            return _MptExtension(path=node.path, child=_mpt_insert(node.child, key[cp:], value))
        branch = _MptBranch(children=[None] * 16)
        rem_ext = node.path[cp + 1 :]
        branch.children[node.path[cp]] = (
            _MptExtension(path=rem_ext, child=node.child) if rem_ext else node.child
        )
        if cp == len(key):
            branch.value = value
        else:
            branch.children[key[cp]] = _MptLeaf(path=key[cp + 1 :], value=value)
        return _MptExtension(path=node.path[:cp], child=branch) if cp > 0 else branch
    if not key:
        node.value = value
        return node
    nib = key[0]
    node.children[nib] = _mpt_insert(node.children[nib], key[1:], value)
    return node


def _mpt_node_to_rlp_struct(node: _MptNode | None) -> RlpItem:
    if node is None:
        return b""
    if isinstance(node, _MptLeaf):
        return [_hp_encode(node.path, is_leaf=True), node.value]
    if isinstance(node, _MptExtension):
        child_ref = _mpt_child_ref(node.child)
        return [_hp_encode(node.path, is_leaf=False), child_ref]
    slots: list[RlpItem] = [_mpt_child_ref(c) for c in node.children]
    slots.append(node.value)
    return slots


def _mpt_child_ref(node: _MptNode | None) -> RlpItem:
    if node is None:
        return b""
    struct = _mpt_node_to_rlp_struct(node)
    encoded = rlp_encode(struct)
    if len(encoded) < 32:
        return struct
    return keccak256(encoded)


def _mpt_collect_proof_nodes(node: _MptNode | None, key: tuple[int, ...], out: list[bytes], *, is_root: bool) -> None:
    if node is None:
        raise SettlementAnchorError("Target key absent from MPT")
    struct = _mpt_node_to_rlp_struct(node)
    encoded = rlp_encode(struct)
    if is_root or len(encoded) >= 32:
        out.append(encoded)
    if isinstance(node, _MptLeaf):
        if node.path != key:
            raise SettlementAnchorError("Target key path mismatch at MPT leaf")
        return
    if isinstance(node, _MptExtension):
        if key[: len(node.path)] != node.path:
            raise SettlementAnchorError("Target key path mismatch at MPT extension")
        _mpt_collect_proof_nodes(node.child, key[len(node.path) :], out, is_root=False)
        return
    if not key:
        return
    _mpt_collect_proof_nodes(node.children[key[0]], key[1:], out, is_root=False)


def _normalize_hex_bytes(raw: str, *, label: str) -> bytes:
    cleaned = raw.strip()
    if not cleaned or not _HEX_RE.fullmatch(cleaned):
        raise SettlementAnchorError(f"{label} must be valid hex (got {raw!r})")
    hex_body = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
    if len(hex_body) % 2 != 0:
        raise SettlementAnchorError(f"{label} hex string must have even length")
    return bytes.fromhex(hex_body)


def encode_eip2718_erc20_transfer_receipt(
    *,
    tx_type: int = 2,
    status: int = 1,
    cumulative_gas_used: int = 65_000,
    token_contract: str,
    from_address: str,
    to_address: str,
    raw_token_units: int,
    additional_transfers: Sequence[tuple[str, str, str, int]] = (),
) -> bytes:
    """Build a canonical Ethereum EIP-2718 (or legacy type 0) transaction receipt containing ERC-20 Transfer log(s)."""
    if tx_type < 0 or tx_type > 127:
        raise SettlementAnchorError(f"Invalid EIP-2718 tx_type: {tx_type}")
    if status not in (0, 1):
        raise SettlementAnchorError(f"Receipt status must be 0 or 1, got {status}")
    topic0 = bytes.fromhex(ERC20_TRANSFER_TOPIC0[2:])

    def _build_transfer_log(contract: str, sender: str, recipient: str, units: int) -> list[Any]:
        if units < 0:
            raise SettlementAnchorError("ERC-20 transfer raw_token_units must be non-negative")
        for lbl, addr in (
            ("token_contract", contract),
            ("from_address", sender),
            ("to_address", recipient),
        ):
            if not _EVM_ADDR_RE.fullmatch(addr.strip()):
                raise SettlementAnchorError(f"Invalid EVM address for {lbl}: {addr!r}")
        contract_bytes = bytes.fromhex(contract.strip()[2:])
        from_topic = b"\x00" * 12 + bytes.fromhex(sender.strip()[2:])
        to_topic = b"\x00" * 12 + bytes.fromhex(recipient.strip()[2:])
        value_word = units.to_bytes(32, "big")
        return [contract_bytes, [topic0, from_topic, to_topic], value_word]

    logs: list[Any] = [_build_transfer_log(token_contract, from_address, to_address, raw_token_units)]
    for extra_contract, extra_from, extra_to, extra_units in additional_transfers:
        logs.append(_build_transfer_log(extra_contract, extra_from, extra_to, extra_units))

    status_bytes = b"\x01" if status == 1 else b""
    gas_bytes = b"" if cumulative_gas_used == 0 else cumulative_gas_used.to_bytes((cumulative_gas_used.bit_length() + 7) // 8, "big")
    bloom = b"\x00" * 256
    rlp_receipt = rlp_encode([status_bytes, gas_bytes, bloom, logs])
    return rlp_receipt if tx_type == 0 else bytes([tx_type]) + rlp_receipt


def build_evm_receipt_mpt_and_proof(
    receipts_by_tx_index: Mapping[int, bytes],
    *,
    target_tx_index: int,
) -> tuple[str, tuple[str, ...]]:
    """Construct an authentic Ethereum receipts Merkle Patricia Trie, returning `(receipts_root_hex, mpt_proof_nodes_hex)`."""
    if not receipts_by_tx_index:
        raise SettlementAnchorError("receipts_by_tx_index must be non-empty")
    if target_tx_index not in receipts_by_tx_index:
        raise SettlementAnchorError(f"target_tx_index {target_tx_index} not in receipts_by_tx_index")
    root: _MptNode | None = None
    for idx in sorted(receipts_by_tx_index):
        key_nibbles = _bytes_to_nibbles(rlp_encode_uint(idx))
        root = _mpt_insert(root, key_nibbles, receipts_by_tx_index[idx])
    assert root is not None
    root_rlp = rlp_encode(_mpt_node_to_rlp_struct(root))
    receipts_root = "0x" + keccak256(root_rlp).hex()

    proof_nodes: list[bytes] = []
    target_nibbles = _bytes_to_nibbles(rlp_encode_uint(target_tx_index))
    _mpt_collect_proof_nodes(root, target_nibbles, proof_nodes, is_root=True)
    return receipts_root, tuple("0x" + n.hex() for n in proof_nodes)


@dataclass(frozen=True)
class EvmBlockAnchor:
    """Trusted consensus block header commitment anchoring an EVM block's `receiptsRoot` and timestamp."""

    chain_id: int
    block_number: int
    block_hash: str
    receipts_root: str
    block_timestamp_utc: str

    def __post_init__(self) -> None:
        if self.chain_id <= 0 or self.block_number < 0:
            raise SettlementAnchorError("EvmBlockAnchor requires positive chain_id and non-negative block_number")
        if not _EVM_HASH32_RE.fullmatch(self.block_hash):
            raise SettlementAnchorError(f"Invalid EvmBlockAnchor.block_hash: {self.block_hash!r}")
        if not _EVM_HASH32_RE.fullmatch(self.receipts_root):
            raise SettlementAnchorError(f"Invalid EvmBlockAnchor.receipts_root: {self.receipts_root!r}")
        parse_utc_timestamp(self.block_timestamp_utc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "block_hash": self.block_hash.lower(),
            "receipts_root": self.receipts_root.lower(),
            "block_timestamp_utc": parse_utc_timestamp(self.block_timestamp_utc).isoformat(),
        }


@dataclass(frozen=True)
class EvmReceiptInclusionProof:
    """Untrusted RPC proof package proving an EIP-2718 receipt inside `block_anchor.receipts_root`."""

    ledger_tx_id: str
    tx_index: int
    raw_receipt_hex: str
    mpt_proof_nodes_hex: tuple[str, ...]
    expected_token_contract: str
    currency_symbol: str = "USDC"
    token_decimals: int = 6
    log_index: int | None = None
    expected_from_address: str | None = None
    expected_to_address: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ledger_tx_id": self.ledger_tx_id,
            "tx_index": self.tx_index,
            "raw_receipt_hex": self.raw_receipt_hex.lower(),
            "mpt_proof_nodes_hex": [n.lower() for n in self.mpt_proof_nodes_hex],
            "expected_token_contract": self.expected_token_contract.lower(),
            "currency_symbol": self.currency_symbol.upper(),
            "token_decimals": self.token_decimals,
        }
        if self.log_index is not None:
            out["log_index"] = self.log_index
        if self.expected_from_address is not None:
            out["expected_from_address"] = self.expected_from_address.lower()
        if self.expected_to_address is not None:
            out["expected_to_address"] = self.expected_to_address.lower()
        return out


@dataclass(frozen=True)
class VerifiedEvmTransferReceipt:
    """Cryptographically proven on-chain ERC-20 transfer extracted from an EIP-2718 MPT receipt proof."""

    ledger_tx_id: str
    chain_id: int
    block_number: int
    block_timestamp_utc: str
    receipts_root: str
    tx_index: int
    tx_type: int
    receipt_status: int
    token_contract: str
    from_address: str
    to_address: str
    currency: str
    amount: str
    log_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ledger_tx_id": self.ledger_tx_id,
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "block_timestamp_utc": self.block_timestamp_utc,
            "receipts_root": self.receipts_root,
            "tx_index": self.tx_index,
            "tx_type": self.tx_type,
            "receipt_status": self.receipt_status,
            "token_contract": self.token_contract,
            "from_address": self.from_address,
            "to_address": self.to_address,
            "currency": self.currency,
            "amount": self.amount,
            "log_index": self.log_index,
        }


def verify_evm_receipt_mpt_proof(
    block_anchor: EvmBlockAnchor,
    proof: EvmReceiptInclusionProof,
) -> VerifiedEvmTransferReceipt:
    """Trustlessly verify an EIP-2718 receipt MPT proof against `block_anchor.receipts_root` and decode ERC-20 Transfer."""
    if proof.tx_index < 0:
        raise SettlementAnchorError("EVM proof tx_index must be non-negative")
    if not proof.mpt_proof_nodes_hex:
        raise SettlementAnchorError("EVM MPT proof contains zero nodes")
    if not _EVM_ADDR_RE.fullmatch(proof.expected_token_contract.strip()):
        raise SettlementAnchorError(f"Invalid expected_token_contract: {proof.expected_token_contract!r}")
    if proof.token_decimals < 0 or proof.token_decimals > 18:
        raise SettlementAnchorError(f"token_decimals must be in [0, 18], got {proof.token_decimals}")
    if proof.log_index is not None and (isinstance(proof.log_index, bool) or proof.log_index < 0):
        raise SettlementAnchorError(f"Invalid EVM log_index: {proof.log_index!r}")
    exp_from_norm: str | None = None
    if proof.expected_from_address is not None:
        if not _EVM_ADDR_RE.fullmatch(proof.expected_from_address.strip()):
            raise SettlementAnchorError(f"Invalid expected_from_address: {proof.expected_from_address!r}")
        exp_from_norm = proof.expected_from_address.strip().lower()
    exp_to_norm: str | None = None
    if proof.expected_to_address is not None:
        if not _EVM_ADDR_RE.fullmatch(proof.expected_to_address.strip()):
            raise SettlementAnchorError(f"Invalid expected_to_address: {proof.expected_to_address!r}")
        exp_to_norm = proof.expected_to_address.strip().lower()

    expected_root_bytes = _normalize_hex_bytes(block_anchor.receipts_root, label="receipts_root")
    raw_receipt_bytes = _normalize_hex_bytes(proof.raw_receipt_hex, label="raw_receipt_hex")
    proof_nodes_by_hash: dict[bytes, bytes] = {}
    first_node_bytes: bytes | None = None
    for idx, node_hex in enumerate(proof.mpt_proof_nodes_hex):
        nb = _normalize_hex_bytes(node_hex, label=f"mpt_proof_nodes_hex[{idx}]")
        nh = keccak256(nb)
        if idx == 0:
            first_node_bytes = nb
            if nh != expected_root_bytes:
                raise SettlementAnchorError(
                    f"EVM_MPT_ROOT_MISMATCH: root node keccak256=0x{nh.hex()} != receipts_root={block_anchor.receipts_root.lower()}"
                )
        proof_nodes_by_hash[nh] = nb

    assert first_node_bytes is not None
    key_nibbles = _bytes_to_nibbles(rlp_encode_uint(proof.tx_index))
    cursor = 0
    current_node: RlpItem = rlp_decode(first_node_bytes)
    matched_value: bytes | None = None

    for _step in range(64):
        if not isinstance(current_node, list):
            raise SettlementAnchorError("Malformed MPT node: expected RLP list")
        if len(current_node) == 17:
            if cursor == len(key_nibbles):
                val_slot = current_node[16]
                if not isinstance(val_slot, bytes):
                    raise SettlementAnchorError("Malformed MPT branch value slot")
                matched_value = val_slot
                break
            nib = key_nibbles[cursor]
            cursor += 1
            nxt_ref = current_node[nib]
            if nxt_ref == b"":
                raise SettlementAnchorError("EVM_MPT_KEY_ABSENT: empty branch child along receipt path")
            if isinstance(nxt_ref, list):
                current_node = nxt_ref
            elif isinstance(nxt_ref, bytes) and len(nxt_ref) == 32:
                raw_child = proof_nodes_by_hash.get(nxt_ref)
                if raw_child is None:
                    raise SettlementAnchorError(
                        f"EVM_MPT_MISSING_NODE: proof omits child hash 0x{nxt_ref.hex()}"
                    )
                current_node = rlp_decode(raw_child)
            else:
                raise SettlementAnchorError("Malformed MPT branch child reference")
        elif len(current_node) == 2:
            hp_bytes, second = current_node[0], current_node[1]
            if not isinstance(hp_bytes, bytes):
                raise SettlementAnchorError("Malformed MPT hex-prefix bytes")
            path_nibs, is_leaf = _hp_decode(hp_bytes)
            rem = key_nibbles[cursor:]
            if is_leaf:
                if rem != path_nibs:
                    raise SettlementAnchorError("EVM_MPT_LEAF_KEY_MISMATCH: leaf path does not match tx_index")
                if not isinstance(second, bytes):
                    raise SettlementAnchorError("Malformed MPT leaf value")
                matched_value = second
                break
            if rem[: len(path_nibs)] != path_nibs:
                raise SettlementAnchorError("EVM_MPT_EXTENSION_MISMATCH: extension path diverged from tx_index")
            cursor += len(path_nibs)
            if isinstance(second, list):
                current_node = second
            elif isinstance(second, bytes) and len(second) == 32:
                raw_child = proof_nodes_by_hash.get(second)
                if raw_child is None:
                    raise SettlementAnchorError(
                        f"EVM_MPT_MISSING_NODE: proof omits extension child 0x{second.hex()}"
                    )
                current_node = rlp_decode(raw_child)
            else:
                raise SettlementAnchorError("Malformed MPT extension child reference")
        else:
            raise SettlementAnchorError(f"Invalid MPT node arity: {len(current_node)}")

    if matched_value is None or matched_value != raw_receipt_bytes:
        raise SettlementAnchorError("EVM_MPT_RECEIPT_MISMATCH: proven MPT leaf bytes differ from supplied receipt")

    # Decode EIP-2718 typed envelope vs legacy RLP receipt
    if not raw_receipt_bytes:
        raise SettlementAnchorError("Empty receipt payload")
    first_byte = raw_receipt_bytes[0]
    if first_byte < 0x80:
        tx_type = first_byte
        receipt_rlp = rlp_decode(raw_receipt_bytes[1:])
    else:
        tx_type = 0
        receipt_rlp = rlp_decode(raw_receipt_bytes)

    if not isinstance(receipt_rlp, list) or len(receipt_rlp) != 4:
        raise SettlementAnchorError("Decoded Ethereum receipt must be a 4-element RLP list")
    status_raw, _cum_gas, _bloom, logs_raw = receipt_rlp
    if not isinstance(status_raw, bytes) or not isinstance(logs_raw, list):
        raise SettlementAnchorError("Malformed Ethereum receipt status or logs list")

    receipt_status = int.from_bytes(status_raw, "big") if status_raw else 0
    if receipt_status != 1:
        raise SettlementAnchorError(
            f"EVM_REVERTED_RECEIPT_REJECTED: transaction index {proof.tx_index} has failed status={receipt_status}"
        )

    expected_contract_bytes = bytes.fromhex(proof.expected_token_contract.strip()[2:])
    expected_topic0 = bytes.fromhex(ERC20_TRANSFER_TOPIC0[2:])

    if proof.log_index is not None:
        if proof.log_index >= len(logs_raw):
            raise SettlementAnchorError(
                f"EVM_ERC20_TRANSFER_LOG_NOT_FOUND: log_index={proof.log_index} out of range (total logs={len(logs_raw)})"
            )
        candidate_logs: Sequence[tuple[int, Any]] = ((proof.log_index, logs_raw[proof.log_index]),)
    else:
        candidate_logs = tuple(enumerate(logs_raw))

    matched_transfers: list[tuple[int, bytes, str, str, Decimal]] = []
    for log_idx, log_item in candidate_logs:
        if not isinstance(log_item, list) or len(log_item) != 3:
            continue
        addr_bytes, topics, data_bytes = log_item
        if (
            not isinstance(addr_bytes, bytes)
            or not isinstance(topics, list)
            or not isinstance(data_bytes, bytes)
            or len(topics) != 3
        ):
            continue
        if addr_bytes != expected_contract_bytes:
            continue
        t0, t1, t2 = topics
        if not (isinstance(t0, bytes) and isinstance(t1, bytes) and isinstance(t2, bytes)):
            continue
        if t0 != expected_topic0 or len(t1) != 32 or len(t2) != 32 or len(data_bytes) != 32:
            continue
        if t1[:12] != b"\x00" * 12 or t2[:12] != b"\x00" * 12:
            raise SettlementAnchorError(
                f"EVM_MALFORMED_ERC20_TOPIC_PADDING: log_index={log_idx} indexed ERC-20 address topic has non-zero upper 12 bytes"
            )
        from_addr = "0x" + t1[12:].hex()
        to_addr = "0x" + t2[12:].hex()
        raw_val = int.from_bytes(data_bytes, "big")
        scaled_amt = Decimal(raw_val) / (Decimal(10) ** proof.token_decimals)
        matched_transfers.append((log_idx, addr_bytes, from_addr, to_addr, scaled_amt))

    if not matched_transfers:
        raise SettlementAnchorError(
            f"EVM_ERC20_TRANSFER_LOG_NOT_FOUND: no matching Transfer log for contract {proof.expected_token_contract.lower()}"
        )
    if proof.log_index is None and len(matched_transfers) > 1:
        raise SettlementAnchorError(
            f"EVM_AMBIGUOUS_MULTI_TRANSFER_RECEIPT: receipt at tx_index={proof.tx_index} contains "
            f"{len(matched_transfers)} matching ERC-20 Transfer logs for {proof.expected_token_contract.lower()}; "
            "specify explicit log_index"
        )

    matched_log_idx, addr_bytes, from_addr, to_addr, scaled_amt = matched_transfers[0]
    if exp_from_norm is not None and from_addr != exp_from_norm:
        raise SettlementAnchorError(
            f"EVM_COUNTERPARTY_MISMATCH: log_index={matched_log_idx} from_address={from_addr} != expected {exp_from_norm}"
        )
    if exp_to_norm is not None and to_addr != exp_to_norm:
        raise SettlementAnchorError(
            f"EVM_COUNTERPARTY_MISMATCH: log_index={matched_log_idx} to_address={to_addr} != expected {exp_to_norm}"
        )
    return VerifiedEvmTransferReceipt(
        ledger_tx_id=proof.ledger_tx_id,
        chain_id=block_anchor.chain_id,
        block_number=block_anchor.block_number,
        block_timestamp_utc=parse_utc_timestamp(block_anchor.block_timestamp_utc).isoformat(),
        receipts_root=block_anchor.receipts_root.lower(),
        tx_index=proof.tx_index,
        tx_type=tx_type,
        receipt_status=receipt_status,
        token_contract="0x" + addr_bytes.hex(),
        from_address=from_addr,
        to_address=to_addr,
        currency=proof.currency_symbol.upper(),
        amount=decimal_string(scaled_amt),
        log_index=matched_log_idx,
    )


# ── Fedwire 22-Character IMAD / OMAD Sequence Continuity Prover ──────────────


@dataclass(frozen=True)
class FedwireSequenceWindow:
    """Expected contiguous Fedwire 22-char IMAD/OMAD sequence range for an endpoint on a cycle date."""

    cycle_date_yyyymmdd: str
    endpoint_id: str
    start_seq: int
    end_seq: int

    def __post_init__(self) -> None:
        if len(self.cycle_date_yyyymmdd) != 8 or not self.cycle_date_yyyymmdd.isdigit():
            raise SettlementAnchorError(f"Invalid Fedwire cycle_date_yyyymmdd: {self.cycle_date_yyyymmdd!r}")
        if len(self.endpoint_id) != 8 or not self.endpoint_id.isalnum():
            raise SettlementAnchorError(f"Invalid 8-char Fedwire endpoint_id: {self.endpoint_id!r}")
        if self.start_seq < 1 or self.end_seq < self.start_seq or self.end_seq > 999_999:
            raise SettlementAnchorError("Fedwire sequence window must satisfy 1 <= start_seq <= end_seq <= 999999")


@dataclass(frozen=True)
class SettlementViolation:
    """Deterministic upstream settlement or ETL completeness break."""

    code: str
    rail: str
    reference_id: str
    message: str
    expected: str | None = None
    observed: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "rail": self.rail,
            "reference_id": self.reference_id,
            "message": self.message,
        }
        if self.expected is not None:
            out["expected"] = self.expected
        if self.observed is not None:
            out["observed"] = self.observed
        return out


@dataclass(frozen=True)
class FedwireContinuityReport:
    """Result of auditing Fedwire 22-char IMAD/OMAD sequence continuity."""

    total_imads_checked: int
    endpoints_audited: tuple[str, ...]
    missing_imads: tuple[str, ...]
    duplicate_imads: tuple[str, ...]
    malformed_imads: tuple[str, ...]
    imad_range_summary: str
    violations: tuple[SettlementViolation, ...]
    gap_count: int | None = None
    missing_imads_truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        eff_gap_count = self.gap_count if self.gap_count is not None else len(self.missing_imads)
        out: dict[str, Any] = {
            "total_imads_checked": self.total_imads_checked,
            "endpoints_audited": list(self.endpoints_audited),
            "missing_imads": list(self.missing_imads),
            "duplicate_imads": list(self.duplicate_imads),
            "malformed_imads": list(self.malformed_imads),
            "imad_range_summary": self.imad_range_summary,
            "gap_count": eff_gap_count,
        }
        if self.missing_imads_truncated:
            out["missing_imads_truncated"] = True
        return out


def audit_fedwire_imad_continuity(
    imad_values: Sequence[str],
    *,
    expected_windows: Sequence[FedwireSequenceWindow] = (),
    max_materialized_gaps: int = MAX_MATERIALIZED_MISSING_IMADS,
) -> FedwireContinuityReport:
    """Validate 22-character Fedwire IMAD/OMAD format (`CCYYMMDD` + 8-char endpoint + 6-digit seq) in O(K log K)."""
    if max_materialized_gaps < 1:
        raise SettlementAnchorError("max_materialized_gaps must be >= 1")
    violations: list[SettlementViolation] = []
    malformed: list[str] = []
    duplicates: list[str] = []
    seen_imads: set[str] = set()
    seqs_by_key: dict[tuple[str, str], set[int]] = {}

    for raw in imad_values:
        cleaned = raw.strip().upper()
        m = _IMAD_22_RE.fullmatch(cleaned)
        if m is None:
            malformed.append(cleaned)
            violations.append(
                SettlementViolation(
                    code="FEDWIRE_MALFORMED_IMAD",
                    rail="FEDWIRE_ISO20022",
                    reference_id=cleaned or "<EMPTY>",
                    message=f"Fedwire IMAD/OMAD {cleaned!r} violates 22-char CCYYMMDD+8Endpoint+6Seq format",
                    expected="^[0-9]{8}[A-Z0-9]{8}[0-9]{6}$",
                    observed=cleaned,
                )
            )
            continue
        c_date, endpoint, seq_str = m.group(1), m.group(2), m.group(3)
        try:
            date(int(c_date[0:4]), int(c_date[4:6]), int(c_date[6:8]))
        except ValueError:
            malformed.append(cleaned)
            violations.append(
                SettlementViolation(
                    code="FEDWIRE_MALFORMED_IMAD",
                    rail="FEDWIRE_ISO20022",
                    reference_id=cleaned,
                    message=f"Fedwire IMAD/OMAD {cleaned!r} contains invalid calendar cycle date {c_date}",
                    expected="Valid CCYYMMDD calendar date",
                    observed=c_date,
                )
            )
            continue
        seq_num = int(seq_str)
        if seq_num < 1:
            malformed.append(cleaned)
            violations.append(
                SettlementViolation(
                    code="FEDWIRE_MALFORMED_IMAD",
                    rail="FEDWIRE_ISO20022",
                    reference_id=cleaned,
                    message=f"Fedwire IMAD/OMAD {cleaned!r} sequence number must be >= 000001",
                    expected=">= 000001",
                    observed=seq_str,
                )
            )
            continue
        if cleaned in seen_imads:
            duplicates.append(cleaned)
            violations.append(
                SettlementViolation(
                    code="FEDWIRE_DUPLICATE_SEQUENCE",
                    rail="FEDWIRE_ISO20022",
                    reference_id=cleaned,
                    message=f"Duplicate Fedwire IMAD/OMAD sequence reference detected: {cleaned}",
                    expected="Unique 22-char IMAD/OMAD per endpoint/cycle",
                    observed=cleaned,
                )
            )
            continue
        seen_imads.add(cleaned)
        seqs_by_key.setdefault((c_date, endpoint), set()).add(seq_num)

    window_map: dict[tuple[str, str], FedwireSequenceWindow] = {
        (w.cycle_date_yyyymmdd, w.endpoint_id.upper()): w for w in expected_windows
    }
    all_keys = sorted(set(seqs_by_key) | set(window_map))
    missing: list[str] = []
    range_parts: list[str] = []
    total_gap_count = 0
    truncated = False

    for c_date, endpoint in all_keys:
        obs = seqs_by_key.get((c_date, endpoint), set())
        win = window_map.get((c_date, endpoint))
        if win is not None:
            lo, hi = win.start_seq, win.end_seq
        elif obs:
            lo, hi = min(obs), max(obs)
        else:
            continue
        range_parts.append(f"{c_date}{endpoint}{lo:06d}..{hi:06d}")

        # Exact O(K log K) gap-interval calculation (zero O(10^6) allocation amplification on sparse spans)
        in_range = sorted(s for s in obs if lo <= s <= hi)
        gap_intervals: list[tuple[int, int]] = []
        cursor_seq = lo
        for s in in_range:
            if s > cursor_seq:
                gap_intervals.append((cursor_seq, s - 1))
            cursor_seq = s + 1
        if cursor_seq <= hi:
            gap_intervals.append((cursor_seq, hi))

        window_gap_count = sum(g_hi - g_lo + 1 for g_lo, g_hi in gap_intervals)
        total_gap_count += window_gap_count
        window_materialized = 0
        for g_lo, g_hi in gap_intervals:
            rem_budget = max_materialized_gaps - len(missing)
            if rem_budget <= 0:
                break
            take = min(rem_budget, g_hi - g_lo + 1)
            for expected_seq in range(g_lo, g_lo + take):
                miss_imad = f"{c_date}{endpoint}{expected_seq:06d}"
                missing.append(miss_imad)
                window_materialized += 1
                violations.append(
                    SettlementViolation(
                        code="FEDWIRE_SEQUENCE_GAP_DETECTED",
                        rail="FEDWIRE_ISO20022",
                        reference_id=miss_imad,
                        message=(
                            f"Fedwire IMAD/OMAD sequence gap detected for endpoint {endpoint} on {c_date}: "
                            f"missing {miss_imad} within contiguous range {lo:06d}..{hi:06d}"
                        ),
                        expected=miss_imad,
                        observed="MISSING_FROM_ETL",
                    )
                )
        unmaterialized = window_gap_count - window_materialized
        if unmaterialized > 0:
            truncated = True
            violations.append(
                SettlementViolation(
                    code="FEDWIRE_SEQUENCE_GAP_DETECTED",
                    rail="FEDWIRE_ISO20022",
                    reference_id=f"{c_date}{endpoint}{lo:06d}..{hi:06d}",
                    message=(
                        f"Fedwire IMAD/OMAD sequence gap summary for endpoint {endpoint} on {c_date}: "
                        f"{unmaterialized} additional missing sequence(s) omitted beyond sample cap "
                        f"({max_materialized_gaps}) within contiguous range {lo:06d}..{hi:06d} "
                        f"(window total gaps={window_gap_count})"
                    ),
                    expected=f"Contiguous {lo:06d}..{hi:06d}",
                    observed=f"MISSING_{window_gap_count}_SEQUENCES",
                )
            )

    summary = ", ".join(range_parts) if range_parts else "NONE"
    return FedwireContinuityReport(
        total_imads_checked=len(imad_values),
        endpoints_audited=tuple(sorted({f"{d}:{ep}" for d, ep in all_keys})),
        missing_imads=tuple(missing),
        duplicate_imads=tuple(duplicates),
        malformed_imads=tuple(malformed),
        imad_range_summary=summary,
        violations=tuple(violations),
        gap_count=total_gap_count,
        missing_imads_truncated=truncated,
    )


# ── 4-Way Upstream ETL-to-Warehouse-to-Ledger Certificate (`pi_SETTLE`) ──────


@dataclass(frozen=True)
class SettlementAnchorCertificate:
    """Ed25519-signed external multi-rail settlement & upstream ETL completeness certificate."""

    certificate_version: str
    certificate_id: str
    anchored_at_utc: str
    status: SettlementStatus
    ledger_namespace: str
    ledger_digest: str
    rails_verified: tuple[str, ...]
    anchored_event_count: int
    warehouse_checked: bool
    camt053_conservation: tuple[dict[str, Any], ...]
    fedwire_continuity: dict[str, Any] | None
    evm_verified_receipts: tuple[dict[str, Any], ...]
    violations: tuple[SettlementViolation, ...]
    anchor_digest: str
    signature: dict[str, str] | None = None
    instant_rail_recalls: tuple[dict[str, Any], ...] = ()

    def body_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "certificate_version": self.certificate_version,
            "certificate_id": self.certificate_id,
            "anchored_at_utc": self.anchored_at_utc,
            "status": self.status,
            "ledger_namespace": self.ledger_namespace,
            "ledger_digest": self.ledger_digest,
            "rails_verified": list(self.rails_verified),
            "anchored_event_count": self.anchored_event_count,
            "warehouse_checked": self.warehouse_checked,
            "camt053_conservation": [dict(c) for c in self.camt053_conservation],
            "fedwire_continuity": dict(self.fedwire_continuity) if self.fedwire_continuity else None,
            "evm_verified_receipts": [dict(r) for r in self.evm_verified_receipts],
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.instant_rail_recalls:
            out["instant_rail_recalls"] = [dict(x) for x in self.instant_rail_recalls]
        return out

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["anchor_digest"] = self.anchor_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    def ledger_summary(self) -> dict[str, Any]:
        """Compact summary embedded in `CanonicalLedger.reconciliation['settlement_anchor']`."""
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SettlementAnchorCertificate:
        raw_status = str(data["status"])
        status_lit: SettlementStatus = "VERIFIED" if raw_status == "VERIFIED" else "FAILED"
        viols = tuple(
            SettlementViolation(
                code=str(v["code"]),
                rail=str(v["rail"]),
                reference_id=str(v["reference_id"]),
                message=str(v["message"]),
                expected=str(v["expected"]) if v.get("expected") is not None else None,
                observed=str(v["observed"]) if v.get("observed") is not None else None,
            )
            for v in (data.get("violations") or ())
        )
        raw_fed = data.get("fedwire_continuity")
        raw_sig = data.get("signature")
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            anchored_at_utc=str(data["anchored_at_utc"]),
            status=status_lit,
            ledger_namespace=str(data["ledger_namespace"]),
            ledger_digest=str(data["ledger_digest"]),
            rails_verified=tuple(str(r) for r in (data.get("rails_verified") or ())),
            anchored_event_count=int(data["anchored_event_count"]),
            warehouse_checked=bool(data.get("warehouse_checked", False)),
            camt053_conservation=tuple(dict(c) for c in (data.get("camt053_conservation") or ())),
            fedwire_continuity=dict(raw_fed) if isinstance(raw_fed, Mapping) else None,
            evm_verified_receipts=tuple(dict(r) for r in (data.get("evm_verified_receipts") or ())),
            violations=viols,
            anchor_digest=str(data["anchor_digest"]),
            signature={str(k): str(v) for k, v in raw_sig.items()} if isinstance(raw_sig, Mapping) else None,
            instant_rail_recalls=tuple(dict(x) for x in (data.get("instant_rail_recalls") or ())),
        )


def verify_settlement_anchor_signature(
    certificate: SettlementAnchorCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Recompute RFC-8785 `anchor_digest` and optionally verify Ed25519 / Hybrid PQC signature."""
    cert = (
        certificate
        if isinstance(certificate, SettlementAnchorCertificate)
        else SettlementAnchorCertificate.from_dict(certificate)
    )
    errors: list[str] = []
    expected_digest = canonical_digest(cert.body_dict(), domain=SETTLEMENT_ANCHOR_DIGEST_DOMAIN)
    if cert.anchor_digest != expected_digest:
        errors.append(
            f"SettlementAnchorCertificate digest mismatch: observed={cert.anchor_digest}, expected={expected_digest}"
        )
    if cert.status == "VERIFIED" and cert.violations:
        errors.append("SettlementAnchorCertificate claims VERIFIED despite non-empty violations")
    if public_key_pem is not None:
        if not cert.signature:
            errors.append("SettlementAnchorCertificate missing signature while public_key_pem was supplied")
        else:
            ok_sig, sig_err = verify_any_signature_envelope(
                public_key_pem,
                SETTLEMENT_ANCHOR_SIG_DOMAIN,
                expected_digest,
                cert.signature,
            )
            if not ok_sig:
                errors.append(f"SettlementAnchorCertificate signature failed: {sig_err}")
    elif cert.signature is not None:
        ok_struct, struct_err = validate_signature_envelope_structure(
            SETTLEMENT_ANCHOR_SIG_DOMAIN,
            expected_digest,
            cert.signature,
        )
        if not ok_struct:
            errors.append(f"SettlementAnchorCertificate signature envelope structurally invalid: {struct_err}")
    return len(errors) == 0, errors


def _read_warehouse_tx_index(
    conn: sqlite3.Connection,
    *,
    table_name: str = "transactions",
    pk_col: str = "id",
    amount_col: str = "amount",
    currency_col: str = "currency",
    source_account_col: str = "source_account_id",
    target_account_col: str = "target_account_id",
) -> dict[str, tuple[Decimal, str, str | None, str | None]]:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table_name):
        raise SettlementAnchorError(f"Unsafe warehouse table name: {table_name!r}")
    for col in (pk_col, amount_col, currency_col, source_account_col, target_account_col):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", col):
            raise SettlementAnchorError(f"Unsafe warehouse column name: {col!r}")
    probe_cur = conn.execute(f'SELECT * FROM "{table_name}" LIMIT 0')
    available_cols = {desc[0] for desc in (probe_cur.description or ())}
    has_src = source_account_col in available_cols
    has_dst = target_account_col in available_cols
    select_cols = [f'"{pk_col}"', f'"{amount_col}"', f'"{currency_col}"']
    if has_src:
        select_cols.append(f'"{source_account_col}"')
    if has_dst:
        select_cols.append(f'"{target_account_col}"')
    cur = conn.execute(f'SELECT {", ".join(select_cols)} FROM "{table_name}"')
    out: dict[str, tuple[Decimal, str, str | None, str | None]] = {}
    for row in cur.fetchall():
        tx_id = str(row[0]).strip()
        amt = Decimal(str(row[1]).strip())
        ccy = str(row[2]).strip().upper()
        idx = 3
        src_val: str | None = None
        dst_val: str | None = None
        if has_src:
            raw_s = row[idx]
            src_val = str(raw_s).strip() if raw_s not in (None, "") else None
            idx += 1
        if has_dst:
            raw_d = row[idx]
            dst_val = str(raw_d).strip() if raw_d not in (None, "") else None
        out[tx_id] = (amt, ccy, src_val, dst_val)
    return out


def prove_upstream_settlement_completeness(
    ledger: CanonicalLedger,
    *,
    camt053_statements: Sequence[Camt053Statement] = (),
    pacs008_ledgers: Sequence[CanonicalLedger] = (),
    pacs004_batches: Sequence[Pacs004Batch] = (),
    camt056_batches: Sequence[Camt056RecallBatch] = (),
    camt029_batches: Sequence[Camt029ResolutionBatch] = (),
    pacs002_batches: Sequence[Pacs002StatusBatch] = (),
    fedwire_imads: Sequence[str] = (),
    fedwire_expected_windows: Sequence[FedwireSequenceWindow] = (),
    evm_anchors: Sequence[tuple[EvmBlockAnchor, EvmReceiptInclusionProof]] = (),
    warehouse_conn: sqlite3.Connection | None = None,
    warehouse_table: str = "transactions",
    max_clock_skew_seconds: int = 86_400,
    require_no_unanchored_ledger_rows: bool = False,
    require_fraud_recall_escalation: bool = False,
    check_relationship_valid_from: bool = True,
    signer: AnySigner | None = None,
    anchored_at_utc: str | None = None,
) -> SettlementAnchorCertificate:
    """Prove 4-way upstream ETL completeness across external settlement rails, optional SQLite warehouse, and CanonicalLedger."""
    if (
        not camt053_statements
        and not pacs008_ledgers
        and not pacs004_batches
        and not camt056_batches
        and not camt029_batches
        and not pacs002_batches
        and not fedwire_imads
        and not fedwire_expected_windows
        and not evm_anchors
    ):
        raise SettlementAnchorError("At least one external settlement rail anchor must be supplied")

    violations: list[SettlementViolation] = []
    rails_verified: list[str] = []
    anchored_tx_ids: set[str] = set()
    camt_summaries: list[dict[str, Any]] = []
    evm_verified: list[dict[str, Any]] = []

    warehouse_index: dict[str, tuple[Decimal, str, str | None, str | None]] | None = (
        _read_warehouse_tx_index(warehouse_conn, table_name=warehouse_table)
        if warehouse_conn is not None
        else None
    )

    def _check_warehouse_row(
        rail: str,
        ref_id: str,
        exp_amt: Decimal,
        exp_ccy: str,
        *,
        expected_source_account_id: str | None = None,
        expected_target_account_id: str | None = None,
    ) -> None:
        if warehouse_index is None:
            return
        wh_row = warehouse_index.get(ref_id)
        if wh_row is None:
            violations.append(
                SettlementViolation(
                    code="UPSTREAM_ETL_ROW_DROPPED",
                    rail=rail,
                    reference_id=ref_id,
                    message=f"External {rail} entry '{ref_id}' ({exp_ccy} {decimal_string(exp_amt)}) missing from warehouse table '{warehouse_table}'",
                    expected=f"{exp_ccy} {decimal_string(exp_amt)}",
                    observed="MISSING_IN_WAREHOUSE",
                )
            )
            return
        wh_amt, wh_ccy, wh_src, wh_dst = wh_row
        if wh_amt != exp_amt or wh_ccy != exp_ccy:
            violations.append(
                SettlementViolation(
                    code="UPSTREAM_AMOUNT_OR_CURRENCY_MUTATED",
                    rail=rail,
                    reference_id=ref_id,
                    message=(
                        f"Warehouse row '{ref_id}' ({wh_ccy} {decimal_string(wh_amt)}) diverges from "
                        f"external {rail} settlement ({exp_ccy} {decimal_string(exp_amt)})"
                    ),
                    expected=f"{exp_ccy} {decimal_string(exp_amt)}",
                    observed=f"{wh_ccy} {decimal_string(wh_amt)}",
                )
            )
        if expected_source_account_id is not None and wh_src is not None and wh_src != expected_source_account_id:
            violations.append(
                SettlementViolation(
                    code="UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED",
                    rail=rail,
                    reference_id=ref_id,
                    message=(
                        f"Warehouse row '{ref_id}' source_account_id '{wh_src}' diverges from "
                        f"external {rail} debtor/debit account '{expected_source_account_id}'"
                    ),
                    expected=expected_source_account_id,
                    observed=wh_src,
                )
            )
        if expected_target_account_id is not None and wh_dst is not None and wh_dst != expected_target_account_id:
            violations.append(
                SettlementViolation(
                    code="UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED",
                    rail=rail,
                    reference_id=ref_id,
                    message=(
                        f"Warehouse row '{ref_id}' target_account_id '{wh_dst}' diverges from "
                        f"external {rail} creditor/credit account '{expected_target_account_id}'"
                    ),
                    expected=expected_target_account_id,
                    observed=wh_dst,
                )
            )

    def _check_clock_and_valid_from(rail: str, ref_id: str, expected_dt: datetime) -> None:
        tx = ledger.transactions.get(ref_id)
        if tx is None:
            return
        obs_dt = parse_utc_timestamp(tx.event_at)
        skew = abs((obs_dt - expected_dt).total_seconds())
        if skew > max_clock_skew_seconds:
            violations.append(
                SettlementViolation(
                    code="UPSTREAM_TIMESTAMP_OR_VALID_FROM_DRIFT",
                    rail=rail,
                    reference_id=ref_id,
                    message=(
                        f"Ledger event_at ({tx.event_at}) drifts {int(skew)}s from authoritative {rail} "
                        f"settlement timestamp ({expected_dt.isoformat()}); max allowed={max_clock_skew_seconds}s"
                    ),
                    expected=expected_dt.isoformat(),
                    observed=tx.event_at,
                )
            )
        if check_relationship_valid_from:
            for aid in (tx.source_account_id, tx.target_account_id):
                if aid is None:
                    continue
                acct_rels = [r for r in ledger.relationships if r.account_id == aid]
                if acct_rels and not ledger.owners_at(aid, obs_dt):
                    earliest_vf = min(parse_utc_timestamp(r.valid_from) for r in acct_rels)
                    if obs_dt < earliest_vf:
                        violations.append(
                            SettlementViolation(
                                code="UPSTREAM_TIMESTAMP_OR_VALID_FROM_DRIFT",
                                rail=rail,
                                reference_id=ref_id,
                                message=(
                                    f"Upstream KYC valid_from drift on account '{aid}': settled {rail} event "
                                    f"'{ref_id}' at {tx.event_at} precedes earliest relationship valid_from "
                                    f"({earliest_vf.isoformat()})"
                                ),
                                expected=f"valid_from <= {tx.event_at}",
                                observed=earliest_vf.isoformat(),
                            )
                        )

    # 1. ISO 20022 camt.053 statements
    auto_fedwire_imads: list[str] = list(fedwire_imads)
    if camt053_statements:
        rails_verified.append("ISO20022_CAMT053")
        for stmt in camt053_statements:
            camt_summaries.append({
                "statement_id": stmt.statement_id,
                "account_id": stmt.account_id,
                "currency": stmt.currency,
                "opening_balance": stmt.opening_balance,
                "booked_credits_total": stmt.booked_credits_total,
                "booked_debits_total": stmt.booked_debits_total,
                "expected_closing_balance": stmt.expected_closing_balance,
                "closing_balance": stmt.closing_balance,
                "internal_balance_delta": stmt.internal_balance_delta,
                "internally_balanced": stmt.internally_balanced,
            })
            if not stmt.internally_balanced:
                violations.append(
                    SettlementViolation(
                        code="STATEMENT_BALANCE_CONSERVATION_BREAK",
                        rail="ISO20022_CAMT053",
                        reference_id=stmt.statement_id,
                        message=(
                            f"camt.053 statement {stmt.statement_id} fails OPBD+CRDT-DBIT==CLBD "
                            f"(delta={stmt.internal_balance_delta})"
                        ),
                        expected=stmt.expected_closing_balance,
                        observed=stmt.closing_balance,
                    )
                )
            for entry in stmt.entries:
                if entry.status != "BOOK":
                    continue
                if entry.clearing_system_ref and _IMAD_22_RE.fullmatch(entry.clearing_system_ref.strip().upper()):
                    auto_fedwire_imads.append(entry.clearing_system_ref.strip().upper())
                if not entry.reference_id:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_ETL_ROW_DROPPED",
                            rail="ISO20022_CAMT053",
                            reference_id=f"{stmt.statement_id}#entry-{entry.entry_index}",
                            message="Booked camt.053 entry lacks reference_id and cannot be anchored to ledger",
                            expected="Non-empty UETR/TxId/EndToEndId reference_id",
                            observed="NONE",
                        )
                    )
                    continue
                ref_id = entry.reference_id
                exp_amt = Decimal(entry.amount)
                exp_src = stmt.account_id if (stmt.account_id and entry.credit_debit == "DBIT") else None
                exp_dst = stmt.account_id if (stmt.account_id and entry.credit_debit == "CRDT") else None
                _check_warehouse_row(
                    "ISO20022_CAMT053",
                    ref_id,
                    exp_amt,
                    entry.currency,
                    expected_source_account_id=exp_src,
                    expected_target_account_id=exp_dst,
                )
                tx = ledger.transactions.get(ref_id)
                if tx is None:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_ETL_ROW_DROPPED",
                            rail="ISO20022_CAMT053",
                            reference_id=ref_id,
                            message=(
                                f"Booked camt.053 entry '{ref_id}' ({entry.credit_debit} {entry.currency} {entry.amount}) "
                                "was dropped by upstream ETL before reaching CanonicalLedger"
                            ),
                            expected=f"{entry.currency} {entry.amount}",
                            observed="MISSING_IN_LEDGER",
                        )
                    )
                    continue
                anchored_tx_ids.add(ref_id)
                if tx.status != "POSTED":
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_EVENT_TYPE_MISLABELED",
                            rail="ISO20022_CAMT053",
                            reference_id=ref_id,
                            message=f"Booked camt.053 entry '{ref_id}' was ingested with non-POSTED status '{tx.status}'",
                            expected="POSTED",
                            observed=tx.status,
                        )
                    )
                if Decimal(tx.amount) != exp_amt or tx.currency != entry.currency:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_AMOUNT_OR_CURRENCY_MUTATED",
                            rail="ISO20022_CAMT053",
                            reference_id=ref_id,
                            message=(
                                f"Ledger transaction '{ref_id}' ({tx.currency} {tx.amount}) mismatches "
                                f"camt.053 entry ({entry.currency} {entry.amount})"
                            ),
                            expected=f"{entry.currency} {entry.amount}",
                            observed=f"{tx.currency} {tx.amount}",
                        )
                    )
                if exp_src is not None and tx.source_account_id != exp_src:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED",
                            rail="ISO20022_CAMT053",
                            reference_id=ref_id,
                            message=(
                                f"Booked camt.053 DBIT entry '{ref_id}' on account '{exp_src}' mismatches "
                                f"ledger source_account_id '{tx.source_account_id}' (target='{tx.target_account_id}')"
                            ),
                            expected=f"DBIT source_account_id={exp_src}",
                            observed=f"source={tx.source_account_id}, target={tx.target_account_id}",
                        )
                    )
                if exp_dst is not None and tx.target_account_id != exp_dst:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED",
                            rail="ISO20022_CAMT053",
                            reference_id=ref_id,
                            message=(
                                f"Booked camt.053 CRDT entry '{ref_id}' on account '{exp_dst}' mismatches "
                                f"ledger target_account_id '{tx.target_account_id}' (source='{tx.source_account_id}')"
                            ),
                            expected=f"CRDT target_account_id={exp_dst}",
                            observed=f"source={tx.source_account_id}, target={tx.target_account_id}",
                        )
                    )
                if entry.booking_date:
                    bk_iso = f"{entry.booking_date}T00:00:00Z" if len(entry.booking_date) == 10 else entry.booking_date
                    _check_clock_and_valid_from("ISO20022_CAMT053", ref_id, parse_utc_timestamp(bk_iso))

    # 2. ISO 20022 pacs.008 credit transfer messages
    if pacs008_ledgers:
        rails_verified.append("ISO20022_PACS008")
        for p_led in pacs008_ledgers:
            raw_imads = p_led.reconciliation.get("fedwire_imads")
            if isinstance(raw_imads, Mapping):
                for _tid, imad_val in sorted(raw_imads.items()):
                    if isinstance(imad_val, str) and imad_val.strip():
                        auto_fedwire_imads.append(imad_val.strip().upper())
            for tx_id, p_tx in sorted(p_led.transactions.items()):
                exp_amt = Decimal(p_tx.amount)
                _check_warehouse_row(
                    "ISO20022_PACS008",
                    tx_id,
                    exp_amt,
                    p_tx.currency,
                    expected_source_account_id=p_tx.source_account_id,
                    expected_target_account_id=p_tx.target_account_id,
                )
                l_tx = ledger.transactions.get(tx_id)
                if l_tx is None:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_ETL_ROW_DROPPED",
                            rail="ISO20022_PACS008",
                            reference_id=tx_id,
                            message=f"Settled pacs.008 credit transfer '{tx_id}' ({p_tx.currency} {p_tx.amount}) missing from CanonicalLedger",
                            expected=f"{p_tx.currency} {p_tx.amount}",
                            observed="MISSING_IN_LEDGER",
                        )
                    )
                    continue
                anchored_tx_ids.add(tx_id)
                if l_tx.event_type != "TRANSFER" or l_tx.status != "POSTED":
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_EVENT_TYPE_MISLABELED",
                            rail="ISO20022_PACS008",
                            reference_id=tx_id,
                            message=(
                                f"Settled pacs.008 credit transfer '{tx_id}' mislabeled in ledger as "
                                f"event_type={l_tx.event_type}, status={l_tx.status}"
                            ),
                            expected="TRANSFER / POSTED",
                            observed=f"{l_tx.event_type} / {l_tx.status}",
                        )
                    )
                if Decimal(l_tx.amount) != exp_amt or l_tx.currency != p_tx.currency:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_AMOUNT_OR_CURRENCY_MUTATED",
                            rail="ISO20022_PACS008",
                            reference_id=tx_id,
                            message=(
                                f"Ledger wire '{tx_id}' ({l_tx.currency} {l_tx.amount}) mismatches "
                                f"pacs.008 settlement ({p_tx.currency} {p_tx.amount})"
                            ),
                            expected=f"{p_tx.currency} {p_tx.amount}",
                            observed=f"{l_tx.currency} {l_tx.amount}",
                        )
                    )
                if (l_tx.source_account_id, l_tx.target_account_id) != (
                    p_tx.source_account_id,
                    p_tx.target_account_id,
                ):
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED",
                            rail="ISO20022_PACS008",
                            reference_id=tx_id,
                            message=(
                                f"Ledger wire '{tx_id}' endpoints ({l_tx.source_account_id} -> {l_tx.target_account_id}) "
                                f"diverge from settled pacs.008 endpoints ({p_tx.source_account_id} -> {p_tx.target_account_id})"
                            ),
                            expected=f"{p_tx.source_account_id} -> {p_tx.target_account_id}",
                            observed=f"{l_tx.source_account_id} -> {l_tx.target_account_id}",
                        )
                    )
                _check_clock_and_valid_from("ISO20022_PACS008", tx_id, parse_utc_timestamp(p_tx.event_at))

    # 3. ISO 20022 pacs.004 payment returns (catches return mislabeled as TRANSFER or dropped)
    if pacs004_batches:
        rails_verified.append("ISO20022_PACS004")
        for batch in pacs004_batches:
            for ret in batch.returns:
                if ret.clearing_system_ref and _IMAD_22_RE.fullmatch(ret.clearing_system_ref.strip().upper()):
                    auto_fedwire_imads.append(ret.clearing_system_ref.strip().upper())
                exp_amt = Decimal(ret.returned_amount)
                _check_warehouse_row("ISO20022_PACS004", ret.return_id, exp_amt, ret.currency)
                l_tx = ledger.transactions.get(ret.return_id)
                if l_tx is None:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_ETL_ROW_DROPPED",
                            rail="ISO20022_PACS004",
                            reference_id=ret.return_id,
                            message=(
                                f"Settled pacs.004 payment return '{ret.return_id}' "
                                f"(original={ret.original_reference_id}, {ret.currency} {ret.returned_amount}) "
                                "missing from CanonicalLedger"
                            ),
                            expected=f"REVERSAL -> {ret.original_reference_id}",
                            observed="MISSING_IN_LEDGER",
                        )
                    )
                    continue
                anchored_tx_ids.add(ret.return_id)
                if l_tx.event_type != "REVERSAL" or l_tx.related_event_id != ret.original_reference_id or l_tx.status != "POSTED":
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_EVENT_TYPE_MISLABELED",
                            rail="ISO20022_PACS004",
                            reference_id=ret.return_id,
                            message=(
                                f"Settled pacs.004 payment return '{ret.return_id}' mislabeled in ledger as "
                                f"event_type={l_tx.event_type}, related_event_id={l_tx.related_event_id}, status={l_tx.status}"
                            ),
                            expected=f"REVERSAL(related_event_id={ret.original_reference_id}, status=POSTED)",
                            observed=f"{l_tx.event_type}(related_event_id={l_tx.related_event_id}, status={l_tx.status})",
                        )
                    )
                if Decimal(l_tx.amount) != exp_amt or l_tx.currency != ret.currency:
                    violations.append(
                        SettlementViolation(
                            code="UPSTREAM_AMOUNT_OR_CURRENCY_MUTATED",
                            rail="ISO20022_PACS004",
                            reference_id=ret.return_id,
                            message=(
                                f"Ledger reversal '{ret.return_id}' ({l_tx.currency} {l_tx.amount}) mismatches "
                                f"pacs.004 return ({ret.currency} {ret.returned_amount})"
                            ),
                            expected=f"{ret.currency} {ret.returned_amount}",
                            observed=f"{l_tx.currency} {l_tx.amount}",
                        )
                    )
                _check_clock_and_valid_from(
                    "ISO20022_PACS004",
                    ret.return_id,
                    parse_utc_timestamp(ret.settlement_datetime_utc),
                )

    # 4. Fedwire 22-char IMAD / OMAD continuity check
    fedwire_report: FedwireContinuityReport | None = None
    # Deduplicate exact IMADs harvested redundantly across camt.053 & pacs.008 ONLY when user didn't pass duplicates explicitly
    effective_imads: list[str] = list(fedwire_imads)
    if not effective_imads and auto_fedwire_imads:
        effective_imads = list(dict.fromkeys(auto_fedwire_imads))
    if effective_imads or fedwire_expected_windows:
        rails_verified.append("FEDWIRE_IMAD_SEQUENCE")
        fedwire_report = audit_fedwire_imad_continuity(
            effective_imads,
            expected_windows=fedwire_expected_windows,
        )
        violations.extend(fedwire_report.violations)

    # 5. Ethereum EIP-2718 Receipt Merkle Patricia Trie anchors (`GENIUS Act` USDC/PYUSD)
    if evm_anchors:
        rails_verified.append("EVM_EIP2718_MPT_RECEIPT")
        for block_anchor, receipt_proof in evm_anchors:
            try:
                verified = verify_evm_receipt_mpt_proof(block_anchor, receipt_proof)
            except SettlementAnchorError as exc:
                err_txt = str(exc)
                if "EVM_REVERTED_RECEIPT_REJECTED" in err_txt:
                    code = "EVM_REVERTED_RECEIPT_REJECTED"
                elif "EVM_AMBIGUOUS_MULTI_TRANSFER_RECEIPT" in err_txt:
                    code = "EVM_AMBIGUOUS_MULTI_TRANSFER_RECEIPT"
                elif "EVM_MALFORMED_ERC20_TOPIC_PADDING" in err_txt:
                    code = "EVM_MALFORMED_ERC20_TOPIC_PADDING"
                elif "EVM_COUNTERPARTY_MISMATCH" in err_txt:
                    code = "EVM_COUNTERPARTY_MISMATCH"
                else:
                    code = "EVM_MPT_PROOF_INVALID"
                violations.append(
                    SettlementViolation(
                        code=code,
                        rail="EVM_EIP2718_MPT_RECEIPT",
                        reference_id=receipt_proof.ledger_tx_id,
                        message=err_txt,
                        expected=block_anchor.receipts_root.lower(),
                        observed="INVALID_OR_REVERTED_RECEIPT",
                    )
                )
                continue

            evm_verified.append(verified.to_dict())
            exp_amt = Decimal(verified.amount)
            _check_warehouse_row("EVM_EIP2718_MPT_RECEIPT", verified.ledger_tx_id, exp_amt, verified.currency)
            l_tx = ledger.transactions.get(verified.ledger_tx_id)
            if l_tx is None:
                violations.append(
                    SettlementViolation(
                        code="UPSTREAM_ETL_ROW_DROPPED",
                        rail="EVM_EIP2718_MPT_RECEIPT",
                        reference_id=verified.ledger_tx_id,
                        message=(
                            f"MPT-proven on-chain {verified.currency} {verified.amount} transfer "
                            f"(block #{verified.block_number}, tx_index={verified.tx_index}) missing from CanonicalLedger"
                        ),
                        expected=f"{verified.currency} {verified.amount}",
                        observed="MISSING_IN_LEDGER",
                    )
                )
                continue
            anchored_tx_ids.add(verified.ledger_tx_id)
            if l_tx.status != "POSTED" or l_tx.event_type != "TRANSFER":
                violations.append(
                    SettlementViolation(
                        code="UPSTREAM_EVENT_TYPE_MISLABELED",
                        rail="EVM_EIP2718_MPT_RECEIPT",
                        reference_id=verified.ledger_tx_id,
                        message=(
                            f"MPT-proven on-chain transfer '{verified.ledger_tx_id}' mislabeled as "
                            f"event_type={l_tx.event_type}, status={l_tx.status}"
                        ),
                        expected="TRANSFER / POSTED",
                        observed=f"{l_tx.event_type} / {l_tx.status}",
                    )
                )
            if Decimal(l_tx.amount) != exp_amt or l_tx.currency != verified.currency:
                violations.append(
                    SettlementViolation(
                        code="UPSTREAM_AMOUNT_OR_CURRENCY_MUTATED",
                        rail="EVM_EIP2718_MPT_RECEIPT",
                        reference_id=verified.ledger_tx_id,
                        message=(
                            f"Ledger transaction '{verified.ledger_tx_id}' ({l_tx.currency} {l_tx.amount}) mismatches "
                            f"MPT-proven ERC-20 transfer ({verified.currency} {verified.amount})"
                        ),
                        expected=f"{verified.currency} {verified.amount}",
                        observed=f"{l_tx.currency} {l_tx.amount}",
                    )
                )
            _check_clock_and_valid_from(
                "EVM_EIP2718_MPT_RECEIPT",
                verified.ledger_tx_id,
                parse_utc_timestamp(verified.block_timestamp_utc),
            )

    # 5b. Instant-Rail ISO 20022 camt.056 / camt.029 Recall & Finality Conservation (FedNow / TCH RTP)
    instant_rail_recalls: list[dict[str, Any]] = []
    settled_pacs004_refs: set[str] = set()
    for p4_batch in pacs004_batches:
        for p4_ret in p4_batch.returns:
            settled_pacs004_refs.add(p4_ret.return_id)
            for opt_ref in (
                p4_ret.original_reference_id,
                p4_ret.original_uetr,
                p4_ret.original_tx_id,
                p4_ret.original_end_to_end_id,
            ):
                if opt_ref:
                    settled_pacs004_refs.add(opt_ref)

    camt029_by_ref: dict[str, tuple[str, str | None]] = {}
    if camt029_batches:
        rails_verified.append("ISO20022_CAMT029")
        for c29_batch in camt029_batches:
            for c29_res in c29_batch.resolutions:
                for opt_ref in (
                    c29_res.original_reference_id,
                    c29_res.original_uetr,
                    c29_res.original_tx_id,
                    c29_res.original_end_to_end_id,
                ):
                    if opt_ref:
                        camt029_by_ref[opt_ref] = (c29_res.investigation_status, c29_res.status_reason_code)

    fraud_recall_codes: frozenset[str] = frozenset({"FRAD", "UPAY", "FOCR"})
    if camt056_batches:
        rails_verified.append("ISO20022_CAMT056")
        for c56_batch in camt056_batches:
            for req in c56_batch.requests:
                cand_refs = {
                    ref
                    for ref in (
                        req.original_reference_id,
                        req.original_uetr,
                        req.original_tx_id,
                        req.original_end_to_end_id,
                    )
                    if ref
                }
                has_settled_return = any(ref in settled_pacs004_refs for ref in cand_refs)
                res_status: str | None = None
                res_reason: str | None = None
                for ref in cand_refs:
                    if ref in camt029_by_ref:
                        res_status, res_reason = camt029_by_ref[ref]
                        break
                recall_rejected_or_pending = res_status in ("RJCR", "PDCR")
                is_fraud = (req.reason_code or "") in fraud_recall_codes

                # Block ETLs that book an administrative camt.056 recall (or camt.029 RJCR) as a REVERSAL without a settled pacs.004 (M258 target)
                for l_tx_id, l_tx in sorted(ledger.transactions.items()):
                    if l_tx.event_type != "REVERSAL":
                        continue
                    matches_recall = (l_tx_id == req.cancellation_id) or (
                        l_tx.related_event_id is not None and l_tx.related_event_id in cand_refs
                    )
                    if matches_recall and (not has_settled_return or recall_rejected_or_pending):
                        violations.append(
                            SettlementViolation(
                                code="CAMT056_UNEXECUTED_RECALL_MISLABELED_AS_REVERSAL",
                                rail="ISO20022_CAMT056",
                                reference_id=req.original_reference_id,
                                message=(
                                    f"Administrative camt.056 recall '{req.cancellation_id}' (reason={req.reason_code}, "
                                    f"camt.029={res_status or 'NONE'}) booked as ledger REVERSAL '{l_tx_id}' without a "
                                    "settled pacs.004 return; instant-rail recall requests move zero funds"
                                ),
                                expected="Settled pacs.004 return before posting REVERSAL",
                                observed=f"REVERSAL({l_tx_id}) with has_settled_pacs004={has_settled_return}, camt029={res_status}",
                            )
                        )

                if require_fraud_recall_escalation and is_fraud and not has_settled_return:
                    violations.append(
                        SettlementViolation(
                            code="INSTANT_RAIL_FRAUD_RECALL_UNRESOLVED",
                            rail="ISO20022_CAMT056",
                            reference_id=req.original_reference_id,
                            message=(
                                f"Unreturned instant-rail fraud recall ({req.reason_code}) on '{req.original_reference_id}' "
                                f"(camt.029={res_status or 'PENDING'}) requires human escalation"
                            ),
                            expected="Settled pacs.004 recovery or SAR escalation",
                            observed=f"reason={req.reason_code}, camt029={res_status or 'PENDING'}",
                        )
                    )

                instant_rail_recalls.append({
                    "cancellation_id": req.cancellation_id,
                    "original_reference_id": req.original_reference_id,
                    "reason_code": req.reason_code,
                    "is_fraud_recall": is_fraud,
                    "has_settled_pacs004": has_settled_return,
                    "camt029_status": res_status,
                    "camt029_reason": res_reason,
                })

    # 5c. Instant-Rail ISO 20022 pacs.002 Payment Status Report Finality (ACSC/ACCC vs RJCT)
    if pacs002_batches:
        rails_verified.append("ISO20022_PACS002")
        for p2_batch in pacs002_batches:
            for sts_entry in p2_batch.entries:
                l_tx = None
                matched_id: str | None = None
                for cand_id in (
                    sts_entry.original_reference_id,
                    sts_entry.original_uetr,
                    sts_entry.original_tx_id,
                    sts_entry.original_end_to_end_id,
                ):
                    if cand_id and cand_id in ledger.transactions:
                        l_tx = ledger.transactions[cand_id]
                        matched_id = cand_id
                        break
                if sts_entry.transaction_status == "RJCT":
                    # Catch rejected instant payments misbooked as POSTED in CanonicalLedger (M259 target)
                    if l_tx is not None and l_tx.status == "POSTED":
                        violations.append(
                            SettlementViolation(
                                code="PACS002_REJECTED_PAYMENT_BOOKED_AS_POSTED",
                                rail="ISO20022_PACS002",
                                reference_id=matched_id or sts_entry.original_reference_id,
                                message=(
                                    f"pacs.002 reported transaction '{sts_entry.original_reference_id}' as RJCT "
                                    f"(reason={sts_entry.status_reason_code}), but ledger booked status='POSTED'"
                                ),
                                expected="CANCELLED or absent",
                                observed="POSTED",
                            )
                        )
                elif sts_entry.transaction_status in ("ACSC", "ACCC"):
                    if l_tx is None:
                        violations.append(
                            SettlementViolation(
                                code="PACS002_SETTLED_PAYMENT_DROPPED",
                                rail="ISO20022_PACS002",
                                reference_id=sts_entry.original_reference_id,
                                message=(
                                    f"pacs.002 settled payment '{sts_entry.original_reference_id}' "
                                    f"({sts_entry.transaction_status}) missing from CanonicalLedger"
                                ),
                                expected="POSTED in CanonicalLedger",
                                observed="MISSING_IN_LEDGER",
                            )
                        )
                    elif l_tx.status != "POSTED":
                        violations.append(
                            SettlementViolation(
                                code="UPSTREAM_EVENT_TYPE_MISLABELED",
                                rail="ISO20022_PACS002",
                                reference_id=matched_id or sts_entry.original_reference_id,
                                message=(
                                    f"pacs.002 settled payment '{sts_entry.original_reference_id}' "
                                    f"({sts_entry.transaction_status}) booked with non-POSTED status '{l_tx.status}'"
                                ),
                                expected="POSTED",
                                observed=l_tx.status,
                            )
                        )
                    else:
                        anchored_tx_ids.add(matched_id or sts_entry.original_reference_id)

    # 6. Optional strict completeness: reject phantom unanchored ledger rows
    if require_no_unanchored_ledger_rows and (
        camt053_statements or pacs008_ledgers or pacs004_batches or pacs002_batches or evm_anchors
    ):
        for tx_id in sorted(ledger.transactions):
            if tx_id not in anchored_tx_ids:
                tx = ledger.transactions[tx_id]
                violations.append(
                    SettlementViolation(
                        code="UPSTREAM_PHANTOM_UNANCHORED_ROW",
                        rail="MULTI_RAIL_CROSSCHECK",
                        reference_id=tx_id,
                        message=(
                            f"Ledger transaction '{tx_id}' ({tx.event_type} {tx.currency} {tx.amount}) "
                            "has no backing authoritative settlement rail anchor"
                        ),
                        expected="Anchored in camt.053, pacs.008, pacs.004, or verified EVM MPT receipt",
                        observed="UNANCHORED_LEDGER_ROW",
                    )
                )

    ts = parse_utc_timestamp(anchored_at_utc).isoformat() if anchored_at_utc else datetime.now(UTC).isoformat()
    status_lit: SettlementStatus = "VERIFIED" if not violations else "FAILED"
    ledger_digest = ledger.base_ledger_digest()

    seed_digest = canonical_digest(
        {
            "ledger_digest": ledger_digest,
            "rails": sorted(set(rails_verified)),
            "anchored_at_utc": ts,
            "status": status_lit,
            "violation_count": len(violations),
        },
        domain=SETTLEMENT_ANCHOR_DIGEST_DOMAIN,
    )
    cert_id = uuid7_from_digest(ts, seed_digest)

    body_cert = SettlementAnchorCertificate(
        certificate_version=SETTLEMENT_ANCHOR_VERSION,
        certificate_id=cert_id,
        anchored_at_utc=ts,
        status=status_lit,
        ledger_namespace=ledger.namespace,
        ledger_digest=ledger_digest,
        rails_verified=tuple(sorted(set(rails_verified))),
        anchored_event_count=len(anchored_tx_ids),
        warehouse_checked=warehouse_conn is not None,
        camt053_conservation=tuple(camt_summaries),
        fedwire_continuity=fedwire_report.to_dict() if fedwire_report is not None else None,
        evm_verified_receipts=tuple(evm_verified),
        violations=tuple(violations),
        anchor_digest="",
        signature=None,
        instant_rail_recalls=tuple(instant_rail_recalls),
    )
    anchor_digest = canonical_digest(body_cert.body_dict(), domain=SETTLEMENT_ANCHOR_DIGEST_DOMAIN)
    sig_dict = (
        serialize_signature_envelope(signer, SETTLEMENT_ANCHOR_SIG_DOMAIN, anchor_digest)
        if signer is not None
        else None
    )
    return SettlementAnchorCertificate(
        certificate_version=body_cert.certificate_version,
        certificate_id=body_cert.certificate_id,
        anchored_at_utc=body_cert.anchored_at_utc,
        status=body_cert.status,
        ledger_namespace=body_cert.ledger_namespace,
        ledger_digest=body_cert.ledger_digest,
        rails_verified=body_cert.rails_verified,
        anchored_event_count=body_cert.anchored_event_count,
        warehouse_checked=body_cert.warehouse_checked,
        camt053_conservation=body_cert.camt053_conservation,
        fedwire_continuity=body_cert.fedwire_continuity,
        evm_verified_receipts=body_cert.evm_verified_receipts,
        violations=body_cert.violations,
        anchor_digest=anchor_digest,
        signature=sig_dict,
        instant_rail_recalls=body_cert.instant_rail_recalls,
    )
