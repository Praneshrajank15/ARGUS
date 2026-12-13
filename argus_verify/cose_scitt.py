"""Pure-stdlib RFC 8949 Deterministic CBOR, RFC 9052/9964 COSE_Sign1 (EdDSA -8 & ML-DSA-65 -49), and RFC 9942/9943 SCITT."""
from __future__ import annotations

import hashlib
import struct
from datetime import UTC, datetime
from typing import Any, NamedTuple

from . import crypto as _cr
from .canonical import parse_utc_timestamp
from .crypto import verify_ed25519_raw_bytes

COSE_SIGN1_TAG, COSE_ALG_EDDSA, COSE_ALG_ML_DSA_65, VDS_RFC9162_SHA256, VDP_INCLUSION_PROOF, VDP_CONSISTENCY_PROOF = 18, -8, -49, 1, -1, -2
COSE_HDR_ALG, COSE_HDR_CRIT, COSE_HDR_CONTENT_TYPE, COSE_HDR_KID, COSE_HDR_CWT_CLAIMS, COSE_HDR_RECEIPTS, COSE_HDR_VDS, COSE_HDR_VDP = 1, 2, 3, 4, 15, 394, 395, 396
_SUPPORTED_COSE_ALGS, _KNOWN_CRIT, _PROTECTED_ONLY, _MAX_CBOR_BYTES, _MAX_CBOR_DEPTH = frozenset({-8, -49}), frozenset({1, 2, 3, 4, 15, 395}), frozenset({1, 2, 15, 395}), 1_048_576, 32
_ARG_WIDTHS = {24: (1, "!B", 24), 25: (2, "!H", 0x100), 26: (4, "!I", 0x10000), 27: (8, "!Q", 0x100000000)}
class CborError(ValueError):
    """Malformed, non-deterministic, floating-point, or indefinite-length CBOR."""
class CborTag(NamedTuple):
    tag: int; value: Any  # noqa: E702
def _enc_head(major: int, val: int) -> bytes:
    if not (0 <= val <= 0xFFFFFFFFFFFFFFFF):
        raise CborError(f"CBOR integer out of 64-bit bounds: {val}")
    return bytes([(major << 5) | val]) if val < 24 else next(struct.pack(f, (major << 5) | c, val) for c, lim, f in ((24, 0xFF, "!BB"), (25, 0xFFFF, "!BH"), (26, 0xFFFFFFFF, "!BI"), (27, 0xFFFFFFFFFFFFFFFF, "!BQ")) if val <= lim)
def cbor_dumps(obj: Any, *, _depth: int = 0) -> bytes:
    if _depth > _MAX_CBOR_DEPTH or isinstance(obj, float):
        raise CborError("CBOR depth limit exceeded or forbidden float")
    if obj is None or isinstance(obj, (bool, int)):
        return b"\xf6" if obj is None else (b"\xf5" if obj is True else (b"\xf4" if obj is False else (_enc_head(0, obj) if obj >= 0 else _enc_head(1, -1 - obj))))
    if isinstance(obj, (bytes, bytearray, str)):
        raw = obj.encode("utf-8") if isinstance(obj, str) else bytes(obj)
        return _enc_head(3 if isinstance(obj, str) else 2, len(raw)) + raw
    if isinstance(obj, (CborTag, list, tuple)):
        return (_enc_head(6, obj.tag) + cbor_dumps(obj.value, _depth=_depth + 1)) if isinstance(obj, CborTag) else (_enc_head(4, len(obj)) + b"".join(cbor_dumps(x, _depth=_depth + 1) for x in obj))
    if isinstance(obj, dict):
        pairs = sorted((cbor_dumps(k, _depth=_depth + 1), cbor_dumps(v, _depth=_depth + 1)) for k, v in obj.items())
        if len({k for k, _ in pairs}) != len(pairs):
            raise CborError("Duplicate encoded CBOR map key")
        return _enc_head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise CborError(f"Unsupported CBOR type: {type(obj).__name__}")
def _dec_item(buf: bytes, pos: int, depth: int) -> tuple[Any, int]:
    if depth > _MAX_CBOR_DEPTH or pos >= len(buf):
        raise CborError("CBOR depth exceeded or unexpected EOF")
    ib, pos = buf[pos], pos + 1
    major, ai = ib >> 5, ib & 0x1F
    if major == 7:
        if ai not in (20, 21, 22):
            raise CborError(f"Unsupported simple value or forbidden CBOR float (ai={ai})")
        return (False, True, None)[ai - 20], pos
    arg = ai
    if ai >= 24:
        if ai not in _ARG_WIDTHS or pos + _ARG_WIDTHS[ai][0] > len(buf) or (arg := int(struct.unpack_from(_ARG_WIDTHS[ai][1], buf, pos)[0])) < _ARG_WIDTHS[ai][2]:
            raise CborError(f"Non-canonical, truncated, or indefinite-length CBOR argument (ai={ai})")
        pos += _ARG_WIDTHS[ai][0]
    if major < 4:
        if major >= 2 and pos + arg > len(buf):
            raise CborError("Truncated CBOR byte/text string")
        return (arg if major == 0 else (-1 - arg if major == 1 else (buf[pos : pos + arg] if major == 2 else buf[pos : pos + arg].decode("utf-8")))), (pos + arg if major >= 2 else pos)
    if (major == 4 and arg > len(buf) - pos) or (major == 5 and arg * 2 > len(buf) - pos):
        raise CborError("CBOR container length exceeds remaining bytes")
    if major == 4:
        arr: list[Any] = []
        for _ in range(arg):
            item, pos = _dec_item(buf, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out: dict[Any, Any] = {}
        prev_raw: bytes | None = None
        for _ in range(arg):
            k_start, (k, pos) = pos, _dec_item(buf, pos, depth + 1)
            k_raw = buf[k_start:pos]
            if prev_raw is not None and k_raw <= prev_raw:
                raise CborError("Non-canonical or duplicate CBOR map key ordering")
            if isinstance(k, bool) or not isinstance(k, (int, str, bytes)):
                raise CborError("Unsupported CBOR map key type")
            prev_raw, (out[k], pos) = k_raw, _dec_item(buf, pos, depth + 1)
        return out, pos
    return CborTag(arg, (res := _dec_item(buf, pos, depth + 1))[0]), res[1]
def cbor_loads(data: bytes) -> Any:
    try:
        val, end = _dec_item(data, 0, 0) if (0 < len(data) <= _MAX_CBOR_BYTES) else (None, -1)
    except UnicodeDecodeError as exc:
        raise CborError(f"Invalid UTF-8 in CBOR text string: {exc}") from None
    if end != len(data):
        raise CborError("Empty, oversized, or trailing bytes in deterministic CBOR payload")
    return val
def encode_cose_sign1(protected: dict[int, Any], unprotected: dict[int, Any], payload: bytes | None, signer: Any, *, detached_payload: bytes | None = None, external_aad: bytes = b"") -> bytes:
    alg, prot_bstr = protected.get(COSE_HDR_ALG), cbor_dumps(protected)
    sig_struct = cbor_dumps(["Signature1", prot_bstr, external_aad, payload if payload is not None else (detached_payload or b"")])
    try:
        sig = _cr.sign_cose_sig_structure(int(alg) if isinstance(alg, int) and not isinstance(alg, bool) else 0, signer, sig_struct)
    except _cr.CryptoError as exc:
        raise CborError(str(exc)) from None
    return cbor_dumps(CborTag(COSE_SIGN1_TAG, [prot_bstr, unprotected, payload, sig]))
def _unpack_sign1(cose_bytes: bytes) -> tuple[bytes, dict[Any, Any], dict[Any, Any], bytes | None, bytes, str | None] | str:
    try:
        obj = cbor_loads(cose_bytes)
        if not (isinstance(obj, CborTag) and obj.tag == COSE_SIGN1_TAG and isinstance(obj.value, list) and len(obj.value) == 4 and isinstance(obj.value[0], bytes) and isinstance(obj.value[1], dict) and isinstance(obj.value[3], bytes) and (obj.value[2] is None or isinstance(obj.value[2], bytes))):
            return "Invalid tagged COSE_Sign1 (#6.18)"
        prot, unprot = cbor_loads(obj.value[0]), obj.value[1]
        if not isinstance(prot, dict) or prot.get(COSE_HDR_ALG) not in _SUPPORTED_COSE_ALGS:
            return "COSE_Sign1 protected header missing supported alg (-8 EdDSA or -49 ML-DSA-65)"
        if (set(prot) & set(unprot)) or (_PROTECTED_ONLY & set(unprot)):
            return "COSE_Sign1 duplicate or protected-only header in unprotected map"
        if COSE_HDR_CRIT in prot and (not isinstance(prot[COSE_HDR_CRIT], list) or not prot[COSE_HDR_CRIT] or any(type(x) not in (int, str) or x not in prot or x not in _KNOWN_CRIT for x in prot[COSE_HDR_CRIT])):
            return "COSE_Sign1 contains unsupported or invalid crit(2) header"
        raw_kid = prot.get(COSE_HDR_KID, unprot.get(COSE_HDR_KID))
        if (COSE_HDR_KID in prot or COSE_HDR_KID in unprot) and (not isinstance(raw_kid, bytes) or not raw_kid):
            return "COSE_Sign1 kid(4) must be a non-empty bstr"
        return obj.value[0], prot, unprot, obj.value[2], obj.value[3], (raw_kid.decode("utf-8") if isinstance(raw_kid, bytes) else None)
    except Exception as exc:
        return f"Malformed COSE_Sign1 CBOR: {exc}"
def inspect_cose_algorithm(cose_bytes: bytes) -> int | None:
    return int(alg) if not isinstance((u := _unpack_sign1(cose_bytes)), str) and isinstance((alg := u[1].get(COSE_HDR_ALG)), int) and not isinstance(alg, bool) else None
def verify_cose_sign1(cose_bytes: bytes, public_key_pem: bytes, *, detached_payload: bytes | None = None, external_aad: bytes = b"", allow_pqc_downgrade: bool = False) -> tuple[bool, dict[Any, Any], dict[Any, Any], bytes | None, str | None]:
    if isinstance((unpacked := _unpack_sign1(cose_bytes)), str):
        return False, {}, {}, None, unpacked
    prot_bstr, prot, unprot, wire_payload, sig, kid_str = unpacked
    if wire_payload is not None and detached_payload is not None and wire_payload != detached_payload:
        return False, prot, unprot, wire_payload, "COSE_Sign1 attached payload diverges from detached payload"
    signed_payload = wire_payload if wire_payload is not None else (detached_payload or b"")
    if prot.get(COSE_HDR_ALG) == COSE_ALG_ML_DSA_65:
        ok_ml, err_ml = _cr.verify_mldsa65_raw_bytes(public_key_pem, cbor_dumps(["Signature1", prot_bstr, external_aad, signed_payload]), sig, expected_key_id=kid_str, context=b"")
        return ok_ml, prot, unprot, wire_payload, err_ml
    if not allow_pqc_downgrade and _cr.has_mldsa65_public_key(public_key_pem):
        return False, prot, unprot, wire_payload, "COSE_Sign1 PQC downgrade rejected: ML-DSA-65 public key requires RFC 9964 alg=-49"
    ok, err = verify_ed25519_raw_bytes(public_key_pem, cbor_dumps(["Signature1", prot_bstr, external_aad, signed_payload]), sig, expected_key_id=kid_str)
    return ok, prot, unprot, wire_payload, err
def _extract_vdp(prot: dict[Any, Any], unprot: dict[Any, Any], label: int, expected_log_id: str | None) -> tuple[int, int, list[bytes]] | str:
    if prot.get(COSE_HDR_VDS) != VDS_RFC9162_SHA256 or (expected_log_id is not None and (not isinstance(prot.get(COSE_HDR_CWT_CLAIMS), dict) or prot[COSE_HDR_CWT_CLAIMS].get(1) != expected_log_id)):
        return "COSE receipt vds!=1 or CWT issuer (log_id) mismatch"
    try:
        proofs = unprot[COSE_HDR_VDP].get(label) if isinstance(unprot.get(COSE_HDR_VDP), dict) else None
        arr = cbor_loads(proofs[0]) if isinstance(proofs, list) and proofs and isinstance(proofs[0], bytes) else None
    except Exception as exc:
        return f"Malformed RFC 9942 vdp(396) proof: {exc}"
    return (arr[0], arr[1], arr[2]) if (isinstance(arr, list) and len(arr) == 3 and type(arr[0]) is int and type(arr[1]) is int and isinstance(arr[2], list) and all(isinstance(h, bytes) and len(h) == 32 for h in arr[2])) else "Invalid RFC 9942 vdp(396) proof tuple"
def inspect_cose_inclusion_metadata(receipt_bytes: bytes) -> tuple[str | None, int, int] | None:
    if isinstance((u := _unpack_sign1(receipt_bytes)), str) or isinstance((v := _extract_vdp(u[1], u[2], VDP_INCLUSION_PROOF, None)), str):
        return None
    return (u[1][COSE_HDR_CWT_CLAIMS].get(1) if isinstance(u[1].get(COSE_HDR_CWT_CLAIMS), dict) and isinstance(u[1][COSE_HDR_CWT_CLAIMS].get(1), str) else None), v[0], v[1]
def extract_cose_scitt_receipt_metadata(receipt_bytes: bytes) -> dict[str, Any] | None:
    """Extract COSE kid, alg, CWT log_id/iat timestamp, and RFC 9162 (tree_size, leaf_index) in Stratum S0."""
    if isinstance((u := _unpack_sign1(receipt_bytes)), str) or isinstance((v := _extract_vdp(u[1], u[2], VDP_INCLUSION_PROOF, None)), str):
        return None
    cwt = u[1].get(COSE_HDR_CWT_CLAIMS)
    log_id = cwt.get(1) if isinstance(cwt, dict) and isinstance(cwt.get(1), str) else None
    raw_iat = cwt.get(6) if isinstance(cwt, dict) else None
    ts_utc: str | None = None
    if isinstance(raw_iat, int) and not isinstance(raw_iat, bool):
        try:
            ts_utc = datetime.fromtimestamp(raw_iat, tz=UTC).isoformat()
        except (OSError, OverflowError, ValueError):
            ts_utc = None
    return {"kid": u[5], "alg": u[1].get(COSE_HDR_ALG), "log_id": log_id, "tree_size": v[0], "leaf_index": v[1], "timestamp_utc": ts_utc}
def _rfc9162_walk(fn: int, sn: int, r1: bytes, r2: bytes | None, nodes: list[bytes]) -> tuple[bytes, bytes | None] | None:
    for p in nodes:
        if sn == 0:
            return None
        left = (fn & 1) == 1 or fn == sn
        r1, r2 = (hashlib.sha256(b"\x01" + p + r1).digest() if left else (r1 if r2 is not None else hashlib.sha256(b"\x01" + r1 + p).digest())), (hashlib.sha256(b"\x01" + (p + r2 if left else r2 + p)).digest() if r2 is not None else None)
        while left and fn > 0 and (fn & 1) == 0:
            fn, sn = fn >> 1, sn >> 1
        fn, sn = fn >> 1, sn >> 1
    return (r1, r2) if sn == 0 else None
def _encode_vdp(signer: Any, log_id: str, label: int, a: int, b: int, root: bytes, path: list[bytes], ts: str | None) -> bytes:
    if not ((0 <= b < a) if label == VDP_INCLUSION_PROOF else (0 < a <= b)) or len(root) != 32 or any(len(h) != 32 for h in path):
        raise CborError("Invalid RFC 9162 receipt dimensions or hash length")
    alg, kid = _cr.resolve_cose_signer_alg_and_kid(signer)
    return encode_cose_sign1({COSE_HDR_ALG: alg, COSE_HDR_KID: kid.encode("utf-8"), COSE_HDR_CWT_CLAIMS: {1: log_id, 6: int((parse_utc_timestamp(ts) if ts else datetime.now(UTC)).timestamp())}, COSE_HDR_VDS: VDS_RFC9162_SHA256}, {COSE_HDR_VDP: {label: [cbor_dumps([a, b, path])]}}, None, signer, detached_payload=root)
def encode_cose_inclusion_receipt(signer: Any, *, log_id: str, tree_size: int, leaf_index: int, root_hash_bytes: bytes, audit_path_bytes: list[bytes], timestamp_utc: str | None = None) -> bytes:
    return _encode_vdp(signer, log_id, VDP_INCLUSION_PROOF, tree_size, leaf_index, root_hash_bytes, audit_path_bytes, timestamp_utc)
def encode_cose_consistency_receipt(signer: Any, *, log_id: str, first_size: int, second_size: int, second_root_bytes: bytes, consistency_path_bytes: list[bytes], timestamp_utc: str | None = None) -> bytes:
    return _encode_vdp(signer, log_id, VDP_CONSISTENCY_PROOF, first_size, second_size, second_root_bytes, consistency_path_bytes, timestamp_utc)
def _walk_cose_inclusion(entry_bytes: bytes, receipt_bytes: bytes, expected_log_id: str | None = None) -> tuple[bytes, None] | tuple[None, str]:
    vdp = unpacked if isinstance((unpacked := _unpack_sign1(receipt_bytes)), str) else _extract_vdp(unpacked[1], unpacked[2], VDP_INCLUSION_PROOF, expected_log_id)
    if isinstance(vdp, str) or not (0 <= vdp[1] < vdp[0]):
        return None, (vdp if isinstance(vdp, str) else "Invalid tree_size or leaf_index")
    tree_size, leaf_index, path_nodes = vdp
    fn, sn, r = leaf_index, tree_size - 1, hashlib.sha256(b"\x00" + entry_bytes).digest()
    walked = _rfc9162_walk(fn, sn, r, None, path_nodes)
    return (walked[0], None) if walked is not None else (None, "invalid inclusion path")
def compute_cose_inclusion_root_hex(entry_bytes: bytes, receipt_bytes: bytes) -> str | None:
    """Reconstruct the 32-byte RFC 9162 Merkle root hex from `entry_bytes` and a COSE inclusion receipt."""
    root_bytes, _ = _walk_cose_inclusion(entry_bytes, receipt_bytes, expected_log_id=None)
    return root_bytes.hex() if root_bytes is not None else None
def verify_cose_inclusion_receipt(entry_bytes: bytes, receipt_bytes: bytes, log_public_key_pem: bytes, *, expected_log_id: str | None = None) -> tuple[bool, str | None]:
    root_bytes, walk_err = _walk_cose_inclusion(entry_bytes, receipt_bytes, expected_log_id=expected_log_id)
    if root_bytes is None:
        return False, f"COSE_Sign1 receipt verification failed: {walk_err}"
    ok, _, _, _, err = verify_cose_sign1(receipt_bytes, log_public_key_pem, detached_payload=root_bytes)
    return (True, None) if ok else (False, f"COSE_Sign1 receipt verification failed: {err}")
def verify_cose_consistency_receipt(first_size: int, first_root_bytes: bytes, second_root_bytes: bytes, receipt_bytes: bytes, log_public_key_pem: bytes, *, expected_log_id: str | None = None) -> tuple[bool, str | None]:
    ok, prot, unprot, _, err = verify_cose_sign1(receipt_bytes, log_public_key_pem, detached_payload=second_root_bytes)
    vdp = _extract_vdp(prot, unprot, VDP_CONSISTENCY_PROOF, expected_log_id) if ok else f"COSE consistency signature failed: {err}"
    if isinstance(vdp, str) or vdp[0] != first_size or not (0 < vdp[0] <= vdp[1]):
        return False, vdp if isinstance(vdp, str) else "Invalid consistency tree sizes"
    sz1, sz2, nodes = vdp
    if sz1 == sz2 or not nodes:
        return (True, None) if (sz1 == sz2 and not nodes and first_root_bytes == second_root_bytes) else (False, "Invalid consistency proof bounds or equivocation")
    path, fn, sn = ([first_root_bytes, *nodes] if (sz1 & (sz1 - 1)) == 0 else list(nodes)), sz1 - 1, sz2 - 1
    while (fn & 1) == 1:
        fn, sn = fn >> 1, sn >> 1
    walked = _rfc9162_walk(fn, sn, path[0], path[0], path[1:])
    return (True, None) if (walked is not None and walked[0] == first_root_bytes and walked[1] == second_root_bytes) else (False, "RFC 9162 consistency reconstruction failed")
def encode_scitt_transparent_statement(issuer_signer: Any, payload_bytes: bytes, *, issuer: str, subject: str, cose_receipts: list[bytes], content_type: str = "application/argus.audit-receipt+json", timestamp_utc: str | None = None) -> bytes:
    if not payload_bytes or not cose_receipts or any(not isinstance(r, bytes) or not r for r in cose_receipts):
        raise CborError("RFC 9943 Transparent Statement requires non-empty payload and >=1 COSE receipt")
    alg, kid = _cr.resolve_cose_signer_alg_and_kid(issuer_signer)
    return encode_cose_sign1({COSE_HDR_ALG: alg, COSE_HDR_CONTENT_TYPE: content_type, COSE_HDR_KID: kid.encode("utf-8"), COSE_HDR_CWT_CLAIMS: {1: issuer, 2: subject, 6: int((parse_utc_timestamp(timestamp_utc) if timestamp_utc else datetime.now(UTC)).timestamp())}}, {COSE_HDR_RECEIPTS: list(cose_receipts)}, payload_bytes, issuer_signer)
def verify_scitt_transparent_statement(statement_bytes: bytes, issuer_public_key_pem: bytes, log_public_key_pem: bytes, *, expected_subject: str | None = None, expected_log_id: str | None = None) -> tuple[bool, bytes | None, str | None]:
    ok, prot, unprot, payload, err = verify_cose_sign1(statement_bytes, issuer_public_key_pem)
    cwt, receipts = prot.get(COSE_HDR_CWT_CLAIMS), unprot.get(COSE_HDR_RECEIPTS)
    if not ok or payload is None or not (isinstance(cwt, dict) and isinstance(cwt.get(1), str) and isinstance(cwt.get(2), str) and (expected_subject is None or cwt.get(2) == expected_subject)):
        return False, None, f"RFC 9943 Signed Statement failed: {err or 'invalid payload or CWT iss/sub'}"
    if not isinstance(receipts, list) or not receipts or any(not isinstance(r, bytes) for r in receipts):
        return False, None, "RFC 9943 Transparent Statement missing unprotected receipts(394)"
    for rcpt in receipts:
        if not (res := verify_cose_inclusion_receipt(payload, rcpt, log_public_key_pem, expected_log_id=expected_log_id))[0]:
            return False, None, f"RFC 9943 embedded receipt(394) invalid: {res[1]}"
    return True, payload, None
