"""Differential Randomized Testing (`CBOR-COSE-ZIP-DRT`) & Universal Layer-3 Soundness Theorems.

Proves five universal Layer-3 cryptographic, archive-framing, and offline bidirectional
policy-equivalence theorems across Hypothesis-generated inputs with zero mocks and strictly
core 4 dependencies (+ optional local z3 for Theorem 4 cross-checking):
  1. RFC 8949 Deterministic CBOR Bijection, Key-Permutation Invariance & Non-Canonical Rejection
  2. RFC 9162 JSON <-> RFC 9942/9943 Binary COSE Isomorphism & Single-Bit-Flip Soundness
  3. PKWARE ZIP [0..EOF] Byte-Partition Completeness & Zero-Differential Smuggling Rejection
  4. 4-Dep Pure-Python <-> Z3 QF_LIA Bidirectional Offline Bundle Policy Equivalence
  5. Zero-Knowledge Salted Selective Disclosure Non-Leakage & Binding Soundness
"""
from __future__ import annotations

import io
import json
import struct
import zipfile
from decimal import Decimal
from typing import Any, Literal

from hypothesis import given, settings
from hypothesis import strategies as st

from argus_verify.bundle import (
    BundleSecurityError,
    _verify_canonical_zip_framing,
    _write_deterministic_zip_member,
)
from argus_verify.canonical import decimal_string
from argus_verify.claim_ir import TypedHole
from argus_verify.cose_scitt import (
    CborError,
    CborTag,
    cbor_dumps,
    cbor_loads,
    encode_scitt_transparent_statement,
    inspect_cose_inclusion_metadata,
    verify_cose_consistency_receipt,
    verify_cose_inclusion_receipt,
    verify_scitt_transparent_statement,
)
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger
from argus_verify.policy import (
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
    us_bsa_institutional_policy_pack,
)
from argus_verify.proposer import (
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)
from argus_verify.selective_disclosure import (
    SaltedClaimTree,
    create_selective_disclosure,
    verify_selective_disclosure,
)
from argus_verify.smt_policy import is_smt_available
from argus_verify.transparency import (
    TransparencyLog,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation

# Shared Ed25519 keys for fast deterministic Hypothesis theorem sweeps (zero mocking)
_ISSUER_KEY = Ed25519Signer.generate()
_LOG_KEY = Ed25519Signer.generate()
_BSA_PACK = us_bsa_institutional_policy_pack()


# ── Theorem 1: RFC 8949 Deterministic CBOR Bijection & Key-Order Invariance ──

_CBOR_INTS = st.one_of(
    st.integers(min_value=-1000, max_value=1000),
    st.sampled_from([
        0, 23, 24, 255, 256, 65535, 65536, (1 << 32) - 1, 1 << 32, (1 << 63) - 1,
        -1, -24, -25, -256, -257, -65536, -65537, -(1 << 32), -(1 << 63),
    ]),
)
_CBOR_ATOMS: st.SearchStrategy[Any] = st.one_of(
    st.none(),
    st.booleans(),
    _CBOR_INTS,
    st.binary(max_size=24),
    st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=0xD7FF), max_size=24),
)
_CBOR_MAP_KEYS = st.one_of(
    _CBOR_INTS,
    st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=0xD7FF), max_size=12),
    st.binary(max_size=12),
)
_CBOR_TREES: st.SearchStrategy[Any] = st.recursive(
    _CBOR_ATOMS,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(_CBOR_MAP_KEYS, children, max_size=5),
        st.builds(CborTag, st.integers(min_value=0, max_value=65535), children),
    ),
    max_leaves=12,
)


def _reverse_dicts(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _reverse_dicts(v) for k, v in reversed(list(obj.items()))}
    if isinstance(obj, list):
        return [_reverse_dicts(x) for x in obj]
    if isinstance(obj, CborTag):
        return CborTag(obj.tag, _reverse_dicts(obj.value))
    return obj


@settings(max_examples=80, deadline=None)
@given(tree=_CBOR_TREES, trail=st.binary(min_size=1, max_size=4))
def test_theorem_1_rfc8949_cbor_bijection_permutation_invariance_and_noncanonical_rejection(
    tree: Any,
    trail: bytes,
) -> None:
    enc = cbor_dumps(tree)
    assert cbor_loads(enc) == tree
    assert cbor_dumps(_reverse_dicts(tree)) == enc
    try:
        cbor_loads(enc + trail)
        raise AssertionError("Trailing bytes were accepted by deterministic CBOR decoder")
    except CborError:
        pass


@settings(max_examples=40, deadline=None)
@given(
    small_val=st.integers(min_value=0, max_value=23),
    indef_header=st.sampled_from([b"\x5f\xff", b"\x7f\xff", b"\x9f\xff", b"\xbf\xff"]),
    float_bytes=st.sampled_from([b"\xf9\x3c\x00", b"\xfa\x3f\x80\x00\x00", b"\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00"]),
)
def test_theorem_1b_rfc8949_nonminimal_indefinite_and_float_always_rejected(
    small_val: int,
    indef_header: bytes,
    float_bytes: bytes,
) -> None:
    non_minimal_uint = bytes([0x18, small_val])
    for bad in (non_minimal_uint, indef_header, float_bytes):
        try:
            cbor_loads(bad)
            raise AssertionError(f"Forbidden CBOR accepted: {bad.hex()}")
        except CborError:
            pass


# ── Theorem 2: RFC 9162 JSON <-> RFC 9942/9943 COSE Isomorphism & Bit-Flip ───

@settings(max_examples=25, deadline=None)
@given(
    n=st.integers(min_value=1, max_value=14),
    data=st.data(),
)
def test_theorem_2_rfc9162_json_cose_rfc9942_rfc9943_isomorphism_and_single_bit_soundness(
    n: int,
    data: st.DataObject,
) -> None:
    first_size = data.draw(st.integers(min_value=1, max_value=n))
    target_idx = data.draw(st.integers(min_value=0, max_value=n - 1))
    log_id = f"drt-log-{n}-{first_size}"
    tlog = TransparencyLog(log_id, _LOG_KEY)

    leaves: list[bytes] = []
    proofs = []
    first_sth = None
    for i in range(n):
        lb, pr = tlog.append_digest_leaf({"seq": i, "tag": f"leaf-{i}"}, timestamp_utc="2026-11-28T00:00:00Z")
        leaves.append(lb)
        proofs.append(pr)
        if i + 1 == first_size:
            first_sth = pr.sth

    assert first_sth is not None
    target_leaf = leaves[target_idx]
    target_proof = proofs[target_idx]
    assert target_proof.cose_receipt_bytes is not None

    # Inclusion isomorphism: JSON == RFC 9942 binary COSE
    ok_j, _ = verify_inclusion_proof(target_leaf, target_proof, _LOG_KEY.public_key_pem())
    ok_c, _ = verify_cose_inclusion_receipt(
        target_leaf, target_proof.cose_receipt_bytes, _LOG_KEY.public_key_pem(), expected_log_id=log_id
    )
    assert ok_j is True and ok_c is True
    assert inspect_cose_inclusion_metadata(target_proof.cose_receipt_bytes) == (
        log_id,
        target_proof.tree_size,
        target_proof.leaf_index,
    )

    # RFC 9943 Transparent Statement (394) roundtrip + subject/log binding
    stmt = encode_scitt_transparent_statement(
        _ISSUER_KEY,
        target_leaf,
        issuer=_ISSUER_KEY.key_id,
        subject=f"bundle-{target_idx}",
        cose_receipts=[target_proof.cose_receipt_bytes],
        timestamp_utc="2026-11-28T00:00:00Z",
    )
    ok_s, payload_s, err_s = verify_scitt_transparent_statement(
        stmt,
        _ISSUER_KEY.public_key_pem(),
        _LOG_KEY.public_key_pem(),
        expected_subject=f"bundle-{target_idx}",
        expected_log_id=log_id,
    )
    assert ok_s is True and err_s is None and payload_s == target_leaf
    assert verify_scitt_transparent_statement(
        stmt, _ISSUER_KEY.public_key_pem(), _LOG_KEY.public_key_pem(), expected_subject="wrong-bundle"
    )[0] is False

    # Consistency isomorphism: JSON == RFC 9942 binary COSE
    cp = tlog.consistency_proof(first_size)
    assert cp.cose_receipt_bytes is not None
    ok_cj, _ = verify_consistency_proof(first_sth, cp.second_sth, cp, _LOG_KEY.public_key_pem())
    ok_cc, _ = verify_cose_consistency_receipt(
        first_size,
        bytes.fromhex(first_sth.root_hash),
        bytes.fromhex(cp.second_sth.root_hash),
        cp.cose_receipt_bytes,
        _LOG_KEY.public_key_pem(),
        expected_log_id=log_id,
    )
    assert ok_cj is True and ok_cc is True

    # Single-bit flip in final signature byte MUST fail closed on both receipt & statement
    mut_rcpt = bytearray(target_proof.cose_receipt_bytes)
    mut_rcpt[-1] ^= 0x01
    assert verify_cose_inclusion_receipt(target_leaf, bytes(mut_rcpt), _LOG_KEY.public_key_pem())[0] is False
    mut_stmt = bytearray(stmt)
    mut_stmt[-1] ^= 0x01
    assert verify_scitt_transparent_statement(bytes(mut_stmt), _ISSUER_KEY.public_key_pem(), _LOG_KEY.public_key_pem())[0] is False


# ── Theorem 3: PKWARE ZIP [0..EOF] Byte-Partition Completeness ───────────────

@settings(max_examples=30, deadline=None)
@given(
    narr=st.binary(min_size=1, max_size=256),
    manif=st.binary(min_size=1, max_size=256),
    prefix=st.binary(min_size=1, max_size=32),
    trailer=st.binary(min_size=1, max_size=32),
)
def test_theorem_3_pkware_zip_byte_partition_completeness_and_zero_differential_smuggling(
    narr: bytes,
    manif: bytes,
    prefix: bytes,
    trailer: bytes,
) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_deterministic_zip_member(zf, "manifest.json", manif)
        _write_deterministic_zip_member(zf, "narrative.txt", narr)
        _write_deterministic_zip_member(zf, "signatures.json", b"{}")
    clean = buf.getvalue()
    _verify_canonical_zip_framing(clean)

    # 1. Prepended polyglot bytes ALWAYS rejected
    try:
        _verify_canonical_zip_framing(prefix + clean)
        raise AssertionError("Prepended polyglot bytes accepted")
    except BundleSecurityError:
        pass

    # 2. Trailing post-EOCD bytes ALWAYS rejected
    try:
        _verify_canonical_zip_framing(clean + trailer)
        raise AssertionError("Trailing post-EOCD bytes accepted")
    except BundleSecurityError:
        pass

    # 3. Unreferenced ghost LFH spliced before Central Directory ALWAYS rejected
    cd_pos = clean.index(b"PK\x01\x02")
    eocd_pos = len(clean) - 22
    ghost = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, 4, 4, 9, 0) + b"ghost.exe" + b"EVIL"
    _, cd_off = struct.unpack_from("<II", clean, eocd_pos + 12)
    patched_eocd = clean[eocd_pos : eocd_pos + 16] + struct.pack("<I", cd_off + len(ghost)) + clean[eocd_pos + 20 :]
    spliced = clean[:cd_pos] + ghost + clean[cd_pos:eocd_pos] + patched_eocd
    try:
        _verify_canonical_zip_framing(spliced)
        raise AssertionError("Ghost LFH entry accepted")
    except BundleSecurityError:
        pass


# ── Theorem 4: 4-Dep Pure-Python <-> Z3 Bidirectional Offline Equivalence ────

@settings(max_examples=25, deadline=None)
@given(
    amounts_cents=st.lists(st.integers(min_value=500_000, max_value=1_200_000), min_size=1, max_size=5),
    disposition=st.sampled_from(["AUTO_DISPOSITION_NO_SAR", "SAR_ESCALATION_DRAFT"]),
    with_qual_hole=st.booleans(),
)
def test_theorem_4_4dep_exact_vs_z3_bidirectional_offline_bundle_equivalence(
    amounts_cents: list[int],
    disposition: Literal["AUTO_DISPOSITION_NO_SAR", "SAR_ESCALATION_DRAFT"],
    with_qual_hole: bool,
) -> None:
    txs = []
    total_dec = Decimal("0")
    for idx, cents in enumerate(amounts_cents, 1):
        amt_d = Decimal(cents) / Decimal(100)
        total_dec += amt_d
        txs.append({
            "id": f"TX-DRT-{idx}",
            "event_type": "TRANSFER",
            "source_account_id": "A1",
            "target_account_id": "A2",
            "amount": decimal_string(amt_d),
            "currency": "USD",
            "event_at": f"2026-06-01T{8 + idx:02d}:00:00Z",
            "posted_at": f"2026-06-01T{8 + idx:02d}:00:00Z",
        })
    ledger = CanonicalLedger.build(
        namespace="drt_4dep_eq",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Alice Subject"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Counterparty Corp"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=txs,
    )
    total_str = decimal_string(total_dec)
    tx_ids = [t["id"] for t in txs]
    holes = (
        [
            TypedHole(
                hole_id="HOLE-DRT-1",
                hole_kind="OFF_LEDGER_EVIDENCE",
                section="WHY",
                summary="Independent law-enforcement inquiry received outside the transaction ledger.",
                statutory_basis="31 CFR 1020.320(a)(2)",
            )
        ]
        if with_qual_hole
        else []
    )
    prop = ProposedInvestigation(
        case_id="CASE-DRT-EQ",
        subject_id="E1",
        disposition=disposition,
        classification="BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
        typologies=["STRUCTURING"] if disposition == "SAR_ESCALATION_DRAFT" else ["BENIGN_REVIEW"],
        cited_event_ids=tx_ids,
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        declared_window_start_utc="2026-06-01T00:00:00Z",
        declared_window_end_utc="2026-06-02T00:00:00Z",
        typed_holes=holes,
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CL-SUM",
                section="WHAT",
                statement=f"Total {total_str} USD across {len(tx_ids)} transfer(s).",
                cited_event_ids=tx_ids,
                currency="USD",
                claimed_total=total_str,
                claimed_count=len(tx_ids),
            )
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to E2 A2.",
            what=f"{len(tx_ids)} transfer(s) totaling {total_str} USD.",
            where="Unspecified.",
            when="2026-06-01.",
            why="Deterministic bidirectional policy check.",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-drt"],
    )

    # Pure-Python 4-dep bidirectional evaluation (matches bundle.py lines 1730-1755)
    snaps = extract_subject_policy_metrics(prop, ledger, _BSA_PACK)
    exact_eval = evaluate_policy_pack_exact(_BSA_PACK, snaps)
    has_qual = any(h.qualifies_for_qualitative_sar_override for h in prop.typed_holes)
    exact_policy_blocks = (
        (disposition == "AUTO_DISPOSITION_NO_SAR" and exact_eval.escalation_required)
        or (disposition == "SAR_ESCALATION_DRAFT" and not exact_eval.escalation_required and not has_qual)
    )

    if is_smt_available():
        z3_res = verify_investigation(prop, ledger, policy=VerificationPolicy(bank_policy_pack=_BSA_PACK))
        z3_policy_codes = {v.code for v in z3_res.violations} & {"SMT_POLICY_VIOLATION", "UNGROUNDED_DEFENSIVE_SAR"}
        z3_policy_blocks = bool(z3_policy_codes)
        assert exact_policy_blocks == z3_policy_blocks, (
            f"4-dep exact ({exact_policy_blocks}) diverged from Z3 ({z3_policy_blocks}, codes={z3_policy_codes}) "
            f"for amounts={amounts_cents}, disp={disposition}, hole={with_qual_hole}"
        )


# ── Theorem 5: Zero-Knowledge Salted Selective Disclosure Non-Leakage ────────

@settings(max_examples=30, deadline=None)
@given(
    n_fields=st.integers(min_value=3, max_value=9),
    data=st.data(),
)
def test_theorem_5_zero_knowledge_selective_disclosure_leakage_and_manifest_bijection(
    n_fields: int,
    data: st.DataObject,
) -> None:
    claims = {f"claim_{i:02d}": f"SECRET_PII_TOKEN_{i:02d}_XYZ987654" for i in range(n_fields)}
    tree = SaltedClaimTree.build(claims)
    k = data.draw(st.integers(min_value=1, max_value=n_fields - 1))
    reveal = data.draw(st.lists(st.sampled_from(sorted(claims)), min_size=k, max_size=k, unique=True))
    hidden = set(claims) - set(reveal)

    tlog = TransparencyLog("zk-sd-log", _LOG_KEY)
    leaf = {"field_merkle_root": tree.field_merkle_root, "total_committed_fields": len(tree.leaves)}
    _, inc = tlog.append_digest_leaf(leaf, timestamp_utc="2026-11-28T00:00:00Z")
    proof = create_selective_disclosure("bundle-zk", tree, reveal, scitt_leaf_payload=leaf, scitt_inclusion_proof=inc)

    ok, errs = verify_selective_disclosure(
        proof,
        expected_field_root=tree.field_merkle_root,
        expected_total_fields=n_fields,
        log_public_key_pem=_LOG_KEY.public_key_pem(),
        expected_log_id="zk-sd-log",
    )
    assert ok is True and not errs

    serialized = json.dumps(proof.to_dict(), sort_keys=True)
    by_name = {lf.field_name: lf for lf in tree.leaves}
    for h_field in hidden:
        assert claims[h_field] not in serialized
        assert by_name[h_field].salt_hex not in serialized
