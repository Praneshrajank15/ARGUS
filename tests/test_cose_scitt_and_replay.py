"""Zero-mock Layer-3 tests: RFC 8949 CBOR, RFC 9052/9942 COSE SCITT, Hardened Deterministic .zip,
BUG_8/BUG_9/BUG_13/BUG_14 fixes, O(1) JsonlFileLogStore, AgentDelegation & <2-hr Cohort Replay."""
from __future__ import annotations

import json
import os
import sqlite3
import struct
import subprocess
import sys
import time
import warnings
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.bundle import (
    RECEIPT_DIGEST_DOMAIN,
    BundleError,
    BundleSecurityError,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    compute_bundle_payload_digest,
    read_hardened_bundle_zip,
    sign_approval_envelope,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import canonical_digest, canonical_json, sha256_hex, uuid7_from_digest
from argus_verify.claim_ir import TypedHole
from argus_verify.cose_scitt import (
    COSE_ALG_EDDSA,
    COSE_HDR_ALG,
    COSE_HDR_CRIT,
    COSE_HDR_KID,
    COSE_HDR_VDP,
    COSE_HDR_VDS,
    COSE_SIGN1_TAG,
    VDP_INCLUSION_PROOF,
    CborError,
    CborTag,
    cbor_dumps,
    cbor_loads,
    encode_cose_consistency_receipt,
    encode_cose_inclusion_receipt,
    encode_cose_sign1,
    encode_scitt_transparent_statement,
    verify_cose_consistency_receipt,
    verify_cose_inclusion_receipt,
    verify_cose_sign1,
    verify_scitt_transparent_statement,
)
from argus_verify.crypto import (
    BUNDLE_SIG_DOMAIN,
    RECEIPT_SIG_DOMAIN,
    Ed25519Signer,
    verify_ed25519_raw_bytes,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.policy import amlworld_tuned_policy_pack, us_bsa_institutional_policy_pack
from argus_verify.proposer import (
    AgentDelegation,
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)
from argus_verify.replay import (
    HistoricalCohortCase,
    ReplayError,
    export_mlro_override_fixture,
    load_historical_cohort_csv,
    normalize_legacy_disposition,
    replay_historical_cohort,
    replay_override_fixtures,
    verify_mlro_override_fixture,
)
from argus_verify.selective_disclosure import (
    DisclosedFieldProof,
    SaltedClaimTree,
    SaltedFieldLeaf,
    SelectiveDisclosureProof,
    create_selective_disclosure,
    verify_salted_claim_tree,
    verify_selective_disclosure,
)
from argus_verify.server import create_sidecar_app
from argus_verify.smt_policy import SMTUnavailableError, is_smt_available
from argus_verify.sql_proof import SQLAuditConfig, audit_sql_query
from argus_verify.transparency import (
    ConsistencyProof,
    JsonlFileLogStore,
    TransparencyError,
    TransparencyLog,
)
from argus_verify.verifier import VerificationPolicy
from benchmarks.amlworld_benchmark import build_clean_proposal

REPO_ROOT = Path(__file__).resolve().parent.parent

requires_smt = pytest.mark.skipif(not is_smt_available(), reason="z3-solver not installed")


def _coffee_ledger_and_proposal(
    disposition: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR", "ESCALATE_HUMAN_REVIEW"] = "SAR_ESCALATION_DRAFT",
) -> tuple[CanonicalLedger, ProposedInvestigation]:
    ledger = CanonicalLedger.build(
        namespace="coffee_retail_ns",
        entities=[
            {"id": "ENT-CUST", "entity_type": "PERSON", "name": "Alice Retail"},
            {"id": "ENT-CAFE", "entity_type": "BUSINESS", "name": "Corner Coffee Roasters"},
        ],
        accounts=[
            {"id": "ACCT-CUST", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CAFE", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-C1", "entity_id": "ENT-CUST", "account_id": "ACCT-CUST", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-C2", "entity_id": "ENT-CAFE", "account_id": "ACCT-CAFE", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-COFFEE-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-CUST",
                "target_account_id": "ACCT-CAFE",
                "amount": "5.00",
                "currency": "USD",
                "event_at": "2026-06-01T08:15:00Z",
                "posted_at": "2026-06-01T08:15:00Z",
            }
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-COFFEE-01",
        subject_id="ENT-CUST",
        disposition=disposition,
        classification="BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
        typologies=["STRUCTURING"],
        proposer_model="legacy-tms-v1",
        cited_event_ids=["TX-COFFEE-1"],
        cited_entity_ids=["ENT-CUST", "ENT-CAFE"],
        cited_account_ids=["ACCT-CUST", "ACCT-CAFE"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-C1",
                section="WHAT",
                statement="Single USD transfer totals 5.",
                cited_event_ids=["TX-COFFEE-1"],
                currency="USD",
                claimed_total="5",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="Subject ENT-CUST (Alice Retail) paid ENT-CAFE (Corner Coffee Roasters).",
            what="Single payment TX-COFFEE-1 for USD 5.",
            where="Not provided in source records.",
            when="2026-06-01T08:15:00+00:00 UTC.",
            why="Routine coffee purchase review.",
            how="Deterministic ledger check.",
        ),
        contributors=["legacy-analyst-1"],
    )
    return ledger, prop


def _structuring_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="structuring_replay_ns",
        entities=[
            {"id": "ENT-S1", "entity_type": "BUSINESS", "name": "Apex Shell Trading LLC"},
            {"id": "ENT-S2", "entity_type": "BUSINESS", "name": "Offshore Receiving Corp"},
        ],
        accounts=[
            {"id": "ACCT-S1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-S2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-S1", "entity_id": "ENT-S1", "account_id": "ACCT-S1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-S2", "entity_id": "ENT-S2", "account_id": "ACCT-S2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-STR-1", "event_type": "TRANSFER", "source_account_id": "ACCT-S1", "target_account_id": "ACCT-S2",
                "amount": "9500.00", "currency": "USD", "event_at": "2026-05-01T10:00:00Z", "posted_at": "2026-05-01T10:00:00Z",
            },
            {
                "id": "TX-STR-2", "event_type": "TRANSFER", "source_account_id": "ACCT-S1", "target_account_id": "ACCT-S2",
                "amount": "9600.00", "currency": "USD", "event_at": "2026-05-01T12:00:00Z", "posted_at": "2026-05-01T12:00:00Z",
            },
            {
                "id": "TX-STR-3", "event_type": "TRANSFER", "source_account_id": "ACCT-S1", "target_account_id": "ACCT-S2",
                "amount": "9400.00", "currency": "USD", "event_at": "2026-05-01T14:00:00Z", "posted_at": "2026-05-01T14:00:00Z",
            },
        ],
    )


def _compiled_policy_scitt_bundle(tmp_path: Path) -> tuple[Path, Any, Ed25519Signer, Ed25519Signer, Ed25519Signer]:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    compiler = Ed25519Signer.generate()
    reviewer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("layer3-test-log", log_signer)
    pack = amlworld_tuned_policy_pack()
    bundle = compile_signed_bundle(
        prop,
        case.ledger,
        compiler,
        policy=VerificationPolicy(bank_policy_pack=pack) if is_smt_available() else None,
        transparency_log=tlog,
        compiled_at_utc="2026-11-28T10:00:00Z",
    )
    zpath = write_bundle_zip(bundle, tmp_path / "clean_bundle.zip")
    return zpath, bundle, compiler, reviewer, log_signer


def _build_policy_pinned_scitt_zip_for_4dep_offline(
    tmp_path: Path,
) -> tuple[Path, Any, Ed25519Signer, Ed25519Signer, Ed25519Signer]:
    """Construct a policy_pack.json + SCITT COSE signed bundle .zip without importing z3."""
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    compiler = Ed25519Signer.generate()
    reviewer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("layer3-test-log", log_signer)
    pack = amlworld_tuned_policy_pack()
    compiled_at = "2026-11-28T10:00:00Z"

    base = compile_signed_bundle(
        prop,
        case.ledger,
        compiler,
        policy=None,
        compiled_at_utc=compiled_at,
    )
    p_bytes = canonical_json(pack.model_dump(mode="json"))
    p_sha = sha256_hex(p_bytes)
    p_digest = pack.policy_digest()

    manifest = dict(base.manifest)
    manifest["policy"] = {
        "policy_id": pack.policy_id,
        "policy_version": pack.policy_version,
        "policy_digest": p_digest,
        "policy_pack_sha256": p_sha,
    }
    manifest["verification"] = {**manifest["verification"], "policy_digest": p_digest}
    manifest_bytes = canonical_json(manifest)
    narrative_hash = sha256_hex(base.narrative_bytes)
    manifest_hash = sha256_hex(manifest_bytes)
    fincen_hash = sha256_hex(base.fincen_xml_bytes) if base.fincen_xml_bytes is not None else None
    payload_digest = compute_bundle_payload_digest(narrative_hash, manifest_hash, fincen_hash)
    bundle_id = uuid7_from_digest(compiled_at, payload_digest)

    sd_claims = {leaf.field_name: leaf.value for leaf in base.claim_tree.leaves}
    sd_claims["bundle_id"] = bundle_id
    sd_claims["payload_digest"] = payload_digest
    sd_claims["policy_digest"] = p_digest
    claim_tree = SaltedClaimTree.build(sd_claims)
    salts_bytes = canonical_json(claim_tree.to_salts_dict())

    signatures = {
        **base.signatures,
        "bundle_id": bundle_id,
        "payload_digest": payload_digest,
        "manifest_sha256": manifest_hash,
        "policy_digest": p_digest,
        "policy_pack_sha256": p_sha,
        "field_merkle_root": claim_tree.field_merkle_root,
        "total_committed_fields": len(claim_tree.leaves),
        "compiler_signature": {
            "algorithm": compiler.algorithm,
            "key_id": compiler.key_id,
            "domain": BUNDLE_SIG_DOMAIN.decode("ascii"),
            "signed_digest": payload_digest,
            "signature_b64": compiler.sign_digest(BUNDLE_SIG_DOMAIN, payload_digest),
        },
    }
    signatures_bytes = canonical_json(signatures)

    rcpt_body = {k: v for k, v in base.audit_receipt.items() if k not in ("receipt_digest", "receipt_signature")}
    rcpt_body["bundle_id"] = bundle_id
    rcpt_body["payload_digest"] = payload_digest
    rcpt_body["policy_digest"] = p_digest
    rcpt_body["field_merkle_root"] = claim_tree.field_merkle_root
    rcpt_body["total_committed_fields"] = len(claim_tree.leaves)
    rd = canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
    audit_receipt = {
        **rcpt_body,
        "receipt_digest": rd,
        "receipt_signature": {
            "algorithm": compiler.algorithm,
            "key_id": compiler.key_id,
            "domain": RECEIPT_SIG_DOMAIN.decode("ascii"),
            "signed_digest": rd,
            "signature_b64": compiler.sign_digest(RECEIPT_SIG_DOMAIN, rd),
        },
    }
    audit_receipt_bytes = canonical_json(audit_receipt)
    _, inc = tlog.append_digest_leaf(audit_receipt, timestamp_utc=compiled_at)
    assert inc.cose_receipt_bytes is not None
    stmt_bytes = encode_scitt_transparent_statement(
        compiler,
        audit_receipt_bytes,
        issuer=compiler.key_id,
        subject=bundle_id,
        cose_receipts=[inc.cose_receipt_bytes],
        timestamp_utc=compiled_at,
    )
    sealed = replace(
        base,
        bundle_id=bundle_id,
        payload_digest=payload_digest,
        field_merkle_root=claim_tree.field_merkle_root,
        manifest_bytes=manifest_bytes,
        signatures_bytes=signatures_bytes,
        audit_receipt_bytes=audit_receipt_bytes,
        salts_bytes=salts_bytes,
        manifest=manifest,
        signatures=signatures,
        audit_receipt=audit_receipt,
        claim_tree=claim_tree,
        scitt_inclusion_proof=inc,
        policy_digest=p_digest,
        policy_pack_bytes=p_bytes,
        scitt_cose_bytes=inc.cose_receipt_bytes,
        scitt_statement_bytes=stmt_bytes,
    )
    zpath = write_bundle_zip(sealed, tmp_path / "clean_bundle_4dep.zip")
    return zpath, sealed, compiler, reviewer, log_signer


# ── 1. Pure-Stdlib RFC 8949 CBOR + RFC 9052 COSE_Sign1 + RFC 9942 SCITT ──────


def test_cose_scitt_module_strictly_under_200_loc_and_zero_extra_deps() -> None:
    lines = (REPO_ROOT / "argus_verify" / "cose_scitt.py").read_text(encoding="utf-8").splitlines()
    assert len(lines) < 200, f"cose_scitt.py exceeded 200 LOC budget: {len(lines)} lines"
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "cbor2" not in pyproject
    assert "pycose" not in pyproject


def test_rfc8949_core_deterministic_cbor_roundtrip_and_canonical_ordering() -> None:
    samples: list[Any] = [
        0, 23, 24, 255, 256, 65535, 65536, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFFFFFFFFFF,
        -1, -8, -24, -25, -256, -65536, -0x100000000,
        True, False, None, b"", b"\x00\x01\xff", "", "ARGUS-SCITT-✓",
        [1, -2, b"abc", "xyz", True, False, None],
        {395: 1, 1: -8, 4: b"kid", -1: [b"\xaa" * 32], -2: []},
        CborTag(COSE_SIGN1_TAG, [b"\xa1\x01\x27", {}, None, b"\x00" * 64]),
    ]
    for obj in samples:
        enc = cbor_dumps(obj)
        dec = cbor_loads(enc)
        assert dec == obj
        assert type(dec) is type(obj)
        assert cbor_dumps(dec) == enc

    m_enc_a = cbor_dumps({-2: "b", 395: 1, -1: "a", 1: -8, 4: b"k"})
    m_enc_b = cbor_dumps({1: -8, 4: b"k", 395: 1, -1: "a", -2: "b"})
    assert m_enc_a == m_enc_b


def test_rfc8949_cbor_fail_closed_rejections_floats_indefinite_noncanonical_unsorted_keys() -> None:
    with pytest.raises(CborError):
        cbor_dumps(3.14)
    with pytest.raises(CborError):
        cbor_dumps(object())
    for float_wire in (b"\xf9\x3c\x00", b"\xfa\x3f\x80\x00\x00", b"\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00"):
        with pytest.raises(CborError):
            cbor_loads(float_wire)
    for indef in (b"\x5f\xff", b"\x7f\xff", b"\x9f\x01\xff", b"\xbf\x01\x02\xff", b"\xff"):
        with pytest.raises(CborError):
            cbor_loads(indef)
    for non_min in (b"\x18\x05", b"\x19\x00\x18", b"\x1a\x00\x00\x01\x00", b"\x1b\x00\x00\x00\x00\x00\x01\x00\x00"):
        with pytest.raises(CborError):
            cbor_loads(non_min)
    with pytest.raises(CborError):
        cbor_loads(b"\xa2\x02\x00\x01\x00")
    with pytest.raises(CborError):
        cbor_loads(b"\xa2\x01\x00\x01\x01")
    with pytest.raises(CborError):
        cbor_loads(b"\x01\x02")
    with pytest.raises(CborError):
        cbor_loads(b"\x44\x01\x02")
    with pytest.raises(CborError):
        cbor_loads(b"")
    with pytest.raises(CborError):
        cbor_loads(b"\x62\xff\xfe")  # Invalid UTF-8 tstr
    deep: Any = 1
    for _ in range(40):
        deep = [deep]
    with pytest.raises(CborError):
        cbor_dumps(deep)


def test_ed25519_raw_bytes_and_rfc9052_cose_sign1_tamper_rejection() -> None:
    signer = Ed25519Signer.generate()
    other = Ed25519Signer.generate()
    pub = signer.public_key_pem()

    sig = signer.sign_bytes(b"raw-sig-structure")
    assert verify_ed25519_raw_bytes(pub, b"raw-sig-structure", sig, expected_key_id=signer.key_id) == (True, None)
    assert verify_ed25519_raw_bytes(pub, b"raw-sig-structure", b"\x00" * 32)[0] is False
    assert verify_ed25519_raw_bytes(pub, b"raw-sig-structure", sig, expected_key_id="ed25519:wrong")[0] is False
    assert verify_ed25519_raw_bytes(b"not-a-pem", b"raw-sig-structure", sig)[0] is False

    cose_raw = encode_cose_sign1({COSE_HDR_ALG: COSE_ALG_EDDSA}, {}, b"hello-scitt", signer)
    ok, prot, _, pl, err = verify_cose_sign1(cose_raw, pub)
    assert ok and err is None and prot[COSE_HDR_ALG] == -8 and pl == b"hello-scitt"

    flipped = bytearray(cose_raw)
    flipped[-1] ^= 0x01
    assert verify_cose_sign1(bytes(flipped), pub)[0] is False
    assert verify_cose_sign1(cose_raw, other.public_key_pem())[0] is False
    assert verify_cose_sign1(cose_raw, pub, detached_payload=b"different")[0] is False


def test_rfc9942_inclusion_receipts_exhaustive_sizes_1_to_17_and_vds_rejection() -> None:
    signer = Ed25519Signer.generate()
    other = Ed25519Signer.generate()
    pub = signer.public_key_pem()
    tlog = TransparencyLog("argus-rfc9942-log", signer)

    leaves: list[bytes] = []
    roots: dict[int, bytes] = {}
    for seq in range(1, 18):
        leaf_bytes, proof = tlog.append_digest_leaf({"seq": seq, "digest": f"{seq:064x}"})
        leaves.append(leaf_bytes)
        roots[seq] = bytes.fromhex(proof.sth.root_hash)
        assert proof.cose_receipt_bytes is not None
        decoded = cbor_loads(proof.cose_receipt_bytes)
        assert isinstance(decoded, CborTag) and decoded.tag == COSE_SIGN1_TAG and decoded.value[2] is None
        ok_inc, err_inc = verify_cose_inclusion_receipt(
            leaf_bytes, proof.cose_receipt_bytes, pub, expected_log_id="argus-rfc9942-log"
        )
        assert ok_inc, f"COSE inclusion failed at size={seq}: {err_inc}"
        assert verify_cose_inclusion_receipt(b'{"seq":99999}', proof.cose_receipt_bytes, pub)[0] is False
        assert verify_cose_inclusion_receipt(leaf_bytes, proof.cose_receipt_bytes, pub, expected_log_id="wrong-log")[0] is False
        assert verify_cose_inclusion_receipt(leaf_bytes, proof.cose_receipt_bytes, other.public_key_pem())[0] is False

    # Wrong VDS (99 != 1) rejected
    bad_vds = encode_cose_sign1(
        {COSE_HDR_ALG: COSE_ALG_EDDSA, COSE_HDR_VDS: 99},
        {COSE_HDR_VDP: {VDP_INCLUSION_PROOF: [cbor_dumps([1, 0, []])]}},
        None,
        signer,
        detached_payload=roots[1],
    )
    assert verify_cose_inclusion_receipt(leaves[0], bad_vds, pub)[0] is False
    with pytest.raises(CborError):
        encode_cose_inclusion_receipt(signer, log_id="l", tree_size=1, leaf_index=1, root_hash_bytes=roots[1], audit_path_bytes=[])


def test_rfc9942_consistency_receipts_exhaustive_all_pairs_1_to_10_and_equivocation() -> None:
    signer = Ed25519Signer.generate()
    pub = signer.public_key_pem()
    for n2 in range(1, 11):
        sub = TransparencyLog("argus-rfc9942-cons", signer)
        sub_roots: dict[int, bytes] = {}
        for i in range(1, n2 + 1):
            _, p = sub.append_digest_leaf({"i": i})
            sub_roots[i] = bytes.fromhex(p.sth.root_hash)
        for n1 in range(1, n2 + 1):
            cp = sub.consistency_proof(n1)
            assert cp.cose_receipt_bytes is not None
            ok_c, err_c = verify_cose_consistency_receipt(
                n1, sub_roots[n1], sub_roots[n2], cp.cose_receipt_bytes, pub, expected_log_id="argus-rfc9942-cons"
            )
            assert ok_c, f"COSE consistency failed for ({n1}->{n2}): {err_c}"
            bad_first = bytes([sub_roots[n1][0] ^ 0xFF]) + sub_roots[n1][1:]
            assert verify_cose_consistency_receipt(n1, bad_first, sub_roots[n2], cp.cose_receipt_bytes, pub)[0] is False
            assert verify_cose_consistency_receipt(n1, sub_roots[n1], sub_roots[n2], cp.cose_receipt_bytes, pub, expected_log_id="other")[0] is False

    with pytest.raises(CborError):
        encode_cose_consistency_receipt(signer, log_id="l", first_size=5, second_size=3, second_root_bytes=b"\x00" * 32, consistency_path_bytes=[])


def test_jsonl_file_log_store_o1_incremental_appends_and_truncation_detection(tmp_path: Path) -> None:
    log_path = tmp_path / "o1_scitt.jsonl"
    signer = Ed25519Signer.generate()
    disk_reads = 0

    class CountingStore(JsonlFileLogStore):
        def _sync_from_disk(self) -> None:
            nonlocal disk_reads
            prev_offset = self._offset
            super()._sync_from_disk()
            if self._offset > prev_offset:
                disk_reads += 1

    store = CountingStore(log_path)
    tlog = TransparencyLog("o1-log", signer, store=store)
    for i in range(50):
        leaf_bytes, proof = tlog.append_digest_leaf({"seq": i, "hash": f"{i:064x}"})
        assert proof.leaf_index == i and proof.tree_size == i + 1
        assert proof.cose_receipt_bytes is not None
        assert verify_cose_inclusion_receipt(leaf_bytes, proof.cose_receipt_bytes, signer.public_key_pem())[0]

    assert disk_reads == 0

    with pytest.raises(TransparencyError, match="raw newlines"):
        store.append_entry(b'{"a":1}\n{"b":2}')

    external_store = JsonlFileLogStore(log_path)
    assert external_store.entry_count() == 50
    assert external_store.append_entry(b'{"seq":50}') == 50
    assert tlog.tree_size == 51
    assert disk_reads == 1

    log_path.write_bytes(b'{"seq":0}\n')
    with pytest.raises(TransparencyError, match="truncated"):
        store.load_entries()


# ── 2. BUG_8a/8c Determinism & Full Ledger Integrity, BUG_13 Hardened .zip ───


def test_bug8a_zip_byte_determinism_across_2_seconds(tmp_path: Path) -> None:
    z1, bundle, _, _, _ = _compiled_policy_scitt_bundle(tmp_path)
    time.sleep(2.1)
    z2 = write_bundle_zip(bundle, tmp_path / "clean_bundle_later.zip")
    assert sha256_hex(z1.read_bytes()) == sha256_hex(z2.read_bytes())


def test_bug8c_full_ledger_snapshot_uncited_tx_tamper_rejected(tmp_path: Path) -> None:
    _, bundle, compiler, _, _ = _compiled_policy_scitt_bundle(tmp_path)
    manifest = json.loads(bundle.manifest_bytes.decode("utf-8"))
    cited_set = set(manifest["cited_event_ids"])
    all_txs = manifest["ledger"]["snapshot"]["transactions"]
    assert len(all_txs) > len(cited_set)
    manifest["ledger"]["snapshot"]["transactions"] = [t for t in all_txs if t["id"] in cited_set]
    tampered_manifest_bytes = canonical_json(manifest)

    tamper_rep = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=tampered_manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        policy_pack_bytes=bundle.policy_pack_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    assert tamper_rep.verified is False
    assert any("Embedded full ledger snapshot digest" in e for e in tamper_rep.errors)


@requires_smt
def test_bug13a_offline_self_contained_policy_pack_achieves_verified_and_rejects_deletion(tmp_path: Path) -> None:
    clean_zip, bundle, compiler, reviewer, log_signer = _compiled_policy_scitt_bundle(tmp_path)
    assert bundle.policy_pack_bytes is not None
    assert bundle.scitt_cose_bytes is not None

    rep = verify_bundle_zip(
        clean_zip,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_scitt=True,
    )
    assert rep.verified is True, rep.errors
    assert rep.policy_status == "VERIFIED"
    assert rep.scitt_log_status == "VERIFIED"

    # Approval preserves embedded policy_pack.json & scitt_receipt.cose
    approved_zip = tmp_path / "approved.zip"
    add_approval_to_bundle_zip(clean_zip, approved_zip, "mlro-independent", reviewer)
    rep_app = verify_bundle_zip(
        approved_zip,
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=reviewer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_approval=True,
        require_scitt=True,
    )
    assert rep_app.verified is True, rep_app.errors
    assert rep_app.policy_status == "VERIFIED"

    # Deleting pinned policy_pack.json fails closed
    no_pol_zip = tmp_path / "missing_policy_pack.zip"
    with zipfile.ZipFile(clean_zip, "r") as zin, zipfile.ZipFile(no_pol_zip, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename != "policy_pack.json":
                zout.writestr(item, zin.read(item.filename))
    rep_np = verify_bundle_zip(no_pol_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep_np.verified is False and rep_np.policy_status == "FAILED"


def test_scitt_cose_only_and_400day_legacy_json_only_bundles_both_verify(tmp_path: Path) -> None:
    clean_zip, _, compiler, _, log_signer = _compiled_policy_scitt_bundle(tmp_path)
    cose_only_zip = tmp_path / "cose_only.zip"
    json_only_zip = tmp_path / "json_only.zip"
    with zipfile.ZipFile(clean_zip, "r") as zin:
        with zipfile.ZipFile(cose_only_zip, "w", zipfile.ZIP_DEFLATED) as zc, zipfile.ZipFile(json_only_zip, "w", zipfile.ZIP_DEFLATED) as zj:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename != "scitt_receipt.json":
                    zc.writestr(item.filename, data)
                if item.filename != "scitt_receipt.cose":
                    zj.writestr(item.filename, data)

    rep_cose = verify_bundle_zip(
        cose_only_zip,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_scitt=True,
    )
    rep_json = verify_bundle_zip(
        json_only_zip,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_scitt=True,
    )
    assert rep_cose.verified is True and rep_cose.scitt_log_status == "VERIFIED"
    assert rep_json.verified is True and rep_json.scitt_log_status == "VERIFIED"


def test_bug13b_unsigned_smuggled_member_rejected_in_verify_and_approve(tmp_path: Path) -> None:
    clean_zip, _, compiler, reviewer, _ = _compiled_policy_scitt_bundle(tmp_path)
    smuggled_zip = tmp_path / "smuggled.zip"
    with zipfile.ZipFile(clean_zip, "r") as zin, zipfile.ZipFile(smuggled_zip, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("unsigned_payload.exe", b"MZ_UNSIGNED_BINARY")

    rep = verify_bundle_zip(smuggled_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep.verified is False
    assert any("unsigned_payload.exe" in e for e in rep.errors)
    with pytest.raises(BundleSecurityError):
        verify_bundle_zip(smuggled_zip, compiler_public_key_pem=compiler.public_key_pem(), strict_raise=True)
    with pytest.raises(BundleSecurityError):
        add_approval_to_bundle_zip(smuggled_zip, tmp_path / "fail_app.zip", "mlro-independent", reviewer)


def test_bug13b_duplicate_central_directory_and_path_traversal_rejected(tmp_path: Path) -> None:
    clean_zip, _, compiler, _, _ = _compiled_policy_scitt_bundle(tmp_path)
    dup_zip = tmp_path / "duplicate.zip"
    trav_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(clean_zip, "r") as zin:
        with zipfile.ZipFile(dup_zip, "w", zipfile.ZIP_DEFLATED) as zd, zipfile.ZipFile(trav_zip, "w", zipfile.ZIP_DEFLATED) as zt:
            for item in zin.infolist():
                data = zin.read(item.filename)
                zd.writestr(item.filename, data)
                zt.writestr(item.filename, data)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                zd.writestr("narrative.txt", zin.read("narrative.txt"))
            zt.writestr("../escape.txt", b"zipslip")

    rep_dup = verify_bundle_zip(dup_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep_dup.verified is False and any("Duplicate ZIP" in e for e in rep_dup.errors)
    rep_trav = verify_bundle_zip(trav_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep_trav.verified is False and any("path-traversal" in e for e in rep_trav.errors)


def test_bug13b_zip_bomb_ratio_and_uncompressed_size_cap_rejected(tmp_path: Path) -> None:
    clean_zip, _, compiler, _, _ = _compiled_policy_scitt_bundle(tmp_path)
    bomb_zip = tmp_path / "zipbomb.zip"
    with zipfile.ZipFile(clean_zip, "r") as zin, zipfile.ZipFile(bomb_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        for item in zin.infolist():
            if item.filename == "narrative.txt":
                zout.writestr("narrative.txt", b"A" * 2_000_000)
            else:
                zout.writestr(item, zin.read(item.filename))

    rep_bomb = verify_bundle_zip(bomb_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep_bomb.verified is False
    assert any("ZIP bomb rejected" in e for e in rep_bomb.errors)
    with pytest.raises(BundleSecurityError, match="ZIP bomb rejected"):
        read_hardened_bundle_zip(bomb_zip)


def test_tampered_salts_json_and_unsigned_audit_receipt_rejected_offline(tmp_path: Path) -> None:
    clean_zip, _, compiler, _, _ = _compiled_policy_scitt_bundle(tmp_path)
    bad_salts_zip = tmp_path / "bad_salts.zip"
    bad_rcpt_zip = tmp_path / "bad_rcpt.zip"
    with zipfile.ZipFile(clean_zip, "r") as zin:
        with zipfile.ZipFile(bad_salts_zip, "w", zipfile.ZIP_DEFLATED) as zbs, zipfile.ZipFile(bad_rcpt_zip, "w", zipfile.ZIP_DEFLATED) as zbr:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "salts.json":
                    zbs.writestr(item.filename, b'{"field_merkle_root":"' + b"0" * 64 + b'","fields":[]}')
                else:
                    zbs.writestr(item.filename, data)
                if item.filename == "audit_receipt.json":
                    rcpt = json.loads(data.decode("utf-8"))
                    rcpt["claims_checked"] = 9999
                    zbr.writestr(item.filename, canonical_json(rcpt))
                elif item.filename not in ("scitt_receipt.json", "scitt_receipt.cose"):
                    zbr.writestr(item.filename, data)

    rep_bs = verify_bundle_zip(bad_salts_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep_bs.verified is False and any("salts.json" in e for e in rep_bs.errors)
    rep_br = verify_bundle_zip(bad_rcpt_zip, compiler_public_key_pem=compiler.public_key_pem())
    assert rep_br.verified is False and any("audit_receipt.json" in e for e in rep_br.errors)


# ── 3. BUG_14 Selective Disclosure & BUG_9 Sidecar Hardening ─────────────────


def test_bug14_bound_total_committed_fields_and_duplicate_disclosure_rejection() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    compiler = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("bug14-log", log_signer)

    bundle = compile_signed_bundle(prop, case.ledger, compiler, transparency_log=tlog)
    assert bundle.audit_receipt["total_committed_fields"] == len(bundle.claim_tree.leaves)
    assert bundle.signatures["total_committed_fields"] == len(bundle.claim_tree.leaves)

    ok_tree, tree_errs = verify_salted_claim_tree(
        bundle.claim_tree,
        expected_field_root=bundle.field_merkle_root,
        expected_total_fields=len(bundle.claim_tree.leaves),
    )
    assert ok_tree and not tree_errs
    assert verify_salted_claim_tree(SaltedClaimTree(field_merkle_root="0" * 64, leaves=[]))[0] is False

    sd = create_selective_disclosure(
        bundle.bundle_id,
        bundle.claim_tree,
        ["disposition", "verification_status"],
        scitt_leaf_payload=bundle.audit_receipt,
        scitt_inclusion_proof=bundle.scitt_inclusion_proof,
    )
    assert sd.scitt_cose_receipt_b64 is not None
    ok, errs = verify_selective_disclosure(
        sd,
        expected_field_root=bundle.field_merkle_root,
        expected_total_fields=len(bundle.claim_tree.leaves),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok and not errs

    with pytest.raises(ValueError, match="Duplicate"):
        create_selective_disclosure(bundle.bundle_id, bundle.claim_tree, ["disposition", "disposition"])
    with pytest.raises(ValueError, match="at least one"):
        create_selective_disclosure(bundle.bundle_id, bundle.claim_tree, [])

    dup_dict = sd.to_dict()
    dup_dict["disclosed_fields"] = [dup_dict["disclosed_fields"][0], dup_dict["disclosed_fields"][0]]
    ok_dup, errs_dup = verify_selective_disclosure(
        SelectiveDisclosureProof.from_dict(dup_dict),
        expected_field_root=bundle.field_merkle_root,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_dup is False and any("Duplicate selective disclosure" in e for e in errs_dup)

    forged_count = sd.to_dict()
    forged_count["total_committed_fields"] = len(bundle.claim_tree.leaves) + 1
    ok_fc, errs_fc = verify_selective_disclosure(
        SelectiveDisclosureProof.from_dict(forged_count),
        expected_field_root=bundle.field_merkle_root,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_fc is False and any("total_committed_fields" in e for e in errs_fc)

    missing_count = sd.to_dict()
    missing_count["scitt_leaf_payload"] = {k: v for k, v in bundle.audit_receipt.items() if k != "total_committed_fields"}
    missing_count["scitt_inclusion_proof"] = None
    missing_count["scitt_cose_receipt_b64"] = None
    ok_mc, errs_mc = verify_selective_disclosure(
        SelectiveDisclosureProof.from_dict(missing_count),
        expected_field_root=bundle.field_merkle_root,
    )
    assert ok_mc is False and any("total_committed_fields" in e for e in errs_mc)


def test_bug9_sidecar_salt_scrubbing_and_custodian_vault_sink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    salts_dir = tmp_path / "custodian_vault"
    monkeypatch.setenv("ARGUS_CUSTODIAN_SALTS_DIR", str(salts_dir))

    client = TestClient(create_sidecar_app())
    pack_payload = amlworld_tuned_policy_pack().model_dump(mode="json")
    base_req: dict[str, Any] = {
        "ledger": case.ledger.to_dict(),
        "proposal": prop.model_dump(),
    }
    if is_smt_available():
        resp = client.post("/v1/compile", json={**base_req, "policy_pack": pack_payload})
    else:
        # Locked fail-closed contract: requesting BankPolicyPack without Z3 MUST return 503.
        assert client.post("/v1/compile", json={**base_req, "policy_pack": pack_payload}).status_code == 503
        resp = client.post("/v1/compile", json=base_req)
    assert resp.status_code == 200
    body = resp.json()
    assert "salts" not in body
    assert "salt_hex" not in resp.text
    assert body["scitt_cose_receipt_b64"] is not None
    if is_smt_available():
        assert body["policy_pack_b64"] is not None

    sealed_file = salts_dir / f"{body['bundle_id']}.salts.json"
    assert sealed_file.is_file()
    assert json.loads(sealed_file.read_text(encoding="utf-8"))["field_merkle_root"] == body["field_merkle_root"]


def test_bug9_sidecar_cold_start_env_key_and_jsonl_log_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    persisted_signer = Ed25519Signer.generate()
    log_file = tmp_path / "sidecar_persist.jsonl"

    monkeypatch.setenv("ARGUS_SIGNING_KEY_PEM", persisted_signer.private_key_pem().decode("utf-8"))
    monkeypatch.setenv("ARGUS_LOG_STORE_PATH", str(log_file))

    client1 = TestClient(create_sidecar_app())
    h1 = client1.get("/health").json()
    assert h1["compiler_key_id"] == persisted_signer.key_id
    assert h1["log_key_id"] == persisted_signer.key_id
    assert h1["scitt_tree_size"] == 0

    compile_payload: dict[str, Any] = {
        "ledger": case.ledger.to_dict(),
        "proposal": prop.model_dump(),
    }
    if is_smt_available():
        compile_payload["policy_pack"] = amlworld_tuned_policy_pack().model_dump(mode="json")
    c_resp = client1.post("/v1/compile", json=compile_payload)
    assert c_resp.status_code == 200
    body = c_resp.json()

    # Cold-start second app instance preserves both Ed25519 identity & SCITT tree_size
    client2 = TestClient(create_sidecar_app())
    h2 = client2.get("/health").json()
    assert h2["compiler_key_id"] == persisted_signer.key_id
    assert h2["log_key_id"] == persisted_signer.key_id
    assert h2["scitt_tree_size"] == 1

    vb = client2.post(
        "/v1/verify-bundle",
        json={
            "narrative_b64": body["narrative_b64"],
            "manifest_b64": body["manifest_b64"],
            "signatures_b64": body["signatures_b64"],
            "fincen_xml_b64": body["fincen_xml_b64"],
            "audit_receipt_b64": body["audit_receipt_b64"],
            "scitt_cose_receipt_b64": body["scitt_cose_receipt_b64"],
            "policy_pack_b64": body["policy_pack_b64"],
            "require_scitt": True,
        },
    )
    assert vb.status_code == 200
    vbody = vb.json()
    assert vbody["verified"] is True, vbody["errors"]
    if is_smt_available():
        assert vbody["policy_status"] == "VERIFIED"
    assert vbody["scitt_log_status"] == "VERIFIED"


# ── 4. AgentDelegation (SyntheticPrincipal) & <2-Hr Historical Replay ────────


def test_agent_delegation_synthetic_principal_attenuation_expiry_and_self_approval_block(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        AgentDelegation(agent_id="ai-1", delegator_principal_id="mlro-1", allowed_scopes=["READ_LEDGER", "SIGN_FILING"])
    with pytest.raises(ValidationError):
        AgentDelegation(agent_id="ai-1", delegator_principal_id="ai-1", allowed_scopes=["READ_LEDGER"])

    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    compiler = Ed25519Signer.generate()
    reviewer = Ed25519Signer.generate()

    expired = prop.model_copy(
        update={
            "agent_delegation": AgentDelegation(
                agent_id="bretton-agent-07",
                delegator_principal_id="bsa-officer-01",
                allowed_scopes=["READ_LEDGER", "DRAFT_PROPOSAL"],
                session_id="sess-exp",
                expires_at_utc="2025-01-01T00:00:00Z",
            )
        }
    )
    with pytest.raises(BundleError, match="Expired AgentDelegation|AGENT_DELEGATION_EXPIRED"):
        compile_signed_bundle(expired, case.ledger, compiler, compiled_at_utc="2026-11-28T00:00:00Z")

    active = prop.model_copy(
        update={
            "agent_delegation": AgentDelegation(
                agent_id="bretton-agent-07",
                delegator_principal_id="bsa-officer-01",
                allowed_scopes=["READ_LEDGER", "DRAFT_PROPOSAL"],
                session_id="sess-active",
                expires_at_utc="2027-01-01T00:00:00Z",
            )
        }
    )
    bundle = compile_signed_bundle(active, case.ledger, compiler, compiled_at_utc="2026-11-28T00:00:00Z")
    assert bundle.manifest["case"]["agent_delegation"]["agent_id"] == "bretton-agent-07"
    assert "bretton-agent-07" in bundle.manifest["case"]["material_contributors"]
    with pytest.raises(BundleError):
        sign_approval_envelope(bundle, "bretton-agent-07", reviewer)

    zpath = write_bundle_zip(bundle, tmp_path / "delegated.zip")
    assert verify_bundle_zip(zpath, compiler_public_key_pem=compiler.public_key_pem()).verified is True


@requires_smt
def test_historical_cohort_replay_all_five_mece_categories() -> None:
    pack = us_bsa_institutional_policy_pack()
    struct_ledger = _structuring_ledger()
    coffee_ledger, coffee_sar_prop = _coffee_ledger_and_proposal("SAR_ESCALATION_DRAFT")
    _, coffee_nosar_prop = _coffee_ledger_and_proposal("AUTO_DISPOSITION_NO_SAR")

    aml_case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    bad_grounding = build_clean_proposal(aml_case)
    assert isinstance(bad_grounding.factual_claims[0], SumByCurrencyClaim)
    bad_grounding.factual_claims[0].claimed_total = "999999.99"

    hole = TypedHole(
        hole_id="HOLE-TIP-01",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Law enforcement subpoena flagged subject account despite sub-threshold retail ledger activity.",
        statutory_basis="31 CFR 1020.320(a)(2)",
    )
    hole_prop = coffee_sar_prop.model_copy(update={"case_id": "CASE-HOLE-01", "typed_holes": [hole]})

    cohort = [
        HistoricalCohortCase("CASE-MATCH-01", "ENT-CUST", "NO_SAR", ledger=coffee_ledger, proposal=coffee_nosar_prop, legacy_analyst_id="a1"),
        HistoricalCohortCase("CASE-FD-01", "ENT-S1", "NO_SAR", ledger=struct_ledger, legacy_analyst_id="a2"),
        HistoricalCohortCase("CASE-DS-01", "ENT-CUST", "FILE_SAR", ledger=coffee_ledger, proposal=coffee_sar_prop, legacy_analyst_id="a3"),
        HistoricalCohortCase("CASE-GD-01", aml_case.subject_entity_id, "FILE_SAR", ledger=aml_case.ledger, proposal=bad_grounding, legacy_analyst_id="a4"),
        HistoricalCohortCase("CASE-HOLE-01", "ENT-CUST", "FILE_SAR", ledger=coffee_ledger, proposal=hole_prop, legacy_analyst_id="a5"),
    ]
    report = replay_historical_cohort(cohort, policy_pack=pack, replayed_at_utc="2026-11-28T11:00:00Z")
    assert report.total_cases == 5
    assert report.confirmed_match_count == 1
    assert report.divergence_count == 4
    by_id = {o.case_id: o for o in report.case_outcomes}
    assert by_id["CASE-MATCH-01"].category == "CONFIRMED_MATCH"
    assert by_id["CASE-FD-01"].category == "FALSE_DISMISSAL_CAUGHT"
    assert "SMT_POLICY_VIOLATION" in by_id["CASE-FD-01"].violation_codes
    assert by_id["CASE-DS-01"].category == "DEFENSIVE_SAR_CAUGHT"
    assert "UNGROUNDED_DEFENSIVE_SAR" in by_id["CASE-DS-01"].violation_codes
    assert by_id["CASE-GD-01"].category == "GROUNDING_DEFECT_CAUGHT"
    assert by_id["CASE-HOLE-01"].category == "MLRO_TYPED_HOLE_REQUIRED"
    assert report.false_dismissal_rate == "0.5"
    assert report.defensive_sar_rate == "0.3333"
    assert report.to_dict()["report_digest"] == report.report_digest


def test_historical_cohort_csv_loader_and_sql_truncation_false_dismissal(tmp_path: Path) -> None:
    pack = us_bsa_institutional_policy_pack() if is_smt_available() else None
    struct_ledger = _structuring_ledger()
    csv_path = tmp_path / "legacy_cohort.csv"
    csv_path.write_text(
        "case_id,subject_id,legacy_disposition,legacy_analyst_id\n"
        "CSV-FD-1,ENT-S1,NO_SAR,analyst-csv-1\n"
        "CSV-OK-1,ENT-S1,FILE_SAR,analyst-csv-2\n"
        "CSV-ESC-1,ENT-S1,ESCALATE,analyst-csv-3\n",
        encoding="utf-8",
    )
    csv_cases = load_historical_cohort_csv(csv_path)
    rep = replay_historical_cohort(csv_cases, default_ledger=struct_ledger, policy_pack=pack)
    by_id = {o.case_id: o for o in rep.case_outcomes}
    assert by_id["CSV-FD-1"].category == "FALSE_DISMISSAL_CAUGHT"
    assert by_id["CSV-OK-1"].category == "CONFIRMED_MATCH"
    assert by_id["CSV-ESC-1"].category == "CONFIRMED_MATCH"

    # Failed LIMIT 1 SQLCompletenessCertificate on legacy NO_SAR catches FALSE_DISMISSAL_CAUGHT!
    coffee_ledger, coffee_nosar = _coffee_ledger_and_proposal("AUTO_DISPOSITION_NO_SAR")
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE txs (id TEXT PRIMARY KEY, currency TEXT, amount TEXT, event_at TEXT)")
    conn.execute("INSERT INTO txs VALUES ('TX-1', 'USD', '5.00', '2026-06-01T08:00:00Z')")
    conn.execute("INSERT INTO txs VALUES ('TX-2', 'USD', '9500.00', '2026-06-01T09:00:00Z')")
    sql_signer = Ed25519Signer.generate()
    failed_cert = audit_sql_query(
        "SELECT id, currency, amount, event_at FROM txs ORDER BY id LIMIT 1",
        conn,
        config=SQLAuditConfig(
            base_table="txs",
            pk_column="id",
            amount_column="amount",
            currency_column="currency",
        ),
        signer=sql_signer,
    )
    conn.close()
    assert failed_cert.status != "VERIFIED"
    sql_rep = replay_historical_cohort(
        [
            HistoricalCohortCase(
                case_id="SQL-TRUNC-NO-SAR",
                subject_id="ENT-CUST",
                legacy_disposition="NO_SAR",
                ledger=coffee_ledger,
                proposal=coffee_nosar,
                sql_certificate=failed_cert,
            )
        ],
        policy_pack=pack,
        sql_public_key_pem=sql_signer.public_key_pem(),
    )
    assert sql_rep.case_outcomes[0].category == "FALSE_DISMISSAL_CAUGHT"
    assert normalize_legacy_disposition("auto-disposition-no-sar") == "NO_SAR"
    with pytest.raises(ReplayError):
        normalize_legacy_disposition("INVALID_STATUS")


def test_export_and_verify_signed_mlro_override_fixture_and_independence(tmp_path: Path) -> None:
    pack = us_bsa_institutional_policy_pack() if is_smt_available() else None
    struct_ledger = _structuring_ledger()
    rep = replay_historical_cohort(
        [HistoricalCohortCase("CASE-FD-01", "ENT-S1", "NO_SAR", ledger=struct_ledger, legacy_analyst_id="legacy-a2")],
        policy_pack=pack,
    )
    outcome = rep.case_outcomes[0]
    mlro_signer = Ed25519Signer.generate()
    fixture_path = tmp_path / "mlro_override_fd01.json"
    fixture = export_mlro_override_fixture(
        outcome,
        struct_ledger,
        mlro_id="mlro-chief-bsa",
        override_disposition="FILE_SAR",
        rationale="Z3 structuring floor refuted legacy dismissal; escalating to FinCEN SAR filing.",
        policy_pack=pack,
        mlro_signer=mlro_signer,
        tags=["structuring", "z3-refuted"],
        output_path=fixture_path,
    )
    assert fixture_path.is_file() and b"\r\n" not in fixture_path.read_bytes()
    ok_fx, errs_fx = verify_mlro_override_fixture(
        json.loads(fixture_path.read_text(encoding="utf-8")),
        mlro_public_key_pem=mlro_signer.public_key_pem(),
    )
    assert ok_fx and not errs_fx

    with pytest.raises(ReplayError, match="Independent MLRO override denied"):
        export_mlro_override_fixture(
            outcome,
            struct_ledger,
            mlro_id="legacy-a2",
            override_disposition="FILE_SAR",
            rationale="Attempting to override my own legacy dismissal without independent review.",
        )

    tampered_fx = fixture.to_dict()
    tampered_fx["rationale"] = "Tampered rationale after MLRO signed the override fixture."
    ok_bad, errs_bad = verify_mlro_override_fixture(tampered_fx, mlro_public_key_pem=mlro_signer.public_key_pem())
    assert ok_bad is False and any("fixture_digest" in e for e in errs_bad)


def test_core_4dep_no_z3_subprocess_offline_bundle_and_cose_verification(tmp_path: Path) -> None:
    zpath, _, compiler, _, log_signer = (
        _compiled_policy_scitt_bundle(tmp_path)
        if is_smt_available()
        else _build_policy_pinned_scitt_zip_for_4dep_offline(tmp_path)
    )
    comp_pub = tmp_path / "comp.pub.pem"
    log_pub = tmp_path / "log.pub.pem"
    comp_pub.write_bytes(compiler.public_key_pem())
    log_pub.write_bytes(log_signer.public_key_pem())

    probe = (
        "import sys; sys.modules['z3'] = None; "
        "from pathlib import Path; "
        "from argus_verify.bundle import verify_bundle_zip; "
        "from argus_verify.smt_policy import is_smt_available; "
        "assert is_smt_available() is False; "
        f"rep = verify_bundle_zip(Path({str(zpath)!r}), "
        f"compiler_public_key_pem=Path({str(comp_pub)!r}).read_bytes(), "
        f"log_public_key_pem=Path({str(log_pub)!r}).read_bytes(), require_scitt=True); "
        "assert rep.verified is True, rep.errors; "
        "assert rep.policy_status == 'VERIFIED'; "
        "assert rep.scitt_log_status == 'VERIFIED'; "
        "print('FOUR_DEP_OFFLINE_OK')"
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr} stdout={proc.stdout}"
    assert "FOUR_DEP_OFFLINE_OK" in proc.stdout


def test_cose_receipt_tampered_path_and_non_detached_attached_payload_mismatch() -> None:
    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("tamper-cose-log", signer)
    tlog.append_digest_leaf({"k": 1})
    leaf2, proof2 = tlog.append_digest_leaf({"k": 2})
    assert proof2.cose_receipt_bytes is not None
    # Attached payload matching root succeeds only if exact, mismatched attached payload fails
    attached_bad = encode_cose_sign1(
        {COSE_HDR_ALG: COSE_ALG_EDDSA, COSE_HDR_VDS: 1},
        {COSE_HDR_VDP: {VDP_INCLUSION_PROOF: [cbor_dumps([2, 1, [bytes.fromhex(proof2.audit_path[0])]])]}},
        b"\x00" * 32,
        signer,
    )
    assert verify_cose_inclusion_receipt(leaf2, attached_bad, signer.public_key_pem())[0] is False
    # Extraneous path node for single-leaf tree fails closed
    extra_node = encode_cose_inclusion_receipt(
        signer, log_id="l", tree_size=1, leaf_index=0, root_hash_bytes=b"\x11" * 32, audit_path_bytes=[b"\x22" * 32]
    )
    assert verify_cose_inclusion_receipt(b"x", extra_node, signer.public_key_pem())[0] is False


def test_replay_empty_subject_ledger_and_missing_ledger_error_paths() -> None:
    empty_ledger = CanonicalLedger.build(namespace="empty_replay_ns", entities=[], accounts=[], relationships=[], transactions=[])
    rep = replay_historical_cohort(
        [HistoricalCohortCase("CASE-EMPTY-1", "ENT-NONE", "NO_SAR", ledger=empty_ledger)],
        policy_pack=us_bsa_institutional_policy_pack() if is_smt_available() else None,
    )
    assert rep.total_cases == 1 and rep.case_outcomes[0].category == "GROUNDING_DEFECT_CAUGHT"
    assert "UNKNOWN_SUBJECT" in rep.case_outcomes[0].violation_codes
    with pytest.raises(ReplayError, match="no default_ledger"):
        replay_historical_cohort([HistoricalCohortCase("CASE-NOL", "ENT-NONE", "NO_SAR")])
    with pytest.raises(ReplayError, match="missing required column"):
        load_historical_cohort_csv("case_id,subject_id\nC1,S1\n")


def test_sidecar_env_pem_file_path_and_invalid_env_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    signer = Ed25519Signer.generate()
    pem_file = tmp_path / "signing.pem"
    pem_file.write_bytes(signer.private_key_pem())
    monkeypatch.setenv("ARGUS_SIGNING_KEY_PEM", str(pem_file))
    client = TestClient(create_sidecar_app())
    assert client.get("/health").json()["compiler_key_id"] == signer.key_id

    monkeypatch.setenv("ARGUS_SIGNING_KEY_PEM", str(tmp_path / "does_not_exist.pem"))
    with pytest.raises(ValueError, match="ARGUS_SIGNING_KEY_PEM"):
        create_sidecar_app()
    monkeypatch.setenv(
        "ARGUS_SIGNING_KEY_PEM",
        "-----BEGIN " + "PRIVATE KEY-----\nCORRUPT_SECRET\n-----END " + "PRIVATE KEY-----",
    )
    with pytest.raises(ValueError, match="malformed private PEM"):
        create_sidecar_app()
    bad_pem_file = tmp_path / "bad.pem"
    bad_pem_file.write_bytes(b"not-a-pem")
    monkeypatch.setenv("ARGUS_SIGNING_KEY_PEM", str(bad_pem_file))
    with pytest.raises(ValueError, match="unreadable or malformed"):
        create_sidecar_app()


def test_selective_disclosure_fail_closed_security_edge_paths() -> None:
    tree = SaltedClaimTree.build({"a": "1", "b": "2"})
    assert verify_salted_claim_tree(SaltedClaimTree(field_merkle_root="00" * 32, leaves=[]))[0] is False
    assert verify_salted_claim_tree(tree, expected_total_fields=99)[0] is False
    bad_idx_tree = SaltedClaimTree(
        field_merkle_root=tree.field_merkle_root,
        leaves=[
            SaltedFieldLeaf(index=5, field_name="a", value="1", salt_hex="not-hex", commitment_hex="00" * 32),
            SaltedFieldLeaf(index=1, field_name="a", value="2", salt_hex=tree.leaves[1].salt_hex, commitment_hex="ff" * 32),
        ],
    )
    ok_bad_t, errs_bad_t = verify_salted_claim_tree(bad_idx_tree, expected_field_root="11" * 32)
    assert ok_bad_t is False and len(errs_bad_t) >= 3
    bad_root_tree = SaltedClaimTree(field_merkle_root="11" * 32, leaves=list(tree.leaves))
    ok_br, errs_br = verify_salted_claim_tree(bad_root_tree, expected_field_root="22" * 32)
    assert ok_br is False and any("recomputed" in e for e in errs_br)

    with pytest.raises(ValueError, match="not in claim tree"):
        create_selective_disclosure("b1", tree, ["nonexistent"])

    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("sd-edge-log", log_signer)
    leaf_doc = {"field_merkle_root": tree.field_merkle_root, "total_committed_fields": 2}
    _, inc = tlog.append_digest_leaf(leaf_doc)
    disc = create_selective_disclosure("b1", tree, ["a"], scitt_leaf_payload=leaf_doc, scitt_inclusion_proof=inc)

    # Mismatched expected root & count
    assert verify_selective_disclosure(disc, expected_field_root="00" * 32, expected_total_fields=5, log_public_key_pem=log_signer.public_key_pem())[0] is False
    # Zero total & zero disclosed & malformed salt & invalid hex path
    bad_disc = SelectiveDisclosureProof(
        bundle_id="b1",
        field_merkle_root=tree.field_merkle_root,
        total_committed_fields=0,
        disclosed_fields=[],
        scitt_leaf_payload=None,
        scitt_inclusion_proof=inc,
    )
    ok_z, errs_z = verify_selective_disclosure(bad_disc)
    assert ok_z is False and any("zero disclosed" in e for e in errs_z) and any("without scitt_leaf_payload" in e for e in errs_z)

    # Missing log_public_key_pem, bad base64 COSE, bad salt, bad path hex, mismatched scitt leaf root
    malformed_disc = SelectiveDisclosureProof(
        bundle_id="b1",
        field_merkle_root=tree.field_merkle_root,
        total_committed_fields=1,
        disclosed_fields=[
            DisclosedFieldProof(index=0, field_name="a", value="1", salt_hex="zz", audit_path=["not-hex"]),
            DisclosedFieldProof(index=9, field_name="b", value="2", salt_hex=tree.leaves[1].salt_hex, audit_path=["not-hex"]),
        ],
        scitt_leaf_payload={"field_merkle_root": "00" * 32, "total_committed_fields": 1},
        scitt_inclusion_proof=inc,
        scitt_cose_receipt_b64="!!!bad-base64!!!",
    )
    assert verify_selective_disclosure(malformed_disc)[0] is False
    ok_m, errs_m = verify_selective_disclosure(malformed_disc, log_public_key_pem=log_signer.public_key_pem())
    assert ok_m is False and any("more disclosed fields" in e for e in errs_m) and any("COSE" in e for e in errs_m)


def test_replay_validation_and_override_fixture_fail_closed_edges(tmp_path: Path) -> None:
    with pytest.raises(ReplayError, match="Unsupported legacy disposition"):
        normalize_legacy_disposition("MAYBE_LATER")

    struct_ledger = _structuring_ledger()
    rep = replay_historical_cohort(
        [HistoricalCohortCase("C-OV-1", "ENT-S1", "NO_SAR", ledger=struct_ledger, legacy_analyst_id="legacy-a1")],
        policy_pack=us_bsa_institutional_policy_pack() if is_smt_available() else None,
    )
    outcome = rep.case_outcomes[0]
    with pytest.raises(ReplayError, match="mlro_id is required"):
        export_mlro_override_fixture(outcome, struct_ledger, mlro_id="  ", override_disposition="FILE_SAR", rationale="Valid rationale longer than 16 chars.")
    with pytest.raises(ReplayError, match="at least 16 characters"):
        export_mlro_override_fixture(outcome, struct_ledger, mlro_id="mlro-1", override_disposition="FILE_SAR", rationale="short")
    other_ledger, _ = _coffee_ledger_and_proposal()
    with pytest.raises(ReplayError, match="does not match CaseReplayOutcome.ledger_digest"):
        export_mlro_override_fixture(outcome, other_ledger, mlro_id="mlro-1", override_disposition="FILE_SAR", rationale="Valid rationale longer than 16 chars.")

    mlro_signer = Ed25519Signer.generate()
    signed_fx = export_mlro_override_fixture(
        outcome, struct_ledger, mlro_id="mlro-ind", override_disposition="FILE_SAR",
        rationale="Independent MLRO concurs with Z3 structuring escalation finding.", mlro_signer=mlro_signer,
    )
    unsigned_fx = export_mlro_override_fixture(
        outcome, struct_ledger, mlro_id="mlro-ind", override_disposition="FILE_SAR",
        rationale="Independent MLRO unsigned regression fixture export test.",
    )
    assert verify_mlro_override_fixture({"bad": "shape"})[0] is False
    assert verify_mlro_override_fixture(signed_fx)[0] is False  # signed without pubkey
    assert verify_mlro_override_fixture(unsigned_fx, mlro_public_key_pem=mlro_signer.public_key_pem())[0] is False

    bad_ledger_fx = signed_fx.to_dict()
    bad_ledger_fx["ledger"] = other_ledger.to_dict()
    bad_ledger_fx["proposal"] = {"broken": True}
    ok_bl, errs_bl = verify_mlro_override_fixture(bad_ledger_fx, mlro_public_key_pem=mlro_signer.public_key_pem())
    assert ok_bl is False and any("embedded ledger" in e for e in errs_bl) and any("embedded proposal" in e for e in errs_bl)


def test_bundle_scitt_approval_and_delegation_negative_edges(tmp_path: Path) -> None:
    zpath, compiled, compiler, reviewer, log_signer = _compiled_policy_scitt_bundle(tmp_path)
    members = read_hardened_bundle_zip(zpath)

    # 1. Raw COSE bytes passed via scitt_receipt_bytes (0xd2 auto-detection) passes cleanly
    rep_auto = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members["audit_receipt.json"],
        salts_bytes=members["salts.json"],
        policy_pack_bytes=members.get("policy_pack.json"),
        scitt_receipt_bytes=members["scitt_receipt.cose"],
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_scitt=True,
    )
    assert rep_auto.verified is True and rep_auto.scitt_log_status == "VERIFIED"

    # 2. Missing compiler key, missing required SCITT, missing required approval, tampered COSE & bad JSON SCITT
    rep_miss = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        require_approval=True,
        require_scitt=True,
    )
    assert rep_miss.verified is False
    assert rep_miss.compiler_signature_status == "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"
    assert rep_miss.reviewer_signature_status == "MISSING"
    assert rep_miss.scitt_log_status == "MISSING"

    rep_nologkey = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        audit_receipt_bytes=members["audit_receipt.json"],
        scitt_cose_bytes=members["scitt_receipt.cose"],
        compiler_public_key_pem=compiler.public_key_pem(),
        require_scitt=True,
    )
    assert rep_nologkey.verified is False and rep_nologkey.scitt_log_status == "NOT_VERIFIED_LOG_KEY_NOT_SUPPLIED"

    rep_no_audit = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        scitt_cose_bytes=members["scitt_receipt.cose"],
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert rep_no_audit.verified is False and rep_no_audit.scitt_log_status == "FAILED"

    rep_bad_cose = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        audit_receipt_bytes=members["audit_receipt.json"],
        scitt_cose_bytes=b"\xd2\x84\x40\xa0\xf6\x40",
        scitt_receipt_bytes=b"{not-json",
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert rep_bad_cose.verified is False and rep_bad_cose.scitt_log_status == "FAILED"

    # 3. Malformed approval.json, REJECTED decision, compiler==reviewer key, missing reviewer pubkey
    rep_bad_app = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        approval_bytes=b"{not-json",
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=reviewer.public_key_pem(),
    )
    assert rep_bad_app.verified is False and rep_bad_app.reviewer_signature_status == "FAILED"

    rejected_sa = sign_approval_envelope(
        compiled,
        "mlro-other",
        compiler,  # deliberately reusing compiler key!
        decision="CHANGES_REQUESTED",
        require_distinct_signing_key=False,
    )
    tampered_app = {
        "envelope": {**rejected_sa.envelope, "material_contributors": ["mlro-other"]},
        "envelope_digest": rejected_sa.envelope_digest,
        "signature": rejected_sa.signature,
    }
    rep_rej = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        approval_bytes=canonical_json(tampered_app),
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=None,
    )
    assert rep_rej.verified is False
    assert any("envelope_digest" in e for e in rep_rej.errors)
    assert any("not APPROVED" in e for e in rep_rej.errors)
    assert any("Reviewer independence violated" in e for e in rep_rej.errors)
    assert any("cannot match compiler signing key" in e for e in rep_rej.errors)
    assert rep_rej.reviewer_signature_status == "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"

    # 4. Expired AgentDelegation and missing contributor fail closed in verify_bundle_files
    manifest_exp = json.loads(members["manifest.json"].decode("utf-8"))
    manifest_exp["case"]["agent_delegation"] = AgentDelegation(
        agent_id="AI-Agent-Expired",
        delegator_principal_id="bsa-officer-1",
        allowed_scopes=["DRAFT_INVESTIGATION"],
        expires_at_utc="2020-01-01T00:00:00Z",
    ).model_dump()
    rep_exp = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=canonical_json(manifest_exp),
        signatures_bytes=members["signatures.json"],
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    assert rep_exp.verified is False
    assert any("missing from material_contributors" in e for e in rep_exp.errors)
    assert any("exceeds agent_delegation expires_at_utc" in e for e in rep_exp.errors)


# ── Frontier Layer-3 Red-Team Exploit Regression Tests (EXPLOIT_L3_01–09) ────


def test_exploit_l3_1_pkware_polyglot_trailing_ghost_lfh_and_header_spoof_rejected(tmp_path: Path) -> None:
    zpath, _, compiler, _, log_signer = _compiled_policy_scitt_bundle(tmp_path)
    raw = zpath.read_bytes()

    # EXPLOIT_1A: Prepended Win32 PE polyglot bytes before ZIP
    poly_zip = tmp_path / "polyglot.zip"
    poly_zip.write_bytes(b"MZ\x90\x00_PE_POLYGLOT_" * 4 + raw)
    assert verify_bundle_zip(poly_zip, compiler_public_key_pem=compiler.public_key_pem()).verified is False
    with pytest.raises(BundleSecurityError, match="polyglot|Local File Header"):
        read_hardened_bundle_zip(poly_zip)

    # EXPLOIT_1B: Trailing post-EOCD smuggled bytes & non-empty ZIP comment
    trail_zip = tmp_path / "trailing.zip"
    trail_zip.write_bytes(raw + b"SMUGGLED_POST_EOCD_BYTES")
    with pytest.raises(BundleSecurityError, match="trailing|EOCD"):
        read_hardened_bundle_zip(trail_zip)

    # EXPLOIT_1C: Unreferenced ghost LFH spliced before Central Directory
    cd_pos = raw.index(b"PK\x01\x02")
    eocd_pos = len(raw) - 22
    ghost_lfh = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, 4, 4, 20, 0) + b"unsigned_payload.exe" + b"EVIL"
    _, cd_off = struct.unpack_from("<II", raw, eocd_pos + 12)
    new_eocd = raw[eocd_pos : eocd_pos + 16] + struct.pack("<I", cd_off + len(ghost_lfh)) + raw[eocd_pos + 20 :]
    ghost_zip = tmp_path / "ghost_lfh.zip"
    ghost_zip.write_bytes(raw[:cd_pos] + ghost_lfh + raw[cd_pos:eocd_pos] + new_eocd)
    with pytest.raises(BundleSecurityError, match="ghost Local File Header"):
        read_hardened_bundle_zip(ghost_zip)

    # EXPLOIT_1D: LFH-vs-CDFH filename spoofing (same byte length, LFH says evil_file.exe, CDFH says narrative.txt)
    lfh_narr_idx = raw.index(b"narrative.txt")
    spoofed = bytearray(raw)
    spoofed[lfh_narr_idx : lfh_narr_idx + 13] = b"evil_file.exe"
    spoof_zip = tmp_path / "lfh_spoof.zip"
    spoof_zip.write_bytes(bytes(spoofed))
    with pytest.raises(BundleSecurityError, match="LFH metadata diverges"):
        read_hardened_bundle_zip(spoof_zip)


def test_exploit_l3_2_and_3_rfc9052_crit_kid_and_rfc9943_transparent_statement(tmp_path: Path) -> None:
    issuer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()

    # EXPLOIT_2a: Unknown crit(2) header [9999] MUST be rejected per RFC 9052 Section 3.1
    unknown_crit = encode_cose_sign1({COSE_HDR_ALG: COSE_ALG_EDDSA, COSE_HDR_CRIT: [9999], 9999: "reject"}, {}, b"p", issuer)
    assert verify_cose_sign1(unknown_crit, issuer.public_key_pem())[0] is False
    # Known crit [1, 4] present in protected passes
    known_crit = encode_cose_sign1(
        {COSE_HDR_ALG: COSE_ALG_EDDSA, COSE_HDR_KID: issuer.key_id.encode("utf-8"), COSE_HDR_CRIT: [COSE_HDR_ALG, COSE_HDR_KID]},
        {},
        b"p",
        issuer,
    )
    assert verify_cose_sign1(known_crit, issuer.public_key_pem())[0] is True

    # EXPLOIT_2b: Non-bstr kid(4) and protected-only header smuggled in unprotected map MUST be rejected
    str_kid = encode_cose_sign1({COSE_HDR_ALG: COSE_ALG_EDDSA, COSE_HDR_KID: "not-bytes-kid"}, {}, b"p", issuer)
    assert verify_cose_sign1(str_kid, issuer.public_key_pem())[0] is False
    dup_unprot = encode_cose_sign1({COSE_HDR_ALG: COSE_ALG_EDDSA}, {COSE_HDR_ALG: -7}, b"p", issuer)
    assert verify_cose_sign1(dup_unprot, issuer.public_key_pem())[0] is False

    # EXPLOIT_3: Full RFC 9943 Transparent Statement (header 394 + CWT iss/sub) end-to-end & tamper rejection
    tlog = TransparencyLog("rfc9943-log", log_signer)
    leaf_bytes, inc = tlog.append_digest_leaf({"bundle_id": "b-9943", "ok": True}, timestamp_utc="2026-11-28T00:00:00Z")
    assert inc.cose_receipt_bytes is not None
    stmt = encode_scitt_transparent_statement(
        issuer,
        leaf_bytes,
        issuer=issuer.key_id,
        subject="b-9943",
        cose_receipts=[inc.cose_receipt_bytes],
        timestamp_utc="2026-11-28T00:00:00Z",
    )
    ok_s, pay_s, err_s = verify_scitt_transparent_statement(
        stmt, issuer.public_key_pem(), log_signer.public_key_pem(), expected_subject="b-9943", expected_log_id="rfc9943-log"
    )
    assert ok_s is True and pay_s == leaf_bytes and err_s is None

    # Tampered receipt inside unprotected 394 MUST fail
    bad_rcpt = bytearray(inc.cose_receipt_bytes)
    bad_rcpt[-1] ^= 0xFF
    bad_stmt = encode_scitt_transparent_statement(
        issuer, leaf_bytes, issuer=issuer.key_id, subject="b-9943", cose_receipts=[bytes(bad_rcpt)]
    )
    assert verify_scitt_transparent_statement(bad_stmt, issuer.public_key_pem(), log_signer.public_key_pem())[0] is False

    # Bundle zip includes scitt_statement.cose and rejects tampered scitt_statement.cose
    zpath, compiled, b_comp, _, b_log = _compiled_policy_scitt_bundle(tmp_path)
    members = read_hardened_bundle_zip(zpath)
    assert "scitt_statement.cose" in members and compiled.scitt_statement_bytes is not None
    tampered_stmt = bytearray(members["scitt_statement.cose"])
    tampered_stmt[-1] ^= 0x01
    rep_bad_stmt = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members["audit_receipt.json"],
        salts_bytes=members["salts.json"],
        policy_pack_bytes=members.get("policy_pack.json"),
        scitt_receipt_bytes=members["scitt_receipt.json"],
        scitt_cose_bytes=members["scitt_receipt.cose"],
        scitt_statement_bytes=bytes(tampered_stmt),
        compiler_public_key_pem=b_comp.public_key_pem(),
        log_public_key_pem=b_log.public_key_pem(),
        require_scitt=True,
    )
    assert rep_bad_stmt.verified is False and rep_bad_stmt.scitt_log_status == "FAILED"


def test_exploit_l3_4_and_5_salts_manifest_bait_and_switch_mlro_preapproval_and_dual_receipt_split_brain(tmp_path: Path) -> None:
    zpath, compiled, compiler, reviewer, log_signer = _compiled_policy_scitt_bundle(tmp_path)
    members = read_hardened_bundle_zip(zpath)

    # EXPLOIT_5: Fake salts.json with matching Merkle root but diverging field values vs manifest.json MUST fail
    fake_tree = SaltedClaimTree.build({f"fake_{i}": f"FAKE_{i}" for i in range(14)})
    sigs_mod = json.loads(members["signatures.json"].decode("utf-8"))
    sigs_mod["field_merkle_root"] = fake_tree.field_merkle_root
    rcpt_body = {k: v for k, v in compiled.audit_receipt.items() if k not in ("receipt_digest", "receipt_signature")}
    rcpt_body["field_merkle_root"] = fake_tree.field_merkle_root
    rd = canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
    rcpt_mod = {
        **rcpt_body,
        "receipt_digest": rd,
        "receipt_signature": {
            **compiled.audit_receipt["receipt_signature"],
            "signed_digest": rd,
            "signature_b64": compiler.sign_digest(RECEIPT_SIG_DOMAIN, rd),
        },
    }
    rep_bait = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=canonical_json(sigs_mod),
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=canonical_json(rcpt_mod),
        salts_bytes=canonical_json(fake_tree.to_salts_dict()),
        policy_pack_bytes=members.get("policy_pack.json"),
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    assert rep_bait.verified is False and any("bait-and-switch" in e for e in rep_bait.errors)

    # EXPLOIT_4a: add_approval_to_bundle_zip MUST refuse bundles with tampered salts.json or audit_receipt.json
    corrupt_zip = tmp_path / "corrupt_salts.zip"
    with zipfile.ZipFile(corrupt_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in sorted(members.items()):
            zf.writestr(k, b'{"field_merkle_root":"00","fields":[]}' if k == "salts.json" else v)
    with pytest.raises(BundleError, match="salts.json integrity failed"):
        add_approval_to_bundle_zip(corrupt_zip, tmp_path / "denied.zip", "mlro-ind", reviewer)

    # EXPLOIT_4b: Dual-receipt split-brain (same log key, two different log_ids in .cose vs .json) MUST fail
    log_a = TransparencyLog("log-alpha", log_signer)
    log_b = TransparencyLog("log-beta", log_signer)
    _, inc_a = log_a.append_digest_leaf(compiled.audit_receipt)
    _, inc_b = log_b.append_digest_leaf(compiled.audit_receipt)
    assert inc_a.cose_receipt_bytes is not None
    rep_split = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members["audit_receipt.json"],
        salts_bytes=members["salts.json"],
        policy_pack_bytes=members.get("policy_pack.json"),
        scitt_cose_bytes=inc_a.cose_receipt_bytes,
        scitt_receipt_bytes=canonical_json(inc_b.to_dict()),
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_scitt=True,
    )
    assert rep_split.verified is False and any("split-brain" in e for e in rep_split.errors)


def test_exploit_l3_6_enclave_zero_salt_transit_disclose_and_path_traversal_blocked(tmp_path: Path) -> None:
    vault_dir = tmp_path / "enclave_vault"
    compiler = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("enclave-log", log_signer)
    app = create_sidecar_app(compiler_signer=compiler, transparency_log=tlog, custodian_salts_dir=vault_dir)
    client = TestClient(app)

    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    prop = build_clean_proposal(case)
    resp = client.post(
        "/v1/compile",
        json={"ledger": case.ledger.to_dict(), "proposal": prop.model_dump(mode="json"), "log_to_scitt": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "salts" not in body and "salt_hex" not in resp.text and body["scitt_statement_b64"]

    # Zero-salt-transit /v1/disclose: omit `salts`, sidecar resolves inside enclave and leaks 0 undisclosed salts!
    d_resp = client.post(
        "/v1/disclose",
        json={
            "bundle_id": body["bundle_id"],
            "reveal_fields": ["disposition"],
            "scitt_leaf_payload": body["audit_receipt"],
            "scitt_inclusion_proof": body["scitt_inclusion_proof"],
            "scitt_cose_receipt_b64": body["scitt_cose_receipt_b64"],
        },
    )
    assert d_resp.status_code == 200
    disc = SelectiveDisclosureProof.from_dict(d_resp.json())
    ok_d, errs_d = verify_selective_disclosure(
        disc,
        expected_field_root=body["field_merkle_root"],
        log_public_key_pem=log_signer.public_key_pem(),
        expected_log_id="enclave-log",
    )
    assert ok_d is True and not errs_d
    assert prop.subject_id not in d_resp.text  # hidden subject_id never leaked!

    # Path traversal bundle_id='../outside' MUST be rejected even when outside.salts.json exists in parent dir
    outside = tmp_path / "outside.salts.json"
    outside.write_bytes((vault_dir / f"{body['bundle_id']}.salts.json").read_bytes())
    trav_resp = client.post(
        "/v1/disclose",
        json={"bundle_id": "../outside", "reveal_fields": ["disposition"]},
    )
    assert trav_resp.status_code == 400
    # Missing vault entry and unconfigured vault both return 400
    assert client.post("/v1/disclose", json={"bundle_id": "missing-bundle-id", "reveal_fields": ["disposition"]}).status_code == 400
    no_vault_client = TestClient(create_sidecar_app(compiler_signer=compiler, transparency_log=tlog))
    assert no_vault_client.post("/v1/disclose", json={"bundle_id": body["bundle_id"], "reveal_fields": ["disposition"]}).status_code == 400

    # Dual-receipt split-brain & expected_log_id mismatch in verify_selective_disclosure
    log_other = TransparencyLog("other-log", log_signer)
    _, inc_other = log_other.append_digest_leaf(body["audit_receipt"])
    assert inc_other.cose_receipt_bytes is not None
    split_disc = SelectiveDisclosureProof.from_dict({
        **d_resp.json(),
        "scitt_cose_receipt_b64": __import__("base64").b64encode(inc_other.cose_receipt_bytes).decode("ascii"),
    })
    assert verify_selective_disclosure(split_disc, log_public_key_pem=log_signer.public_key_pem())[0] is False
    assert verify_selective_disclosure(disc, log_public_key_pem=log_signer.public_key_pem(), expected_log_id="wrong-log")[0] is False


def test_exploit_l3_7_jsonl_torn_write_and_inplace_disk_tamper_rejected(tmp_path: Path) -> None:
    # Unterminated valid-JSON line lacking trailing \n MUST raise TransparencyError
    torn_path = tmp_path / "torn_valid_json.jsonl"
    torn_path.write_bytes(b'{"a":1}\n{"a":2}')
    with pytest.raises(TransparencyError, match="Torn or unterminated"):
        JsonlFileLogStore(torn_path).load_entries()

    # In-place same-size byte tamper on disk caught by verify_disk_integrity()
    clean_path = tmp_path / "integrity.jsonl"
    store = JsonlFileLogStore(clean_path)
    assert store.verify_disk_integrity() == (True, None)
    with pytest.raises(TransparencyError, match="Corrupted or non-JSON"):
        store.append_entry(b"not-json")
    with pytest.raises(TransparencyError, match="JSON object"):
        store.append_entry(b"[1, 2, 3]")
    store.append_entry(b'{"seq":100}')
    store.append_entry(b'{"seq":200}')
    assert store.verify_disk_integrity() == (True, None)
    mutated = clean_path.read_bytes().replace(b"100", b"999")
    clean_path.write_bytes(mutated)
    ok_int, err_int = store.verify_disk_integrity()
    assert ok_int is False and err_int is not None and "tampering" in err_int
    # Truncation detected inside verify_disk_integrity too
    clean_path.write_bytes(b'{"seq":1}\n')
    assert store.verify_disk_integrity()[0] is False


def test_exploit_l3_8_replay_preserves_hallucinated_citations_and_runs_override_regression_flywheel(tmp_path: Path) -> None:
    coffee_ledger, _ = _coffee_ledger_and_proposal("AUTO_DISPOSITION_NO_SAR")
    raw_pack = us_bsa_institutional_policy_pack()
    pack = raw_pack if is_smt_available() else None
    if not is_smt_available():
        with pytest.raises(SMTUnavailableError):
            replay_historical_cohort(
                [HistoricalCohortCase("CASE-NO-Z3", "ENT-CUST", "NO_SAR", ledger=coffee_ledger)],
                policy_pack=raw_pack,
            )
    rep = replay_historical_cohort(
        [
            HistoricalCohortCase(
                case_id="CASE-HALLUC-CITE",
                subject_id="ENT-CUST",
                legacy_disposition="NO_SAR",
                ledger=coffee_ledger,
                cited_event_ids=("TX-COFFEE-1", "TX-HALLUCINATED-999"),
            )
        ],
        policy_pack=pack,
    )
    assert rep.case_outcomes[0].category == "GROUNDING_DEFECT_CAUGHT"
    assert "UNKNOWN_TRANSACTION_ID" in rep.case_outcomes[0].violation_codes

    # Live replay_override_fixtures regression flywheel over saved signed MLROOverrideFixture
    struct_ledger = _structuring_ledger()
    mlro_signer = Ed25519Signer.generate()
    fd_rep = replay_historical_cohort(
        [HistoricalCohortCase("CASE-FLY-1", "ENT-S1", "NO_SAR", ledger=struct_ledger, legacy_analyst_id="legacy-a1")],
        policy_pack=pack,
    )
    fx_path = tmp_path / "override_flywheel.json"
    fx = export_mlro_override_fixture(
        fd_rep.case_outcomes[0],
        struct_ledger,
        mlro_id="mlro-independent-9",
        override_disposition="FILE_SAR",
        rationale="Independent MLRO confirms structuring escalation precedent for CI regression.",
        policy_pack=pack,
        mlro_signer=mlro_signer,
        output_path=fx_path,
    )
    reg = replay_override_fixtures(
        [fx_path],
        policy_pack=pack,
        mlro_public_key_pem=mlro_signer.public_key_pem(),
        require_signed=True,
    )
    assert reg.passed is True and reg.passed_count == 1 and reg.failed_count == 0
    assert reg.to_dict()["passed_count"] == 1

    # Negative regression cases: malformed fixture, unsigned with require_signed, and policy-weakening regression
    unsigned_fx = export_mlro_override_fixture(
        fd_rep.case_outcomes[0],
        struct_ledger,
        mlro_id="mlro-independent-9",
        override_disposition="FILE_SAR",
        rationale="Independent MLRO confirms unsigned fixture fail-closed behavior under require_signed.",
        policy_pack=pack,
    )
    if is_smt_available():
        reg_bad = replay_override_fixtures(
            [{"broken": True}, unsigned_fx, fx],
            policy_pack=None,  # without policy_pack, SMT_POLICY_VIOLATION does not fire -> regression caught!
            mlro_public_key_pem=mlro_signer.public_key_pem(),
            require_signed=True,
        )
        assert reg_bad.passed is False and reg_bad.failed_count == 3 and len(reg_bad.to_dict()["items"]) == 3
    else:
        reg_bad = replay_override_fixtures(
            [{"broken": True}, unsigned_fx],
            policy_pack=None,
            mlro_public_key_pem=mlro_signer.public_key_pem(),
            require_signed=True,
        )
        assert reg_bad.passed is False and reg_bad.failed_count == 2 and len(reg_bad.to_dict()["items"]) == 2


def test_exploit_l3_9_4dep_offline_rejects_6000_dollar_ungrounded_defensive_sar(monkeypatch: pytest.MonkeyPatch) -> None:
    import argus_verify.bundle as bmod

    signer = Ed25519Signer.generate()
    ledger = CanonicalLedger.build(
        namespace="probe6k_test",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Alice Retail"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Domestic Vendor"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX6K",
                "event_type": "TRANSFER",
                "source_account_id": "A1",
                "target_account_id": "A2",
                "amount": "6000.00",
                "currency": "USD",
                "event_at": "2026-06-01T08:00:00Z",
                "posted_at": "2026-06-01T08:00:00Z",
            }
        ],
    )
    sar_prop = ProposedInvestigation(
        case_id="C6K",
        subject_id="E1",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX6K"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        declared_window_start_utc="2026-06-01T00:00:00Z",
        declared_window_end_utc="2026-06-02T00:00:00Z",
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CL1",
                section="WHAT",
                statement="Total 6000.00 USD across 1 transfer.",
                cited_event_ids=["TX6K"],
                currency="USD",
                claimed_total="6000.00",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and paid E2 A2.",
            what="1 transfer of 6000.00 USD.",
            where="Unspecified.",
            when="2026-06-01.",
            why="Routine wire escalated defensively.",
            how="Internal transfer.",
        ),
        contributors=["analyst-1"],
    )
    pack = us_bsa_institutional_policy_pack()
    b_def = compile_signed_bundle(sar_prop, ledger, signer, policy=None, include_fincen_xml=False)
    m_def = dict(b_def.manifest)
    p_bytes = canonical_json(pack.model_dump(mode="json"))
    m_def["policy"] = {"policy_id": pack.policy_id, "policy_digest": pack.policy_digest(), "policy_pack_sha256": sha256_hex(p_bytes)}
    m_def["verification"] = {**m_def["verification"], "policy_digest": pack.policy_digest()}
    mb = canonical_json(m_def)
    pd = compute_bundle_payload_digest(sha256_hex(b_def.narrative_bytes), sha256_hex(mb), None)
    sb = canonical_json({
        **b_def.signatures,
        "payload_digest": pd,
        "manifest_sha256": sha256_hex(mb),
        "policy_digest": pack.policy_digest(),
        "policy_pack_sha256": sha256_hex(p_bytes),
        "compiler_signature": {
            "algorithm": signer.algorithm,
            "key_id": signer.key_id,
            "domain": BUNDLE_SIG_DOMAIN.decode(),
            "signed_digest": pd,
            "signature_b64": signer.sign_digest(BUNDLE_SIG_DOMAIN, pd),
        },
    })
    monkeypatch.setattr(bmod, "is_smt_available", lambda: False)
    rep = verify_bundle_files(
        narrative_bytes=b_def.narrative_bytes,
        manifest_bytes=mb,
        signatures_bytes=sb,
        policy_pack_bytes=p_bytes,
        compiler_public_key_pem=signer.public_key_pem(),
    )
    assert rep.verified is False and rep.policy_status == "FAILED"
    assert any("UNGROUNDED_DEFENSIVE_SAR" in e for e in rep.errors)


def test_layer3_pkware_approval_and_consistency_serialization_guards(tmp_path: Path) -> None:
    from argus_verify.bundle import _verify_canonical_zip_framing

    # 1. PKWARE framing negative cases: invalid EOCD disk_num, malformed CDFH, data-descriptor flag, truncated LFH
    zpath, compiled, compiler, reviewer, log_signer = _compiled_policy_scitt_bundle(tmp_path)
    raw = zpath.read_bytes()
    eocd_pos = len(raw) - 22

    # Non-zero disk_num in EOCD -> rejected
    bad_eocd = bytearray(raw)
    struct.pack_into("<H", bad_eocd, eocd_pos + 4, 1)
    with pytest.raises(BundleSecurityError, match="invalid EOCD bounds"):
        _verify_canonical_zip_framing(bytes(bad_eocd))

    # Corrupt CDFH signature -> rejected
    cd_pos = raw.index(b"PK\x01\x02")
    bad_cd = bytearray(raw)
    bad_cd[cd_pos : cd_pos + 4] = b"XXXX"
    with pytest.raises(BundleSecurityError, match="malformed Central Directory"):
        _verify_canonical_zip_framing(bytes(bad_cd))

    # Data-descriptor bit (0x08) set in CDFH -> rejected
    dd_cd = bytearray(raw)
    orig_flags = struct.unpack_from("<H", dd_cd, cd_pos + 8)[0]
    struct.pack_into("<H", dd_cd, cd_pos + 8, orig_flags | 0x08)
    with pytest.raises(BundleSecurityError, match="data-descriptor"):
        _verify_canonical_zip_framing(bytes(dd_cd))

    # 2. add_approval_to_bundle_zip pre-approval tamper guards (non-canonical JSON, tampered audit_receipt, fake salts)
    members = read_hardened_bundle_zip(zpath)
    for label, mod_key, mod_val, err_pat in (
        ("noncanon_manifest", "manifest.json", members["manifest.json"] + b" ", "not canonical RFC-8785"),
        ("noncanon_sigs", "signatures.json", members["signatures.json"] + b" ", "not canonical RFC-8785"),
        ("tampered_rcpt", "audit_receipt.json", canonical_json({**compiled.audit_receipt, "claims_checked": 999}), "audit_receipt.json integrity"),
        ("malformed_salts", "salts.json", b"{not-json", "malformed salts.json"),
    ):
        bad_zip = tmp_path / f"{label}.zip"
        with zipfile.ZipFile(bad_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for k, v in sorted(members.items()):
                zf.writestr(k, mod_val if k == mod_key else v)
        with pytest.raises(BundleError, match=err_pat):
            add_approval_to_bundle_zip(bad_zip, tmp_path / f"{label}_out.zip", "mlro-ind", reviewer)

    # 3. verify_bundle_zip expected_log_id mismatch + scitt_statement without compiler key
    rep_wrong_log = verify_bundle_zip(
        zpath,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        expected_log_id="wrong-log-id",
        require_scitt=True,
    )
    assert rep_wrong_log.verified is False and rep_wrong_log.scitt_log_status == "FAILED"
    rep_stmt_nokey = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members["audit_receipt.json"],
        scitt_statement_bytes=members["scitt_statement.cose"],
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert rep_stmt_nokey.verified is False and any("Compiler public key required" in e for e in rep_stmt_nokey.errors)

    # 4. ConsistencyProof to_dict / from_dict roundtrip with cose_receipt_b64 + RFC 9943 negative edges
    tlog = TransparencyLog("ser-log", log_signer)
    tlog.append_digest_leaf({"k": 1})
    tlog.append_digest_leaf({"k": 2})
    cp = tlog.consistency_proof(1)
    cp_rt = ConsistencyProof.from_dict(cp.to_dict())
    assert cp_rt.cose_receipt_bytes == cp.cose_receipt_bytes and cp_rt.second_root == cp.second_root
    with pytest.raises(CborError, match="Transparent Statement"):
        encode_scitt_transparent_statement(compiler, b"{}", issuer="i", subject="s", cose_receipts=[])
    no_rcpts_stmt = encode_cose_sign1(
        {COSE_HDR_ALG: COSE_ALG_EDDSA, 15: {1: "iss", 2: "sub"}},
        {},
        b"{}",
        compiler,
    )
    assert verify_scitt_transparent_statement(no_rcpts_stmt, compiler.public_key_pem(), log_signer.public_key_pem())[0] is False




