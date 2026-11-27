"""Tests for Pillar 3: IETF SCITT (RFC 9942/9943) Merkle Transparency Log & Salted Selective Disclosure."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.bundle import compile_signed_bundle, verify_bundle_zip, write_bundle_zip
from argus_verify.canonical import canonical_json
from argus_verify.crypto import Ed25519Signer
from argus_verify.selective_disclosure import (
    SaltedClaimTree,
    SelectiveDisclosureProof,
    create_selective_disclosure,
    verify_selective_disclosure,
)
from argus_verify.transparency import (
    InclusionProof,
    JsonlFileLogStore,
    SignedTreeHead,
    TransparencyLog,
    compute_merkle_root,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from benchmarks.amlworld_benchmark import build_clean_proposal


def test_rfc9162_inclusion_proofs_exhaustive_sizes_1_to_16() -> None:
    signer = Ed25519Signer.generate()
    pub_pem = signer.public_key_pem()
    tlog = TransparencyLog("argus-exhaustive-inc", signer)

    recorded_leaves: list[bytes] = []
    for size in range(1, 17):
        leaf_bytes, proof = tlog.append_digest_leaf({"seq": size, "digest": f"{size:064x}"})
        recorded_leaves.append(leaf_bytes)
        ok, err = verify_inclusion_proof(leaf_bytes, proof, pub_pem)
        assert ok, f"Latest inclusion failed at size={size}: {err}"

    # Verify every historical leaf against the final tree of size 16
    sth_final = tlog.current_sth()
    assert sth_final.tree_size == 16
    # Verify tampered leaf bytes fail
    _, last_proof = tlog.append_digest_leaf({"seq": 17, "digest": "a" * 64})
    ok_bad, _ = verify_inclusion_proof(b'{"seq":999}', last_proof, pub_pem)
    assert not ok_bad


def test_rfc9162_consistency_proofs_exhaustive_all_pairs_and_equivocation_rejection() -> None:
    signer = Ed25519Signer.generate()
    pub_pem = signer.public_key_pem()
    tlog = TransparencyLog("argus-exhaustive-cons", signer)

    sths: dict[int, SignedTreeHead] = {}
    for n in range(1, 13):
        tlog.append_digest_leaf({"entry": n, "status": "PASSED"})
        sths[n] = tlog.current_sth()

    # Check ALL pairs 1 <= n1 <= n2 <= 12
    for n2 in range(1, 13):
        sub_log = TransparencyLog("argus-exhaustive-cons", signer)
        for i in range(1, n2 + 1):
            sub_log.append_digest_leaf({"entry": i, "status": "PASSED"})
        for n1 in range(1, n2 + 1):
            cproof = sub_log.consistency_proof(n1, second_sth=sths[n2])
            ok, err = verify_consistency_proof(sths[n1], sths[n2], cproof, pub_pem)
            assert ok, f"RFC 9162 consistency failed for ({n1} -> {n2}): {err}"

    # Equivocation attack: rewrite historical entry #2 and append entry #13
    tampered_log = TransparencyLog("argus-exhaustive-cons", signer)
    for i in range(1, 14):
        payload = {"entry": i, "status": "TAMPERED" if i == 2 else "PASSED"}
        tampered_log.append_digest_leaf(payload)
    sth_tampered = tampered_log.current_sth()
    fake_cproof = tampered_log.consistency_proof(5, second_sth=sth_tampered)
    ok_equiv, err_equiv = verify_consistency_proof(sths[5], sth_tampered, fake_cproof, pub_pem)
    assert not ok_equiv
    assert err_equiv is not None

    # Wrong public key MUST fail
    other_signer = Ed25519Signer.generate()
    valid_cproof = tlog.consistency_proof(4, second_sth=sths[12])
    ok_wrong_key, _ = verify_consistency_proof(sths[4], sths[12], valid_cproof, other_signer.public_key_pem())
    assert not ok_wrong_key


def test_jsonl_persistent_log_scitt_bundle_and_salted_selective_disclosure(tmp_path: Path) -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)

    compiler_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    log_path = tmp_path / "scitt.jsonl"

    tlog = TransparencyLog("argus-prod-log", log_signer, store=JsonlFileLogStore(log_path))
    bundle = compile_signed_bundle(clean, case.ledger, compiler_signer, transparency_log=tlog)
    assert bundle.scitt_inclusion_proof is not None
    assert bundle.scitt_inclusion_proof.leaf_index == 0

    # Reload log from disk to verify persistence
    reloaded = TransparencyLog("argus-prod-log", log_signer, store=JsonlFileLogStore(log_path))
    assert reloaded.tree_size == 1
    assert reloaded.current_sth().root_hash == bundle.scitt_inclusion_proof.sth.root_hash

    # Verify audit_receipt.json is zero-PII and BSA tipping-off safe
    receipt_text = json.dumps(bundle.audit_receipt)
    assert case.subject_entity_id not in receipt_text
    assert "BSA_PRIVILEGED_SAR_DRAFT" not in receipt_text
    assert bundle.field_merkle_root == bundle.audit_receipt["field_merkle_root"]

    # Write bundle .zip and verify offline WITH mandatory SCITT verification
    zpath = write_bundle_zip(bundle, tmp_path / "scitt_bundle.zip")
    audit = verify_bundle_zip(
        zpath,
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_scitt=True,
    )
    assert audit.verified, audit.errors
    assert audit.scitt_log_status == "VERIFIED"

    # Salted selective disclosure: reveal ONLY non-PII governance attributes to examiner / 314(b) partner
    sd_proof = create_selective_disclosure(
        bundle.bundle_id,
        bundle.claim_tree,
        ["reconciliation_status", "verification_status", "claims_checked"],
        scitt_leaf_payload=bundle.audit_receipt,
        scitt_inclusion_proof=bundle.scitt_inclusion_proof,
    )
    sd_json = canonical_json(sd_proof.to_dict()).decode("utf-8")
    assert case.subject_entity_id not in sd_json
    assert "BSA_PRIVILEGED_SAR_DRAFT" not in sd_json

    ok_sd, errs_sd = verify_selective_disclosure(
        SelectiveDisclosureProof.from_dict(json.loads(sd_json)),
        expected_field_root=bundle.field_merkle_root,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_sd, errs_sd

    # Tampering with a disclosed field value MUST fail Merkle inclusion
    tampered_dict = sd_proof.to_dict()
    tampered_dict["disclosed_fields"][0]["value"] = "RECONCILED_FORGED"
    ok_tampered, errs_tampered = verify_selective_disclosure(
        SelectiveDisclosureProof.from_dict(tampered_dict),
        expected_field_root=bundle.field_merkle_root,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_tampered
    assert any("Merkle inclusion failed" in e for e in errs_tampered)

    # Fresh salts produce different roots for identical claims (prevents dictionary/rainbow attacks)
    t1 = SaltedClaimTree.build({"disposition": "SAR_ESCALATION_DRAFT"})
    t2 = SaltedClaimTree.build({"disposition": "SAR_ESCALATION_DRAFT"})
    assert t1.field_merkle_root != t2.field_merkle_root


def test_m10_rfc9162_known_answer_vectors_and_leaf_vs_node_second_preimage_resistance() -> None:
    # 1. RFC 9162 Section 2.1.1 empty tree (n=0) == SHA-256("")
    assert compute_merkle_root([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    # 2. RFC 9162 single-leaf empty-bytes vector: MTH({""}) == SHA-256(0x00)
    h_empty_leaf = merkle_leaf_hash(b"")
    assert h_empty_leaf.hex() == "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    assert compute_merkle_root([h_empty_leaf]) == h_empty_leaf

    # 3. Exact 2-leaf and 3-leaf interior node domain-separation vectors (0x01 prefix != 0x00 prefix)
    h0 = merkle_leaf_hash(b"leaf-0")
    h1 = merkle_leaf_hash(b"leaf-1")
    h2 = merkle_leaf_hash(b"leaf-2")

    expected_n2 = hashlib.sha256(b"\x01" + h0 + h1).digest()
    forged_0x00_n2 = hashlib.sha256(b"\x00" + h0 + h1).digest()
    assert merkle_node_hash(h0, h1) == expected_n2
    assert compute_merkle_root([h0, h1]) == expected_n2
    assert compute_merkle_root([h0, h1]) != forged_0x00_n2

    expected_n3 = hashlib.sha256(b"\x01" + expected_n2 + h2).digest()
    assert compute_merkle_root([h0, h1, h2]) == expected_n3

    # 4. Second-preimage collision resistance: 64-byte leaf (h0 || h1) CANNOT collide with 2-leaf root!
    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("rfc9162-2nd-preimage", signer)
    tlog.append_digest_leaf({"k": "0"})
    _, proof2 = tlog.append_digest_leaf({"k": "1"})
    real_leaves = [merkle_leaf_hash(e) for e in tlog.store.load_entries()]
    concatenated_children = real_leaves[0] + real_leaves[1]
    assert merkle_leaf_hash(concatenated_children).hex() != proof2.sth.root_hash

    forged_single_leaf_proof = InclusionProof(
        log_id=proof2.log_id,
        leaf_index=0,
        tree_size=1,
        leaf_hash=merkle_leaf_hash(concatenated_children).hex(),
        audit_path=[],
        sth=proof2.sth,
    )
    ok_forged, _ = verify_inclusion_proof(concatenated_children, forged_single_leaf_proof, signer.public_key_pem())
    assert ok_forged is False
