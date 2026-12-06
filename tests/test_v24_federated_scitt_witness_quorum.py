"""Zero-Mock Adversarial Verification Suite for argus-verify v2.4 Federated Anti-Equivocation (`federation.py`).

Tests real C2SP `tlog-checkpoint` / `cosignature/v1` / `tlog-witness` HTTP nodes over loopback TCP,
Ed25519 + NIST FIPS 204 Hybrid + SplitCustodyHybridSigner witnesses, atomic `0o600` disk recovery,
Sybil SPKI component collision rejection, head-leaf non-revocation proofs for FinCEN Section 314(b),
quorum-anchored STATUTORY_FLOOR drift detection, and CLI / Sidecar / MCP surfaces (zero `unittest.mock`).
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import importlib
import json
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import argus_verify
from argus_verify.cli import VISIBLE_VERBS, _build_cli_schema
from argus_verify.cli import main as cli_main
from argus_verify.crypto import (
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    is_mldsa65_available,
)
from argus_verify.federation import (
    FEDERATION_PROTOCOL_VERSION,
    EquivocationProof,
    FederatedComplianceDirectory,
    FederatedDirectoryProof,
    FederationEquivocationError,
    FederationError,
    RemoteHTTPWitnessClient,
    SCITTWitness,
    WitnessCheckpointState,
    WitnessConflictError,
    WitnessCosignature,
    WitnessDescriptor,
    WitnessQuorumPolicy,
    _verify_directory_leaf_integrity,
    _witness_post_json_status,
    collect_quorum_cosignatures,
    dispatch_witness_http_add_checkpoint,
    extract_public_key_spki_hashes,
    format_c2sp_checkpoint,
    format_c2sp_cosignature_note_line,
    format_c2sp_cosignature_v1_input,
    has_pqc_hybrid_public_key,
    parse_c2sp_checkpoint,
    verify_c2sp_cosignature_note_line,
    verify_equivocation_proof,
    verify_federated_314b_exchange,
    verify_federated_directory_proof,
    verify_federated_statutory_floors,
    verify_witness_cosignature,
    verify_witness_quorum,
)
from argus_verify.interbank import (
    Section314bParticipantCert,
    compute_blinded_314b_subject_token,
    create_314b_inquiry,
    create_314b_response,
)
from argus_verify.kms import MAX_KMS_RESPONSE_BYTES, AWSKMSSigner, AzureKeyVaultSigner, SplitCustodyHybridSigner
from argus_verify.mcp_server import ArgusMCPServer, export_agent_tool_schemas
from argus_verify.policy import (
    BankPolicyPack,
    MetricComparison,
    PolicyRule,
    UBOSubsetRule,
)
from argus_verify.transparency import (
    JsonlFileLogStore,
    TransparencyLog,
)


def _sample_statutory_policy_pack() -> BankPolicyPack:
    return BankPolicyPack(
        policy_id="POL-FED-BANK-A",
        policy_version="2026.4",
        institution_name="First Sovereign Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="STAT_STRUCT_48H",
                description="Mandatory BSA structuring floor (>=3 wires in 48h)",
                effect="STATUTORY_FLOOR",
                citation="31 U.S.C. 5324",
                condition=MetricComparison(metric="rolling_48h_structuring_count", op=">=", value="3"),
            ),
            PolicyRule(
                rule_id="MAND_VOL_10K",
                description="Bank SOP internal volume threshold >= $10,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.1",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            ),
        ],
        ubo_subset_rules=[
            UBOSubsetRule(
                rule_id="STAT_UBO_SUBSET_10K",
                description="Mandatory cross-account UBO subset structuring floor",
                effect="STATUTORY_FLOOR",
                citation="31 CFR 1020.320",
                min_subset_count=2,
                min_subset_total="10000",
                window_seconds=172_800,
                currency="USD",
            ),
        ],
    )


def _make_314b_exchange_bundle(
    bank_a: Any,
    bank_b: Any,
) -> tuple[Section314bParticipantCert, Section314bParticipantCert, Any, Any]:
    cert_a = Section314bParticipantCert.create(
        institution_id="BANK-FED-A",
        institution_name="First Sovereign Bank N.A.",
        fincen_314b_notice_id="FINCEN-314B-2026-FEDA",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_a.public_key_pem(),
    )
    cert_b = Section314bParticipantCert.create(
        institution_id="BANK-FED-B",
        institution_name="Pacific Meridian Bank N.A.",
        fincen_314b_notice_id="FINCEN-314B-2026-FEDB",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_b.public_key_pem(),
    )
    chan_key = hashlib.sha256(b"v24-federated-314b-channel-key").digest()
    tok = compute_blinded_314b_subject_token(chan_key, identifier_kind="TIN_EIN", identifier_value="99-1122334")
    inq = create_314b_inquiry(
        requester_cert=cert_a,
        requester_signer=bank_a,
        responder_institution_id=cert_b.institution_id,
        blinded_subject_tokens=[tok],
        typology_indicators=["STRUCTURING"],
        risk_summary="Corroborating cross-bank inbound structuring velocity.",
        issued_at_utc="2026-06-15T12:00:00Z",
    )
    resp = create_314b_response(
        inquiry=inq,
        responder_cert=cert_b,
        responder_signer=bank_b,
        matched_subject_tokens=[tok],
        corroborated_typologies=["STRUCTURING"],
        corroborated_volume_by_currency={"USD": "28500.00"},
        response_summary="Confirmed three sub-threshold inbound wires for blinded subject.",
        issued_at_utc="2026-06-15T12:05:00Z",
    )
    return cert_a, cert_b, inq, resp


def test_c2sp_checkpoint_cosignature_and_witness_disk_monotonicity_equivocation(tmp_path: Path) -> None:
    """Prove C2SP formatting, atomic 0o600 disk recovery, M233 STH auth, M234 rollback/fork, and M235 consistency."""
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("consortium.example/aml-log", log_signer)
    tlog.append_digest_leaf({"seq": 0, "event": "init"}, timestamp_utc="2026-06-15T10:00:00Z")
    sth1 = tlog.current_sth(timestamp_utc="2026-06-15T10:00:00Z")

    # 1. C2SP checkpoint & cosignature/v1 exact round-trip + malformed rejections
    cp_text = format_c2sp_checkpoint(sth1)
    parsed_origin, parsed_size, parsed_root = parse_c2sp_checkpoint(cp_text)
    assert (parsed_origin, parsed_size, parsed_root) == (sth1.log_id, sth1.tree_size, sth1.root_hash)
    with pytest.raises(FederationError):
        parse_c2sp_checkpoint("missing-trailing-newline")
    with pytest.raises(FederationError):
        parse_c2sp_checkpoint("only\ntwo\n")
    with pytest.raises(FederationError):
        parse_c2sp_checkpoint("origin\nnot-a-number\nAAAA\n")
    with pytest.raises(FederationError):
        parse_c2sp_checkpoint("origin\n1\n!!!badbase64!!!\n")
    with pytest.raises(FederationError):
        parse_c2sp_checkpoint("origin\n1\nAAAA\n")
    with pytest.raises(FederationError):
        format_c2sp_cosignature_v1_input(sth1, cosigned_at_unix=-1)

    # 2. Witness with crash-safe 0o600 disk state (Ed25519 + Hybrid PQC)
    w_ed_signer = Ed25519Signer.generate()
    state_file = tmp_path / "witness_state.json"
    witness = SCITTWitness("witness-regulator-01", w_ed_signer, state_path=state_file)

    # M233: Forged STH MUST fail with FederationError BEFORE equivocation (cannot frame honest log!)
    forged_sth = replace(sth1, root_hash="00" * 32)
    with pytest.raises(FederationError, match="signature verification failed") as exc_forged:
        witness.cosign_sth(forged_sth, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
    assert not isinstance(exc_forged.value, FederationEquivocationError)
    assert witness.get_state(sth1.log_id) is None

    # Genesis with non-zero old_size raises WitnessConflictError(expected_old_size=0)
    with pytest.raises(WitnessConflictError) as exc_g:
        witness.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=3)
    assert exc_g.value.expected_old_size == 0

    # Valid genesis cosignature + C2SP raw note verification
    cosig1 = witness.cosign_sth(
        sth1,
        log_public_key_pem=log_signer.public_key_pem(),
        old_size=0,
        cosigned_at_unix=1_781_520_000,
    )
    assert state_file.is_file()
    assert cosig1.c2sp_note_line is not None
    ok_c1, err_c1 = verify_witness_cosignature(cosig1, sth1, w_ed_signer.public_key_pem())
    assert ok_c1 and err_c1 is None
    # Round-trip dict + C2SP raw note tamper check
    reloaded_c1 = WitnessCosignature.from_dict(cosig1.to_dict())
    assert verify_witness_cosignature(reloaded_c1, sth1, w_ed_signer.public_key_pem())[0] is True
    bad_note_c1 = replace(cosig1, c2sp_note_line="\u2014 witness-regulator-01 " + base64.b64encode(b"\x00" * 68).decode())
    assert verify_witness_cosignature(bad_note_c1, sth1, w_ed_signer.public_key_pem())[0] is False
    assert verify_c2sp_cosignature_note_line(
        "bad-prefix",
        witness_id="witness-regulator-01",
        ed25519_public_key_pem=w_ed_signer.public_key_pem(),
        cosig_v1_bytes=format_c2sp_cosignature_v1_input(sth1, cosigned_at_unix=1_781_520_000),
    )[0] is False
    with pytest.raises(FederationError):
        format_c2sp_cosignature_note_line("w1", w_ed_signer.public_key_pem(), b"short")

    # Idempotent refresh on identical (tree_size, root_hash) advances timestamp cleanly
    cosig1_refresh = witness.cosign_sth(
        sth1,
        log_public_key_pem=log_signer.public_key_pem(),
        old_size=1,
        cosigned_at_unix=1_781_520_060,
    )
    assert cosig1_refresh.cosigned_at_unix == 1_781_520_060
    assert verify_witness_cosignature(cosig1_refresh, sth1, w_ed_signer.public_key_pem())[0] is True

    # 3. Restart witness from disk & advance to tree_size=2 with RFC 9162 consistency proof
    witness_restarted = SCITTWitness("witness-regulator-01", w_ed_signer, state_path=state_file)
    reloaded_state = witness_restarted.get_state(sth1.log_id)
    assert reloaded_state is not None and reloaded_state.tree_size == 1

    tlog.append_digest_leaf({"seq": 1, "event": "anchor"}, timestamp_utc="2026-06-15T10:05:00Z")
    sth2 = tlog.current_sth(timestamp_utc="2026-06-15T10:05:00Z")
    cp12 = tlog.consistency_proof(1, second_sth=sth2)

    # Stale old_size=0 triggers WitnessConflictError(expected_old_size=1)
    with pytest.raises(WitnessConflictError) as exc_stale:
        witness_restarted.cosign_sth(
            sth2, log_public_key_pem=log_signer.public_key_pem(), old_size=0, consistency_proof=cp12
        )
    assert exc_stale.value.expected_old_size == 1

    # Missing consistency_proof on growth fails closed
    with pytest.raises(FederationError, match="ConsistencyProof required"):
        witness_restarted.cosign_sth(sth2, log_public_key_pem=log_signer.public_key_pem(), old_size=1)

    cosig2 = witness_restarted.cosign_sth(
        sth2,
        log_public_key_pem=log_signer.public_key_pem(),
        old_size=1,
        consistency_proof=cp12,
        cosigned_at_unix=1_781_520_300,
    )
    assert verify_witness_cosignature(cosig2, sth2, w_ed_signer.public_key_pem())[0] is True

    # 4. M234a: Rollback (tree_size=1 < persisted 2) -> FederationEquivocationError + verified EquivocationProof
    with pytest.raises(FederationEquivocationError) as exc_rb:
        witness_restarted.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
    rb_proof = exc_rb.value.equivocation_proof
    assert rb_proof.violation_kind == "TREE_SIZE_ROLLBACK"
    ok_rb, errs_rb = verify_equivocation_proof(
        rb_proof.to_dict(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_public_key_pem=w_ed_signer.public_key_pem(),
    )
    assert ok_rb and not errs_rb

    # 5. M234b: Same-size split-view fork (tree_size=2, divergent root signed by SAME compromised log key!)
    fork_log = TransparencyLog("consortium.example/aml-log", log_signer)
    fork_log.append_digest_leaf({"seq": 0, "event": "TAMPERED-HISTORY"}, timestamp_utc="2026-06-15T10:00:00Z")
    fork_log.append_digest_leaf({"seq": 1, "event": "anchor"}, timestamp_utc="2026-06-15T10:05:00Z")
    sth2_fork = fork_log.current_sth(timestamp_utc="2026-06-15T10:06:00Z")
    assert sth2_fork.root_hash != sth2.root_hash

    with pytest.raises(FederationEquivocationError) as exc_same:
        witness_restarted.cosign_sth(sth2_fork, log_public_key_pem=log_signer.public_key_pem(), old_size=2)
    same_proof = exc_same.value.equivocation_proof
    assert same_proof.violation_kind == "SAME_SIZE_ROOT_CONFLICT"
    ok_same, errs_same = verify_equivocation_proof(
        same_proof,
        log_public_key_pem=log_signer.public_key_pem(),
        witness_public_key_pem=w_ed_signer.public_key_pem(),
    )
    assert ok_same and not errs_same

    # 6. M235: Prefix-rewritten growth (tree_size=3 on forked history -> consistency proof fails -> EquivocationProof)
    fork_log.append_digest_leaf({"seq": 2, "event": "fork-leaf-2"}, timestamp_utc="2026-06-15T10:10:00Z")
    sth3_fork = fork_log.current_sth(timestamp_utc="2026-06-15T10:10:00Z")
    bad_cp = fork_log.consistency_proof(2, second_sth=sth3_fork)
    with pytest.raises(FederationEquivocationError) as exc_cons:
        witness_restarted.cosign_sth(
            sth3_fork,
            log_public_key_pem=log_signer.public_key_pem(),
            old_size=2,
            consistency_proof=bad_cp,
        )
    cons_proof = exc_cons.value.equivocation_proof
    assert cons_proof.violation_kind == "CONSISTENCY_PROOF_FAILURE"
    ok_cp_eq, errs_cp_eq = verify_equivocation_proof(
        cons_proof,
        log_public_key_pem=log_signer.public_key_pem(),
        witness_public_key_pem=w_ed_signer.public_key_pem(),
    )
    assert ok_cp_eq and not errs_cp_eq

    # Tampering EquivocationProof digest or swapping log key fails closed
    tampered_eq = replace(cons_proof, proof_digest="f" * 64)
    assert verify_equivocation_proof(tampered_eq, log_public_key_pem=log_signer.public_key_pem())[0] is False
    wrong_log_pub = Ed25519Signer.generate().public_key_pem()
    assert verify_equivocation_proof(cons_proof, log_public_key_pem=wrong_log_pub)[0] is False
    # Fake CONSISTENCY_PROOF_FAILURE carrying an actually-valid proof MUST be rejected
    tlog.append_digest_leaf({"seq": 2, "event": "honest-leaf-2"}, timestamp_utc="2026-06-15T10:10:00Z")
    sth3_honest = tlog.current_sth(timestamp_utc="2026-06-15T10:10:00Z")
    valid_cp23 = tlog.consistency_proof(2, second_sth=sth3_honest)
    fake_eq = witness_restarted._build_equivocation_proof(
        kind="CONSISTENCY_PROOF_FAILURE",
        prior_sth=sth2,
        conflicting_sth=sth3_honest,
        consistency_proof_dict=valid_cp23.to_dict(),
    )
    ok_fake, errs_fake = verify_equivocation_proof(fake_eq, log_public_key_pem=log_signer.public_key_pem())
    assert ok_fake is False and any("actually verifies cleanly" in e for e in errs_fake)

    # Wrong witness_id on disk state fails closed
    with pytest.raises(FederationError, match="different witness_id"):
        SCITTWitness("witness-wrong-id", w_ed_signer, state_path=state_file)


def test_sybil_spki_quorum_pqc_antidowngrade_and_split_custody_witness() -> None:
    """Prove Sybil SPKI deduplication (M236), k-of-n threshold (M237), FIPS 204 anti-downgrade, and SplitCustody witness."""
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("consortium.example/pqc-log", log_signer)
    tlog.append_digest_leaf({"seq": 0, "kind": "genesis"}, timestamp_utc="2026-06-15T10:00:00Z")
    sth = tlog.current_sth(timestamp_utc="2026-06-15T10:00:00Z")

    s1 = Ed25519Signer.generate()
    s2 = Ed25519Signer.generate()
    s3 = Ed25519Signer.generate()

    # M236a: Exact key reuse under two aliases rejected at policy construction
    with pytest.raises(FederationError, match="Sybil witness key reuse"):
        WitnessQuorumPolicy(
            policy_id="sybil-same-ed",
            threshold=2,
            witnesses=(
                WitnessDescriptor("w-alias-1", s1.public_key_pem().decode()),
                WitnessDescriptor("w-alias-2", s1.public_key_pem().decode()),
            ),
        )

    # M236b: Partial-hybrid Sybil key splitting (1 shared Ed25519 + 2 distinct ML-DSA-65 keys) rejected!
    if is_mldsa65_available():
        mldsa_mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
        hyb_a = HybridEd25519MLDSA65Signer(s1, mldsa_mod.MLDSA65PrivateKey.generate())
        hyb_b = HybridEd25519MLDSA65Signer(s1, mldsa_mod.MLDSA65PrivateKey.generate())
        assert hyb_a.key_id != hyb_b.key_id  # Different composite key_ids, SAME Ed25519 SPKI!
        assert extract_public_key_spki_hashes(hyb_a.public_key_pem()) & extract_public_key_spki_hashes(
            hyb_b.public_key_pem()
        )
        assert has_pqc_hybrid_public_key(hyb_a.public_key_pem()) is True
        assert has_pqc_hybrid_public_key(s1.public_key_pem()) is False
        with pytest.raises(FederationError, match="Sybil witness key reuse"):
            WitnessQuorumPolicy(
                policy_id="sybil-partial-hybrid",
                threshold=2,
                witnesses=(
                    WitnessDescriptor("w-hyb-1", hyb_a.public_key_pem().decode()),
                    WitnessDescriptor("w-hyb-2", hyb_b.public_key_pem().decode()),
                ),
            )

    # M236c: Runtime SPKI overlap guard inside verify_witness_quorum (even if descriptors bypass __post_init__)
    w_shared_a = SCITTWitness("w-run-a", s1)
    w_shared_b = SCITTWitness("w-run-b", s1)
    c_a = w_shared_a.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem(), cosigned_at_unix=1_781_520_000)
    c_b = w_shared_b.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem(), cosigned_at_unix=1_781_520_000)
    bypassed_pol = object.__new__(WitnessQuorumPolicy)
    object.__setattr__(bypassed_pol, "policy_id", "runtime-sybil-probe")
    object.__setattr__(bypassed_pol, "threshold", 2)
    object.__setattr__(bypassed_pol, "require_pqc_hybrid", False)
    object.__setattr__(
        bypassed_pol,
        "witnesses",
        (
            WitnessDescriptor("w-run-a", s1.public_key_pem().decode()),
            WitnessDescriptor("w-run-b", s1.public_key_pem().decode()),
        ),
    )
    ok_syb, ids_syb, errs_syb = verify_witness_quorum(
        sth, [c_a, c_b], bypassed_pol, log_public_key_pem=log_signer.public_key_pem()
    )
    assert ok_syb is False
    assert len(ids_syb) == 1
    assert any("Sybil key collision" in e for e in errs_syb)

    # M237: Honest 2-of-3 quorum passes with 2 distinct witnesses and FAILS with 1 (or duplicate same witness)
    w1 = SCITTWitness("w-bank-1", s1)
    w2 = SCITTWitness("w-bank-2", s2)
    w3 = SCITTWitness("w-reg-3", s3)
    pol_2of3 = WitnessQuorumPolicy(
        policy_id="consortium-2of3",
        threshold=2,
        witnesses=(w1.descriptor(), w2.descriptor(), w3.descriptor()),
    )
    c1 = w1.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem(), cosigned_at_unix=1_781_520_000)
    c2 = w2.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem(), cosigned_at_unix=1_781_520_010)
    ok_one, _, errs_one = verify_witness_quorum(
        sth, [c1], pol_2of3, log_public_key_pem=log_signer.public_key_pem()
    )
    assert ok_one is False and any("Under-quorum" in e for e in errs_one)
    ok_dup, _, _ = verify_witness_quorum(
        sth, [c1, c1], pol_2of3, log_public_key_pem=log_signer.public_key_pem()
    )
    assert ok_dup is False
    ok_two, verified_ids, errs_two = verify_witness_quorum(
        sth,
        [c1, c2],
        pol_2of3,
        log_public_key_pem=log_signer.public_key_pem(),
        reference_time_unix=1_781_520_005,
        max_skew_seconds=30,
        min_cosigned_at_unix=1_781_519_900,
    )
    assert ok_two and not errs_two and verified_ids == ["w-bank-1", "w-bank-2"]

    # Freshness & skew bounds fail closed
    assert (
        verify_witness_quorum(
            sth,
            [c1, c2],
            pol_2of3,
            log_public_key_pem=log_signer.public_key_pem(),
            min_cosigned_at_unix=1_781_520_500,
        )[0]
        is False
    )
    assert (
        verify_witness_quorum(
            sth,
            [c1, c2],
            pol_2of3,
            log_public_key_pem=log_signer.public_key_pem(),
            reference_time_unix=1_781_520_500,
            max_skew_seconds=60,
        )[0]
        is False
    )

    # Hybrid FIPS 204 + SplitCustodyHybridSigner (real loopback AKV + AWS KMS) witness quorum
    if is_mldsa65_available():
        mldsa_mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
        ml_priv = mldsa_mod.MLDSA65PrivateKey.generate()
        ml_spki_der: bytes = ml_priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        akv_priv = Ed25519PrivateKey.generate()
        akv_pub_pem = akv_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        class _KMSHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reply(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
                tgt = self.headers.get("X-Amz-Target", "")
                if tgt == "TrentService.GetPublicKey":
                    self._reply(200, {"KeyId": body["KeyId"], "PublicKey": base64.b64encode(ml_spki_der).decode()})
                    return
                if tgt == "TrentService.Sign":
                    msg = base64.b64decode(body["Message"])
                    ctx = base64.b64decode(body["Context"]) if body.get("Context") else b""
                    sig = bytes(ml_priv.sign(msg, context=ctx))
                    self._reply(200, {"KeyId": body["KeyId"], "Signature": base64.b64encode(sig).decode()})
                    return
                val = str(body["value"])
                msg = base64.urlsafe_b64decode((val + "=" * ((4 - len(val) % 4) % 4)).encode("ascii"))
                sig_ed = akv_priv.sign(msg)
                self._reply(200, {"value": base64.urlsafe_b64encode(sig_ed).decode("ascii").rstrip("=")})

        kms_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KMSHandler)
        kms_port = int(kms_srv.server_address[1])
        kms_th = threading.Thread(target=kms_srv.serve_forever, daemon=True)
        kms_th.start()
        try:
            base_url = f"http://127.0.0.1:{kms_port}"
            split_signer = SplitCustodyHybridSigner(
                ed25519_signer=AzureKeyVaultSigner(
                    vault_url=base_url,
                    key_name="w-akv",
                    key_version="01",
                    public_key_pem=akv_pub_pem,
                    bearer_token="tok-v24",
                    allow_insecure_loopback_http=True,
                ),
                mldsa65_signer=AWSKMSSigner(
                    key_id="arn:aws:kms:us-east-1:111122223333:key/w-pqc",
                    region="us-east-1",
                    key_spec="ML_DSA_65",
                    access_key_id="TESTV24KEY",
                    secret_access_key="test-v24-secret",
                    endpoint_url=f"{base_url}/",
                    allow_insecure_loopback_http=True,
                ),
            )
            w_pqc_local = SCITTWitness("w-pqc-local", HybridEd25519MLDSA65Signer.generate())
            w_pqc_split = SCITTWitness("w-pqc-split-kms", split_signer)
            pol_pqc = WitnessQuorumPolicy(
                policy_id="pqc-strict-2of3",
                threshold=2,
                witnesses=(w_pqc_local.descriptor(), w_pqc_split.descriptor(), w1.descriptor()),
                require_pqc_hybrid=True,
            )
            c_pl = w_pqc_local.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem(), cosigned_at_unix=1_781_520_000)
            c_ps = w_pqc_split.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem(), cosigned_at_unix=1_781_520_000)
            assert c_pl.c2sp_note_line is not None and c_ps.c2sp_note_line is None
            # Classical Ed25519 witness cannot substitute under require_pqc_hybrid=True
            ok_down, _, errs_down = verify_witness_quorum(
                sth, [c_pl, c1], pol_pqc, log_public_key_pem=log_signer.public_key_pem()
            )
            assert ok_down is False and any("PQC anti-downgrade" in e for e in errs_down)
            # Local hybrid + SplitCustody KMS hybrid satisfies 2-of-3 PQC quorum!
            ok_pqc, ids_pqc, errs_pqc = verify_witness_quorum(
                sth, [c_pl, c_ps], pol_pqc, log_public_key_pem=log_signer.public_key_pem()
            )
            assert ok_pqc and not errs_pqc and ids_pqc == ["w-pqc-local", "w-pqc-split-kms"]
        finally:
            kms_srv.shutdown()
            kms_srv.server_close()
            kms_th.join(timeout=2.0)


def test_real_loopback_http_c2sp_witness_protocol_and_ssrf_imds_guards() -> None:
    """Prove real loopback TCP C2SP tlog-witness HTTP 200/409/403/400 state machine & anti-SSRF/IMDS guards."""
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("consortium.example/http-log", log_signer)
    tlog.append_digest_leaf({"seq": 0, "msg": "row-0"}, timestamp_utc="2026-06-15T10:00:00Z")
    sth1 = tlog.current_sth(timestamp_utc="2026-06-15T10:00:00Z")

    w1 = SCITTWitness("http-w1", Ed25519Signer.generate())
    w2 = SCITTWitness(
        "http-w2",
        HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate(),
    )
    w3 = SCITTWitness("http-w3", Ed25519Signer.generate())
    witness_map = {"/w1": w1, "/w2": w2, "/w3": w3}
    trusted_logs = {tlog.log_id: log_signer.public_key_pem()}

    class _WitnessHTTPHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0"))
            raw_in = self.rfile.read(ln)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/w1")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            w_obj = witness_map.get(self.path)
            if w_obj is None:
                raw = json.dumps({"error": "NOT_FOUND"}).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            body = json.loads(raw_in.decode("utf-8"))
            status, hdrs, out_obj = dispatch_witness_http_add_checkpoint(
                w_obj, body, trusted_log_keys=trusted_logs, cosigned_at_unix=1_781_520_100
            )
            raw = json.dumps(out_obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for hk, hv in hdrs.items():
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WitnessHTTPHandler)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        clients = [
            RemoteHTTPWitnessClient(
                witness_id=w.witness_id,
                endpoint_url=f"{base}{path}",
                witness_public_key_pem=w.public_key_pem,
                allow_insecure_loopback_http=True,
            )
            for path, w in witness_map.items()
        ]
        pol = WitnessQuorumPolicy(
            policy_id="http-2of3",
            threshold=2,
            witnesses=tuple(c.descriptor() for c in clients),
        )

        # 1. Genesis HTTP 200 across all 3 remote witness servers
        cosigs1 = collect_quorum_cosignatures(tlog, sth1, clients)
        ok_q1, ids_q1, errs_q1 = verify_witness_quorum(
            sth1, cosigs1, pol, log_public_key_pem=log_signer.public_key_pem()
        )
        assert ok_q1 and not errs_q1 and len(ids_q1) == 3

        # 2. Advance log -> client sends old_size=0 -> HTTP 409 Conflict -> automatic consistency recovery -> HTTP 200
        tlog.append_digest_leaf({"seq": 1, "msg": "row-1"}, timestamp_utc="2026-06-15T10:05:00Z")
        sth2 = tlog.current_sth(timestamp_utc="2026-06-15T10:05:00Z")
        with pytest.raises(WitnessConflictError) as exc_409:
            clients[0].submit_checkpoint(sth2, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
        assert exc_409.value.expected_old_size == 1

        cosigs2 = collect_quorum_cosignatures(tlog, sth2, clients)
        ok_q2, _, _ = verify_witness_quorum(sth2, cosigs2, pol, log_public_key_pem=log_signer.public_key_pem())
        assert ok_q2 is True

        # 3. Rollback submitted over HTTP -> HTTP 403 Forbidden + remote-verified EquivocationProof!
        with pytest.raises(FederationEquivocationError) as exc_403:
            clients[0].submit_checkpoint(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
        assert exc_403.value.equivocation_proof.violation_kind == "TREE_SIZE_ROLLBACK"

        # 4. Redirect & anti-SSRF / IMDS guards fail closed
        redir_client = RemoteHTTPWitnessClient(
            witness_id="http-w1",
            endpoint_url=f"{base}/redirect",
            witness_public_key_pem=w1.public_key_pem,
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(FederationError, match="redirect"):
            redir_client.submit_checkpoint(sth2, log_public_key_pem=log_signer.public_key_pem())

        imds_client = RemoteHTTPWitnessClient(
            witness_id="imds-ssrf",
            endpoint_url="http://169.254.169.254/latest/meta-data",
            witness_public_key_pem=w1.public_key_pem,
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(FederationError, match="IMDS SSRF"):
            imds_client.submit_checkpoint(sth2, log_public_key_pem=log_signer.public_key_pem())

        bad_scheme_client = RemoteHTTPWitnessClient(
            witness_id="bad-scheme",
            endpoint_url="ftp://127.0.0.1/w1",
            witness_public_key_pem=w1.public_key_pem,
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(FederationError, match="scheme"):
            bad_scheme_client.submit_checkpoint(sth2, log_public_key_pem=log_signer.public_key_pem())

        # Direct HTTP 400 on unknown log_id
        st400, _, body400 = dispatch_witness_http_add_checkpoint(
            w1, {"old_size": 0, "sth": sth1.to_dict()}, trusted_log_keys={}
        )
        assert st400 == 400 and body400["error"] == "UNKNOWN_LOG_ID"
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)


def test_federated_interbank_directory_314b_revocation_and_statutory_floor_drift(tmp_path: Path) -> None:
    """Prove 100% offline 314(b) head-leaf revocation (M238), STATUTORY_FLOOR drift (M239), and quorum pinning (M240)."""
    log_signer = Ed25519Signer.generate()
    log_store = JsonlFileLogStore(tmp_path / "fed_dir.jsonl")
    tlog = TransparencyLog("consortium.example/interbank-dir", log_signer, store=log_store)
    directory = FederatedComplianceDirectory(tlog)

    w1 = SCITTWitness("dir-w1", Ed25519Signer.generate())
    w2 = SCITTWitness(
        "dir-w2",
        HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate(),
    )
    w3 = SCITTWitness("dir-w3", Ed25519Signer.generate())
    witnesses = [w1, w2, w3]
    quorum_pol = WitnessQuorumPolicy(
        policy_id="interbank-dir-2of3",
        threshold=2,
        witnesses=(w1.descriptor(), w2.descriptor(), w3.descriptor()),
    )

    bank_a = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    bank_b = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    cert_a, cert_b, inq, resp = _make_314b_exchange_bundle(bank_a, bank_b)
    base_pack = _sample_statutory_policy_pack()

    idx_a, _, _ = directory.register_314b_participant(cert_a, timestamp_utc="2026-06-15T09:00:00Z")
    idx_b, _, _ = directory.register_314b_participant(cert_b, timestamp_utc="2026-06-15T09:01:00Z")
    idx_sf, _, _ = directory.anchor_statutory_floor_pack("BANK-FED-A", base_pack, anchored_at_utc="2026-06-15T09:02:00Z")

    # Disk rehydration preserves directory state & revocations
    dir_rehydrated = FederatedComplianceDirectory(
        TransparencyLog("consortium.example/interbank-dir", log_signer, store=JsonlFileLogStore(tmp_path / "fed_dir.jsonl"))
    )
    assert len(dir_rehydrated.revoked_notice_ids) == 0

    # Export active proofs at tree_size=3 (cosigned at 2026-06-15T11:55:00Z = 1781524500)
    cosig_ts = 1_781_524_500
    proof_a_active = directory.export_directory_proof(
        idx_a, witnesses=witnesses, quorum_policy=quorum_pol, cosigned_at_unix=cosig_ts
    )
    proof_b_active = directory.export_directory_proof(
        idx_b, witnesses=witnesses, quorum_policy=quorum_pol, cosigned_at_unix=cosig_ts
    )
    proof_sf = directory.export_directory_proof(
        idx_sf, witnesses=witnesses, quorum_policy=quorum_pol, cosigned_at_unix=cosig_ts
    )

    # 1. Active federated 314(b) exchange verifies 100% offline
    ok_act, errs_act = verify_federated_314b_exchange(
        inquiry=inq,
        response=resp,
        requester_cert=cert_a,
        responder_cert=cert_b,
        requester_directory_proof=proof_a_active.to_dict(),
        responder_directory_proof=proof_b_active.to_dict(),
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
        min_tree_size=3,
        max_checkpoint_age_seconds=3600,
    )
    assert ok_act and not errs_act

    # 2. M240: Rogue 1-of-1 self-signed quorum substitution MUST be rejected against pinned expected_quorum_policy!
    rogue_log_signer = Ed25519Signer.generate()
    rogue_dir = FederatedComplianceDirectory(TransparencyLog("consortium.example/interbank-dir", rogue_log_signer))
    rogue_w = SCITTWitness("rogue-w1", Ed25519Signer.generate())
    rogue_pol = WitnessQuorumPolicy("rogue-1of1", 1, (rogue_w.descriptor(),))
    r_idx, _, _ = rogue_dir.register_314b_participant(cert_a, timestamp_utc="2026-06-15T09:00:00Z")
    rogue_proof = rogue_dir.export_directory_proof(r_idx, witnesses=[rogue_w], quorum_policy=rogue_pol)
    ok_rogue, errs_rogue = verify_federated_directory_proof(
        rogue_proof,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_rogue is False
    assert any("Quorum policy substitution rejected" in e for e in errs_rogue)
    assert any("Log public key substitution rejected" in e for e in errs_rogue)

    # 3. M238: Revoke Bank B -> fresh proof at tree_size=4 MUST reject 314(b) exchange fail-closed!
    directory.revoke_314b_participant(
        cert_b.fincen_314b_notice_id,
        institution_id=cert_b.institution_id,
        reason="FINCEN_314B_WITHDRAWAL",
        revoked_at_utc="2026-06-15T11:58:00Z",
    )
    proof_a_post_rev = directory.export_directory_proof(
        idx_a, witnesses=witnesses, quorum_policy=quorum_pol, cosigned_at_unix=cosig_ts + 180
    )
    proof_b_post_rev = directory.export_directory_proof(
        idx_b, witnesses=witnesses, quorum_policy=quorum_pol, cosigned_at_unix=cosig_ts + 180
    )
    ok_rev, errs_rev = verify_federated_314b_exchange(
        inquiry=inq,
        response=resp,
        requester_cert=cert_a,
        responder_cert=cert_b,
        requester_directory_proof=proof_a_post_rev,
        responder_directory_proof=proof_b_post_rev,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_rev is False
    assert any("31 CFR 1010.540(b)(3) revocation block" in e for e in errs_rev)

    # Revocation-hiding attack: substitute old pre-revocation leaf (index=1) as latest_state_leaf under tree_size=4 STH!
    hiding_proof = replace(
        proof_b_post_rev,
        latest_state_leaf=proof_b_post_rev.entry_leaf,
        latest_state_inclusion_proof=proof_b_post_rev.entry_inclusion_proof,
    )
    ok_hide, errs_hide = verify_federated_directory_proof(
        hiding_proof,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_hide is False and any("Head-leaf pinning violated" in e for e in errs_hide)

    # Stale pre-revocation replay blocked by min_tree_size watermark AND max_checkpoint_age_seconds
    ok_stale_wm, errs_wm = verify_federated_314b_exchange(
        inquiry=inq,
        response=resp,
        requester_cert=cert_a,
        responder_cert=cert_b,
        requester_directory_proof=proof_a_active,
        responder_directory_proof=proof_b_active,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
        min_tree_size=4,
    )
    assert ok_stale_wm is False and any("Stale checkpoint rejected" in e for e in errs_wm)

    # 4. M239: Quorum-anchored STATUTORY_FLOOR drift detection (intact + stricter pass; deleted/disabled/downgraded/weakened fail!)
    ok_sf_clean, errs_sf_clean = verify_federated_statutory_floors(
        base_pack,
        institution_id="BANK-FED-A",
        floor_directory_proof=proof_sf,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_sf_clean and not errs_sf_clean

    # Adding an extra stricter non-floor rule still preserves all anchored STATUTORY_FLOOR rules
    stricter_pack = base_pack.model_copy(
        update={
            "rules": [
                *base_pack.rules,
                PolicyRule(
                    rule_id="EXTRA_HIGH_RISK",
                    description="Extra stricter bank rule",
                    effect="MANDATORY_ESCALATE",
                    citation="Bank SOP 9.9",
                    condition=MetricComparison(metric="total_volume", op=">=", value="5000"),
                ),
            ]
        }
    )
    assert (
        verify_federated_statutory_floors(
            stricter_pack,
            institution_id="BANK-FED-A",
            floor_directory_proof=proof_sf,
            expected_quorum_policy=quorum_pol,
            expected_log_public_key_pem=log_signer.public_key_pem(),
        )[0]
        is True
    )

    # Weakening statutory floor threshold (3 -> 5), downgrading effect, or dropping UBO floor MUST fail!
    weakened_rule_pack = base_pack.model_copy(
        update={
            "rules": [
                base_pack.rules[0].model_copy(
                    update={"condition": MetricComparison(metric="rolling_48h_structuring_count", op=">=", value="5")}
                ),
                base_pack.rules[1],
            ]
        }
    )
    ok_w1, errs_w1 = verify_federated_statutory_floors(
        weakened_rule_pack,
        institution_id="BANK-FED-A",
        floor_directory_proof=proof_sf,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_w1 is False and any("STATUTORY_FLOOR drift detected" in e for e in errs_w1)

    downgraded_pack = base_pack.model_copy(
        update={"rules": [base_pack.rules[0].model_copy(update={"effect": "MANDATORY_ESCALATE"}), base_pack.rules[1]]}
    )
    assert (
        verify_federated_statutory_floors(
            downgraded_pack,
            institution_id="BANK-FED-A",
            floor_directory_proof=proof_sf,
            expected_quorum_policy=quorum_pol,
            expected_log_public_key_pem=log_signer.public_key_pem(),
        )[0]
        is False
    )

    dropped_ubo_pack = base_pack.model_copy(update={"ubo_subset_rules": []})
    ok_w2, errs_w2 = verify_federated_statutory_floors(
        dropped_ubo_pack,
        institution_id="BANK-FED-A",
        floor_directory_proof=proof_sf,
        expected_quorum_policy=quorum_pol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_w2 is False and any("STATUTORY_FLOOR UBO subset drift detected" in e for e in errs_w2)


def test_v24_sdk_lazy_purity_cli_sidecar_and_mcp_federated_surfaces(tmp_path: Path) -> None:
    """Prove PEP 562 lazy purity, CLI --federated-proof + positional, Sidecar endpoints, and 9th MCP tool."""
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    # 1. Locked constitutional boundaries preserved
    assert len(argus_verify.__all__) == 18
    assert VISIBLE_VERBS == ("demo", "verify", "audit-sql", "replay", "serve")
    assert argus_verify.FEDERATION_PROTOCOL_VERSION == FEDERATION_PROTOCOL_VERSION
    schema_doc = _build_cli_schema("verify")
    assert schema_doc["federation_protocol_version"] == FEDERATION_PROTOCOL_VERSION
    assert len(export_agent_tool_schemas("mcp")) == 10

    # 2. Build federated directory + proofs
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("consortium.example/surface-dir", log_signer)
    directory = FederatedComplianceDirectory(tlog)
    w1 = SCITTWitness("surf-w1", Ed25519Signer.generate())
    w2 = SCITTWitness("surf-w2", Ed25519Signer.generate())
    qpol = WitnessQuorumPolicy("surf-2of2", 2, (w1.descriptor(), w2.descriptor()))

    bank_a = Ed25519Signer.generate()
    bank_b = Ed25519Signer.generate()
    cert_a, cert_b, inq, resp = _make_314b_exchange_bundle(bank_a, bank_b)
    pack = _sample_statutory_policy_pack()

    idx_a, _, _ = directory.register_314b_participant(cert_a, timestamp_utc="2026-06-15T09:00:00Z")
    idx_b, _, _ = directory.register_314b_participant(cert_b, timestamp_utc="2026-06-15T09:01:00Z")
    idx_sf, _, _ = directory.anchor_statutory_floor_pack("BANK-FED-A", pack, anchored_at_utc="2026-06-15T09:02:00Z")

    pa = directory.export_directory_proof(idx_a, witnesses=[w1, w2], quorum_policy=qpol, cosigned_at_unix=1_781_524_500)
    pb = directory.export_directory_proof(idx_b, witnesses=[w1, w2], quorum_policy=qpol, cosigned_at_unix=1_781_524_500)
    psf = directory.export_directory_proof(idx_sf, witnesses=[w1, w2], quorum_policy=qpol, cosigned_at_unix=1_781_524_500)

    # Trigger an EquivocationProof for CLI / Sidecar / MCP verification
    sth_old = TransparencyLog("consortium.example/surface-dir", log_signer)
    sth_old.append_digest_leaf({"seq": 0, "x": "rollback"})
    with pytest.raises(FederationEquivocationError) as exc_eq:
        w1.cosign_sth(sth_old.current_sth(), log_public_key_pem=log_signer.public_key_pem(), old_size=0)
    eq_proof = exc_eq.value.equivocation_proof

    # 3. CLI `--federated-proof` + positional auto-detect across all 4 payload kinds
    qpol_p = tmp_path / "qpol.json"
    log_pub_p = tmp_path / "log.pub.pem"
    wit_pub_p = tmp_path / "w1.pub.pem"
    pa_p = tmp_path / "dir_proof.json"
    f314_p = tmp_path / "fed_314b.json"
    sf_p = tmp_path / "fed_sf.json"
    eq_p = tmp_path / "eq_proof.json"

    qpol_p.write_text(json.dumps(qpol.to_dict()), encoding="utf-8")
    log_pub_p.write_bytes(log_signer.public_key_pem())
    wit_pub_p.write_bytes(w1.public_key_pem)
    pa_p.write_text(json.dumps(pa.to_dict()), encoding="utf-8")
    f314_payload = {
        "inquiry": inq.to_dict(),
        "response": resp.to_dict(),
        "requester_cert": cert_a.to_dict(),
        "responder_cert": cert_b.to_dict(),
        "requester_directory_proof": pa.to_dict(),
        "responder_directory_proof": pb.to_dict(),
    }
    f314_p.write_text(json.dumps(f314_payload), encoding="utf-8")
    sf_payload = {
        "institution_id": "BANK-FED-A",
        "candidate_policy_pack": pack.model_dump(mode="json"),
        "floor_directory_proof": psf.to_dict(),
    }
    sf_p.write_text(json.dumps(sf_payload), encoding="utf-8")
    eq_p.write_text(json.dumps(eq_proof.to_dict()), encoding="utf-8")

    # Positional auto-detect + explicit flags
    assert cli_main(["verify", str(pa_p), "--quorum-policy", str(qpol_p), "--log-pub", str(log_pub_p)]) == 0
    assert cli_main(["verify", str(f314_p), "--quorum-policy", str(qpol_p), "--log-pub", str(log_pub_p)]) == 0
    assert cli_main(["verify", str(sf_p), "--quorum-policy", str(qpol_p), "--log-pub", str(log_pub_p)]) == 0
    assert (
        cli_main(["verify", str(eq_p), "--log-pub", str(log_pub_p), "--compiler-pub", str(wit_pub_p)]) == 0
    )
    # Anti-rollback --min-tree-size fails closed with rc=1
    assert (
        cli_main([
            "verify",
            "--federated-proof",
            str(pa_p),
            "--quorum-policy",
            str(qpol_p),
            "--log-pub",
            str(log_pub_p),
            "--min-tree-size",
            "99",
        ])
        == 1
    )

    # 4. Sidecar `POST /v1/federation/verify` and `POST /v1/witness/cosign`
    sidecar_witness = SCITTWitness("sidecar-w-test", Ed25519Signer.generate())
    app = create_sidecar_app(
        api_token="v24-secret",
        witness=sidecar_witness,
        trusted_witness_log_keys={tlog.log_id: log_signer.public_key_pem()},
    )
    client = TestClient(app)
    auth = {"Authorization": "Bearer v24-secret"}

    r_root = client.get("/", headers=auth)
    assert "POST /v1/federation/verify" in r_root.json()["endpoints"]
    assert "POST /v1/witness/cosign" in r_root.json()["endpoints"]

    # /v1/federation/verify across all 4 modes
    r_dp = client.post(
        "/v1/federation/verify",
        headers=auth,
        json={
            "directory_proof": pa.to_dict(),
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert r_dp.status_code == 200 and r_dp.json()["verified"] is True

    r_f314 = client.post(
        "/v1/federation/verify",
        headers=auth,
        json={
            "federated_314b": f314_payload,
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert r_f314.status_code == 200 and r_f314.json()["verified"] is True

    r_sf = client.post(
        "/v1/federation/verify",
        headers=auth,
        json={
            "statutory_floor_check": sf_payload,
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert r_sf.status_code == 200 and r_sf.json()["verified"] is True

    r_eq = client.post(
        "/v1/federation/verify",
        headers=auth,
        json={
            "equivocation_proof": eq_proof.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
            "witness_public_key_pem": w1.public_key_pem.decode(),
        },
    )
    assert r_eq.status_code == 200 and r_eq.json()["verified"] is True

    # /v1/witness/cosign -> 200 -> 409 (stale old_size) -> 403 (rollback EquivocationProof)
    sth_cur = tlog.current_sth()
    r_cos200 = client.post("/v1/witness/cosign", headers=auth, json={"old_size": 0, "sth": sth_cur.to_dict()})
    assert r_cos200.status_code == 200 and r_cos200.headers.get("x-tlog-size") == str(sth_cur.tree_size)

    tlog.append_digest_leaf({"seq": 3, "event": "next"})
    sth_next = tlog.current_sth()
    r_cos409 = client.post("/v1/witness/cosign", headers=auth, json={"old_size": 0, "sth": sth_next.to_dict()})
    assert r_cos409.status_code == 409 and r_cos409.json()["expected_old_size"] == sth_cur.tree_size

    r_cos403 = client.post("/v1/witness/cosign", headers=auth, json={"old_size": 0, "sth": sth_old.current_sth().to_dict()})
    assert r_cos403.status_code == 403 and "equivocation_proof" in r_cos403.json()
    assert (
        verify_equivocation_proof(
            EquivocationProof.from_dict(r_cos403.json()["equivocation_proof"]),
            log_public_key_pem=log_signer.public_key_pem(),
            witness_public_key_pem=sidecar_witness.public_key_pem,
        )[0]
        is True
    )

    # 5. MCP 9th read-only tool `argus_verify_federated_proof`
    mcp_srv = ArgusMCPServer()
    tool_defs = {t["name"]: t for t in mcp_srv.list_tools()}
    assert len(tool_defs) == 10
    assert tool_defs["argus_verify_federated_proof"]["annotations"]["readOnlyHint"] is True

    mcp_res_dp, mcp_err_dp = mcp_srv.call_tool(
        "argus_verify_federated_proof",
        {
            "directory_proof": FederatedDirectoryProof.from_dict(pa.to_dict()).to_dict(),
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert not mcp_err_dp and mcp_res_dp["verified"] is True

    mcp_res_314, mcp_err_314 = mcp_srv.call_tool(
        "argus_verify_federated_proof",
        {
            "federated_314b": f314_payload,
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert not mcp_err_314 and mcp_res_314["verified"] is True

    mcp_res_sf, mcp_err_sf = mcp_srv.call_tool(
        "argus_verify_federated_proof",
        {
            "statutory_floor_check": sf_payload,
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert not mcp_err_sf and mcp_res_sf["verified"] is True

    mcp_res_eq, mcp_err_eq = mcp_srv.call_tool(
        "argus_verify_federated_proof",
        {
            "equivocation_proof": eq_proof.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
            "witness_public_key_pem": w1.public_key_pem.decode(),
        },
    )
    assert not mcp_err_eq and mcp_res_eq["verified"] is True


def test_v24_c2sp_quorum_equivocation_and_witness_state_edge_validations(tmp_path: Path) -> None:
    """Exercise every fail-closed C2SP, SPKI, WitnessCosignature, EquivocationProof, and Quorum validation branch."""
    log_signer = Ed25519Signer.generate()
    w1_signer = Ed25519Signer.generate()
    w2_signer = Ed25519Signer.generate()
    w1 = SCITTWitness("edge-w1", w1_signer)
    assert w1.signer is w1_signer

    # 1. Single-line ID, SPKI PEM, and C2SP checkpoint format edge failures
    with pytest.raises(FederationError, match="without whitespace"):
        SCITTWitness("bad witness\nid", w1_signer)
    with pytest.raises(FederationError, match="Invalid public key PEM"):
        extract_public_key_spki_hashes(b"not-a-pem-key")
    bad_second_pem = (
        w1_signer.public_key_pem().strip()
        + b"\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
    )
    with pytest.raises(FederationError, match="Invalid public key PEM"):
        extract_public_key_spki_hashes(bad_second_pem)

    tlog = TransparencyLog("consortium.example/edge-log", log_signer)
    tlog.append_digest_leaf({"seq": 0})
    sth1 = tlog.current_sth(timestamp_utc="2026-06-15T10:00:00Z")
    tlog.append_digest_leaf({"seq": 1})
    sth2 = tlog.current_sth(timestamp_utc="2026-06-15T10:01:00Z")
    cp12 = tlog.consistency_proof(1, second_sth=sth2)

    with pytest.raises(FederationError, match="Invalid tree_size"):
        format_c2sp_checkpoint(replace(sth1, tree_size=-1))
    with pytest.raises(FederationError, match="valid 64-char hex"):
        format_c2sp_checkpoint(replace(sth1, root_hash="zzzz"))
    with pytest.raises(FederationError, match="decode to 32 bytes"):
        format_c2sp_checkpoint(replace(sth1, root_hash="aa" * 16))

    # 2. C2SP cosignature note line structural failures
    cosig_bytes = format_c2sp_cosignature_v1_input(sth1, cosigned_at_unix=1_781_520_000)
    ok_n, err_n = verify_c2sp_cosignature_note_line(
        "\u2014 edge-w1 extra token\n",
        witness_id="edge-w1",
        ed25519_public_key_pem=w1_signer.public_key_pem(),
        cosig_v1_bytes=cosig_bytes,
    )
    assert not ok_n and "exactly '<witness_id> <base64>'" in (err_n or "")
    ok_n2, err_n2 = verify_c2sp_cosignature_note_line(
        "\u2014 other-w AAAA\n",
        witness_id="edge-w1",
        ed25519_public_key_pem=w1_signer.public_key_pem(),
        cosig_v1_bytes=cosig_bytes,
    )
    assert not ok_n2 and "witness_id mismatch" in (err_n2 or "")
    ok_n3, err_n3 = verify_c2sp_cosignature_note_line(
        "\u2014 edge-w1 !!!not-b64!!!\n",
        witness_id="edge-w1",
        ed25519_public_key_pem=w1_signer.public_key_pem(),
        cosig_v1_bytes=cosig_bytes,
    )
    assert not ok_n3 and "Malformed base64" in (err_n3 or "")
    ok_n4, err_n4 = verify_c2sp_cosignature_note_line(
        "\u2014 edge-w1 AAAA\n",
        witness_id="edge-w1",
        ed25519_public_key_pem=w1_signer.public_key_pem(),
        cosig_v1_bytes=cosig_bytes,
    )
    assert not ok_n4 and "expected 68" in (err_n4 or "")

    # 3. WitnessCosignature parsing & field verification failures
    with pytest.raises(FederationError, match="missing signature"):
        WitnessCosignature.from_dict({"witness_id": "edge-w1"})
    cosig1 = w1.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0, cosigned_at_unix=1_781_520_000)
    assert verify_witness_cosignature({"bad": "shape"}, sth1, w1_signer.public_key_pem())[0] is False
    assert (
        verify_witness_cosignature(cosig1, sth1, w1_signer.public_key_pem(), expected_witness_id="wrong")[0]
        is False
    )
    assert verify_witness_cosignature(replace(cosig1, tree_size=99), sth1, w1_signer.public_key_pem())[0] is False
    assert (
        verify_witness_cosignature(replace(cosig1, checkpoint_text="wrong\n"), sth1, w1_signer.public_key_pem())[0]
        is False
    )
    assert (
        verify_witness_cosignature(replace(cosig1, cosig_digest="0" * 64), sth1, w1_signer.public_key_pem())[0]
        is False
    )
    assert verify_witness_cosignature(cosig1, sth1, w2_signer.public_key_pem())[0] is False

    # 4. WitnessCheckpointState & SCITTWitness disk-corruption / input guards
    with pytest.raises(FederationError, match="missing sth"):
        WitnessCheckpointState.from_dict({"log_id": "x"})
    with pytest.raises(FederationError, match="inconsistent with embedded STH"):
        WitnessCheckpointState.from_dict(
            {
                "log_id": "wrong-log",
                "tree_size": sth1.tree_size,
                "root_hash": sth1.root_hash,
                "sth": sth1.to_dict(),
                "last_cosigned_at_unix": 100,
            }
        )

    bad_json_path = tmp_path / "corrupt.json"
    bad_json_path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(FederationError, match="Corrupt witness state file"):
        SCITTWitness("edge-w1", w1_signer, state_path=bad_json_path)

    no_logs_path = tmp_path / "no_logs.json"
    no_logs_path.write_text(json.dumps({"witness_id": "edge-w1", "logs": "bad"}), encoding="utf-8")
    with pytest.raises(FederationError, match="missing 'logs' map"):
        SCITTWitness("edge-w1", w1_signer, state_path=no_logs_path)

    mismatch_key_path = tmp_path / "mismatch_key.json"
    mismatch_key_path.write_text(
        json.dumps(
            {
                "witness_id": "edge-w1",
                "logs": {
                    "wrong-key": WitnessCheckpointState(
                        log_id=sth1.log_id,
                        tree_size=sth1.tree_size,
                        root_hash=sth1.root_hash,
                        sth=sth1,
                        last_cosigned_at_unix=1_781_520_000,
                    ).to_dict()
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(FederationError, match="does not match state.log_id"):
        SCITTWitness("edge-w1", w1_signer, state_path=mismatch_key_path)

    empty_log = TransparencyLog("consortium.example/empty", log_signer)
    empty_sth = empty_log.current_sth(timestamp_utc="2026-06-15T10:00:00Z")
    with pytest.raises(FederationError, match="empty tree_size"):
        w1.cosign_sth(empty_sth, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
    with pytest.raises(FederationError, match="non-negative integer"):
        w1.cosign_sth(sth2, log_public_key_pem=log_signer.public_key_pem(), old_size=-1)
    with pytest.raises(FederationError, match="non-negative integer"):
        w1.cosign_sth(sth2, log_public_key_pem=log_signer.public_key_pem(), old_size=True)

    # 5. EquivocationProof parsing & verification edge branches
    with pytest.raises(FederationError, match="Unsupported EquivocationProof violation_kind"):
        EquivocationProof.from_dict({"violation_kind": "UNKNOWN"})
    with pytest.raises(FederationError, match="requires both prior_sth and conflicting_sth"):
        EquivocationProof.from_dict({"violation_kind": "TREE_SIZE_ROLLBACK", "prior_sth": None})
    assert verify_equivocation_proof({"bad": 1}, log_public_key_pem=log_signer.public_key_pem())[0] is False

    # Construct valid rollback proof by advancing w1 to sth2 then submitting sth1
    w1.cosign_sth(sth2, log_public_key_pem=log_signer.public_key_pem(), old_size=1, consistency_proof=cp12)
    with pytest.raises(FederationEquivocationError) as exc_rb:
        w1.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
    rb = exc_rb.value.equivocation_proof

    ok_v, errs_v = verify_equivocation_proof(
        replace(rb, proof_version="v0"), log_public_key_pem=log_signer.public_key_pem()
    )
    assert not ok_v and any("Unsupported EquivocationProof version" in e for e in errs_v)
    ok_l, errs_l = verify_equivocation_proof(
        replace(rb, log_id="different-log"), log_public_key_pem=log_signer.public_key_pem()
    )
    assert not ok_l and any("STH log_id mismatch" in e for e in errs_l)
    ok_r, errs_r = verify_equivocation_proof(
        replace(rb, prior_sth=sth1, conflicting_sth=sth2), log_public_key_pem=log_signer.public_key_pem()
    )
    assert not ok_r and any("TREE_SIZE_ROLLBACK requires" in e for e in errs_r)
    ok_s, errs_s = verify_equivocation_proof(
        replace(rb, violation_kind="SAME_SIZE_ROOT_CONFLICT", prior_sth=sth1, conflicting_sth=sth1),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_s and any("SAME_SIZE_ROOT_CONFLICT requires" in e for e in errs_s)
    ok_c1, errs_c1 = verify_equivocation_proof(
        replace(rb, violation_kind="CONSISTENCY_PROOF_FAILURE", prior_sth=sth2, conflicting_sth=sth1),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_c1 and any("CONSISTENCY_PROOF_FAILURE requires conflicting_sth.tree_size" in e for e in errs_c1)
    ok_c2, errs_c2 = verify_equivocation_proof(
        replace(
            rb,
            violation_kind="CONSISTENCY_PROOF_FAILURE",
            prior_sth=sth1,
            conflicting_sth=sth2,
            consistency_proof=None,
        ),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_c2 and any("requires attached failed consistency_proof" in e for e in errs_c2)
    ok_c3, errs_c3 = verify_equivocation_proof(
        replace(
            rb,
            violation_kind="CONSISTENCY_PROOF_FAILURE",
            prior_sth=sth1,
            conflicting_sth=sth2,
            consistency_proof={"malformed": True},
        ),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_c3 and any("Malformed attached consistency_proof" in e for e in errs_c3)
    ok_nw, errs_nw = verify_equivocation_proof(
        replace(rb, witness_signature=None),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_public_key_pem=w1_signer.public_key_pem(),
    )
    assert not ok_nw and any("missing witness_signature" in e for e in errs_nw)
    ok_ww, errs_ww = verify_equivocation_proof(
        rb,
        log_public_key_pem=log_signer.public_key_pem(),
        witness_public_key_pem=w2_signer.public_key_pem(),
    )
    assert not ok_ww and any("witness_signature invalid" in e for e in errs_ww)

    # 6. WitnessDescriptor, WitnessQuorumPolicy & verify_witness_quorum edge failures
    d1 = w1.descriptor(operator_name="Op1", endpoint_url="https://w1.example/cosign")
    assert d1.to_dict()["endpoint_url"] == "https://w1.example/cosign"
    d2 = WitnessDescriptor(witness_id="edge-w2", public_key_pem=w2_signer.public_key_pem().decode("utf-8"))
    with pytest.raises(FederationError, match="at least one"):
        WitnessQuorumPolicy("empty", 1, ())
    with pytest.raises(FederationError, match="threshold must satisfy"):
        WitnessQuorumPolicy("bad-k", 0, (d1,))
    with pytest.raises(FederationError, match="Duplicate witness_id"):
        WitnessQuorumPolicy("dup-id", 1, (d1, d1))
    with pytest.raises(FederationError, match="FIPS 204 hybrid witnesses"):
        WitnessQuorumPolicy("pqc-short", 2, (d1, d2), require_pqc_hybrid=True)
    with pytest.raises(FederationError, match="requires 'witnesses' list"):
        WitnessQuorumPolicy.from_dict({"policy_id": "bad", "threshold": 1, "witnesses": "not-list"})

    pol = WitnessQuorumPolicy("edge-1of2", 1, (d1, d2))
    unknown_w = SCITTWitness("unknown-w", Ed25519Signer.generate())
    unknown_c = unknown_w.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
    bad_cosig = replace(cosig1, cosig_digest="f" * 64)
    ok_q, counted_q, errs_q = verify_witness_quorum(
        sth1,
        [{"malformed": True}, unknown_c, bad_cosig],
        pol,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_q and counted_q == []
    assert any("malformed" in e for e in errs_q)
    assert any("not in pinned quorum policy" in e for e in errs_q)
    assert any("verification failed" in e for e in errs_q)


def test_v24_http_witness_protocol_and_directory_edge_validations(tmp_path: Path) -> None:
    """Exercise HTTP witness dispatch/client error paths, directory rehydration, and federated verifier error edges."""
    log_signer = Ed25519Signer.generate()
    w1_signer = Ed25519Signer.generate()
    w2_signer = Ed25519Signer.generate()
    w1 = SCITTWitness("http-w1", w1_signer)
    w2 = SCITTWitness("http-w2", w2_signer)
    tlog = TransparencyLog("consortium.example/http-edge", log_signer)
    tlog.append_digest_leaf({"seq": 0})
    sth1 = tlog.current_sth(timestamp_utc="2026-06-15T11:00:00Z")
    tlog.append_digest_leaf({"seq": 1})
    sth2 = tlog.current_sth(timestamp_utc="2026-06-15T11:01:00Z")

    # 1. dispatch_witness_http_add_checkpoint 400 branches
    s_nm, _, _ = dispatch_witness_http_add_checkpoint(w1, "not-mapping", trusted_log_keys={})  # type: ignore[arg-type]
    assert s_nm == 400
    s_ms, _, _ = dispatch_witness_http_add_checkpoint(w1, {"old_size": 0}, trusted_log_keys={})
    assert s_ms == 400
    s_bl, _, _ = dispatch_witness_http_add_checkpoint(
        w1, {"old_size": True, "sth": sth1.to_dict()}, trusted_log_keys={sth1.log_id: log_signer.public_key_pem()}
    )
    assert s_bl == 400
    # Register sth1 then trigger missing consistency_proof FederationError -> 400
    s_ok, _, _ = dispatch_witness_http_add_checkpoint(
        w1, {"old_size": 0, "sth": sth1.to_dict()}, trusted_log_keys={sth1.log_id: log_signer.public_key_pem()}
    )
    assert s_ok == 200
    s_ncp, _, b_ncp = dispatch_witness_http_add_checkpoint(
        w1, {"old_size": 1, "sth": sth2.to_dict()}, trusted_log_keys={sth1.log_id: log_signer.public_key_pem()}
    )
    assert s_ncp == 400 and "ConsistencyProof required" in b_ncp["detail"]

    # 2. Real loopback TCP server for _witness_post_json_status & RemoteHTTPWitnessClient edge responses
    seen_auth: list[str | None] = []
    seen_paths: list[str] = []

    class _EdgeWitnessHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            seen_auth.append(self.headers.get("Authorization"))
            seen_paths.append(self.path)
            if self.path.startswith("/oversized"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"x" * (MAX_KMS_RESPONSE_BYTES + 1024))
                return
            if self.path.startswith("/bad-json"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{broken-json")
                return
            if self.path.startswith("/list-json"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"[1, 2, 3]")
                return
            if self.path.startswith("/missing-cosig"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok": true}')
                return
            if self.path.startswith("/bad-cosig"):
                bad_c = w2.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"cosignature": bad_c.to_dict()}).encode("utf-8"))
                return
            if self.path.startswith("/bad-eq-403"):
                fake_eq = {
                    "proof_version": FEDERATION_PROTOCOL_VERSION,
                    "violation_kind": "TREE_SIZE_ROLLBACK",
                    "witness_id": "http-w1",
                    "log_id": sth1.log_id,
                    "detected_at_utc": "2026-06-15T11:02:00Z",
                    "prior_sth": sth1.to_dict(),
                    "conflicting_sth": sth2.to_dict(),
                    "consistency_proof": None,
                    "proof_digest": "0" * 64,
                }
                self.send_response(403)
                self.end_headers()
                self.wfile.write(json.dumps({"equivocation_proof": fake_eq}).encode("utf-8"))
                return
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"detail": "internal witness failure"}')

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EdgeWitnessHandler)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with pytest.raises(FederationError, match="control character"):
            _witness_post_json_status(
                f"{base}/missing-cosig?k=1",
                {"a": 1},
                headers={"X-Bad": "val\r\nEvil: 1"},
                allow_insecure_loopback_http=True,
            )
        with pytest.raises(FederationError, match="exceeded"):
            _witness_post_json_status(f"{base}/oversized?x=1", {"a": 1}, allow_insecure_loopback_http=True)
        with pytest.raises(FederationError, match="Malformed JSON"):
            _witness_post_json_status(f"{base}/bad-json", {"a": 1}, allow_insecure_loopback_http=True)
        with pytest.raises(FederationError, match="must be an object"):
            _witness_post_json_status(f"{base}/list-json", {"a": 1}, allow_insecure_loopback_http=True)
        # HTTPS path against plain HTTP port raises wrapped transport OSError
        with pytest.raises(FederationError, match="Witness transport error"):
            _witness_post_json_status(f"https://127.0.0.1:{port}/missing-cosig", {"a": 1}, allow_private_network=True)

        client_mc = RemoteHTTPWitnessClient(
            witness_id="http-w1",
            endpoint_url=f"{base}/missing-cosig?tag=v1",
            witness_public_key_pem=w1_signer.public_key_pem(),
            bearer_token="secret-bearer-token",
            allow_insecure_loopback_http=True,
        )
        assert client_mc.public_key_pem == w1_signer.public_key_pem()
        with pytest.raises(FederationError, match="missing 'cosignature'"):
            client_mc.submit_checkpoint(sth1, log_public_key_pem=log_signer.public_key_pem())
        assert "Bearer secret-bearer-token" in seen_auth
        assert "/missing-cosig?tag=v1" in seen_paths

        client_bc = RemoteHTTPWitnessClient(
            witness_id="http-w1",
            endpoint_url=f"{base}/bad-cosig",
            witness_public_key_pem=w1_signer.public_key_pem(),
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(FederationError, match="returned invalid cosignature"):
            client_bc.submit_checkpoint(sth1, log_public_key_pem=log_signer.public_key_pem())

        client_eq = RemoteHTTPWitnessClient(
            witness_id="http-w1",
            endpoint_url=f"{base}/bad-eq-403",
            witness_public_key_pem=w1_signer.public_key_pem(),
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(FederationError, match="unverifiable EquivocationProof"):
            client_eq.submit_checkpoint(sth1, log_public_key_pem=log_signer.public_key_pem())

        client_500 = RemoteHTTPWitnessClient(
            witness_id="http-w1",
            endpoint_url=f"{base}/server-err",
            witness_public_key_pem=w1_signer.public_key_pem(),
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(FederationError, match="HTTP 500"):
            client_500.submit_checkpoint(sth1, log_public_key_pem=log_signer.public_key_pem())
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5.0)

    # 3. Directory leaf integrity, disk JSONL rehydration, and proof verification edge paths
    leaf_errs = _verify_directory_leaf_integrity(
        {
            "record_type": "WRONG",
            "protocol_version": "v0",
            "sequence_index": 99,
            "revoked_notice_ids": "not-list",
            "entry_digest": "0" * 64,
        },
        expected_index=0,
    )
    assert len(leaf_errs) >= 5
    leaf_errs2 = _verify_directory_leaf_integrity(
        {
            "record_type": "DIRECTORY_LEAF",
            "protocol_version": FEDERATION_PROTOCOL_VERSION,
            "sequence_index": 0,
            "revoked_notice_ids": ["N1"],
            "active_revocations_digest": "0" * 64,
            "entry_digest": "0" * 64,
        },
        expected_index=0,
    )
    assert any("active_revocations_digest mismatch" in e for e in leaf_errs2)
    with pytest.raises(FederationError, match="Malformed FederatedDirectoryProof"):
        FederatedDirectoryProof.from_dict({"protocol_version": FEDERATION_PROTOCOL_VERSION})

    dir_store_path = tmp_path / "dir_rehydrate.jsonl"
    dir_tlog = TransparencyLog("consortium.example/rehydrate-dir", log_signer, store=JsonlFileLogStore(dir_store_path))
    directory = FederatedComplianceDirectory(dir_tlog)
    assert directory.transparency_log is dir_tlog
    assert directory.log_id == "consortium.example/rehydrate-dir"

    bank_a = Ed25519Signer.generate()
    bank_b = Ed25519Signer.generate()
    cert_a, cert_b, inq, resp = _make_314b_exchange_bundle(bank_a, bank_b)
    pack = _sample_statutory_policy_pack()
    no_floor_pack = BankPolicyPack(
        policy_id="POL-NO-FLOOR",
        policy_version="1.0",
        institution_name="No Floor Bank",
        rules=[
            PolicyRule(
                rule_id="MAND_ONLY",
                description="Mandatory non-floor rule",
                effect="MANDATORY_ESCALATE",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            )
        ],
    )
    with pytest.raises(FederationError, match="non-empty fincen_314b_notice_id"):
        directory.revoke_314b_participant("  ", institution_id="BANK-FED-A")
    with pytest.raises(FederationError, match="non-empty institution_id"):
        directory.anchor_statutory_floor_pack("   ", pack)
    with pytest.raises(FederationError, match="zero enabled STATUTORY_FLOOR"):
        directory.anchor_statutory_floor_pack("BANK-FED-A", no_floor_pack)
    with pytest.raises(FederationError, match="out of bounds"):
        directory.export_directory_proof(0, witnesses=[], quorum_policy=WitnessQuorumPolicy("q", 1, (w1.descriptor(),)))

    idx_a, _, _ = directory.register_314b_participant(cert_a, timestamp_utc="2026-06-15T11:10:00Z")
    idx_b, _, _ = directory.register_314b_participant(cert_b, timestamp_utc="2026-06-15T11:11:00Z")
    idx_sf, _, _ = directory.anchor_statutory_floor_pack("BANK-FED-A", pack, anchored_at_utc="2026-06-15T11:12:00Z")
    directory.revoke_314b_participant(
        cert_a.fincen_314b_notice_id,
        institution_id=cert_a.institution_id,
        revoked_at_utc="2026-06-15T11:13:00Z",
    )

    # Rehydrate directory from JSONL disk store -> revoked_notice_ids restored!
    reloaded_dir = FederatedComplianceDirectory(
        TransparencyLog("consortium.example/rehydrate-dir", log_signer, store=JsonlFileLogStore(dir_store_path))
    )
    assert cert_a.fincen_314b_notice_id in reloaded_dir.revoked_notice_ids

    # Corrupt non-dict leaf in a log store fails closed on rehydration
    bad_tlog = TransparencyLog("consortium.example/bad-dir", log_signer)
    bad_tlog.store.append_entry(b"[1, 2, 3]")
    with pytest.raises(FederationError, match="Corrupt directory leaf"):
        FederatedComplianceDirectory(bad_tlog)

    # Verify directory proof edge cases
    dw1 = SCITTWitness("dir-w1", Ed25519Signer.generate())
    dw2 = SCITTWitness("dir-w2", Ed25519Signer.generate())
    qpol = WitnessQuorumPolicy("dir-2of2", 2, (dw1.descriptor(), dw2.descriptor()))
    pa = reloaded_dir.export_directory_proof(idx_a, witnesses=[dw1, dw2], quorum_policy=qpol, cosigned_at_unix=1_781_525_000)
    pb = reloaded_dir.export_directory_proof(idx_b, witnesses=[dw1, dw2], quorum_policy=qpol, cosigned_at_unix=1_781_525_000)
    psf = reloaded_dir.export_directory_proof(idx_sf, witnesses=[dw1, dw2], quorum_policy=qpol, cosigned_at_unix=1_781_525_000)

    # Self-keyed verification (expected_log_public_key_pem=None) works cleanly
    ok_self, errs_self = verify_federated_directory_proof(pa, expected_quorum_policy=qpol)
    assert ok_self and not errs_self

    assert verify_federated_directory_proof({"bad": 1})[0] is False
    ok_pv, errs_pv = verify_federated_directory_proof(
        replace(pa, protocol_version="v0"),
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_pv and any("protocol_version" in e for e in errs_pv)
    ok_pk, errs_pk = verify_federated_directory_proof(
        replace(pa, log_public_key_pem="not-a-pem"),
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_pk and any("Invalid public key PEM" in e for e in errs_pk)
    ok_lid, errs_lid = verify_federated_directory_proof(
        replace(pa, log_id="wrong-log"),
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_lid and any("does not match sth.log_id" in e for e in errs_lid)
    other_sth = replace(pa.sth, root_hash="0" * 64)
    ok_sthm, errs_sthm = verify_federated_directory_proof(
        replace(
            pa,
            entry_inclusion_proof=replace(pa.entry_inclusion_proof, sth=other_sth),
            latest_state_inclusion_proof=replace(pa.latest_state_inclusion_proof, sth=other_sth),
        ),
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_sthm
    assert any("entry_inclusion_proof STH" in e for e in errs_sthm)
    assert any("latest_state_inclusion_proof STH" in e for e in errs_sthm)

    # 4. verify_federated_314b_exchange & verify_federated_statutory_floors error edges
    # Requester revocation blocked (cert_a was revoked above!)
    ok_rev_req, errs_rev_req = verify_federated_314b_exchange(
        inquiry=inq,
        response=resp,
        requester_cert=cert_a,
        responder_cert=cert_b,
        requester_directory_proof=pa,
        responder_directory_proof=pb,
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_rev_req and any("requester notice" in e and "revoked" in e for e in errs_rev_req)

    # Tampered inquiry + swapped proofs (cert mismatch) + wrong entry_type
    bad_inq = replace(inq, inquiry_digest="0" * 64)
    ok_mix, errs_mix = verify_federated_314b_exchange(
        inquiry=bad_inq,
        response=resp,
        requester_cert=cert_a,
        responder_cert=cert_b,
        requester_directory_proof=psf,
        responder_directory_proof=pa,
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_mix
    assert any("REGISTER_314B_PARTICIPANT" in e for e in errs_mix)
    assert any("does not match quorum-anchored directory registration" in e for e in errs_mix)

    # Malformed dict in verify_federated_314b_exchange
    ok_mal314, errs_mal314 = verify_federated_314b_exchange(
        inquiry=inq,
        requester_cert=cert_a,
        responder_cert=cert_b,
        requester_directory_proof={"malformed": True},
        responder_directory_proof=pb,
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_mal314 and any("Malformed federated Section 314(b) payload" in e for e in errs_mal314)

    # verify_federated_statutory_floors error branches
    ok_sf_bad, _ = verify_federated_statutory_floors(
        pack,
        institution_id="BANK-FED-A",
        floor_directory_proof={"bad": 1},
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_sf_bad
    ok_sf_et, errs_sf_et = verify_federated_statutory_floors(
        pack,
        institution_id="BANK-FED-A",
        floor_directory_proof=pa,
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_sf_et and any("ANCHOR_STATUTORY_FLOOR" in e for e in errs_sf_et)
    ok_sf_inst, errs_sf_inst = verify_federated_statutory_floors(
        pack,
        institution_id="WRONG-BANK",
        floor_directory_proof=psf,
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_sf_inst and any("institution_id mismatch" in e for e in errs_sf_inst)
