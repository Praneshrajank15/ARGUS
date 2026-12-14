"""End-to-End Actor Journey & Cross-Boundary Regression Tests (`tests/test_e2e_journeys.py`).

Zero `unittest.mock` — uses real SQLite, Z3/exact-lattice, Ed25519 + native NIST FIPS 204
ML-DSA-65, PKWARE `.zip`, FinCEN SAR XML 2.0, FastAPI Pure-ASGI Sidecar, disk JSONL SCITT
logs, and live loopback TCP Uvicorn/HTTP servers.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from argus_verify.adapters.iso20022 import parse_iso20022_camt053
from argus_verify.bundle import (
    BundleError,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
from argus_verify.cli import main as cli_main
from argus_verify.crypto import (
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    is_mldsa65_available,
    load_any_signer_from_private_pem,
)
from argus_verify.demo import DemoIntegrityError, run_demo
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.proposer import ClaimIRSubmission
from argus_verify.reconciliation import reconcile_custodial_fbo, verify_fbo_attestation
from argus_verify.replay import (
    HistoricalCohortCase,
    export_mlro_override_fixture,
    replay_historical_cohort,
    verify_mlro_override_fixture,
)
from argus_verify.settlement_anchor import FedwireSequenceWindow, prove_upstream_settlement_completeness
from argus_verify.sql_proof import (
    audit_sql_query,
    load_csv_tables_to_readonly_sqlite,
    verify_sql_certificate_signature,
)
from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
from scripts.verify_deployment import verify_live_or_local_target
from scripts.verify_e2e_journeys import (
    _base_ledger_dict,
    _e2e_camt053_xml,
    _e2e_claim_ir_submission,
    run_all_journeys,
)


def _sample_csv_bytes() -> bytes:
    return (
        b"id,source_account_id,target_account_id,amount,currency,event_at,posted_at\n"
        b"TX-E2E-01,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z\n"
        b"TX-E2E-02,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z\n"
        b"TX-E2E-03,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z\n"
    )


def test_rc1_failed_sql_cert_rejected_by_from_dict_and_sidecar() -> None:
    """RC1: FAILED SQL completeness certificates must never slip through from_dict() or /v1/compile."""
    signer = Ed25519Signer.generate()
    conn = load_csv_tables_to_readonly_sqlite({"transactions": _sample_csv_bytes()})
    try:
        failed_cert = audit_sql_query(
            "SELECT * FROM transactions ORDER BY id ASC LIMIT 1",
            conn,
            signer=signer,
        )
    finally:
        conn.close()
    assert failed_cert.status == "FAILED"

    bad_dict = _base_ledger_dict()
    bad_dict["reconciliation"] = {"sql_proof": failed_cert.to_dict()}
    with pytest.raises(LedgerIntegrityError, match="non-VERIFIED SQLCompletenessCertificate"):
        CanonicalLedger.from_dict(bad_dict)

    # Also verify ledger_summary() wrapping a FAILED cert is blocked
    bad_dict_summary = _base_ledger_dict()
    bad_dict_summary["reconciliation"] = {"sql_proof": failed_cert.ledger_summary()}
    with pytest.raises(LedgerIntegrityError, match="non-VERIFIED SQLCompletenessCertificate"):
        CanonicalLedger.from_dict(bad_dict_summary)


def test_rc2_unkeyed_settlement_anchor_reports_pinned_not_rechecked(tmp_path: Path) -> None:
    """RC2: Offline bundle audit must report PINNED_NOT_RECHECKED (not VERIFIED) when no settlement pubkey is given."""
    settle_signer = Ed25519Signer.generate()
    comp_signer = Ed25519Signer.generate()
    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    stmt = parse_iso20022_camt053(_e2e_camt053_xml().encode())
    settle_cert = prove_upstream_settlement_completeness(
        ledger,
        camt053_statements=(stmt,),
        fedwire_expected_windows=(FedwireSequenceWindow("20260615", "B1Q8011C", 1, 3),),
        signer=settle_signer,
    )
    ledger.bind_settlement_anchor(settle_cert, public_key_pem=settle_signer.public_key_pem(), require_passed=True)
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    bundle = compile_signed_bundle(prop, ledger, comp_signer)
    zpath = write_bundle_zip(bundle, tmp_path / "rc2.zip")

    unkeyed = verify_bundle_zip(zpath, compiler_public_key_pem=comp_signer.public_key_pem())
    assert unkeyed.verified is True
    assert unkeyed.settlement_anchor_status == "PINNED_NOT_RECHECKED"

    keyed = verify_bundle_zip(
        zpath,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        settlement_public_key_pem=settle_signer.public_key_pem(),
    )
    assert keyed.verified is True
    assert keyed.settlement_anchor_status == "VERIFIED"


def test_rc3_open_typed_hole_blocks_plain_approve_and_allows_changes_requested(tmp_path: Path) -> None:
    """RC3: Plain APPROVED sign-off must fail closed when TypedHoles are open; CHANGES_REQUESTED remains allowed."""
    comp_signer = Ed25519Signer.generate()
    mlro_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()

    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=True))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    tlog = TransparencyLog("rc3-log", log_signer, store=JsonlFileLogStore(tmp_path / "rc3.jsonl"))
    bundle = compile_signed_bundle(prop, ledger, comp_signer, transparency_log=tlog)
    v1 = write_bundle_zip(bundle, tmp_path / "v1.zip")

    with pytest.raises(BundleError, match="unresolved MLRO TypedHole"):
        add_approval_to_bundle_zip(
            v1,
            tmp_path / "v1_bad_approved.zip",
            reviewer_id="mlro-independent",
            reviewer_signer=mlro_signer,
            decision="APPROVED",
        )
    assert not (tmp_path / "v1_bad_approved.zip").exists()

    # CHANGES_REQUESTED on open TypedHole MUST remain permitted
    cr_out = tmp_path / "v1_changes_req.zip"
    cr_env = add_approval_to_bundle_zip(
        v1,
        cr_out,
        reviewer_id="mlro-independent",
        reviewer_signer=mlro_signer,
        decision="CHANGES_REQUESTED",
        review_note="Need supporting wire invoice before MLRO hole resolution.",
    )
    assert cr_env.envelope["decision"] == "CHANGES_REQUESTED"
    assert cr_out.is_file()


def test_rc4_hybrid_pqc_anti_downgrade_and_all_certificate_families(tmp_path: Path) -> None:
    """RC4: Multi-block Hybrid PEM blocks silent Ed25519 downgrade and works across SQL, FBO, and Override certs."""
    if not is_mldsa65_available():
        pytest.skip("Native OpenSSL FIPS 204 ML-DSA-65 not available in this Python build")

    hybrid = HybridEd25519MLDSA65Signer.generate()
    priv_pem = hybrid.private_key_pem()
    pub_pem = hybrid.public_key_pem()
    assert priv_pem.count(b"BEGIN PRIVATE KEY") == 2
    assert pub_pem.count(b"BEGIN PUBLIC KEY") == 2

    with pytest.raises(ValueError, match="single Ed25519 PRIVATE KEY PEM block"):
        Ed25519Signer.from_private_pem(priv_pem)

    reloaded = load_any_signer_from_private_pem(priv_pem)
    assert isinstance(reloaded, HybridEd25519MLDSA65Signer)
    assert reloaded.key_id == hybrid.key_id

    # SQL certificate signed with Hybrid PQC
    conn = load_csv_tables_to_readonly_sqlite({"transactions": _sample_csv_bytes()})
    try:
        sql_cert = audit_sql_query("SELECT * FROM transactions ORDER BY id ASC", conn, signer=hybrid)
    finally:
        conn.close()
    ok_sql, errs_sql = verify_sql_certificate_signature(sql_cert, public_key_pem=pub_pem)
    assert ok_sql and not errs_sql

    # FBO attestation signed with Hybrid PQC
    stmt = parse_iso20022_camt053(_e2e_camt053_xml().encode())
    att = reconcile_custodial_fbo(
        stmt,
        [{"owner_id": "O1", "account_id": "ACCT-E2E-01", "balance": "21500.00", "currency": "USD"}],
        signer=hybrid,
    )
    ok_fbo, errs_fbo = verify_fbo_attestation(att.to_dict(), public_key_pem=pub_pem)
    assert ok_fbo and not errs_fbo

    # MLROOverrideFixture signed with Hybrid PQC
    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    rep = replay_historical_cohort(
        [HistoricalCohortCase(case_id="CASE-E2E-01", subject_id="ENT-APEX-E2E", legacy_disposition="FILE_SAR", proposal=prop)],
        default_ledger=ledger,
    )
    fx = export_mlro_override_fixture(
        rep.case_outcomes[0],
        ledger,
        mlro_id="mlro-pqc-test",
        override_disposition="FILE_SAR",
        rationale="PQC signed fixture test.",
        mlro_signer=hybrid,
    )
    ok_fx, errs_fx = verify_mlro_override_fixture(fx, mlro_public_key_pem=pub_pem)
    assert ok_fx and not errs_fx


def test_rc5_demo_executes_all_6_morphisms_including_pi_intake_and_pi_settle() -> None:
    """RC5: `run_demo()` executes live pi_INTAKE + pi_SETTLE + pi_SQL + pi_Z3/IR + pi_COSE and catches ETL drop fault."""
    rep = run_demo()
    assert rep.all_morphisms_passed is True
    assert rep.intake_stage["vendor"] == "Unit21"
    assert rep.intake_stage["emitted_transactions"] == 5
    assert rep.intake_stage["signed"] is True
    assert rep.settlement_stage["etl_drop_status"] == "FAILED"
    assert "UPSTREAM_ETL_ROW_DROPPED" in rep.settlement_stage["etl_drop_violation_codes"]
    assert rep.settlement_stage["clean_status"] == "VERIFIED"
    assert rep.cose_stage["settlement_anchor_status"] == "VERIFIED"
    assert rep.cose_stage["intake_mapping_status"] == "VERIFIED"
    assert "ALL 7 MORPHISMS VERIFIED LIVE" in rep.render_text()

    with pytest.raises(DemoIntegrityError, match="pi_SETTLE"):
        run_demo(inject_etl_drop=False)


def test_rc6_legacy_verify_bundle_supports_sql_and_settlement_pubs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """RC6: Legacy `verify-bundle` accepts --sql-pub and --settlement-pub and verifies both."""
    signer = Ed25519Signer.generate()
    pub_p = tmp_path / "pub.pem"
    pub_p.write_bytes(signer.public_key_pem())

    conn = load_csv_tables_to_readonly_sqlite({"transactions": _sample_csv_bytes()})
    try:
        sql_cert = audit_sql_query("SELECT * FROM transactions ORDER BY id ASC", conn, signer=signer)
    finally:
        conn.close()

    base = _base_ledger_dict()
    base["reconciliation"] = {"sql_proof": sql_cert.to_dict()}
    ledger = CanonicalLedger.from_dict(base, sql_public_key_pem=signer.public_key_pem())
    stmt = parse_iso20022_camt053(_e2e_camt053_xml().encode())
    settle_cert = prove_upstream_settlement_completeness(
        ledger,
        camt053_statements=(stmt,),
        fedwire_expected_windows=(FedwireSequenceWindow("20260615", "B1Q8011C", 1, 3),),
        signer=signer,
    )
    ledger.bind_settlement_anchor(settle_cert, public_key_pem=signer.public_key_pem(), require_passed=True)
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    bundle = compile_signed_bundle(prop, ledger, signer)
    zpath = write_bundle_zip(bundle, tmp_path / "rc6.zip")

    rc = cli_main([
        "verify-bundle",
        "--bundle",
        str(zpath),
        "--compiler-pub",
        str(pub_p),
        "--sql-pub",
        str(pub_p),
        "--settlement-pub",
        str(pub_p),
    ])
    assert rc == 0
    rep: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert rep["verified"] is True
    assert rep["sql_proof_status"] == "VERIFIED"
    assert rep["settlement_anchor_status"] == "VERIFIED"


def test_rc7_deployment_verifier_resilient_and_accepts_hybrid_sidecar() -> None:
    """RC7: verify_deployment never crashes on unreachable target and accepts Hybrid PQC sidecars."""
    uvicorn = pytest.importorskip("uvicorn")
    from argus_verify.server import create_sidecar_app

    # 1. Unreachable loopback port returns structured DeploymentVerificationReport (zero traceback)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        dead_port = int(s.getsockname()[1])
    dead_rep = verify_live_or_local_target(
        f"http://127.0.0.1:{dead_port}",
        mode="sidecar",
        timeout_s=0.5,
        cold_start_wait_s=0.2,
    )
    assert dead_rep.passed is False and dead_rep.failures

    # 2. Live loopback Hybrid PQC sidecar passes all deployment verifier probes
    if not is_mldsa65_available():
        pytest.skip("Native OpenSSL FIPS 204 ML-DSA-65 not available in this Python build")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        live_port = int(s.getsockname()[1])

    app = create_sidecar_app(compiler_signer=HybridEd25519MLDSA65Signer.generate())
    cfg = uvicorn.Config(app, host="127.0.0.1", port=live_port, log_level="error", server_header=False)
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    try:
        deadline = time.monotonic() + 5.0
        while not srv.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert srv.started
        rep = verify_live_or_local_target(
            f"http://127.0.0.1:{live_port}",
            mode="sidecar",
            timeout_s=5.0,
            cold_start_wait_s=5.0,
        )
        assert rep.passed is True, rep.failures
        assert rep.compiler_key_id is not None and rep.compiler_key_id.startswith("hybrid-ed25519-mldsa65:")
    finally:
        srv.should_exit = True
        th.join(timeout=5.0)


def test_all_34_e2e_journeys_pass_with_red_to_green_fault_injection() -> None:
    """Master E2E proof: all 34 ranked journeys pass AND every single check is proven to go red on fault."""
    results = run_all_journeys(prove_checks_can_fail=True)
    assert len(results) == 34
    for item in results:
        assert item.passed is True, f"{item.journey_id} failed: {item.failure_reason}"
        assert item.check_seen_to_fail is True, f"{item.journey_id} check did not go red under injected fault"
