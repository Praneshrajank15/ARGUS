"""Zero-Mock v2.8 Verification Suite: pi_QUEUE, pi_TRACE + FAQ-4 NO_SAR, OCC Form PS-01 & goAML 5.0.

Tests all 4 v2.8 frontier pillars end-to-end with real Ed25519 cryptography, real SCITT Merkle logs,
real PKWARE ZIP bundles, real ISO 20022 XMLs, real FastAPI TestClient ASGI sidecar, real MCP server,
and real CLI execution (zero `unittest.mock`).

Kills v2.8 compliance mutants M271-M282 cleanly.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from argus_verify import (
    ALLOWED_BUNDLE_MEMBERS,
    AgentInvestigationTrace,
    AggregateMetricBinding,
    AlertQueueEntry,
    AlertQueueManifest,
    ArgusMCPServer,
    CanonicalLedger,
    ClaimIR,
    ClearanceRefutedError,
    Ed25519Signer,
    GoAMLReportingEntityConfig,
    ReserveAssetHolding,
    ReversalClearanceClaim,
    SaltedClaimTree,
    StablecoinRedemptionRecord,
    TemporalOwnershipBinding,
    TransparencyLog,
    TypedHole,
    VerificationPolicy,
    audit_occ_part15_ps01_reserves,
    build_queue_case_proof_from_bundle_zip,
    compile_claim_ir_to_proposal,
    compile_faq4_no_sar_clearance,
    compile_goaml_str_xml,
    compile_mrm_examination_dossier,
    compile_signed_bundle,
    count_us_business_days_between,
    create_selective_disclosure,
    export_mrm_examination_dossier,
    extract_verified_goaml_xml,
    materialize_starter_workspace,
    parse_iso20022_camt053,
    prove_alert_queue_completeness,
    run_canary_evaluation,
    run_demo,
    sign_agent_trace,
    sign_approval_envelope,
    us_bsa_institutional_policy_pack,
    validate_goaml_str_xml,
    verify_agent_trace_integrity,
    verify_bundle_zip,
    verify_investigation,
    verify_mrm_examination_dossier,
    verify_occ_ps01_attestation,
    verify_queue_completeness_certificate,
    write_bundle_zip,
)
from argus_verify.bundle import BundleError
from argus_verify.cli import main as cli_main
from argus_verify.mcp_server import list_mcp_tool_names


def _make_benign_retail_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="v28_benign_retail",
        entities=[
            {"id": "ENT-ALICE", "entity_type": "PERSON", "name": "Alice Mercer", "country": "US"},
            {"id": "ENT-CAFE", "entity_type": "BUSINESS", "name": "Harbor Roasters LLC", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-ALICE-1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CAFE-1", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-1", "entity_id": "ENT-ALICE", "account_id": "ACCT-ALICE-1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-2", "entity_id": "ENT-CAFE", "account_id": "ACCT-CAFE-1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-CAFE-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-ALICE-1",
                "target_account_id": "ACCT-CAFE-1",
                "amount": "125.00",
                "currency": "USD",
                "event_at": "2026-06-15T09:00:00Z",
                "posted_at": "2026-06-15T09:00:02Z",
                "payment_format": "ACH",
            },
            {
                "id": "TX-ERR-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-ALICE-1",
                "target_account_id": "ACCT-CAFE-1",
                "amount": "450.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:02Z",
                "payment_format": "ACH",
            },
            {
                "id": "REV-ERR-1",
                "event_type": "REVERSAL",
                "source_account_id": "ACCT-CAFE-1",
                "target_account_id": "ACCT-ALICE-1",
                "amount": "450.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:05:00Z",
                "posted_at": "2026-06-15T10:05:02Z",
                "related_event_id": "TX-ERR-1",
            },
        ],
    )


def _make_structuring_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="v28_structuring",
        entities=[
            {"id": "ENT-SMURF", "entity_type": "BUSINESS", "name": "Apex Shell Trading LLC", "country": "US"},
            {"id": "ENT-OFFSHORE", "entity_type": "BUSINESS", "name": "Harbor Import Export Ltd", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SMURF-1", "account_type": "CHECKING", "currency": "USD", "institution_name": "Pacific Meridian Bank"},
            {"id": "0x1111111111111111111111111111111111111111", "account_type": "CRYPTO", "currency": "USD", "institution_name": "EuroCASP GmbH"},
        ],
        relationships=[
            {"id": "REL-S1", "entity_id": "ENT-SMURF", "account_id": "ACCT-SMURF-1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-S2", "entity_id": "ENT-OFFSHORE", "account_id": "0x1111111111111111111111111111111111111111", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-STR-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-SMURF-1",
                "target_account_id": "0x1111111111111111111111111111111111111111",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:05Z",
                "payment_format": "WIRE",
            },
            {
                "id": "TX-STR-2",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-SMURF-1",
                "target_account_id": "0x1111111111111111111111111111111111111111",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T12:00:00Z",
                "posted_at": "2026-06-15T12:00:05Z",
                "payment_format": "WIRE",
            },
            {
                "id": "TX-STR-3",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-SMURF-1",
                "target_account_id": "0x1111111111111111111111111111111111111111",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T14:00:00Z",
                "posted_at": "2026-06-15T14:00:05Z",
                "payment_format": "WIRE",
            },
        ],
    )


def _make_grounded_sar_proposal(ledger: CanonicalLedger, *, case_id: str = "CASE-STR-01") -> Any:
    ir = ClaimIR(
        case_id=case_id,
        subject_id="ENT-SMURF",
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-1",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-STR-1", "TX-STR-2", "TX-STR-3"),
                claim_id="CLM-1",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-SMURF",
                account_id="ACCT-SMURF-1",
                event_id="TX-STR-1",
                claim_id="CLM-2",
            ),
        ),
        typed_holes=(
            TypedHole(
                hole_id="HOLE-MLRO-1",
                hole_kind="QUALITATIVE_SUSPICION_OVERRIDE",
                section="WHY",
                summary="MLRO review of three split $9,500 transfers to external crypto wallet.",
                required_approver_role="MLRO",
                resolved_by="mlro-independent-carol",
                resolution_rationale="Independent MLRO verified structuring pattern with zero commercial invoice.",
            ),
        ),
        methodology_note="Deterministic ClaimIR structuring proof across three same-day wires.",
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        contributors=["agent-proposer-1"],
    )
    return prop


def test_v28_stage1_pi_queue_completeness_tipping_off_sla_and_dossier(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 1 (kills M271-M274): pi_QUEUE completeness, ledger anti-substitution, zero tipping-off, 30d SLA & Dossier."""
    compiler_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("v28-queue-log", log_signer)
    pack = us_bsa_institutional_policy_pack()
    ver_pol = VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True)

    led_sar = _make_structuring_ledger()
    led_ben = _make_benign_retail_ledger()
    prop_sar = _make_grounded_sar_proposal(led_sar, case_id="CASE-Q-SAR-01")
    prop_ben, ver_ben = compile_faq4_no_sar_clearance(
        "CASE-Q-BEN-02",
        "ENT-ALICE",
        led_ben,
        policy_pack=pack,
        allow_exact_policy_fallback=True,
    )
    assert ver_ben.passed

    b1 = compile_signed_bundle(
        prop_sar,
        led_sar,
        compiler_signer,
        policy=ver_pol,
        include_fincen_xml=False,
        transparency_log=tlog,
        compiled_at_utc="2026-06-16T10:00:00Z",
    )
    b2 = compile_signed_bundle(
        prop_ben,
        led_ben,
        compiler_signer,
        policy=ver_pol,
        include_fincen_xml=False,
        transparency_log=tlog,
        compiled_at_utc="2026-06-16T12:00:00Z",
    )
    mlro_signer = Ed25519Signer.generate()
    app1 = sign_approval_envelope(
        b1,
        reviewer_id="mlro-independent-carol",
        reviewer_signer=mlro_signer,
        current_ledger_digest=b1.ledger_digest,
        reviewed_at_utc="2026-06-16T10:15:00Z",
    )
    z1 = write_bundle_zip(b1, tmp_path / "bundles" / "case1.zip", approval=app1)
    z2 = write_bundle_zip(b2, tmp_path / "bundles" / "case2.zip")

    p1 = build_queue_case_proof_from_bundle_zip(z1)
    p2 = build_queue_case_proof_from_bundle_zip(z2)
    # Zero tipping-off check: neither proof discloses disposition, classification, or subject_id
    for prf in (p1, p2):
        fnames = {df.field_name for df in prf.disclosure_proof.disclosed_fields}
        assert fnames == {"case_id", "ledger_digest", "policy_digest", "verification_status"}

    manifest = AlertQueueManifest(
        queue_id="QUEUE-2026-06-DAILY",
        window_start_utc="2026-06-15T00:00:00Z",
        window_end_utc="2026-06-16T00:00:00Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-Q-SAR-01",
                alerted_at_utc="2026-06-15T18:00:00Z",
                expected_ledger_digest=led_sar.ledger_digest(),
            ),
            AlertQueueEntry(
                case_id="CASE-Q-BEN-02",
                alerted_at_utc="2026-06-15T19:00:00Z",
                expected_ledger_digest=led_ben.ledger_digest(),
            ),
        ),
    )

    # 1. Happy path: 2/2 alerts verified under authorized policy within 30d SLA, signed & verified offline
    cert_ok = prove_alert_queue_completeness(
        manifest,
        (p1, p2),
        log_public_key_pem=log_signer.public_key_pem(),
        authorized_policy_digests=(pack.policy_digest(),),
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        signer=compiler_signer,
    )
    assert cert_ok.status == "VERIFIED"
    assert cert_ok.verified_alerts == 2 and cert_ok.total_alerts == 2
    assert cert_ok.zero_sar_existence_disclosed is True
    ok_v, errs_v = verify_queue_completeness_certificate(cert_ok, public_key_pem=compiler_signer.public_key_pem())
    assert ok_v and not errs_v

    # 2. M271 killer: silent alert bypass (only p1 supplied -> CASE-Q-BEN-02 missing)
    cert_bypass = prove_alert_queue_completeness(
        manifest,
        (p1,),
        log_public_key_pem=log_signer.public_key_pem(),
        authorized_policy_digests=(pack.policy_digest(),),
    )
    assert cert_bypass.status == "FAILED"
    assert any(v.code == "UNVERIFIED_ALERT_BYPASS" for v in cert_bypass.violations)
    assert "CASE-Q-BEN-02" in cert_bypass.bypassed_case_ids

    # 3. M272 killer: dummy-ledger substitution (manifest pins different expected_ledger_digest)
    swapped_manifest = AlertQueueManifest(
        queue_id="QUEUE-LEDGER-SWAP",
        window_start_utc="2026-06-15T00:00:00Z",
        window_end_utc="2026-06-16T00:00:00Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-Q-SAR-01",
                alerted_at_utc="2026-06-15T18:00:00Z",
                expected_ledger_digest="0" * 64,
            ),
        ),
    )
    cert_swap = prove_alert_queue_completeness(
        swapped_manifest,
        (p1,),
        log_public_key_pem=log_signer.public_key_pem(),
        authorized_policy_digests=(pack.policy_digest(),),
    )
    assert cert_swap.status == "FAILED"
    assert any(v.code == "QUEUE_LEDGER_DIGEST_MISMATCH" for v in cert_swap.violations)

    # 4. M273 killer: tipping-off leak (proof opens forbidden `disposition` field!)
    leaked_proof = create_selective_disclosure(
        b1.bundle_id,
        SaltedClaimTree.from_salts_dict(json.loads(b1.salts_bytes.decode("utf-8"))),
        ["case_id", "ledger_digest", "policy_digest", "verification_status", "disposition"],
        scitt_leaf_payload=b1.audit_receipt,
        scitt_inclusion_proof=b1.scitt_inclusion_proof,
        audience="SOVEREIGN_EXAMINER",
    )
    cert_leak = prove_alert_queue_completeness(
        AlertQueueManifest(
            queue_id="QUEUE-LEAK",
            window_start_utc="2026-06-15T00:00:00Z",
            window_end_utc="2026-06-16T00:00:00Z",
            alerts=(AlertQueueEntry(case_id="CASE-Q-SAR-01", alerted_at_utc="2026-06-15T18:00:00Z"),),
        ),
        (leaked_proof,),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert cert_leak.status == "FAILED"
    assert cert_leak.zero_sar_existence_disclosed is False
    assert any(v.code == "QUEUE_PROOF_TIPPING_OFF_LEAK" for v in cert_leak.violations)

    # 5. M274 killer: 31 CFR § 1020.320(b)(3) 30-day (720h) statutory SLA breach
    stale_manifest = AlertQueueManifest(
        queue_id="QUEUE-SLA-BREACH",
        window_start_utc="2026-05-01T00:00:00Z",
        window_end_utc="2026-06-16T00:00:00Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-Q-SAR-01",
                alerted_at_utc="2026-05-01T10:00:00Z",  # 46 days before 2026-06-16 decision!
                expected_ledger_digest=led_sar.ledger_digest(),
            ),
        ),
    )
    cert_sla = prove_alert_queue_completeness(
        stale_manifest,
        (p1,),
        log_public_key_pem=log_signer.public_key_pem(),
        max_decision_latency_hours=720,
    )
    assert cert_sla.status == "FAILED"
    assert any(v.code == "STATUTORY_30_DAY_SLA_BREACH" for v in cert_sla.violations)

    # 6. Cross-binding inside MRM Examination Dossier (safe even for PUBLIC_SCITT_VERIFIER!)
    dos = compile_mrm_examination_dossier(
        institution_id="PACIFIC-MERIDIAN-NA",
        policy_pack=pack,
        audience="PUBLIC_SCITT_VERIFIER",
        bundle_zip_paths=(z1, z2),
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        reviewer_public_key_pem=mlro_signer.public_key_pem(),
        queue_completeness_cert=cert_ok,
        signer=compiler_signer,
    )
    dos_dir = tmp_path / "pub_dossier"
    export_mrm_examination_dossier(dos, dos_dir)
    ok_d, errs_d, _ = verify_mrm_examination_dossier(
        dos_dir,
        public_key_pem=compiler_signer.public_key_pem(),
        expected_audience="PUBLIC_SCITT_VERIFIER",
    )
    assert ok_d and not errs_d

    # 7. CLI `--prove-queue` + positional auto-detect + MCP `argus_replay_cohort` + Sidecar `/v1/queue/prove`
    qman_path = tmp_path / "queue_manifest.json"
    qman_path.write_text(json.dumps(manifest.model_dump(mode="json")), encoding="utf-8")
    log_pub_path = tmp_path / "log.pub.pem"
    log_pub_path.write_bytes(log_signer.public_key_pem())
    comp_pub_path = tmp_path / "comp.pub.pem"
    comp_pub_path.write_bytes(compiler_signer.public_key_pem())
    qcert_out = tmp_path / "queue_cert.json"
    rc_q = cli_main([
        "verify",
        "--queue-manifest", str(qman_path),
        "--queue-proofs", str(tmp_path / "bundles"),
        "--log-pub", str(log_pub_path),
        "--compiler-pub", str(comp_pub_path),
        "--authorized-policy-digest", pack.policy_digest(),
        "--prove-queue", str(qcert_out),
    ])
    assert rc_q == 0
    _ = capsys.readouterr()
    assert cli_main(["verify", str(qcert_out)]) == 0
    _ = capsys.readouterr()

    srv_mcp = ArgusMCPServer()
    assert len(list_mcp_tool_names()) == 10
    mcp_res, is_err = srv_mcp.call_tool(
        "argus_replay_cohort",
        {
            "queue_manifest": manifest.model_dump(mode="json"),
            "queue_proofs": [p1.to_dict(), p2.to_dict()],
            "authorized_policy_digests": [pack.policy_digest()],
            "log_public_key_pem": log_signer.public_key_pem().decode("utf-8"),
            "compiler_public_key_pem": compiler_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert not is_err and mcp_res["verified"] is True

    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    client = TestClient(create_sidecar_app())
    r_http = client.post(
        "/v1/queue/prove",
        json={
            "queue_manifest": manifest.model_dump(mode="json"),
            "case_proofs": [p1.to_dict(), p2.to_dict()],
            "authorized_policy_digests": [pack.policy_digest()],
            "log_public_key_pem": log_signer.public_key_pem().decode("utf-8"),
            "compiler_public_key_pem": compiler_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert r_http.status_code == 200 and r_http.json()["verified"] is True


def test_v28_stage2_pi_trace_anti_rationalization_and_faq4_zero_token_no_sar(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 2 (kills M275-M277): pi_TRACE anti-rationalization, TypedHole retention, FAQ-4 zero-token NO_SAR."""
    signer = Ed25519Signer.generate()
    pack = us_bsa_institutional_policy_pack()
    led_ben = _make_benign_retail_ledger()
    led_str = _make_structuring_ledger()

    # 1. FinCEN Oct 9, 2025 FAQ-4 zero-token deterministic NO_SAR clearance on benign + reversed ledger
    prop_ok, ver_ok = compile_faq4_no_sar_clearance(
        "CASE-FAQ4-01",
        "ENT-ALICE",
        led_ben,
        policy_pack=pack,
        allow_exact_policy_fallback=True,
    )
    assert ver_ok.passed is True
    assert prop_ok.disposition == "AUTO_DISPOSITION_NO_SAR"
    assert prop_ok.proposer_model == "argus-faq4-deterministic-compiler-v1"
    assert any(isinstance(c, ReversalClearanceClaim) for c in prop_ok.factual_claims)

    # 2. M277 killer: FAQ-4 zero-token clearance MUST raise ClearanceRefutedError on $9,500 x 3 structuring!
    with pytest.raises(ClearanceRefutedError) as exc_info:
        compile_faq4_no_sar_clearance(
            "CASE-FAQ4-STR",
            "ENT-SMURF",
            led_str,
            policy_pack=pack,
            allow_exact_policy_fallback=True,
        )
    assert exc_info.value.verification_result.passed is False

    # 3. M275 killer: Mid-session 314(a)/sanctions hit blocks autonomous AUTO_DISPOSITION_NO_SAR rationalization!
    trace_rf = (
        AgentInvestigationTrace.start("sess-28", "CASE-FAQ4-01", "ENT-ALICE")
        .append_step(
            "INTAKE_INGEST",
            status="PASSED",
            summary="Ingested retail ledger",
            ledger_digest=led_ben.ledger_digest(),
        )
        .append_step(
            "EXTERNAL_314A_OR_SANCTIONS_HIT",
            status="FAILED",
            summary="FinCEN 314(a) match observed mid-session",
            ledger_digest=led_ben.ledger_digest(),
            violation_codes=("FINCEN_314A_MATCH",),
        )
    )
    signed_trace = sign_agent_trace(trace_rf, signer)
    ok_tr, errs_tr = verify_agent_trace_integrity(signed_trace, public_key_pem=signer.public_key_pem())
    assert ok_tr and not errs_tr

    with pytest.raises(ClearanceRefutedError) as exc_rf:
        compile_faq4_no_sar_clearance(
            "CASE-FAQ4-01",
            "ENT-ALICE",
            led_ben,
            agent_trace=signed_trace,
            agent_trace_public_key_pem=signer.public_key_pem(),
        )
    assert any(
        v.code == "AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG"
        for v in exc_rf.value.verification_result.violations
    )

    # 4. M276 killer: Silently dropping a provisional MLRO TypedHole recorded mid-trace is caught fail-closed!
    trace_hole = AgentInvestigationTrace.start("sess-hole", "CASE-STR-01", "ENT-SMURF").append_step(
        "PROVISIONAL_TYPED_HOLE",
        status="INFO",
        summary="Recorded off-ledger 314(a) hole",
        ledger_digest=led_str.ledger_digest(),
        provisional_hole_ids=("HOLE-MUST-KEEP-99",),
    )
    prop_str = _make_grounded_sar_proposal(led_str, case_id="CASE-STR-01")
    ver_drop = verify_investigation(
        prop_str,
        led_str,
        policy=VerificationPolicy(agent_trace=trace_hole),
    )
    assert not ver_drop.passed
    assert any(v.code == "TRACE_TYPED_HOLE_DROPPED" for v in ver_drop.violations)

    # 5. Clean trace sealed inside bundle .zip verifies offline (preserving ALLOWED_BUNDLE_MEMBERS == 12)
    clean_trace = sign_agent_trace(
        AgentInvestigationTrace.start("sess-clean", "CASE-STR-01", "ENT-SMURF").append_step(
            "INTAKE_INGEST",
            status="PASSED",
            summary="Clean intake",
            ledger_digest=led_str.ledger_digest(),
            provisional_hole_ids=("HOLE-MLRO-1",),
        ),
        signer,
    )
    bundle = compile_signed_bundle(
        prop_str,
        led_str,
        signer,
        agent_trace=clean_trace,
        include_fincen_xml=False,
    )
    z_tr_unapproved = write_bundle_zip(bundle, tmp_path / "traced_unapproved.zip")
    rep_tr_unapp = verify_bundle_zip(
        z_tr_unapproved,
        compiler_public_key_pem=signer.public_key_pem(),
        agent_trace_public_key_pem=signer.public_key_pem(),
    )
    assert rep_tr_unapp.verified is False
    assert any("TypedHole" in e for e in rep_tr_unapp.errors)

    mlro_signer = Ed25519Signer.generate()
    tr_approval = sign_approval_envelope(
        bundle,
        reviewer_id="mlro-independent-carol",
        reviewer_signer=mlro_signer,
        current_ledger_digest=bundle.ledger_digest,
    )
    z_tr = write_bundle_zip(bundle, tmp_path / "traced.zip", approval=tr_approval)
    rep_tr = verify_bundle_zip(
        z_tr,
        compiler_public_key_pem=signer.public_key_pem(),
        reviewer_public_key_pem=mlro_signer.public_key_pem(),
        agent_trace_public_key_pem=signer.public_key_pem(),
    )
    assert rep_tr.verified is True, rep_tr.errors

    # 6. Stateful MCP session tracker catches rationalization after upstream SQL_AUDIT failure + supports auto_clear_no_sar
    mcp_srv = ArgusMCPServer()
    res_auto, err_auto = mcp_srv.call_tool(
        "argus_verify_investigation",
        {
            "ledger": led_ben.to_dict(),
            "auto_clear_no_sar": True,
            "case_id": "CASE-MCP-FAQ4",
            "subject_id": "ENT-ALICE",
        },
    )
    assert not err_auto and res_auto["passed"] is True and res_auto["faq4_auto_cleared"] is True

    # Trigger a SQL_AUDIT failure on session "mcp-sess-rat", then attempt auto_clear_no_sar -> blocked by pi_TRACE!
    _, _ = mcp_srv.call_tool(
        "argus_audit_sql",
        {
            "sql": "SELECT id, amount FROM t LIMIT 1",
            "csv_tables": {"t": "id,amount,currency,event_at\nT1,100,USD,2026-06-15T10:00:00Z\nT2,200,USD,2026-06-15T11:00:00Z\n"},
            "session_id": "mcp-sess-rat",
            "case_id": "CASE-MCP-RAT",
            "subject_id": "ENT-ALICE",
        },
    )
    res_rat, _ = mcp_srv.call_tool(
        "argus_verify_investigation",
        {
            "ledger": led_ben.to_dict(),
            "auto_clear_no_sar": True,
            "session_id": "mcp-sess-rat",
            "case_id": "CASE-MCP-RAT",
            "subject_id": "ENT-ALICE",
        },
    )
    assert res_rat["passed"] is False
    assert any(v["code"] == "AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG" for v in res_rat["violations"])

    # 7. CLI `--auto-clear-no-sar` + `--agent-trace`
    led_p = tmp_path / "benign.json"
    led_p.write_text(json.dumps(led_ben.to_dict()), encoding="utf-8")
    tr_p = tmp_path / "trace_rf.json"
    tr_p.write_text(json.dumps(signed_trace.to_dict()), encoding="utf-8")
    assert cli_main([
        "verify", "--ledger", str(led_p), "--auto-clear-no-sar", "--case-id", "CASE-FAQ4-01", "--subject-id", "ENT-ALICE",
    ]) == 0
    _ = capsys.readouterr()
    assert cli_main([
        "verify", "--ledger", str(led_p), "--auto-clear-no-sar",
        "--case-id", "CASE-FAQ4-01", "--subject-id", "ENT-ALICE", "--agent-trace", str(tr_p),
    ]) == 1
    _ = capsys.readouterr()


def test_v28_stage3_occ_part15_form_ps01_and_dossier_cross_binding(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 3 (kills M278-M280): OCC 12 CFR Part 15 Form PS-01 reserves, >=5% daily liquidity, <=93d T-bill, <=2 BD SLA."""
    signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("v28-ps01-log", log_signer)

    # Verify US business day math across weekend (Fri Jan 22 -> Tue Jan 26 = 2 BD; Wed Jan 27 = 3 BD)
    assert count_us_business_days_between("2027-01-22T15:00:00Z", "2027-01-26T14:00:00Z") == 2
    assert count_us_business_days_between("2027-01-22T15:00:00Z", "2027-01-27T14:00:00Z") == 3

    camt_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        b"<GrpHdr><MsgId>PS01-STMT-1</MsgId><CreDtTm>2027-01-25T21:00:00Z</CreDtTm></GrpHdr>"
        b"<Stmt><Id>PS01-STMT-1</Id><CreDtTm>2027-01-25T21:00:00Z</CreDtTm>"
        b"<Acct><Id><Othr><Id>ACCT-PPSI-CASH</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        b'<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1000000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1000000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b"</Stmt></BkToCstmrStmt></Document>"
    )
    stmt = parse_iso20022_camt053(camt_xml)

    good_holdings = (
        ReserveAssetHolding("H-CASH", "INSURED_DEMAND_DEPOSIT", "FedBank NA", "USD", "1000000.00", "ACCT-PPSI-CASH", days_to_maturity=0),
        ReserveAssetHolding("H-TBILL", "US_TREASURY_BILL_93D", "US Treasury Direct", "USD", "9100000.00", "912797AA1", days_to_maturity=93),
    )
    good_redemptions = (
        StablecoinRedemptionRecord(
            redemption_id="RED-1",
            holder_id="HOLDER-A",
            requested_at_utc="2027-01-22T15:00:00Z",
            settled_at_utc="2027-01-26T14:00:00Z",
            redeemed_token_amount="250000.00",
            fiat_paid_amount="250000.00",
        ),
    )

    att_ok = audit_occ_part15_ps01_reserves(
        issuer_id="PPSI-PACIFIC-USD",
        total_outstanding_token_liabilities="10000000.00",
        reserve_holdings=good_holdings,
        redemption_records=good_redemptions,
        camt053_statement=stmt,
        reporting_period_end_utc="2027-01-25T21:00:00Z",
        signer=signer,
        transparency_log=tlog,
    )
    assert att_ok.status == "COMPLIANT" and not att_ok.breaks
    ok_v, errs_v = verify_occ_ps01_attestation(
        att_ok,
        public_key_pem=signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_v and not errs_v

    # M278 killer: < 5% daily liquidity floor (4% cash + 97% 60d T-bill -> 101% backing, but fails 5% daily liquidity!)
    att_illiquid = audit_occ_part15_ps01_reserves(
        issuer_id="PPSI-ILLIQUID",
        total_outstanding_token_liabilities="10000000.00",
        reserve_holdings=(
            ReserveAssetHolding("H-C", "INSURED_DEMAND_DEPOSIT", "FedBank NA", "USD", "400000.00", "ACCT-1", days_to_maturity=0),
            ReserveAssetHolding("H-T", "US_TREASURY_BILL_93D", "US Treasury", "USD", "9700000.00", "912797AA2", days_to_maturity=60),
        ),
    )
    assert att_illiquid.status == "BREACH_DETECTED"
    assert any(b.code == "DAILY_LIQUIDITY_BELOW_5PCT_FLOOR" for b in att_illiquid.breaks)

    # M279 killer: > 93-day T-bill maturity (94 days violates 12 CFR Part 15 ceiling)
    att_mat = audit_occ_part15_ps01_reserves(
        issuer_id="PPSI-LONG-TBILL",
        total_outstanding_token_liabilities="10000000.00",
        reserve_holdings=(
            ReserveAssetHolding("H-C", "INSURED_DEMAND_DEPOSIT", "FedBank NA", "USD", "1000000.00", "ACCT-1", days_to_maturity=0),
            ReserveAssetHolding("H-T94", "US_TREASURY_BILL_93D", "US Treasury", "USD", "9100000.00", "912797AA3", days_to_maturity=94),
        ),
    )
    assert att_mat.status == "BREACH_DETECTED"
    assert any(b.code == "RESERVE_MATURITY_EXCEEDED_93D" for b in att_mat.breaks)

    # M280 killer: 3 US business-day redemption SLA breach + below-par haircut + discretionary gate
    att_sla = audit_occ_part15_ps01_reserves(
        issuer_id="PPSI-SLOW-RED",
        total_outstanding_token_liabilities="10000000.00",
        reserve_holdings=good_holdings,
        redemption_records=(
            StablecoinRedemptionRecord(
                redemption_id="RED-SLOW",
                holder_id="HOLDER-B",
                requested_at_utc="2027-01-22T15:00:00Z",
                settled_at_utc="2027-01-27T14:00:00Z",
                redeemed_token_amount="100000.00",
                fiat_paid_amount="99500.00",
                discretionary_gate_applied=True,
            ),
        ),
    )
    assert att_sla.status == "BREACH_DETECTED"
    codes_sla = {b.code for b in att_sla.breaks}
    assert {"REDEMPTION_SLA_BREACH_2BD", "REDEMPTION_BELOW_PAR_HAIRCUT", "DISCRETIONARY_REDEMPTION_GATE_FORBIDDEN"} <= codes_sla

    # Cross-bind OCC Form PS-01 inside MRM Examination Dossier
    pack = us_bsa_institutional_policy_pack()
    dos = compile_mrm_examination_dossier(
        institution_id="PPSI-PACIFIC-USD",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        ps01_attestation=att_ok,
        log_public_key_pem=log_signer.public_key_pem(),
        signer=signer,
    )
    dos_dir = tmp_path / "ps01_dossier"
    export_mrm_examination_dossier(dos, dos_dir)
    ok_d, errs_d, _ = verify_mrm_examination_dossier(
        dos_dir,
        public_key_pem=signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_d and not errs_d

    # CLI `--ps01-reserves` + positional auto-detect + MCP + Sidecar `/v1/reconcile/ps01`
    res_p = tmp_path / "holdings.json"
    res_p.write_text(json.dumps([h.to_dict() for h in good_holdings]), encoding="utf-8")
    red_p = tmp_path / "redemptions.json"
    red_p.write_text(json.dumps([r.to_dict() for r in good_redemptions]), encoding="utf-8")
    att_out = tmp_path / "ps01_att.json"
    assert cli_main([
        "verify",
        "--ps01-reserves", str(res_p),
        "--ps01-redemptions", str(red_p),
        "--ps01-liabilities", "10000000.00",
        "--ps01-issuer-id", "PPSI-PACIFIC-USD",
        "--out", str(att_out),
    ]) == 0
    _ = capsys.readouterr()
    assert cli_main(["verify", str(att_out)]) == 0
    _ = capsys.readouterr()

    mcp_srv = ArgusMCPServer()
    mcp_ps, err_ps = mcp_srv.call_tool(
        "argus_audit_agent_mandate_and_drift",
        {
            "ps01_audit": {
                "issuer_id": "PPSI-PACIFIC-USD",
                "total_outstanding_token_liabilities": "10000000.00",
                "reserve_holdings": [h.to_dict() for h in good_holdings],
                "redemption_records": [r.to_dict() for r in good_redemptions],
            }
        },
    )
    assert not err_ps and mcp_ps["verified"] is True

    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    client = TestClient(create_sidecar_app())
    r_ps = client.post(
        "/v1/reconcile/ps01",
        json={
            "issuer_id": "PPSI-PACIFIC-USD",
            "total_outstanding_token_liabilities": "10000000.00",
            "reserve_holdings": [h.to_dict() for h in good_holdings],
            "redemption_records": [r.to_dict() for r in good_redemptions],
            "camt053_xml": camt_xml.decode("utf-8"),
        },
    )
    assert r_ps.status_code == 200 and r_ps.json()["verified"] is True


def test_v28_stage4_goaml_eu_amla_xml_extractor_canary80_and_demo_7morphism(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 4 (kills M281-M282): goAML 5.0 / EU AMLR Art. 69 XML, XXE guard, fail-closed extraction, Canary 80 & Demo."""
    assert len(ALLOWED_BUNDLE_MEMBERS) == 12
    comp_signer = Ed25519Signer.generate()
    rev_signer = Ed25519Signer.generate()
    led = _make_structuring_ledger()
    prop = _make_grounded_sar_proposal(led, case_id="CASE-EU-AMLR-01")

    # 1. Direct compilation + lossless 42-char EVM wallet preservation
    cfg = GoAMLReportingEntityConfig(
        rentity_id="DE-FIU-49201",
        reporting_entity_name="Pacific Meridian Europe GmbH",
        currency_code_local="USD",
        amla_sector="CREDIT_INSTITUTION",
        fiu_country_code="DE",
    )
    compiled = compile_goaml_str_xml(prop, led, config=cfg)
    assert b"0x1111111111111111111111111111111111111111" in compiled.xml_bytes
    assert compiled.filing_readiness == "GOAML_SUBMISSION_READY"
    val_ok = validate_goaml_str_xml(
        compiled.xml_bytes,
        expected_exact_total="28500",
        expected_currency="USD",
    )
    assert val_ok.valid is True and val_ok.filing_readiness == "GOAML_SUBMISSION_READY"

    # 2. M281 killer: XXE <!DOCTYPE declaration & truncated 40-char EVM wallet rejected fail-closed!
    xxe_payload = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE report [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<report><rentity_id>DE-FIU-49201</rentity_id><reason>&xxe;</reason></report>"
    )
    val_xxe = validate_goaml_str_xml(xxe_payload)
    assert val_xxe.valid is False
    assert any("XXE/DTD" in e for e in val_xxe.errors)

    trunc_xml = compiled.xml_bytes.replace(
        b"0x1111111111111111111111111111111111111111",
        b"0x11111111111111111111111111111111111111",
    )
    val_trunc = validate_goaml_str_xml(trunc_xml)
    assert val_trunc.valid is False and any("truncated 40-character EVM" in e for e in val_trunc.errors)

    # 3. M282 killer: fail-closed extract_verified_goaml_xml rejects unapproved OR placeholder rentity_id bundles!
    bundle = compile_signed_bundle(prop, led, comp_signer)
    unapproved_zip = write_bundle_zip(bundle, tmp_path / "unapproved.zip")
    with pytest.raises(BundleError, match="unverified or unapproved"):
        extract_verified_goaml_xml(
            unapproved_zip,
            goaml_config=cfg,
            compiler_public_key_pem=comp_signer.public_key_pem(),
        )

    approval = sign_approval_envelope(
        bundle,
        reviewer_id="mlro-independent-carol",
        reviewer_signer=rev_signer,
        current_ledger_digest=bundle.ledger_digest,
    )
    approved_zip = write_bundle_zip(bundle, tmp_path / "approved.zip", approval=approval)

    # Default placeholder rentity_id ("000000") MUST be blocked by require_submission_ready=True (M282)
    with pytest.raises(BundleError, match="placeholder reporting-entity"):
        extract_verified_goaml_xml(
            approved_zip,
            compiler_public_key_pem=comp_signer.public_key_pem(),
            reviewer_public_key_pem=rev_signer.public_key_pem(),
        )

    # With valid non-placeholder config + MLRO approval -> extracts cleanly!
    out_xml = tmp_path / "eu_str.xml"
    ext = extract_verified_goaml_xml(
        approved_zip,
        goaml_config=cfg,
        out_xml_path=out_xml,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        reviewer_public_key_pem=rev_signer.public_key_pem(),
    )
    assert ext["verified"] is True and ext["filing_readiness"] == "GOAML_SUBMISSION_READY"
    assert out_xml.is_file()

    # 4. CLI positional `.xml` goAML auto-detect + `--extract-goaml-xml` + `--schema` new topics
    assert cli_main(["verify", str(out_xml)]) == 0
    _ = capsys.readouterr()
    for topic in ("queue", "ps01", "goaml"):
        assert cli_main(["--schema", topic]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["topic"] == topic

    # 5. MCP `argus_seal_bundle` include_goaml_xml + Sidecar `/v1/goaml-xml/validate`
    mcp_srv = ArgusMCPServer()
    sealed_mcp, err_mcp = mcp_srv.call_tool(
        "argus_seal_bundle",
        {
            "ledger": led.to_dict(),
            "proposal": prop.model_dump(mode="json"),
            "include_goaml_xml": True,
            "goaml_config": cfg.to_dict(),
        },
    )
    assert not err_mcp and "goaml_xml_b64" in sealed_mcp
    decoded_xml = base64.b64decode(sealed_mcp["goaml_xml_b64"])
    assert validate_goaml_str_xml(decoded_xml).valid is True

    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    client = TestClient(create_sidecar_app())
    r_ga = client.post("/v1/goaml-xml/validate", json={"xml_text": compiled.xml_bytes.decode("utf-8")})
    assert r_ga.status_code == 200 and r_ga.json()["valid"] is True

    # 6. 80-case Canary Gate (`FP==0 & FN==0`, 10 locked slices), 7-Morphism live Demo & 10-file Starter Workspace
    canary = run_canary_evaluation()
    assert canary.gate_passed is True
    assert canary.total_cases == 80
    assert canary.benign_total == 52 and canary.adversarial_total == 28
    assert canary.false_rejections == 0 and canary.false_acceptances == 0
    assert canary.matthews_corrcoef == "1.0000"
    assert len(canary.slice_summaries) == 10

    demo_rep = run_demo()
    assert demo_rep.all_morphisms_passed is True
    assert demo_rep.queue_stage["clean_status"] == "VERIFIED"
    assert demo_rep.queue_stage["faq4_zero_token_cleared"] is True
    assert "ALL 7 MORPHISMS VERIFIED LIVE" in demo_rep.render_text()

    ws = materialize_starter_workspace(tmp_path / "ws_v28")
    assert ws["verified"] is True and len(ws["files"]) == 10
    assert "goaml_entity.json" in ws["files"]
