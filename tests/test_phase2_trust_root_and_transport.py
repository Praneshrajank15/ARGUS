"""Phase 2 Highest-Frontier Tests: InstitutionalTrustRoot (S0), Compositional Transport & Surface Parity.

Zero mocks, deterministic offline cryptography, strict LF. Covers:
  - Step 1: InstitutionalTrustRoot role-capability separation (M286), SCITT anti-backdating
    for rotated/revoked keys (M287), 1st/2nd-line Separation of Duties (M288), Hybrid PQC keys,
    private-key PEM leak rejection, and signed root verification.
"""
from __future__ import annotations

import copy
import dataclasses
import io
import json
import shutil
from pathlib import Path

import pytest

from argus_verify.adapters.tms_intake import ingest_external_tms_export
from argus_verify.bundle import (
    RECEIPT_DIGEST_DOMAIN,
    BundleSecurityError,
    build_bundle_quorum_bytes,
    compile_signed_bundle,
    export_salt_redacted_bundle_zip,
    extract_verified_fincen_xml,
    read_hardened_bundle_zip,
    resolve_typed_holes_and_reseal,
    sign_approval_envelope,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import canonical_digest, canonical_json, sha256_hex
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import (
    APPROVAL_SIG_DOMAIN,
    BUNDLE_SIG_DOMAIN,
    RECEIPT_SIG_DOMAIN,
    CryptoError,
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    compute_any_public_key_id,
    is_mldsa65_available,
    serialize_signature_envelope,
)
from argus_verify.dossier import (
    MRM_DOSSIER_DOMAIN,
    DossierError,
    compile_mrm_examination_dossier,
    export_mrm_examination_dossier,
    verify_mrm_examination_dossier,
)
from argus_verify.federation import (
    SCITTWitness,
    WitnessDescriptor,
    WitnessQuorumPolicy,
)
from argus_verify.kernel import coerce_policy_pack, coerce_surface_proposal
from argus_verify.ledger import CanonicalLedger
from argus_verify.policy import us_bsa_institutional_policy_pack
from argus_verify.proof_envelopes import SQLCompletenessCertificate
from argus_verify.proposer import ProposedInvestigation
from argus_verify.queue_completeness import (
    AlertQueueEntry,
    AlertQueueManifest,
    QueueCompletenessError,
    build_queue_case_proof_from_bundle_zip,
    prove_alert_queue_completeness,
)
from argus_verify.settlement_anchor import prove_upstream_settlement_completeness
from argus_verify.sql_proof import (
    SQLAuditConfig,
    audit_sql_query,
    load_csv_tables_to_readonly_sqlite,
)
from argus_verify.trajectory import (
    AgentInvestigationTrace,
    audit_proposal_against_trajectory,
    sign_agent_trace,
)
from argus_verify.transparency import TransparencyLog
from argus_verify.trust_root import (
    InstitutionalTrustRoot,
    KeyGovernanceRecord,
    TrustRootError,
    load_institutional_trust_root,
    verify_institutional_trust_root,
)
from argus_verify.verifier import VerificationPolicy


def test_trust_root_role_separation_and_sod_enforcement() -> None:
    """M286 + M288 killer: blocks lateral role escalation and 1st/2nd-line dual-hat SoD."""
    gov_root = Ed25519Signer.generate()
    compiler_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    sql_key = Ed25519Signer.generate()

    # M288: Same principal_id holding COMPILER + MLRO_REVIEWER is rejected fail-closed!
    with pytest.raises(TrustRootError, match="SOD_PRINCIPAL_CONFLICT"):
        InstitutionalTrustRoot.build(
            "BANK-US-01",
            [
                KeyGovernanceRecord.create(
                    principal_id="svc:shared-principal",
                    allowed_roles=("COMPILER",),
                    public_key_pem=compiler_key.public_key_pem(),
                    valid_from_utc="2025-01-01T00:00:00Z",
                ),
                KeyGovernanceRecord.create(
                    principal_id="svc:shared-principal",
                    allowed_roles=("MLRO_REVIEWER",),
                    public_key_pem=mlro_key.public_key_pem(),
                    valid_from_utc="2025-01-01T00:00:00Z",
                ),
            ],
        )

    # Also verify tampered trust root loaded via from_dict fails verify_institutional_trust_root (M288)
    valid_root = InstitutionalTrustRoot.build(
        "BANK-US-01",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler",
                allowed_roles=("COMPILER",),
                public_key_pem=compiler_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
                custody_mode="HSM_FIPS_140_3_L3",
            ),
            KeyGovernanceRecord.create(
                principal_id="mlro:jane.doe",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:sql-prover",
                allowed_roles=("SQL_PROVER",),
                public_key_pem=sql_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2025-01-01T00:00:00Z",
        root_signer=gov_root,
    )
    ok_tr, tr_errs = verify_institutional_trust_root(
        valid_root,
        governance_root_public_key_pem=gov_root.public_key_pem(),
    )
    assert ok_tr and not tr_errs

    # M288 verification-time check: forged unsigned root violating SoD is rejected
    bad_dict = valid_root.to_dict()
    bad_dict.pop("signature", None)
    for rec_item in bad_dict["records"]:
        if "MLRO_REVIEWER" in rec_item["allowed_roles"]:
            rec_item["principal_id"] = "svc:compiler"
    bad_tr = InstitutionalTrustRoot.from_dict(bad_dict)
    ok_bad, bad_errs = verify_institutional_trust_root(bad_tr)
    assert not ok_bad
    assert any("SOD_PRINCIPAL_CONFLICT" in e for e in bad_errs)

    # M286: SQL_PROVER key attempting to sign MLRO_REVIEWER approval envelope is rejected!
    digest = sha256_hex(b"sample-bundle-payload")
    sql_forged_approval = serialize_signature_envelope(sql_key, APPROVAL_SIG_DOMAIN, digest)
    v_esc = valid_root.verify_role_signature(
        sql_forged_approval,
        required_role="MLRO_REVIEWER",
        domain=APPROVAL_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-06-15T12:00:00Z",
    )
    assert not v_esc.verified
    assert v_esc.code == "TRUST_KEY_ROLE_UNAUTHORIZED"

    # Authorized MLRO_REVIEWER key succeeds
    legit_approval = serialize_signature_envelope(mlro_key, APPROVAL_SIG_DOMAIN, digest)
    v_ok = valid_root.verify_role_signature(
        legit_approval,
        required_role="MLRO_REVIEWER",
        domain=APPROVAL_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-06-15T12:00:00Z",
    )
    assert v_ok.verified and v_ok.code == "OK" and v_ok.principal_id == "mlro:jane.doe"


def test_trust_root_scitt_anti_backdating_rotation_and_revocation() -> None:
    """M287 killer: 10-year post-rotation validity via T_SCITT & anti-backdating on revoked keys."""
    rotated_key = Ed25519Signer.generate()
    compromised_key = Ed25519Signer.generate()
    trust_root = InstitutionalTrustRoot.build(
        "BANK-US-01",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-2025",
                allowed_roles=("COMPILER",),
                public_key_pem=rotated_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2025-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-compromised",
                allowed_roles=("COMPILER",),
                public_key_pem=compromised_key.public_key_pem(),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
                revoked_at_utc="2026-06-01T00:00:00Z",
                revocation_reason="HSM key ceremony compromise suspected",
            ),
        ],
        issued_at_utc="2026-06-02T00:00:00Z",
    )

    digest = sha256_hex(b"historical-2025-case")
    sig_2025 = serialize_signature_envelope(rotated_key, BUNDLE_SIG_DOMAIN, digest)

    # 1. In year 2031 (6 years later), rotated 2025 key verifies when SCITT timestamp is in 2025!
    v_hist = trust_root.verify_role_signature(
        sig_2025,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2025-08-15T10:00:00Z",
        evaluation_time_utc="2031-08-15T10:00:00Z",
    )
    assert v_hist.verified and v_hist.code == "OK" and v_hist.anchored_by_scitt is True

    # 2. Without SCITT anchor, expired 2025 key CANNOT be rescued by backdated self_asserted_timestamp!
    v_exp_backdated = trust_root.verify_role_signature(
        sig_2025,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc=None,
        self_asserted_timestamp_utc="2025-08-15T10:00:00Z",
        evaluation_time_utc="2026-08-15T10:00:00Z",
    )
    assert not v_exp_backdated.verified and v_exp_backdated.code == "TRUST_KEY_EXPIRED_UNANCHORED"

    # 3. M287: Compromised/revoked key attempting clock backdating without SCITT fails closed!
    sig_rev = serialize_signature_envelope(compromised_key, BUNDLE_SIG_DOMAIN, digest)
    v_rev_backdated = trust_root.verify_role_signature(
        sig_rev,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc=None,
        self_asserted_timestamp_utc="2026-05-01T10:00:00Z",
        evaluation_time_utc="2026-05-01T10:00:00Z",
    )
    assert not v_rev_backdated.verified and v_rev_backdated.code == "TRUST_KEY_REVOKED_OR_UNANCHORED"

    # 4. Revoked key with SCITT timestamp AT/AFTER revocation fails closed!
    v_rev_after = trust_root.verify_role_signature(
        sig_rev,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-06-01T00:00:00Z",
    )
    assert not v_rev_after.verified and v_rev_after.code == "TRUST_KEY_REVOKED_BEFORE_SCITT"

    # 5. Revoked key with verified SCITT timestamp STRICTLY BEFORE revocation passes historical audit!
    v_rev_before = trust_root.verify_role_signature(
        sig_rev,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-05-31T23:59:59Z",
    )
    assert v_rev_before.verified and v_rev_before.code == "OK" and v_rev_before.anchored_by_scitt is True


def test_trust_root_private_key_rejection_and_hybrid_pqc_roundtrip() -> None:
    """Reject private PEM material in trust root and verify Hybrid Ed25519 + ML-DSA-65 if available."""
    fake_priv = "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n"
    with pytest.raises(TrustRootError, match="Private key PEM"):
        KeyGovernanceRecord.create(
            principal_id="svc:bad",
            allowed_roles=("COMPILER",),
            public_key_pem=fake_priv,
            valid_from_utc="2026-01-01T00:00:00Z",
        )

    ed = Ed25519Signer.generate()
    assert compute_any_public_key_id(ed.public_key_pem()) == ed.key_id

    if is_mldsa65_available():
        hyb = HybridEd25519MLDSA65Signer.generate()
        assert compute_any_public_key_id(hyb.public_key_pem()) == hyb.key_id
        tr = InstitutionalTrustRoot.build(
            "BANK-PQC-01",
            [
                KeyGovernanceRecord.create(
                    principal_id="svc:pqc-compiler",
                    allowed_roles=("COMPILER",),
                    public_key_pem=hyb.public_key_pem(),
                    valid_from_utc="2026-01-01T00:00:00Z",
                )
            ],
            issued_at_utc="2026-01-01T00:00:00Z",
        )
        reloaded = load_institutional_trust_root(tr.to_dict())
        digest = sha256_hex(b"pqc-bundle")
        env = serialize_signature_envelope(hyb, BUNDLE_SIG_DOMAIN, digest)
        verdict = reloaded.verify_role_signature(
            env,
            required_role="COMPILER",
            domain=BUNDLE_SIG_DOMAIN,
            signed_digest=digest,
            trusted_scitt_timestamp_utc="2026-06-01T00:00:00Z",
        )
        assert verdict.verified and verdict.key_id == hyb.key_id


def _make_phase2_structuring_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="phase2_structuring",
        entities=[
            {"id": "ENT-S1", "entity_type": "BUSINESS", "name": "Apex Shell LLC", "country": "US"},
            {"id": "ENT-S2", "entity_type": "BUSINESS", "name": "Harbor Export Ltd", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-S1", "account_type": "CHECKING", "currency": "USD", "institution_name": "Meridian Bank"},
            {"id": "ACCT-S2", "account_type": "CHECKING", "currency": "USD", "institution_name": "Atlantic Bank"},
        ],
        relationships=[
            {"id": "REL-1", "entity_id": "ENT-S1", "account_id": "ACCT-S1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-2", "entity_id": "ENT-S2", "account_id": "ACCT-S2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-P2-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-S1",
                "target_account_id": "ACCT-S2",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2025-06-15T10:00:00Z",
                "posted_at": "2025-06-15T10:00:05Z",
                "payment_format": "WIRE",
            },
            {
                "id": "TX-P2-2",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-S1",
                "target_account_id": "ACCT-S2",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2025-06-15T12:00:00Z",
                "posted_at": "2025-06-15T12:00:05Z",
                "payment_format": "WIRE",
            },
            {
                "id": "TX-P2-3",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-S1",
                "target_account_id": "ACCT-S2",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2025-06-15T14:00:00Z",
                "posted_at": "2025-06-15T14:00:05Z",
                "payment_format": "WIRE",
            },
        ],
    )


def _make_phase2_sar_proposal(
    ledger: CanonicalLedger,
    *,
    case_id: str = "CASE-P2-01",
    resolved_by: str | None = None,
) -> tuple[ClaimIR, ProposedInvestigation]:
    ir = ClaimIR(
        case_id=case_id,
        subject_id="ENT-S1",
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-1",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-P2-1", "TX-P2-2", "TX-P2-3"),
                claim_id="CLM-1",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-S1",
                account_id="ACCT-S1",
                event_id="TX-P2-1",
                claim_id="CLM-2",
            ),
        ),
        typed_holes=(
            TypedHole(
                hole_id="HOLE-MLRO-P2",
                hole_kind="QUALITATIVE_SUSPICION_OVERRIDE",
                section="WHY",
                summary="Independent MLRO judgment required on three split $9,500 wires.",
                required_approver_role="MLRO",
                resolved_by=resolved_by,
                resolution_rationale=(
                    "Independent MLRO confirmed structuring without commercial invoice."
                    if resolved_by is not None
                    else None
                ),
            ),
        ),
        methodology_note="Deterministic ClaimIR structuring proof across three split wires.",
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        contributors=["agent-proposer-1"],
    )
    return ir, prop


def test_pi_queue_blocks_mlro_hole_parking_and_receipt_forgery(tmp_path: Path) -> None:
    """M289 + M292 killer: blocks parking alerts in rev-1 MLRO_HOLE_OPEN drafts and receipt hole-count forgery."""
    compiler_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    log_key = Ed25519Signer.generate()
    tlog = TransparencyLog("p2-queue-log", log_key)
    pack = us_bsa_institutional_policy_pack()
    ver_pol = VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True)

    led = _make_phase2_structuring_ledger()
    _, prop_open = _make_phase2_sar_proposal(led, case_id="CASE-PARK-01", resolved_by=None)

    # 1. Compile unapproved rev-1 draft (unresolved_typed_hole_count == 1)
    b_open = compile_signed_bundle(
        prop_open,
        led,
        compiler_key,
        policy=ver_pol,
        transparency_log=tlog,
        include_fincen_xml=False,
        compiled_at_utc="2025-06-16T10:00:00Z",
    )
    assert b_open.audit_receipt["unresolved_typed_hole_count"] == 1
    z_open = write_bundle_zip(b_open, tmp_path / "open_rev1.zip")

    # M292: Forging audit_receipt.json unresolved_typed_hole_count=0 on rev-1 bundle fails verify_bundle_files!
    forged_rcpt = copy.deepcopy(b_open.audit_receipt)
    forged_rcpt["unresolved_typed_hole_count"] = 0
    forged_report = verify_bundle_files(
        narrative_bytes=b_open.narrative_bytes,
        manifest_bytes=b_open.manifest_bytes,
        signatures_bytes=b_open.signatures_bytes,
        audit_receipt_bytes=json.dumps(forged_rcpt, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        compiler_public_key_pem=compiler_key.public_key_pem(),
    )
    assert not forged_report.verified
    assert any("unresolved_typed_hole_count" in e for e in forged_report.errors)

    # M289: pi_QUEUE MUST reject parked rev-1 MLRO_HOLE_OPEN bundle fail-closed!
    qman = AlertQueueManifest(
        queue_id="Q-P2-01",
        window_start_utc="2025-06-01T00:00:00Z",
        window_end_utc="2025-06-30T23:59:59Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-PARK-01",
                alerted_at_utc="2025-06-15T15:00:00Z",
                expected_ledger_digest=led.ledger_digest(),
            ),
        ),
    )
    p_open = build_queue_case_proof_from_bundle_zip(z_open)
    qcert_open = prove_alert_queue_completeness(
        qman,
        [p_open],
        log_public_key_pem=log_key.public_key_pem(),
        compiler_public_key_pem=compiler_key.public_key_pem(),
        authorized_policy_digests=[pack.policy_digest()],
    )
    assert qcert_open.status == "FAILED"
    assert any(v.code == "QUEUE_DECISION_UNRESOLVED_TYPED_HOLE" for v in qcert_open.violations)

    # 2. Resolve MLRO TypedHole (rev-2) -> unresolved_typed_hole_count == 0 -> pi_QUEUE VERIFIED (0 SAR bits!)
    z_rev2 = tmp_path / "final_rev2.zip"
    b_rev2, _ = resolve_typed_holes_and_reseal(
        z_open,
        z_rev2,
        reviewer_id="mlro-carol",
        reviewer_signer=mlro_key,
        compiler_signer=compiler_key,
        hole_resolutions={"HOLE-MLRO-P2": "Independent MLRO confirmed structuring with zero commercial rationale."},
        compiler_public_key_pem=compiler_key.public_key_pem(),
        policy_pack=pack,
        allow_exact_policy_fallback=True,
        transparency_log=tlog,
        include_fincen_xml=False,
        compiled_at_utc="2025-06-17T10:00:00Z",
        reviewed_at_utc="2025-06-17T10:05:00Z",
    )
    assert b_rev2.audit_receipt["unresolved_typed_hole_count"] == 0
    p_rev2 = build_queue_case_proof_from_bundle_zip(z_rev2)
    qcert_ok = prove_alert_queue_completeness(
        qman,
        [p_rev2],
        log_public_key_pem=log_key.public_key_pem(),
        compiler_public_key_pem=compiler_key.public_key_pem(),
        authorized_policy_digests=[pack.policy_digest()],
    )
    assert qcert_ok.status == "VERIFIED"
    assert qcert_ok.zero_sar_existence_disclosed is True


def test_pi_trace_verification_transport_blocks_upstream_proof_swap() -> None:
    """M290 killer: blocks stripping or swapping upstream SQL_AUDIT certificate between trace and ledger."""
    sql_signer = Ed25519Signer.generate()
    conn = load_csv_tables_to_readonly_sqlite(
        {
            "txs": (
                "id,amount,currency,event_at\n"
                "TX-P2-1,9500.00,USD,2025-06-15T10:00:00Z\n"
                "TX-P2-2,9500.00,USD,2025-06-15T12:00:00Z\n"
                "TX-P2-3,9500.00,USD,2025-06-15T14:00:00Z\n"
            )
        }
    )
    try:
        cert1 = audit_sql_query(
            "SELECT id, amount, currency, event_at FROM txs",
            conn,
            config=SQLAuditConfig(base_table="txs"),
            signer=sql_signer,
        )
    finally:
        conn.close()
    assert cert1.status == "VERIFIED"

    led_clean = _make_phase2_structuring_ledger()
    led_bound = _make_phase2_structuring_ledger()
    led_bound.reconciliation["sql_proof"] = {
        "certificate_digest": cert1.certificate_digest(),
        "status": cert1.status,
        "certificate": cert1.to_dict(),
    }
    _, prop = _make_phase2_sar_proposal(led_bound, case_id="CASE-TR-01", resolved_by="mlro-carol")

    trace = AgentInvestigationTrace.start("sess-tr-1", "CASE-TR-01", "ENT-S1").append_step(
        "SQL_AUDIT",
        status="PASSED",
        summary="Verified complete SQL extraction",
        artifact_digest=cert1.certificate_digest(),
    )

    # 1. Bound ledger matches trace artifact_digest -> passes cleanly!
    viols_ok = audit_proposal_against_trajectory(prop, led_bound, trace)
    assert viols_ok == []

    # 2. Stripped sql_proof (present in trace, missing in ledger) -> TRACE_UPSTREAM_PROOF_SWAP!
    viols_strip = audit_proposal_against_trajectory(prop, led_clean, trace)
    assert any(v.code == "TRACE_UPSTREAM_PROOF_SWAP" for v in viols_strip)

    # 3. Swapped sql_proof digest (D2 != D1) -> TRACE_UPSTREAM_PROOF_SWAP!
    led_swapped = _make_phase2_structuring_ledger()
    led_swapped.reconciliation["sql_proof"] = {
        "certificate_digest": "f" * 64,
        "status": "VERIFIED",
    }
    viols_swap = audit_proposal_against_trajectory(prop, led_swapped, trace)
    assert any(v.code == "TRACE_UPSTREAM_PROOF_SWAP" for v in viols_swap)


def test_end_to_end_trust_root_bundle_and_in_memory_dossier_parity(tmp_path: Path) -> None:
    """M291 + TrustRoot E2E: 10-year offline bundle + in-memory dossier tamper detection + XML/redaction trace gate."""
    gov_key = Ed25519Signer.generate()
    comp_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    log_key = Ed25519Signer.generate()
    trace_key = Ed25519Signer.generate()
    mrm_key = Ed25519Signer.generate()
    sql_key = Ed25519Signer.generate()

    # Compiler key was valid in 2025, rotated at end of 2025, and later revoked in 2026-06-01!
    trust_root = InstitutionalTrustRoot.build(
        "BANK-P2-GLOBAL",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-2025",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2025-12-31T23:59:59Z",
                revoked_at_utc="2026-06-01T00:00:00Z",
                revocation_reason="Annual HSM rotation & retirement",
            ),
            KeyGovernanceRecord.create(
                principal_id="mlro:carol",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2027-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:scitt-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:agent-tracer",
                allowed_roles=("AGENT_TRACE_SIGNER",),
                public_key_pem=trace_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="mrm:validator-2nd-line",
                allowed_roles=("MRM_DOSSIER_SIGNER",),
                public_key_pem=mrm_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:sql-prover",
                allowed_roles=("SQL_PROVER",),
                public_key_pem=sql_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-02T00:00:00Z",
        root_signer=gov_key,
    )

    tlog = TransparencyLog("p2-archival-log", log_key)
    pack = us_bsa_institutional_policy_pack()
    led = _make_phase2_structuring_ledger()
    _, prop = _make_phase2_sar_proposal(led, case_id="CASE-HIST-2025", resolved_by="mlro-carol")
    trace = sign_agent_trace(
        AgentInvestigationTrace.start(
            "sess-2025", "CASE-HIST-2025", "ENT-S1", created_at_utc="2025-06-16T09:00:00Z"
        ).append_step(
            "PROPOSAL_ATTEMPT",
            status="PASSED",
            summary="Verified structuring proposal",
            ledger_digest=led.ledger_digest(),
            provisional_hole_ids=("HOLE-MLRO-P2",),
            recorded_at_utc="2025-06-16T09:05:00Z",
        ),
        trace_key,
    )
    bundle = compile_signed_bundle(
        prop,
        led,
        comp_key,
        policy=VerificationPolicy(
            bank_policy_pack=pack,
            allow_exact_policy_fallback=True,
            agent_trace=trace,
            agent_trace_public_key_pem=trace_key.public_key_pem(),
        ),
        transparency_log=tlog,
        include_fincen_xml=True,
        compiled_at_utc="2025-06-16T10:00:00Z",
    )
    approval = sign_approval_envelope(
        bundle,
        "mlro-carol",
        mlro_key,
        reviewed_at_utc="2025-06-16T10:15:00Z",
    )
    z_path = write_bundle_zip(bundle, tmp_path / "historical_2025.zip", approval=approval)

    # 1. Year 2031 offline audit using ONLY trust_root (zero raw PEM args!) succeeds because SCITT proves 2025 inclusion!
    rep_2031 = verify_bundle_zip(
        z_path,
        trust_root=trust_root,
        trust_evaluation_time_utc="2031-06-16T10:00:00Z",
        require_approval=True,
        require_scitt=True,
    )
    assert rep_2031.verified, rep_2031.errors
    assert rep_2031.compiler_signature_status == "VERIFIED"
    assert rep_2031.reviewer_signature_status == "VERIFIED"
    assert rep_2031.scitt_log_status == "VERIFIED"
    assert rep_2031.agent_trace_status == "VERIFIED"

    # 2. Role escalation inside approval.json: SQL_PROVER signing MLRO approval rejected by trust_root!
    bad_approval = sign_approval_envelope(
        bundle,
        "mlro-carol",
        sql_key,
        reviewed_at_utc="2025-06-16T10:15:00Z",
    )
    z_bad_role = write_bundle_zip(bundle, tmp_path / "bad_role.zip", approval=bad_approval)
    rep_bad_role = verify_bundle_zip(
        z_bad_role,
        trust_root=trust_root,
        trust_evaluation_time_utc="2031-06-16T10:00:00Z",
        require_approval=True,
        require_scitt=True,
    )
    assert not rep_bad_role.verified
    assert any("TRUST_KEY_ROLE_UNAUTHORIZED" in e for e in rep_bad_role.errors)

    # 3. Salt redaction & FinCEN XML extraction now honor trust_root + agent_trace_public_key_pem!
    redacted_out = export_salt_redacted_bundle_zip(
        z_path,
        tmp_path / "redacted.zip",
        trust_root=trust_root,
        trust_evaluation_time_utc="2031-06-16T10:00:00Z",
        require_approval=True,
        require_scitt=True,
    )
    assert redacted_out["verified"] is True and redacted_out["salts_stripped"] is True

    xml_out = extract_verified_fincen_xml(
        z_path,
        trust_root=trust_root,
        trust_evaluation_time_utc="2031-06-16T10:00:00Z",
        require_approval=True,
        require_scitt=True,
        require_submission_ready_tin=False,
    )
    assert xml_out["verified"] is True

    # 4. In-memory MRMExaminationDossier with InstitutionalTrustRoot + M291 in-memory .zip tamper catch!
    dossier = compile_mrm_examination_dossier(
        institution_id="BANK-P2-GLOBAL",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        bundle_zip_paths=[z_path],
        trust_root=trust_root,
        governance_root_public_key_pem=gov_key.public_key_pem(),
        trust_evaluation_time_utc="2026-06-05T10:00:00Z",
        signer=mrm_key,
        compiled_at_utc="2026-06-05T10:00:00Z",
    )
    ok_dos, dos_errs, _ = verify_mrm_examination_dossier(
        dossier,
        trust_root=trust_root,
        governance_root_public_key_pem=gov_key.public_key_pem(),
        trust_evaluation_time_utc="2026-06-05T10:00:00Z",
    )
    assert ok_dos, dos_errs

    # M291: Embed a bundle signed by an UNTRUSTED/wrong key in an in-memory dossier; verification MUST fail even when SHA-256 matches!
    rogue_dossier = compile_mrm_examination_dossier(
        institution_id="BANK-P2-GLOBAL",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        bundle_zip_paths=[z_bad_role],
        compiler_public_key_pem=comp_key.public_key_pem(),
        reviewer_public_key_pem=sql_key.public_key_pem(),
        signer=mrm_key,
        compiled_at_utc="2026-06-05T10:00:00Z",
    )
    ok_rogue, rogue_errs, _ = verify_mrm_examination_dossier(
        rogue_dossier,
        trust_root=trust_root,
        governance_root_public_key_pem=gov_key.public_key_pem(),
        trust_evaluation_time_utc="2026-06-05T10:00:00Z",
    )
    assert not ok_rogue
    assert any("Embedded case bundle" in e and "TRUST_KEY_ROLE_UNAUTHORIZED" in e for e in rogue_errs)


def test_four_surface_bare_claim_ir_coercion_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Prove SDK, CLI, HTTP Sidecar, and MCP identically coerce bare ClaimIR via kernel.py."""
    from fastapi.testclient import TestClient

    import argus_verify
    from argus_verify.cli import main as cli_main
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import create_sidecar_app

    led = _make_phase2_structuring_ledger()
    ir, _ = _make_phase2_sar_proposal(led, case_id="CASE-4SURF-01", resolved_by="mlro-carol")
    led_dict = led.to_dict()
    ir_dict = ir.model_dump(mode="json")

    # 1. SDK
    sdk_res = argus_verify.verify(led_dict, ir_dict)
    assert sdk_res.passed and sdk_res.claims_checked > 0

    # 2. CLI (`--proposal` with bare ClaimIR JSON)
    led_path = tmp_path / "ledger.json"
    ir_path = tmp_path / "bare_ir.json"
    led_path.write_text(json.dumps(led_dict), encoding="utf-8")
    ir_path.write_text(json.dumps(ir_dict), encoding="utf-8")
    rc = cli_main(["verify", "--ledger", str(led_path), "--proposal", str(ir_path), "--format", "json"])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["passed"] is True
    assert cli_out["claims_checked"] == sdk_res.claims_checked

    # 3. HTTP Sidecar (`POST /v1/verify` with bare ClaimIR inside `proposal`)
    client = TestClient(create_sidecar_app())
    r_http = client.post("/v1/verify", json={"ledger": led_dict, "proposal": ir_dict})
    assert r_http.status_code == 200, r_http.text
    http_out = r_http.json()
    assert http_out["passed"] is True
    assert http_out["claims_checked"] == sdk_res.claims_checked

    # 4. MCP (`argus_verify_investigation` with bare ClaimIR inside `proposal`)
    mcp = ArgusMCPServer()
    mcp_out, is_err = mcp.call_tool("argus_verify_investigation", {"ledger": led_dict, "proposal": ir_dict})
    assert not is_err, mcp_out
    assert mcp_out["passed"] is True
    assert mcp_out["claims_checked"] == sdk_res.claims_checked


def test_four_surface_trust_root_cli_sidecar_and_mcp_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Prove InstitutionalTrustRoot offline governance works uniformly across CLI, Sidecar, and MCP."""
    import base64

    from fastapi.testclient import TestClient

    from argus_verify.bundle import read_hardened_bundle_zip
    from argus_verify.cli import main as cli_main
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import create_sidecar_app

    gov_key = Ed25519Signer.generate()
    comp_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    log_key = Ed25519Signer.generate()
    sql_key = Ed25519Signer.generate()

    trust_root = InstitutionalTrustRoot.build(
        "BANK-4SURF-01",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-2025",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2025-12-31T23:59:59Z",
                revoked_at_utc="2026-06-01T00:00:00Z",
                revocation_reason="Scheduled annual rotation",
            ),
            KeyGovernanceRecord.create(
                principal_id="mlro:carol",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:scitt-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:sql-prover",
                allowed_roles=("SQL_PROVER",),
                public_key_pem=sql_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-02T00:00:00Z",
        root_signer=gov_key,
    )
    tr_path = tmp_path / "trust_root.json"
    tr_path.write_text(json.dumps(trust_root.to_dict()), encoding="utf-8")

    tlog = TransparencyLog("four-surface-log", log_key)
    pack = us_bsa_institutional_policy_pack()
    led = _make_phase2_structuring_ledger()
    _, prop = _make_phase2_sar_proposal(led, case_id="CASE-TR-4S", resolved_by="mlro-carol")
    bundle = compile_signed_bundle(
        prop,
        led,
        comp_key,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog,
        include_fincen_xml=False,
        compiled_at_utc="2025-06-16T10:00:00Z",
    )
    approval = sign_approval_envelope(
        bundle,
        "mlro-carol",
        mlro_key,
        reviewed_at_utc="2025-06-16T10:15:00Z",
    )
    z_ok = write_bundle_zip(bundle, tmp_path / "ok_2025.zip", approval=approval)

    # 1. CLI bundle verification in year 2031 using ONLY --trust-root (0 raw PEM flags!)
    rc_ok = cli_main([
        "verify",
        str(z_ok),
        "--trust-root",
        str(tr_path),
        "--trust-eval-time",
        "2031-06-16T10:00:00Z",
        "--require-approval",
        "--require-scitt",
        "--format",
        "json",
    ])
    assert rc_ok == 0
    cli_rep = json.loads(capsys.readouterr().out)
    assert cli_rep["verified"] is True

    # 2. Sidecar /v1/verify-bundle with trust_root (both valid 2031 audit AND role-escalation reject)
    client = TestClient(create_sidecar_app())
    ok_members = read_hardened_bundle_zip(z_ok)
    r_vb = client.post(
        "/v1/verify-bundle",
        json={
            "narrative_b64": base64.b64encode(ok_members["narrative.txt"]).decode("ascii"),
            "manifest_b64": base64.b64encode(ok_members["manifest.json"]).decode("ascii"),
            "signatures_b64": base64.b64encode(ok_members["signatures.json"]).decode("ascii"),
            "approval_b64": base64.b64encode(ok_members["approval.json"]).decode("ascii"),
            "audit_receipt_b64": base64.b64encode(ok_members["audit_receipt.json"]).decode("ascii"),
            "scitt_receipt_b64": base64.b64encode(ok_members["scitt_receipt.json"]).decode("ascii"),
            "scitt_cose_receipt_b64": base64.b64encode(ok_members["scitt_receipt.cose"]).decode("ascii"),
            "scitt_statement_b64": base64.b64encode(ok_members["scitt_statement.cose"]).decode("ascii"),
            "require_approval": True,
            "require_scitt": True,
            "trust_root": trust_root.to_dict(),
            "trust_evaluation_time_utc": "2031-06-16T10:00:00Z",
        },
    )
    assert r_vb.status_code == 200, r_vb.text
    assert r_vb.json()["verified"] is True

    bad_approval = sign_approval_envelope(bundle, "mlro-carol", sql_key, reviewed_at_utc="2025-06-16T10:15:00Z")
    bad_approval_bytes = json.dumps(
        {
            "envelope": bad_approval.envelope,
            "envelope_digest": bad_approval.envelope_digest,
            "signature": bad_approval.signature,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    r_vb_bad = client.post(
        "/v1/verify-bundle",
        json={
            "narrative_b64": base64.b64encode(ok_members["narrative.txt"]).decode("ascii"),
            "manifest_b64": base64.b64encode(ok_members["manifest.json"]).decode("ascii"),
            "signatures_b64": base64.b64encode(ok_members["signatures.json"]).decode("ascii"),
            "approval_b64": base64.b64encode(bad_approval_bytes).decode("ascii"),
            "audit_receipt_b64": base64.b64encode(ok_members["audit_receipt.json"]).decode("ascii"),
            "scitt_receipt_b64": base64.b64encode(ok_members["scitt_receipt.json"]).decode("ascii"),
            "scitt_cose_receipt_b64": base64.b64encode(ok_members["scitt_receipt.cose"]).decode("ascii"),
            "scitt_statement_b64": base64.b64encode(ok_members["scitt_statement.cose"]).decode("ascii"),
            "require_approval": True,
            "require_scitt": True,
            "trust_root": trust_root.to_dict(),
            "trust_evaluation_time_utc": "2031-06-16T10:00:00Z",
        },
    )
    assert r_vb_bad.status_code == 200
    assert r_vb_bad.json()["verified"] is False
    assert any("TRUST_KEY_ROLE_UNAUTHORIZED" in e for e in r_vb_bad.json()["errors"])

    # 3. pi_QUEUE with trust_root across Sidecar /v1/queue/prove, MCP argus_replay_cohort, and CLI --prove-queue!
    qman = AlertQueueManifest(
        queue_id="Q-4SURF-01",
        window_start_utc="2025-06-01T00:00:00Z",
        window_end_utc="2025-06-30T23:59:59Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-TR-4S",
                alerted_at_utc="2025-06-15T15:00:00Z",
                expected_ledger_digest=led.ledger_digest(),
            ),
        ),
    )
    qproof = build_queue_case_proof_from_bundle_zip(z_ok)
    qman_dict = qman.model_dump(mode="json")

    r_q = client.post(
        "/v1/queue/prove",
        json={
            "queue_manifest": qman_dict,
            "case_proofs": [qproof.to_dict()],
            "authorized_policy_digests": [pack.policy_digest()],
            "trust_root": trust_root.to_dict(),
            "trust_evaluation_time_utc": "2031-06-16T10:00:00Z",
        },
    )
    assert r_q.status_code == 200, r_q.text
    assert r_q.json()["verified"] is True

    mcp = ArgusMCPServer()
    mcp_q, is_err_q = mcp.call_tool(
        "argus_replay_cohort",
        {
            "queue_manifest": qman_dict,
            "queue_proofs": [qproof.to_dict()],
            "authorized_policy_digests": [pack.policy_digest()],
            "trust_root": trust_root.to_dict(),
            "trust_evaluation_time_utc": "2031-06-16T10:00:00Z",
        },
    )
    assert not is_err_q, mcp_q
    assert mcp_q["verified"] is True

    qman_path = tmp_path / "qman.json"
    qproofs_path = tmp_path / "qproofs.json"
    qman_path.write_text(json.dumps(qman_dict), encoding="utf-8")
    qproofs_path.write_text(json.dumps([qproof.to_dict()]), encoding="utf-8")
    rc_q = cli_main([
        "verify",
        "--queue-manifest",
        str(qman_path),
        "--queue-proofs",
        str(qproofs_path),
        "--authorized-policy-digest",
        pack.policy_digest(),
        "--trust-root",
        str(tr_path),
        "--trust-eval-time",
        "2031-06-16T10:00:00Z",
        "--format",
        "json",
    ])
    assert rc_q == 0
    cli_q_out = json.loads(capsys.readouterr().out)
    assert cli_q_out["verified"] is True


def test_trust_root_validation_temporal_and_loader_edge_cases(tmp_path: Path) -> None:
    """Exercise all defensive branches of Stratum-S0 argus_verify/trust_root.py (>=95% branch coverage)."""
    k1 = Ed25519Signer.generate()
    k2 = Ed25519Signer.generate()
    gov = Ed25519Signer.generate()
    wrong_gov = Ed25519Signer.generate()

    # Record validation edge cases
    with pytest.raises(TrustRootError, match="non-empty PEM"):
        KeyGovernanceRecord.create(
            principal_id="svc:1", allowed_roles=("COMPILER",), public_key_pem="   ", valid_from_utc="2025-01-01T00:00:00Z"
        )
    with pytest.raises(TrustRootError, match="Invalid UTC"):
        KeyGovernanceRecord.create(
            principal_id="svc:1", allowed_roles=("COMPILER",), public_key_pem=k1.public_key_pem(), valid_from_utc="not-a-ts"
        )
    with pytest.raises(TrustRootError, match="principal_id"):
        KeyGovernanceRecord(
            key_id=k1.key_id, principal_id=" ", allowed_roles=("COMPILER",),
            public_key_pem=k1.public_key_pem().decode("utf-8"), valid_from_utc="2025-01-01T00:00:00Z",
        )
    with pytest.raises(TrustRootError, match="at least one KeyRole"):
        KeyGovernanceRecord(
            key_id=k1.key_id, principal_id="svc:1", allowed_roles=(),
            public_key_pem=k1.public_key_pem().decode("utf-8"), valid_from_utc="2025-01-01T00:00:00Z",
        )
    with pytest.raises(TrustRootError, match="Unsupported KeyRole"):
        KeyGovernanceRecord(
            key_id=k1.key_id, principal_id="svc:1", allowed_roles=("NOT_A_ROLE",),  # type: ignore[arg-type]
            public_key_pem=k1.public_key_pem().decode("utf-8"), valid_from_utc="2025-01-01T00:00:00Z",
        )
    with pytest.raises(TrustRootError, match="Invalid public_key_pem"):
        KeyGovernanceRecord(
            key_id=k1.key_id, principal_id="svc:1", allowed_roles=("COMPILER",),
            public_key_pem="NOT A VALID PEM", valid_from_utc="2025-01-01T00:00:00Z",
        )
    with pytest.raises(TrustRootError, match="does not match public_key_pem"):
        KeyGovernanceRecord(
            key_id="deadbeef", principal_id="svc:1", allowed_roles=("COMPILER",),
            public_key_pem=k1.public_key_pem().decode("utf-8"), valid_from_utc="2025-01-01T00:00:00Z",
        )
    with pytest.raises(TrustRootError, match="precedes valid_from_utc"):
        KeyGovernanceRecord.create(
            principal_id="svc:1", allowed_roles=("COMPILER",), public_key_pem=k1.public_key_pem(),
            valid_from_utc="2026-01-01T00:00:00Z", valid_until_utc="2025-01-01T00:00:00Z",
        )
    with pytest.raises(TrustRootError, match="allowed_roles"):
        KeyGovernanceRecord.from_dict({"key_id": k1.key_id, "principal_id": "p", "allowed_roles": []})

    # Same single key holding incompatible SoD roles
    with pytest.raises(TrustRootError, match="SOD_PRINCIPAL_CONFLICT"):
        InstitutionalTrustRoot.build(
            "BANK-1",
            [
                KeyGovernanceRecord.create(
                    principal_id="svc:dual",
                    allowed_roles=("COMPILER", "MLRO_REVIEWER"),
                    public_key_pem=k1.public_key_pem(),
                    valid_from_utc="2025-01-01T00:00:00Z",
                )
            ],
        )
    with pytest.raises(TrustRootError, match="institution_id"):
        InstitutionalTrustRoot.build(" ", [])
    with pytest.raises(TrustRootError, match="at least one"):
        InstitutionalTrustRoot.build("BANK-1", [])
    r1 = KeyGovernanceRecord.create(
        principal_id="svc:c1", allowed_roles=("COMPILER",), public_key_pem=k1.public_key_pem(),
        valid_from_utc="2025-02-01T00:00:00Z", valid_until_utc="2025-11-30T23:59:59Z",
    )
    r2 = KeyGovernanceRecord.create(
        principal_id="svc:c2", allowed_roles=("COMPILER",), public_key_pem=k2.public_key_pem(),
        valid_from_utc="2025-02-01T00:00:00Z", valid_until_utc="2025-11-30T23:59:59Z",
        revoked_at_utc="2025-12-15T00:00:00Z",
    )
    with pytest.raises(TrustRootError, match="Duplicate key_id"):
        InstitutionalTrustRoot.build("BANK-1", [r1, r1])
    with pytest.raises(TrustRootError, match="non-empty records"):
        InstitutionalTrustRoot.from_dict({"records": []})

    tr = InstitutionalTrustRoot.build("BANK-1", [r1, r2], issued_at_utc="2025-02-01T00:00:00Z", root_signer=gov)
    assert tr.record_for_key_id(" ") is None
    assert tr.record_for_key_id("unknown-kid") is None
    assert len(tr.records_for_role("COMPILER")) == 2

    # Unkeyed ambiguous role resolution vs unknown key_id
    rec_amb, v_amb = tr.resolve_key_for_role("COMPILER", key_id=None)
    assert rec_amb is None and v_amb.code == "TRUST_KEY_UNKNOWN"
    assert v_amb.to_dict()["code"] == "TRUST_KEY_UNKNOWN"
    rec_unk, v_unk = tr.resolve_key_for_role("COMPILER", key_id="missing-kid")
    assert rec_unk is None and v_unk.code == "TRUST_KEY_UNKNOWN"

    # Temporal branches: revoked SCITT before valid_from / after valid_until, non-revoked SCITT bounds, unanchored bounds
    _, v_rev_early = tr.resolve_key_for_role("COMPILER", key_id=k2.key_id, trusted_scitt_timestamp_utc="2025-01-15T00:00:00Z")
    assert not v_rev_early.verified and v_rev_early.code == "TRUST_KEY_NOT_YET_VALID"
    _, v_rev_late = tr.resolve_key_for_role("COMPILER", key_id=k2.key_id, trusted_scitt_timestamp_utc="2025-12-05T00:00:00Z")
    assert not v_rev_late.verified and v_rev_late.code == "TRUST_KEY_EXPIRED_AT_SCITT"

    _, v_sc_early = tr.resolve_key_for_role("COMPILER", key_id=k1.key_id, trusted_scitt_timestamp_utc="2025-01-15T00:00:00Z")
    assert not v_sc_early.verified and v_sc_early.code == "TRUST_KEY_NOT_YET_VALID"
    _, v_sc_late = tr.resolve_key_for_role("COMPILER", key_id=k1.key_id, trusted_scitt_timestamp_utc="2025-12-05T00:00:00Z")
    assert not v_sc_late.verified and v_sc_late.code == "TRUST_KEY_EXPIRED_AT_SCITT"

    _, v_un_eval_early = tr.resolve_key_for_role("COMPILER", key_id=k1.key_id, evaluation_time_utc="2025-01-10T00:00:00Z")
    assert not v_un_eval_early.verified and v_un_eval_early.code == "TRUST_KEY_NOT_YET_VALID"
    _, v_un_self_early = tr.resolve_key_for_role("COMPILER", key_id=k1.key_id, self_asserted_timestamp_utc="2025-01-10T00:00:00Z")
    assert not v_un_self_early.verified and v_un_self_early.code == "TRUST_KEY_NOT_YET_VALID"
    _, v_un_self_late = tr.resolve_key_for_role("COMPILER", key_id=k1.key_id, self_asserted_timestamp_utc="2026-01-10T00:00:00Z")
    assert not v_un_self_late.verified and v_un_self_late.code == "TRUST_KEY_EXPIRED_UNANCHORED"
    rec_un_ok, v_un_ok = tr.resolve_key_for_role("COMPILER", key_id=k1.key_id, evaluation_time_utc="2025-06-01T00:00:00Z")
    assert rec_un_ok is not None and v_un_ok.verified and v_un_ok.anchored_by_scitt is False

    # verify_role_signature error paths (non-mapping, missing key_id, bad signature)
    dig = sha256_hex(b"edge-case")
    assert tr.verify_role_signature(None, required_role="COMPILER", domain=BUNDLE_SIG_DOMAIN, signed_digest=dig).code == "TRUST_KEY_SIGNATURE_INVALID"
    assert tr.verify_role_signature({}, required_role="COMPILER", domain=BUNDLE_SIG_DOMAIN, signed_digest=dig).code == "TRUST_KEY_UNKNOWN"
    bad_sig = serialize_signature_envelope(k1, BUNDLE_SIG_DOMAIN, dig)
    bad_sig["signed_digest"] = "0" * 64
    v_badsig = tr.verify_role_signature(bad_sig, required_role="COMPILER", domain=BUNDLE_SIG_DOMAIN, signed_digest=dig, evaluation_time_utc="2025-06-01T00:00:00Z")
    assert not v_badsig.verified and v_badsig.code == "TRUST_KEY_SIGNATURE_INVALID"

    # verify_institutional_trust_root negative branches
    ok_malf, _ = verify_institutional_trust_root({"bad": True})
    assert not ok_malf
    ok_nogov, e_nogov = verify_institutional_trust_root(tr)
    assert not ok_nogov and any("governance_root_public_key_pem required" in e for e in e_nogov)
    ok_wgov, e_wgov = verify_institutional_trust_root(tr, governance_root_public_key_pem=wrong_gov.public_key_pem())
    assert not ok_wgov and any("signature invalid" in e for e in e_wgov)

    d_ver = tr.to_dict()
    d_ver.pop("signature", None)
    d_ver["trust_root_version"] = "bad-version"
    d_ver["records"].append(d_ver["records"][0])
    ok_v, e_v = verify_institutional_trust_root(d_ver, governance_root_public_key_pem=gov.public_key_pem())
    assert not ok_v
    assert any("Unsupported trust_root_version" in e for e in e_v)
    assert any("digest mismatch" in e for e in e_v)
    assert any("Duplicate key_id" in e for e in e_v)
    assert any("unsigned" in e for e in e_v)

    # enforce_separation_of_duties=False branch + resolve_key_for_role SoD conflict branch
    tr_no_sod = InstitutionalTrustRoot.build("BANK-NS", [r1], enforce_separation_of_duties=False)
    assert tr_no_sod.check_separation_of_duties() == []
    d_sod = tr.to_dict()
    d_sod["records"][0]["allowed_roles"] = ["COMPILER", "MLRO_REVIEWER"]
    tr_sod_bad = InstitutionalTrustRoot.from_dict(d_sod)
    _, v_sod_res = tr_sod_bad.resolve_key_for_role("COMPILER", key_id=k1.key_id)
    assert not v_sod_res.verified and v_sod_res.code == "SOD_PRINCIPAL_CONFLICT"

    # load_institutional_trust_root polymorphic inputs (object, dict, Path, JSON str, str file path)
    p_tr = tmp_path / "loader_tr.json"
    tr_json = json.dumps(tr.to_dict())
    p_tr.write_text(tr_json, encoding="utf-8")
    assert load_institutional_trust_root(tr).trust_root_digest == tr.trust_root_digest
    assert load_institutional_trust_root(tr.to_dict()).trust_root_digest == tr.trust_root_digest
    assert load_institutional_trust_root(p_tr).trust_root_digest == tr.trust_root_digest
    assert load_institutional_trust_root(tr_json).trust_root_digest == tr.trust_root_digest
    assert load_institutional_trust_root(str(p_tr)).trust_root_digest == tr.trust_root_digest


def test_bundle_trust_root_full_7morphism_positive_and_fail_closed(tmp_path: Path) -> None:
    """Verify full 7-morphism bundle under InstitutionalTrustRoot (BytesIO, quorum, SQL/SETTLE/INTAKE/TRACE, SoD)."""
    gov_key = Ed25519Signer.generate()
    comp_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    log_key = Ed25519Signer.generate()
    sql_key = Ed25519Signer.generate()
    settle_key = Ed25519Signer.generate()
    intake_key = Ed25519Signer.generate()
    trace_key = Ed25519Signer.generate()
    witness_key = Ed25519Signer.generate()
    rogue_key = Ed25519Signer.generate()

    trust_root = InstitutionalTrustRoot.build(
        "BANK-7M-AUDIT",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-2025",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2025-12-31T23:59:59Z",
                revoked_at_utc="2026-06-01T00:00:00Z",
                revocation_reason="Planned annual rotation",
            ),
            KeyGovernanceRecord.create(
                principal_id="mlro:carol",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:scitt-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:sql-prover",
                allowed_roles=("SQL_PROVER",),
                public_key_pem=sql_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:settle-prover",
                allowed_roles=("SETTLEMENT_PROVER",),
                public_key_pem=settle_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:intake-prover",
                allowed_roles=("INTAKE_PROVER",),
                public_key_pem=intake_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:trace-signer",
                allowed_roles=("AGENT_TRACE_SIGNER",),
                public_key_pem=trace_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-02T00:00:00Z",
        root_signer=gov_key,
    )

    # Unique unkeyed role resolution (trust_root.py:636)
    rec_log, ver_log = trust_root.resolve_key_for_role("SCITT_LOG", key_id=None)
    assert rec_log is not None and ver_log.verified and rec_log.key_id == log_key.key_id

    # 1. Build 7-morphism ledger: pi_INTAKE + pi_SQL + pi_SETTLE + pi_TRACE + SCITT + C2SP Witness Quorum
    tms_csv = (
        "txn_id,txn_amount,currency_code,txn_timestamp,posted_timestamp,"
        "sender_account_id,receiver_account_id,sender_entity_id,sender_name,"
        "sender_entity_type,sender_country,receiver_entity_id,receiver_name,"
        "receiver_entity_type,receiver_country,txn_type,txn_status,payment_rail\n"
        "TX-P2-1,9500.00,USD,2025-06-15T10:00:00Z,2025-06-15T10:00:05Z,"
        "ACCT-S1,ACCT-S2,ENT-S1,Apex Shell LLC,BUSINESS,US,ENT-S2,Harbor Export Ltd,BUSINESS,US,WIRE,POSTED,WIRE\n"
        "TX-P2-2,9500.00,USD,2025-06-15T12:00:00Z,2025-06-15T12:00:05Z,"
        "ACCT-S1,ACCT-S2,ENT-S1,Apex Shell LLC,BUSINESS,US,ENT-S2,Harbor Export Ltd,BUSINESS,US,WIRE,POSTED,WIRE\n"
        "TX-P2-3,9500.00,USD,2025-06-15T14:00:00Z,2025-06-15T14:00:05Z,"
        "ACCT-S1,ACCT-S2,ENT-S1,Apex Shell LLC,BUSINESS,US,ENT-S2,Harbor Export Ltd,BUSINESS,US,WIRE,POSTED,WIRE\n"
    )
    intake_res = ingest_external_tms_export(
        tms_csv,
        spec_or_preset="unit21",
        namespace="phase2_7m",
        signer=intake_key,
    )
    led = intake_res.ledger

    conn = load_csv_tables_to_readonly_sqlite(
        {
            "txs": (
                "id,amount,currency,event_at\n"
                "TX-P2-1,9500.00,USD,2025-06-15T10:00:00Z\n"
                "TX-P2-2,9500.00,USD,2025-06-15T12:00:00Z\n"
                "TX-P2-3,9500.00,USD,2025-06-15T14:00:00Z\n"
            )
        }
    )
    try:
        sql_cert = audit_sql_query(
            "SELECT id, amount, currency, event_at FROM txs",
            conn,
            config=SQLAuditConfig(base_table="txs"),
            signer=sql_key,
            audited_at_utc="2025-06-16T08:00:00Z",
        )
    finally:
        conn.close()
    assert sql_cert.status == "VERIFIED"
    led.reconciliation["sql_proof"] = {
        "certificate_digest": sql_cert.certificate_digest(),
        "status": sql_cert.status,
        "certificate": sql_cert.to_dict(),
    }

    settle_cert = prove_upstream_settlement_completeness(
        led,
        pacs008_ledgers=[led],
        signer=settle_key,
        anchored_at_utc="2025-06-16T09:00:00Z",
    )
    assert settle_cert.status == "VERIFIED"
    led.reconciliation["settlement_anchor"] = settle_cert.to_dict()

    trace = sign_agent_trace(
        AgentInvestigationTrace.start(
            "sess-7m-1",
            "CASE-7M-01",
            "ENT-S1",
            created_at_utc="2025-06-16T09:30:00Z",
        ).append_step(
            "SQL_AUDIT",
            status="PASSED",
            summary="Verified SQL extraction for 3 split wires",
            artifact_digest=sql_cert.certificate_digest(),
        ),
        trace_key,
    )

    pack = us_bsa_institutional_policy_pack()
    _, prop = _make_phase2_sar_proposal(led, case_id="CASE-7M-01", resolved_by="mlro-carol")
    tlog = TransparencyLog("p2-7m-log", log_key)
    compiled = compile_signed_bundle(
        prop,
        led,
        comp_key,
        policy=VerificationPolicy(
            bank_policy_pack=pack,
            allow_exact_policy_fallback=True,
            agent_trace=trace,
        ),
        transparency_log=tlog,
        include_fincen_xml=False,
        compiled_at_utc="2025-06-16T10:00:00Z",
    )
    assert compiled.scitt_inclusion_proof is not None

    approval = sign_approval_envelope(
        compiled,
        "mlro-carol",
        mlro_key,
        reviewed_at_utc="2025-06-16T10:15:00Z",
    )
    approval_doc_bytes = canonical_json(
        {
            "envelope": approval.envelope,
            "envelope_digest": approval.envelope_digest,
            "signature": approval.signature,
        }
    )
    witness = SCITTWitness("w-7m-1", witness_key)
    cosig = witness.cosign_sth(
        compiled.scitt_inclusion_proof.sth,
        log_public_key_pem=log_key.public_key_pem(),
        cosigned_at_unix=1_750_068_100,
    )
    quorum_bytes = build_bundle_quorum_bytes(
        compiled.bundle_id,
        compiled.payload_digest,
        compiled.scitt_inclusion_proof.sth,
        [cosig],
    )
    qpol = WitnessQuorumPolicy(
        policy_id="qpol-7m",
        threshold=1,
        witnesses=(
            WitnessDescriptor(
                witness_id="w-7m-1",
                public_key_pem=witness_key.public_key_pem().decode("ascii"),
            ),
        ),
    )

    z_path = tmp_path / "full_7m.zip"
    write_bundle_zip(compiled, z_path, approval=approval, scitt_quorum_bytes=quorum_bytes)
    z_bytes = z_path.read_bytes()

    # 2. Positive 2031 offline audit via io.BytesIO using ONLY trust_root (zero raw PEMs!)
    rep_ok = verify_bundle_zip(
        io.BytesIO(z_bytes),
        trust_root=trust_root,
        expected_policy_digest=pack.policy_digest(),
        witness_quorum_policy=qpol,
        allow_exact_policy_fallback=True,
        require_approval=True,
        require_scitt=True,
        require_witness_quorum=True,
        trust_evaluation_time_utc="2031-06-16T00:00:00Z",
    )
    assert rep_ok.verified, rep_ok.errors
    assert rep_ok.policy_status == "VERIFIED"
    assert rep_ok.sql_proof_status == "VERIFIED"
    assert rep_ok.settlement_anchor_status == "VERIFIED"
    assert rep_ok.intake_mapping_status == "VERIFIED"
    assert rep_ok.agent_trace_status == "VERIFIED"
    assert rep_ok.witness_quorum_status == "VERIFIED"

    # 3. Hardened ZIP bomb size caps for bytes & io.BytesIO inputs
    with pytest.raises(BundleSecurityError, match="exceeds maximum"):
        read_hardened_bundle_zip(z_bytes, max_uncompressed_bytes=64)
    with pytest.raises(BundleSecurityError, match="exceeds maximum"):
        read_hardened_bundle_zip(io.BytesIO(z_bytes), max_uncompressed_bytes=64)

    # 4. Quorum branches: unkeyed PINNED_NOT_RECHECKED, unkeyed failure, and T_SCITT fallback from quorum STH
    scitt_json_bytes = canonical_json(compiled.scitt_inclusion_proof.to_dict())
    rep_pinned_q = verify_bundle_files(
        narrative_bytes=compiled.narrative_bytes,
        manifest_bytes=compiled.manifest_bytes,
        signatures_bytes=compiled.signatures_bytes,
        audit_receipt_bytes=compiled.audit_receipt_bytes,
        salts_bytes=compiled.salts_bytes,
        policy_pack_bytes=compiled.policy_pack_bytes,
        approval_bytes=approval_doc_bytes,
        scitt_receipt_bytes=scitt_json_bytes,
        scitt_quorum_bytes=quorum_bytes,
        trust_root=trust_root,
        allow_exact_policy_fallback=True,
        trust_evaluation_time_utc="2031-06-16T00:00:00Z",
    )
    assert rep_pinned_q.verified and rep_pinned_q.witness_quorum_status == "PINNED_NOT_RECHECKED"

    # COSE-only + quorum archival verification (no scitt_receipt.json, only scitt_receipt.cose + scitt_quorum.json + qpol)
    rep_cose_q = verify_bundle_files(
        narrative_bytes=compiled.narrative_bytes,
        manifest_bytes=compiled.manifest_bytes,
        signatures_bytes=compiled.signatures_bytes,
        audit_receipt_bytes=compiled.audit_receipt_bytes,
        salts_bytes=compiled.salts_bytes,
        policy_pack_bytes=compiled.policy_pack_bytes,
        approval_bytes=approval_doc_bytes,
        scitt_cose_bytes=compiled.scitt_inclusion_proof.cose_receipt_bytes,
        scitt_quorum_bytes=quorum_bytes,
        witness_quorum_policy=qpol,
        trust_root=trust_root,
        allow_exact_policy_fallback=True,
        trust_evaluation_time_utc="2031-06-16T00:00:00Z",
    )
    assert rep_cose_q.verified and rep_cose_q.witness_quorum_status == "VERIFIED"

    # Quorum-only WITHOUT any SCITT inclusion proof MUST fail closed on expired 2026 keys in 2031
    # (prevents unincluded historical scitt_quorum.json replay from resurrecting expired/revoked keys)
    rep_q_only = verify_bundle_files(
        narrative_bytes=compiled.narrative_bytes,
        manifest_bytes=compiled.manifest_bytes,
        signatures_bytes=compiled.signatures_bytes,
        audit_receipt_bytes=compiled.audit_receipt_bytes,
        salts_bytes=compiled.salts_bytes,
        policy_pack_bytes=compiled.policy_pack_bytes,
        approval_bytes=approval_doc_bytes,
        scitt_quorum_bytes=quorum_bytes,
        witness_quorum_policy=qpol,
        trust_root=trust_root,
        allow_exact_policy_fallback=True,
        trust_evaluation_time_utc="2031-06-16T00:00:00Z",
    )
    assert not rep_q_only.verified

    # Unkeyed tampered quorum digest fails closed even without witness_quorum_policy
    bad_q_doc = json.loads(quorum_bytes.decode("utf-8"))
    bad_q_doc["quorum_digest"] = "0" * 64
    rep_bad_q = verify_bundle_files(
        narrative_bytes=compiled.narrative_bytes,
        manifest_bytes=compiled.manifest_bytes,
        signatures_bytes=compiled.signatures_bytes,
        audit_receipt_bytes=compiled.audit_receipt_bytes,
        salts_bytes=compiled.salts_bytes,
        policy_pack_bytes=compiled.policy_pack_bytes,
        scitt_quorum_bytes=canonical_json(bad_q_doc),
        trust_root=trust_root,
        allow_exact_policy_fallback=True,
        trust_evaluation_time_utc="2025-06-16T12:00:00Z",
    )
    assert not rep_bad_q.verified and rep_bad_q.witness_quorum_status == "FAILED"

    # 5. Unauthorized / rogue trust_root rejects ALL 7 morphism role signatures fail-closed
    rogue_tr = InstitutionalTrustRoot.build(
        "BANK-ROGUE",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:rogue-only",
                allowed_roles=("COMPILER", "SQL_PROVER", "SETTLEMENT_PROVER", "INTAKE_PROVER", "AGENT_TRACE_SIGNER"),
                public_key_pem=rogue_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
    )
    rep_rogue = verify_bundle_files(
        narrative_bytes=compiled.narrative_bytes,
        manifest_bytes=compiled.manifest_bytes,
        signatures_bytes=compiled.signatures_bytes,
        audit_receipt_bytes=compiled.audit_receipt_bytes,
        salts_bytes=compiled.salts_bytes,
        policy_pack_bytes=compiled.policy_pack_bytes,
        approval_bytes=approval_doc_bytes,
        scitt_receipt_bytes=scitt_json_bytes,
        trust_root=rogue_tr,
        allow_exact_policy_fallback=True,
        trust_evaluation_time_utc="2025-06-16T12:00:00Z",
    )
    assert not rep_rogue.verified
    err_blob = "\n".join(rep_rogue.errors)
    assert "rejected SCITT_LOG key" in err_blob
    assert "Compiler signature failed trust-root verification" in err_blob
    assert "audit_receipt.json failed trust-root verification" in err_blob
    assert "SQL_PROVER check" in err_blob
    assert "AGENT_TRACE_SIGNER check failed" in err_blob
    assert "SETTLEMENT_PROVER check failed" in err_blob
    assert "INTAKE_PROVER check failed" in err_blob

    # 6. Cross-principal SoD defense-in-depth when enforce_separation_of_duties=False
    tr_shared_principal = InstitutionalTrustRoot.build(
        "BANK-SHARED-PRINCIPAL",
        [
            KeyGovernanceRecord.create(
                principal_id="shared:bob",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="shared:bob",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:scitt-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        enforce_separation_of_duties=False,
    )
    rep_sod = verify_bundle_files(
        narrative_bytes=compiled.narrative_bytes,
        manifest_bytes=compiled.manifest_bytes,
        signatures_bytes=compiled.signatures_bytes,
        audit_receipt_bytes=compiled.audit_receipt_bytes,
        salts_bytes=compiled.salts_bytes,
        policy_pack_bytes=compiled.policy_pack_bytes,
        approval_bytes=approval_doc_bytes,
        scitt_receipt_bytes=scitt_json_bytes,
        trust_root=tr_shared_principal,
        allow_exact_policy_fallback=True,
    )
    assert not rep_sod.verified
    assert any("SOD_PRINCIPAL_CONFLICT" in e for e in rep_sod.errors)

    # 7. Tampered manifest/signatures/receipt edge paths (holes, SQL, trace, settlement, intake mismatches)
    def _verify_tampered(
        man: dict[str, object],
        sigs: dict[str, object],
        rcpt: dict[str, object],
        *,
        sql_certificate: dict[str, object] | None = None,
        expected_settlement_anchor_digest: str | None = None,
        expected_intake_mapping_digest: str | None = None,
    ) -> list[str]:
        rep = verify_bundle_files(
            narrative_bytes=compiled.narrative_bytes,
            manifest_bytes=canonical_json(man),
            signatures_bytes=canonical_json(sigs),
            audit_receipt_bytes=canonical_json(rcpt),
            salts_bytes=compiled.salts_bytes,
            policy_pack_bytes=compiled.policy_pack_bytes,
            compiler_public_key_pem=comp_key.public_key_pem(),
            allow_exact_policy_fallback=True,
            sql_certificate=sql_certificate,
            expected_settlement_anchor_digest=expected_settlement_anchor_digest,
            expected_intake_mapping_digest=expected_intake_mapping_digest,
        )
        assert not rep.verified
        return rep.errors

    # 7a. Malformed unresolved_typed_hole_count + malformed embedded agent_trace + expected digest mismatches
    man_bad_hole = copy.deepcopy(compiled.manifest)
    man_bad_hole["case"]["unresolved_typed_hole_count"] = -1
    man_bad_hole["case"]["agent_trace"] = {"corrupt": True}
    sigs_bad_dig = copy.deepcopy(compiled.signatures)
    sigs_bad_dig["settlement_anchor_digest"] = "1" * 64
    sigs_bad_dig["intake_mapping_digest"] = "2" * 64
    rcpt_bad_dig = copy.deepcopy(compiled.audit_receipt)
    rcpt_bad_dig["settlement_anchor_digest"] = "1" * 64
    rcpt_bad_dig["intake_mapping_digest"] = "2" * 64
    rcpt_bad_dig["intake_mapping_status"] = "FAILED"
    errs_7a = _verify_tampered(
        man_bad_hole,
        sigs_bad_dig,
        rcpt_bad_dig,
        expected_settlement_anchor_digest="3" * 64,
        expected_intake_mapping_digest="4" * 64,
    )
    blob_7a = "\n".join(errs_7a)
    assert "unresolved_typed_hole_count must be a non-negative integer" in blob_7a
    assert "AgentInvestigationTrace rejected fail-closed" in blob_7a
    assert "signatures.json settlement_anchor_digest" in blob_7a
    assert "audit_receipt.json settlement_anchor_digest" in blob_7a
    assert "expected_settlement_anchor_digest" in blob_7a
    assert "signatures.json intake_mapping_digest" in blob_7a
    assert "audit_receipt.json intake_mapping_digest" in blob_7a
    assert "audit_receipt.json intake_mapping_status" in blob_7a
    assert "expected_intake_mapping_digest" in blob_7a

    # 7b. Missing agent_trace when signatures.json pins agent_trace_digest + SQL cert digest/status mismatches
    man_no_trace = copy.deepcopy(compiled.manifest)
    man_no_trace["case"].pop("agent_trace", None)
    man_no_trace["ledger"]["reconciliation"]["sql_proof"]["certificate"]["status"] = "FAILED"
    errs_7b = _verify_tampered(man_no_trace, copy.deepcopy(compiled.signatures), copy.deepcopy(compiled.audit_receipt))
    blob_7b = "\n".join(errs_7b)
    assert "Expected embedded manifest.case.agent_trace is missing" in blob_7b
    assert "Embedded manifest SQLCompletenessCertificate digest" in blob_7b

    # 7c. Embedded SQL cert with valid recomputed FAILED status + matching pinned FAILED status
    failed_sql_dict = sql_cert.to_dict()
    failed_sql_dict["status"] = "FAILED"
    failed_sql_dict["violations"] = [{"code": "SQL_LIMIT_TRUNCATION", "message": "Truncated query"}]
    failed_sql_dict["signature"] = None
    failed_sql_obj = SQLCompletenessCertificate.from_dict(failed_sql_dict)
    failed_sql_dig = failed_sql_obj.certificate_digest()
    failed_sql_dict["certificate_digest"] = failed_sql_dig
    man_sql_status_mm = copy.deepcopy(compiled.manifest)
    man_sql_status_mm["ledger"]["reconciliation"]["sql_proof"] = {
        "certificate_digest": failed_sql_dig,
        "status": "VERIFIED",
        "certificate": copy.deepcopy(failed_sql_dict),
    }
    errs_7c1 = _verify_tampered(man_sql_status_mm, copy.deepcopy(compiled.signatures), copy.deepcopy(compiled.audit_receipt))
    assert any("status does not match pinned status" in e for e in errs_7c1)

    man_sql_failed = copy.deepcopy(compiled.manifest)
    man_sql_failed["ledger"]["reconciliation"]["sql_proof"] = {
        "certificate_digest": failed_sql_dig,
        "status": "FAILED",
        "certificate": copy.deepcopy(failed_sql_dict),
    }
    errs_7c2 = _verify_tampered(
        man_sql_failed,
        copy.deepcopy(compiled.signatures),
        copy.deepcopy(compiled.audit_receipt),
        sql_certificate=copy.deepcopy(failed_sql_dict),
    )
    blob_7c2 = "\n".join(errs_7c2)
    assert "Embedded SQLCompletenessCertificate status is FAILED" in blob_7c2
    assert "Supplied SQLCompletenessCertificate status is FAILED" in blob_7c2

    # 7d. Embedded SQL cert with corrupted signature envelope (unkeyed structural verification fail)
    man_sql_badsig = copy.deepcopy(compiled.manifest)
    man_sql_badsig["ledger"]["reconciliation"]["sql_proof"]["certificate"]["signature"]["signed_digest"] = "0" * 64
    errs_7d = _verify_tampered(man_sql_badsig, copy.deepcopy(compiled.signatures), copy.deepcopy(compiled.audit_receipt))
    assert any("Embedded SQLCompletenessCertificate verification failed" in e for e in errs_7d)


def test_queue_completeness_and_dossier_trust_root_fail_closed_matrix(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise fail-closed trust_root branches across pi_QUEUE, MRMExaminationDossier, and CLI --quorum-policy."""
    gov_key = Ed25519Signer.generate()
    wrong_gov_key = Ed25519Signer.generate()
    comp_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    log_key = Ed25519Signer.generate()
    mrm_key = Ed25519Signer.generate()
    queue_auditor_key = Ed25519Signer.generate()
    witness_key = Ed25519Signer.generate()
    rogue_key = Ed25519Signer.generate()

    tr = InstitutionalTrustRoot.build(
        "BANK-QD-01",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="mlro:carol",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:scitt-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="mrm:signer",
                allowed_roles=("MRM_DOSSIER_SIGNER",),
                public_key_pem=mrm_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="audit:queue",
                allowed_roles=("QUEUE_AUDITOR",),
                public_key_pem=queue_auditor_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2025-06-01T00:00:00Z",
        root_signer=gov_key,
    )

    pack = us_bsa_institutional_policy_pack()
    led = _make_phase2_structuring_ledger()
    _, prop = _make_phase2_sar_proposal(led, case_id="CASE-QD-01", resolved_by="mlro-carol")
    tlog = TransparencyLog("p2-qd-log", log_key)
    compiled = compile_signed_bundle(
        prop,
        led,
        comp_key,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog,
        include_fincen_xml=False,
        compiled_at_utc="2025-06-16T10:00:00Z",
    )
    assert compiled.scitt_inclusion_proof is not None
    approval = sign_approval_envelope(compiled, "mlro-carol", mlro_key, reviewed_at_utc="2025-06-16T10:15:00Z")

    witness = SCITTWitness("w-qd-1", witness_key)
    cosig = witness.cosign_sth(
        compiled.scitt_inclusion_proof.sth,
        log_public_key_pem=log_key.public_key_pem(),
        cosigned_at_unix=1_750_068_200,
    )
    qpol = WitnessQuorumPolicy(
        policy_id="qpol-qd",
        threshold=1,
        witnesses=(
            WitnessDescriptor(
                witness_id="w-qd-1",
                public_key_pem=witness_key.public_key_pem().decode("ascii"),
            ),
        ),
    )
    quorum_bytes = build_bundle_quorum_bytes(
        compiled.bundle_id,
        compiled.payload_digest,
        compiled.scitt_inclusion_proof.sth,
        [cosig],
    )
    z_case = tmp_path / "qd_case.zip"
    write_bundle_zip(compiled, z_case, approval=approval, scitt_quorum_bytes=quorum_bytes)

    qman = AlertQueueManifest(
        queue_id="Q-QD-01",
        window_start_utc="2025-06-01T00:00:00Z",
        window_end_utc="2025-06-30T23:59:59Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-QD-01",
                alerted_at_utc="2025-06-15T15:00:00Z",
                expected_ledger_digest=led.ledger_digest(),
            ),
        ),
    )
    p_case = build_queue_case_proof_from_bundle_zip(z_case)

    # 1. pi_QUEUE requires log_public_key_pem or trust_root
    with pytest.raises(QueueCompletenessError, match="log_public_key_pem or trust_root is required"):
        prove_alert_queue_completeness(qman, [p_case], log_public_key_pem=None, trust_root=None)

    # 2. pi_QUEUE positive with trust_root + witness quorum + distinct QUEUE_AUDITOR signer
    qcert_ok = prove_alert_queue_completeness(
        qman,
        [p_case],
        trust_root=tr,
        authorized_policy_digests=[pack.policy_digest()],
        witness_quorum_policy=qpol,
        witness_cosignatures=[cosig],
        signer=queue_auditor_key,
        audited_at_utc="2025-06-16T12:00:00Z",
    )
    assert qcert_ok.status == "VERIFIED" and qcert_ok.witness_quorum_verified is True

    # 3. pi_QUEUE rejects unauthorized SCITT_LOG and unauthorized COMPILER in trust_root
    tr_bad_log = InstitutionalTrustRoot.build(
        "BANK-BAD-LOG",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:rogue-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=rogue_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            )
        ],
    )
    qc_bad_log = prove_alert_queue_completeness(qman, [p_case], trust_root=tr_bad_log)
    assert qc_bad_log.status == "FAILED"
    assert any(v.code == "QUEUE_PROOF_CRYPTO_INVALID" for v in qc_bad_log.violations)

    tr_bad_comp = InstitutionalTrustRoot.build(
        "BANK-BAD-COMP",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:scitt-log",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:rogue-comp",
                allowed_roles=("COMPILER",),
                public_key_pem=rogue_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
    )
    qc_bad_comp = prove_alert_queue_completeness(qman, [p_case], trust_root=tr_bad_comp)
    assert qc_bad_comp.status == "FAILED"
    assert any(v.code == "QUEUE_RECEIPT_SIGNATURE_INVALID" for v in qc_bad_comp.violations)

    # 4. Legacy receipt omitting unresolved_typed_hole_count: rejected by default, allowed with opt-in flag
    legacy_body = {
        k: v
        for k, v in compiled.audit_receipt.items()
        if k not in ("unresolved_typed_hole_count", "receipt_digest", "receipt_signature")
    }
    legacy_dig = canonical_digest(legacy_body, domain=RECEIPT_DIGEST_DOMAIN)
    legacy_rcpt = {
        **legacy_body,
        "receipt_digest": legacy_dig,
        "receipt_signature": serialize_signature_envelope(comp_key, RECEIPT_SIG_DOMAIN, legacy_dig),
    }
    legacy_log = TransparencyLog("p2-legacy-log", log_key)
    _, legacy_inc = legacy_log.append_digest_leaf(legacy_rcpt, timestamp_utc="2025-06-16T10:00:00Z")
    legacy_sd = dataclasses.replace(
        p_case.disclosure_proof,
        scitt_leaf_payload=legacy_rcpt,
        scitt_inclusion_proof=legacy_inc,
        scitt_cose_receipt_b64=None,
    )
    qc_leg_deny = prove_alert_queue_completeness(qman, [legacy_sd], trust_root=tr)
    assert qc_leg_deny.status == "FAILED"
    assert any(v.code == "QUEUE_DECISION_UNRESOLVED_TYPED_HOLE" and v.observed == "MISSING" for v in qc_leg_deny.violations)

    qc_leg_allow = prove_alert_queue_completeness(
        qman,
        [legacy_sd],
        trust_root=tr,
        allow_legacy_unfinalized_receipts=True,
    )
    assert qc_leg_allow.status == "VERIFIED"

    # 5. MRMExaminationDossier compile rejects invalid trust_root governance signature
    with pytest.raises(DossierError, match="Invalid InstitutionalTrustRoot"):
        compile_mrm_examination_dossier(
            institution_id="BANK-QD-01",
            policy_pack=pack,
            trust_root=tr,
            governance_root_public_key_pem=wrong_gov_key.public_key_pem(),
        )

    # 6. Compile & export full dossier with embedded trust_root + QUEUE_AUDITOR signed qcert + witness quorum bundle
    dossier = compile_mrm_examination_dossier(
        institution_id="BANK-QD-01",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        bundle_zip_paths=[z_case],
        queue_completeness_cert=qcert_ok,
        witness_quorum_policy=qpol,
        trust_root=tr,
        governance_root_public_key_pem=gov_key.public_key_pem(),
        signer=mrm_key,
        compiled_at_utc="2025-06-16T12:30:00Z",
    )
    dossier_dir = tmp_path / "dossier_qd"
    export_mrm_examination_dossier(dossier, dossier_dir)

    ok_d, errs_d, _ = verify_mrm_examination_dossier(
        dossier_dir,
        trust_root=tr,
        governance_root_public_key_pem=gov_key.public_key_pem(),
        witness_quorum_policy=qpol,
    )
    assert ok_d, errs_d

    # 7. CLI `argus verify --dossier --quorum-policy --trust-root` (cli.py:486, 488)
    tr_path = tmp_path / "tr_qd.json"
    tr_path.write_text(json.dumps(tr.to_dict()), encoding="utf-8")
    gov_pub_path = tmp_path / "gov_qd.pub.pem"
    gov_pub_path.write_bytes(gov_key.public_key_pem())
    qpol_path = tmp_path / "qpol_qd.json"
    qpol_path.write_text(json.dumps(qpol.to_dict()), encoding="utf-8")
    rc_cli = cli_main([
        "verify",
        "--dossier",
        str(dossier_dir),
        "--trust-root",
        str(tr_path),
        "--governance-root-pub",
        str(gov_pub_path),
        "--quorum-policy",
        str(qpol_path),
    ])
    capsys.readouterr()
    assert rc_cli == 0

    # 8. Dossier verification fail-closed: wrong MRM_DOSSIER_SIGNER, wrong gov key, mismatched trust_root digest, malformed trust_root.json
    tr_other = InstitutionalTrustRoot.build(
        "BANK-OTHER",
        [
            KeyGovernanceRecord.create(
                principal_id="mrm:rogue",
                allowed_roles=("MRM_DOSSIER_SIGNER",),
                public_key_pem=rogue_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            )
        ],
        issued_at_utc="2025-06-01T00:00:00Z",
        root_signer=wrong_gov_key,
    )
    ok_bad_d, errs_bad_d, _ = verify_mrm_examination_dossier(
        dossier_dir,
        trust_root=tr_other,
        governance_root_public_key_pem=wrong_gov_key.public_key_pem(),
    )
    assert not ok_bad_d
    bad_d_blob = "\n".join(errs_bad_d)
    assert "MRM_DOSSIER_SIGNER check failed" in bad_d_blob
    assert "InstitutionalTrustRoot artifact:" in bad_d_blob
    assert "mismatches supplied trust_root" in bad_d_blob

    # Malformed embedded artifacts/trust_root.json with matching SHA-256 in manifest (hits dossier.py:1068-1069)
    bad_dir = tmp_path / "dossier_malformed_tr"
    shutil.copytree(dossier_dir, bad_dir)
    corrupt_tr_bytes = b"{not-valid-json"
    (bad_dir / "artifacts" / "trust_root.json").write_bytes(corrupt_tr_bytes)
    mf_path = bad_dir / "dossier_manifest.json"
    mf_doc = json.loads(mf_path.read_text(encoding="utf-8"))
    for art_rec in mf_doc["artifacts"]:
        if art_rec["kind"] == "INSTITUTIONAL_TRUST_ROOT":
            art_rec["sha256"] = sha256_hex(corrupt_tr_bytes)
            art_rec["size_bytes"] = len(corrupt_tr_bytes)
    mf_body = {k: v for k, v in mf_doc.items() if k not in ("dossier_id", "dossier_digest", "signature")}
    mf_doc["dossier_digest"] = canonical_digest(mf_body, domain=MRM_DOSSIER_DOMAIN)
    mf_doc.pop("signature", None)
    mf_path.write_text(json.dumps(mf_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    ok_malf_tr, errs_malf_tr, _ = verify_mrm_examination_dossier(bad_dir)
    assert not ok_malf_tr
    assert any("Invalid embedded trust_root.json" in e for e in errs_malf_tr)


def test_kernel_coercion_and_crypto_key_id_edge_cases(tmp_path: Path) -> None:
    """Exercise shared kernel coercion edge paths plus pure ML-DSA-65 & invalid PEM key_id derivation."""
    led = _make_phase2_structuring_ledger()
    ir, prop = _make_phase2_sar_proposal(led, case_id="CASE-KRN-01", resolved_by="mlro-carol")
    pack = us_bsa_institutional_policy_pack()

    # coerce_surface_proposal edge cases (kernel.py:159-185)
    with pytest.raises(ValueError, match="not both"):
        coerce_surface_proposal(led, proposal_input=prop, claim_ir_input=ir)
    with pytest.raises(ValueError, match="Provide either"):
        coerce_surface_proposal(led)

    p_from_ir = coerce_surface_proposal(led, claim_ir_input=ir)
    assert p_from_ir.case_id == "CASE-KRN-01"

    ir_json_str = json.dumps(ir.model_dump(mode="json"))
    ir_file = tmp_path / "claim_ir.json"
    ir_file.write_text(ir_json_str, encoding="utf-8")
    assert coerce_surface_proposal(led, claim_ir_input=ir_file).case_id == "CASE-KRN-01"
    assert coerce_surface_proposal(led, claim_ir_input=ir_json_str).case_id == "CASE-KRN-01"

    with pytest.raises(FileNotFoundError, match="ClaimIR file not found"):
        coerce_surface_proposal(led, claim_ir_input=str(tmp_path / "missing_claim_ir.json"))

    bad_ir_list = tmp_path / "bad_ir_list.json"
    bad_ir_list.write_text("[1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a JSON object"):
        coerce_surface_proposal(led, claim_ir_input=bad_ir_list)

    # coerce_policy_pack edge cases (kernel.py:197-200)
    assert coerce_policy_pack(policy_pack=pack) is pack
    pack_file = tmp_path / "policy_pack.json"
    pack_file.write_text(json.dumps(pack.model_dump(mode="json")), encoding="utf-8")
    loaded_pack = coerce_policy_pack(policy_pack=pack_file)
    assert loaded_pack is not None and loaded_pack.policy_digest() == pack.policy_digest()

    # crypto.py:310-312 & trust_root.py:188 (pure ML-DSA-65 key_id, matchable_key_ids, invalid PEM error)
    with pytest.raises(CryptoError):
        compute_any_public_key_id(b"not-a-valid-public-key-pem")

    if is_mldsa65_available():
        hyb = HybridEd25519MLDSA65Signer.generate()
        assert compute_any_public_key_id(hyb.mldsa65_public_key_pem()) == hyb.mldsa65_key_id
        rec_pqc = KeyGovernanceRecord.create(
            principal_id="svc:pqc-key",
            allowed_roles=("COMPILER",),
            public_key_pem=hyb.public_key_pem(),
            valid_from_utc="2025-01-01T00:00:00Z",
        )
        kids = rec_pqc.matchable_key_ids()
        assert hyb.key_id in kids and hyb.ed25519_key_id in kids and hyb.mldsa65_key_id in kids

