"""Zero-mock fail-closed edge, tamper, and governance coverage suite (Part 1).

Exercises real cryptographic, canonicalization, intake, confidentiality, kernel coercion,
MRM dossier, queue completeness (pi_QUEUE), longitudinal continuity + CTR, agent trajectory
(pi_TRACE), and operational/federated drift fail-closed invariants in BOTH 4-dep and [smt] modes.
Zero `unittest.mock` usage.
"""
from __future__ import annotations

import json
import sqlite3
import zipfile
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from argus_verify import (
    AgentDelegation,
    AgentInvestigationTrace,
    AggregateMetricBinding,
    AlertQueueEntry,
    AlertQueueManifest,
    BankPolicyPack,
    CanonicalLedger,
    ClaimIR,
    ClaimIRSubmission,
    Ed25519Signer,
    NarrativeSections,
    ProposedInvestigation,
    ReserveAssetHolding,
    SaltedClaimTree,
    StablecoinRedemptionRecord,
    SumByCurrencyClaim,
    TemporalOwnershipBinding,
    TransparencyLog,
    TypedHole,
    VerificationPolicy,
    audit_ctr_cash_aggregation,
    audit_occ_part15_ps01_reserves,
    build_queue_case_proof_from_bundle_zip,
    compile_mrm_examination_dossier,
    compile_signed_bundle,
    create_selective_disclosure,
    evaluate_federated_drift_consensus,
    evaluate_operational_drift,
    export_mrm_examination_dossier,
    extract_prior_case_anchor_from_bundle_zip,
    prove_alert_queue_completeness,
    prove_longitudinal_case_continuity,
    run_canary_evaluation,
    sign_agent_trace,
    us_bsa_institutional_policy_pack,
    verify_agent_trace_integrity,
    verify_ctr_aggregation_certificate,
    verify_federated_drift_consensus_report,
    verify_longitudinal_continuity_certificate,
    verify_mrm_examination_dossier,
    verify_operational_drift_report,
    verify_queue_completeness_certificate,
    write_bundle_zip,
)
from argus_verify.adapters.csv_intake import load_canonical_csv_bytes, load_canonical_csv_dir
from argus_verify.canonical import (
    CanonicalError,
    _datetime_to_epoch_ms,
    _pack_uuid7,
    canonical_digest,
    canonical_json,
    compute_result_set_digest,
    decimal_string,
    domain_sha256,
    exact_sum,
    exact_sum_strings,
    parse_non_negative_money,
    parse_positive_money,
    parse_signed_decimal,
    parse_utc_timestamp,
    sha256_hex,
    uuid7,
    uuid7_from_digest,
    wilson_score_interval,
)
from argus_verify.confidentiality import (
    ConfidentialityViolationError,
    assert_public_pem_has_no_private_key,
    assert_zero_privileged_material,
    assert_zero_privileged_text,
    find_restricted_audience_token_violations,
)
from argus_verify.dossier import (
    MRM_DOSSIER_DOMAIN,
    MRM_DOSSIER_SIG_DOMAIN,
    DossierError,
)
from argus_verify.drift import (
    audit_forecast_registry,
    compute_psi_and_jsd,
    load_default_forecasts_path,
)
from argus_verify.federation import (
    FederatedComplianceDirectory,
    FederationError,
    FederationPrivacyError,
    SCITTWitness,
    WitnessDescriptor,
    WitnessQuorumPolicy,
    build_zero_pii_drift_telemetry,
)
from argus_verify.kernel import (
    audit_sql as kernel_audit_sql,
)
from argus_verify.kernel import (
    coerce_ledger,
    coerce_proposal,
    coerce_verification_policy,
    load_or_compile_policy_pack,
    safe_existing_file,
)
from argus_verify.kernel import (
    compile_policy as kernel_compile_policy,
)
from argus_verify.kernel import (
    replay as kernel_replay,
)
from argus_verify.kernel import (
    seal as kernel_seal,
)
from argus_verify.kernel import (
    verify as kernel_verify,
)
from argus_verify.ledger import LedgerError
from argus_verify.longitudinal import (
    CTRAggregationCertificate,
    CTRBusinessDaySummary,
    LongitudinalContinuityCertificate,
    LongitudinalError,
    PriorCaseAnchor,
    _normalize_longitudinal_disposition,
)
from argus_verify.queue_completeness import (
    QueueCaseProofEntry,
    QueueCompletenessError,
    load_alert_queue_manifest,
)
from argus_verify.replay import HistoricalCohortCase, compare_cohort_policies_btl
from argus_verify.trajectory import (
    AgentTraceStep,
    TrajectoryError,
    audit_proposal_against_trajectory,
)


def _sample_structuring_case(
    prefix: str = "TX-COV",
    *,
    day: str = "2026-07-15",
    count: int = 3,
    amount: str = "9500.00",
    disposition: str = "SAR_ESCALATION_DRAFT",
) -> tuple[CanonicalLedger, ProposedInvestigation]:
    txs: list[dict[str, Any]] = []
    for i in range(1, count + 1):
        txs.append({
            "id": f"{prefix}-{i:02d}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SUBJ-01",
            "target_account_id": "ACCT-CP-01",
            "amount": amount,
            "currency": "USD",
            "event_at": f"{day}T{9 + i:02d}:00:00Z",
            "posted_at": f"{day}T{9 + i:02d}:00:05Z",
        })
    led = CanonicalLedger.build(
        namespace=f"ns_{prefix.lower()}",
        entities=[
            {"id": "ENT-SUBJ-01", "entity_type": "BUSINESS", "name": "Apex Logistics LLC", "country": "US"},
            {"id": "ENT-CP-01", "entity_type": "BUSINESS", "name": "Harbor Clearing Corp", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SUBJ-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CP-01", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-S1",
                "entity_id": "ENT-SUBJ-01",
                "account_id": "ACCT-SUBJ-01",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
            },
            {
                "id": "REL-C1",
                "entity_id": "ENT-CP-01",
                "account_id": "ACCT-CP-01",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
            },
        ],
        transactions=txs,
    )
    total_str = decimal_string(Decimal(amount) * count)
    disp_lit: Any = disposition
    prop = ProposedInvestigation(
        case_id=f"CASE-{prefix}",
        subject_id="ENT-SUBJ-01",
        disposition=disp_lit,
        classification="BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
        typologies=["STRUCTURING"] if disposition == "SAR_ESCALATION_DRAFT" else [],
        cited_event_ids=[t["id"] for t in txs],
        cited_entity_ids=["ENT-SUBJ-01"],
        cited_account_ids=["ACCT-SUBJ-01"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-SUM-1",
                section="WHAT",
                statement=f"{count} outbound USD transfers totaling USD {total_str}.",
                cited_event_ids=[t["id"] for t in txs],
                currency="USD",
                claimed_total=total_str,
                claimed_count=count,
            )
        ],
        sections=NarrativeSections(
            who="ENT-SUBJ-01 (Apex Logistics LLC) owns ACCT-SUBJ-01.",
            what=f"{count} transfers totaling USD {total_str} to ACCT-CP-01.",
            where="US.",
            when=f"{day}.",
            why="Verified structuring pattern summary.",
            how="Wire transfers.",
        ),
    )
    return led, prop


def _sample_benign_case(prefix: str = "TX-BEN", day: str = "2026-07-15") -> tuple[CanonicalLedger, ProposedInvestigation]:
    return _sample_structuring_case(
        prefix,
        day=day,
        count=1,
        amount="120.00",
        disposition="AUTO_DISPOSITION_NO_SAR",
    )


def _resign_dossier_manifest(
    manifest_path: Path,
    manifest: dict[str, Any],
    signer: Ed25519Signer | None = None,
) -> dict[str, Any]:
    from argus_verify.crypto import serialize_signature_envelope

    body = {k: v for k, v in manifest.items() if k not in ("dossier_id", "dossier_digest", "signature")}
    digest = canonical_digest(body, domain=MRM_DOSSIER_DOMAIN)
    manifest["dossier_digest"] = digest
    if signer is not None:
        manifest["signature"] = serialize_signature_envelope(signer, MRM_DOSSIER_SIG_DOMAIN, digest)
    else:
        manifest.pop("signature", None)
    manifest_path.write_bytes(canonical_json(manifest))
    return manifest


def _update_manifest_artifact_file(
    dossier_dir: Path,
    rel_path: str,
    new_bytes: bytes,
    signer: Ed25519Signer | None = None,
) -> None:
    target = dossier_dir / rel_path
    target.write_bytes(new_bytes)
    mf_path = dossier_dir / "dossier_manifest.json"
    mf = json.loads(mf_path.read_text(encoding="utf-8"))
    for art in mf["artifacts"]:
        if art["relative_path"] == rel_path:
            art["sha256"] = sha256_hex(new_bytes)
            art["size_bytes"] = len(new_bytes)
    _resign_dossier_manifest(mf_path, mf, signer)


# ── 1. Canonical, CSV Intake, Confidentiality & Kernel Coverage ─────────────


def test_canonical_csv_intake_and_confidentiality_fail_closed_edges(tmp_path: Path) -> None:
    """Exercise every fail-closed boundary in canonical.py, csv_intake.py, and confidentiality.py."""
    with pytest.raises(CanonicalError):
        canonical_json({1: "bad_key"})
    with pytest.raises(CanonicalError):
        domain_sha256(b"bad\x00domain", b"x")
    with pytest.raises(CanonicalError):
        domain_sha256(b"", b"x")
    with pytest.raises(CanonicalError):
        decimal_string(Decimal("NaN"))
    with pytest.raises(CanonicalError):
        parse_positive_money("1" * 31)
    with pytest.raises(CanonicalError):
        parse_non_negative_money("bad")
    with pytest.raises(CanonicalError):
        parse_non_negative_money("9" * 31)
    with pytest.raises(CanonicalError):
        parse_signed_decimal("abc")
    with pytest.raises(CanonicalError):
        exact_sum([Decimal("Infinity")])
    assert exact_sum_strings(["10.50", "20.25"]) == "30.75"
    with pytest.raises(CanonicalError):
        parse_utc_timestamp("2026-99-99T00:00:00Z")
    with pytest.raises(CanonicalError):
        _pack_uuid7(-1, b"0" * 10)
    with pytest.raises(CanonicalError):
        _pack_uuid7(100, b"short")
    with pytest.raises(CanonicalError):
        _datetime_to_epoch_ms(datetime(2026, 1, 1, 0, 0, 0))
    # Rapid uuid7 calls exercise monotonic rand_a increment path
    u_ids = [uuid7() for _ in range(32)]
    assert u_ids == sorted(u_ids) and len(set(u_ids)) == 32
    dig = sha256_hex(b"seed")
    assert uuid7_from_digest(1_700_000_000_000, dig)
    assert uuid7_from_digest(datetime(2026, 1, 1, tzinfo=UTC), dig)
    with pytest.raises(CanonicalError):
        uuid7_from_digest(object(), dig)  # type: ignore[arg-type]
    with pytest.raises(CanonicalError):
        uuid7_from_digest("2026-01-01T00:00:00Z", "not-hex")

    assert wilson_score_interval(0, 0) == ("0.0000", "1.0000")
    with pytest.raises(ValueError):
        wilson_score_interval(-1, 5)
    mode_agg, agg_dig = compute_result_set_digest(row_count=2, totals_by_currency={"usd": "100"})
    assert mode_agg == "AGGREGATE_SUMMARY_V1" and len(agg_dig) == 64

    # CSV intake errors & load_canonical_csv_dir
    with pytest.raises(LedgerError):
        load_canonical_csv_bytes({}, "ns")
    with pytest.raises(LedgerError):
        load_canonical_csv_bytes({"unknown": b"id\n1\n"}, "ns")
    with pytest.raises(LedgerError):
        load_canonical_csv_bytes({"entities": b"id,entity_type,name\nE1,\x00,X\n"}, "ns")
    with pytest.raises(LedgerError):
        load_canonical_csv_bytes({"entities": b"id,id,name\nE1,PERSON,X\n"}, "ns")
    with pytest.raises(LedgerError):
        load_canonical_csv_bytes({"entities": b"id,entity_type,name\nE1,INVALID_TYPE,X\n"}, "ns")

    csv_dir = tmp_path / "canon_csv"
    csv_dir.mkdir()
    (csv_dir / "entities.csv").write_text("id,entity_type,name,country\nE1,PERSON,Alice,US\n", encoding="utf-8")
    (csv_dir / "accounts.csv").write_text("id,account_type,currency\nA1,CHECKING,USD\n", encoding="utf-8")
    (csv_dir / "relationships.csv").write_text(
        "id,entity_id,account_id,role,valid_from,valid_to\nR1,E1,A1,OWNER,2024-01-01T00:00:00Z,\n",
        encoding="utf-8",
    )
    (csv_dir / "transactions.csv").write_text(
        "id,event_type,source_account_id,target_account_id,amount,currency,event_at,posted_at,related_event_id\n"
        "T1,TRANSFER,A1,A1,100.00,USD,2026-07-15T10:00:00Z,2026-07-15T10:00:01Z,\n",
        encoding="utf-8",
    )
    dir_led = load_canonical_csv_dir(csv_dir, "dir_ns")
    assert "T1" in dir_led.transactions

    # Confidentiality firewall
    pem_priv_marker = "-----BEGIN " + "PRIVATE KEY-----"
    assert_zero_privileged_material({"ok": ["clean", b"bytes"]})
    with pytest.raises(ConfidentialityViolationError):
        assert_zero_privileged_material({"nested": {"salts_bytes": "leak"}})
    with pytest.raises(ConfidentialityViolationError):
        assert_zero_privileged_material([pem_priv_marker])
    with pytest.raises(ConfidentialityViolationError):
        assert_zero_privileged_material(pem_priv_marker.encode("ascii"))
    with pytest.raises(ConfidentialityViolationError):
        assert_zero_privileged_text("leaked salt_hex=abc")
    with pytest.raises(ConfidentialityViolationError):
        assert_public_pem_has_no_private_key(pem_priv_marker)
    assert_public_pem_has_no_private_key("-----BEGIN PUBLIC KEY-----")
    tok_errs = find_restricted_audience_token_violations(b"contains fincen_sar.xml and salts.json", label="test")
    assert len(tok_errs) == 2


def test_kernel_coercion_sql_policy_seal_and_replay_paths(tmp_path: Path) -> None:
    """Exercise all branches of argus_verify/kernel.py in 4-dep-safe mode."""
    led, prop = _sample_structuring_case("TX-KRN")
    pack = us_bsa_institutional_policy_pack()
    signer = Ed25519Signer.generate()

    # safe_existing_file
    led_path = tmp_path / "ledger.json"
    led_path.write_text(json.dumps(led.to_dict()), encoding="utf-8")
    prop_path = tmp_path / "proposal.json"
    prop_path.write_text(prop.model_dump_json(), encoding="utf-8")
    assert safe_existing_file(led_path) == led_path
    assert safe_existing_file(tmp_path / "missing.json") is None
    assert safe_existing_file("line1\nline2") is None
    assert safe_existing_file("a" * 1030) is None
    assert safe_existing_file(str(led_path)) == led_path
    assert safe_existing_file(str(tmp_path / "nope.json")) is None

    # coerce_ledger all paths
    with pytest.raises(TypeError):
        coerce_ledger(prop)  # type: ignore[arg-type]
    assert coerce_ledger(led) is led
    assert coerce_ledger(led.to_dict()).ledger_digest() == led.ledger_digest()
    assert coerce_ledger(led_path).ledger_digest() == led.ledger_digest()

    csv_dir = tmp_path / "kcsv"
    csv_dir.mkdir()
    (csv_dir / "entities.csv").write_text("id,entity_type,name,country\nE1,PERSON,Alice,US\n", encoding="utf-8")
    (csv_dir / "accounts.csv").write_text("id,account_type,currency\nA1,CHECKING,USD\n", encoding="utf-8")
    (csv_dir / "relationships.csv").write_text(
        "id,entity_id,account_id,role,valid_from,valid_to\nR1,E1,A1,OWNER,2024-01-01T00:00:00Z,\n",
        encoding="utf-8",
    )
    (csv_dir / "transactions.csv").write_text(
        "id,event_type,source_account_id,target_account_id,amount,currency,event_at,posted_at,related_event_id\n"
        "T1,TRANSFER,A1,A1,50.00,USD,2026-07-15T10:00:00Z,2026-07-15T10:00:01Z,\n",
        encoding="utf-8",
    )
    assert "T1" in coerce_ledger(csv_dir).transactions

    # TMS intake_map path & mapping
    tms_csv = tmp_path / "actimize.csv"
    tms_csv.write_text(
        "ALERT_KEY,TXN_REF_ID,ORIG_ACCT_NUM,BENE_ACCT_NUM,ORIG_PARTY_ID,BENE_PARTY_ID,TXN_AMT,TXN_CCY_CD,TXN_EXEC_TS,TXN_POST_TS,PAYMENT_CHANNEL\n"
        "ALT-1,TX-ACT-1,ACCT-A,ACCT-B,ENT-A,ENT-B,500.00,USD,2026-07-15T10:00:00Z,2026-07-15T10:00:05Z,WIRE\n",
        encoding="utf-8",
    )
    tms_led = coerce_ledger(tms_csv, intake_map="actimize", intake_signer=signer)
    assert "TX-ACT-1" in tms_led.transactions
    tms_led_map = coerce_ledger(
        {
            "records": [
                {
                    "ALERT_KEY": "ALT-1",
                    "TXN_REF_ID": "TX-ACT-2",
                    "ORIG_ACCT_NUM": "ACCT-A",
                    "BENE_ACCT_NUM": "ACCT-B",
                    "ORIG_PARTY_ID": "ENT-A",
                    "BENE_PARTY_ID": "ENT-B",
                    "TXN_AMT": "500.00",
                    "TXN_CCY_CD": "USD",
                    "TXN_EXEC_TS": "2026-07-15T10:00:00Z",
                    "TXN_POST_TS": "2026-07-15T10:00:05Z",
                    "PAYMENT_CHANNEL": "WIRE",
                }
            ]
        },
        intake_map="actimize",
    )
    assert "TX-ACT-2" in tms_led_map.transactions

    # coerce_proposal all paths (incl. ClaimIR & ClaimIRSubmission with/without ledger)
    with pytest.raises(TypeError):
        coerce_proposal(led)  # type: ignore[arg-type]
    assert coerce_proposal(prop) is prop
    assert coerce_proposal(prop_path).case_id == prop.case_id

    ir = ClaimIR(
        case_id="CASE-IR-1",
        subject_id="ENT-SUBJ-01",
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-1",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-KRN-01", "TX-KRN-02", "TX-KRN-03"),
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                section="WHO",
                entity_id="ENT-SUBJ-01",
                account_id="ACCT-SUBJ-01",
                event_id="TX-KRN-01",
            ),
        ),
    )
    sub = ClaimIRSubmission(
        claim_ir=ir,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=("STRUCTURING",),
    )
    with pytest.raises(TypeError):
        coerce_proposal(sub, ledger=None)
    with pytest.raises(TypeError):
        coerce_proposal(ir, ledger=None)
    with pytest.raises(TypeError):
        coerce_proposal(sub.model_dump(mode="json"), ledger=None)
    with pytest.raises(TypeError):
        coerce_proposal(ir.model_dump(mode="json"), ledger=None)
    assert coerce_proposal(sub, ledger=led).case_id == "CASE-IR-1"
    assert coerce_proposal(ir, ledger=led).case_id == "CASE-IR-1"
    assert coerce_proposal(sub.model_dump(mode="json"), ledger=led).case_id == "CASE-IR-1"
    assert coerce_proposal(ir.model_dump(mode="json"), ledger=led).case_id == "CASE-IR-1"

    # load_or_compile_policy_pack & coerce_verification_policy
    pack_json_path = tmp_path / "pack.json"
    pack_json_path.write_text(pack.model_dump_json(), encoding="utf-8")
    assert load_or_compile_policy_pack(pack_json_path).policy_digest() == pack.policy_digest()

    sop_yaml = tmp_path / "sop.yaml"
    sop_yaml.write_text(
        'policy_id: "SOP-YAML-1"\npolicy_version: "1.0"\nrules:\n'
        '  - rule_id: "R1"\n    effect: "MANDATORY_ESCALATE"\n    description: "High volume"\n'
        '    condition: "total_volume >= 10000"\n',
        encoding="utf-8",
    )
    assert load_or_compile_policy_pack(sop_yaml).policy_id == "SOP-YAML-1"

    sop_json = tmp_path / "sop_raw.json"
    sop_json.write_text(
        json.dumps({
            "policy_id": "SOP-JSON-1",
            "policy_version": "1.0",
            "rules": [
                {
                    "rule_id": "R1",
                    "effect": "MANDATORY_ESCALATE",
                    "description": "High volume",
                    "condition": "total_volume >= 10000",
                }
            ],
        }),
        encoding="utf-8",
    )
    assert load_or_compile_policy_pack(sop_json).policy_id == "SOP-JSON-1"

    assert coerce_verification_policy(None) is None
    assert coerce_verification_policy(pack) is not None
    assert coerce_verification_policy(pack_json_path) is not None
    with pytest.raises(TypeError):
        coerce_verification_policy(12345)  # type: ignore[arg-type]
    trace = AgentInvestigationTrace.start("S1", prop.case_id, prop.subject_id, created_at_utc="2026-07-15T15:00:00Z")
    vp_from_none = coerce_verification_policy(
        None,
        agent_trace=trace,
        agent_trace_public_key_pem=signer.public_key_pem(),
        knowledge_cutoff_utc="2026-07-16T00:00:00Z",
    )
    assert vp_from_none is not None and vp_from_none.knowledge_cutoff_utc == "2026-07-16T00:00:00Z"
    vp_from_pack = coerce_verification_policy(
        pack,
        agent_trace=trace,
        agent_trace_public_key_pem=signer.public_key_pem(),
        knowledge_cutoff_utc="2026-07-16T00:00:00Z",
    )
    assert vp_from_pack is not None and vp_from_pack.allow_exact_policy_fallback is True

    # kernel.verify, compile_policy, audit_sql, seal, replay
    assert kernel_verify(led, prop, policy=pack).passed is True
    assert kernel_compile_policy(json.loads(sop_json.read_text(encoding="utf-8"))).pack.policy_id == "SOP-JSON-1"
    assert kernel_compile_policy(str(sop_yaml)).pack.policy_id == "SOP-YAML-1"

    sql_csv_dir = tmp_path / "sql_wh"
    sql_csv_dir.mkdir()
    tx_csv_path = sql_csv_dir / "transactions.csv"
    tx_csv_path.write_text(
        "id,account_id,amount,currency,status,event_at\n"
        "T1,ACCT-SUBJ-01,100.00,USD,POSTED,2026-07-15T10:00:00Z\n",
        encoding="utf-8",
    )
    assert kernel_audit_sql("SELECT * FROM transactions", {"transactions": tx_csv_path}).status == "VERIFIED"
    assert kernel_audit_sql("SELECT * FROM transactions", sql_csv_dir).status == "VERIFIED"
    assert kernel_audit_sql("SELECT * FROM transactions", tx_csv_path).status == "VERIFIED"
    empty_dir = tmp_path / "empty_wh"
    empty_dir.mkdir()
    with pytest.raises(ValueError, match="No .csv tables"):
        kernel_audit_sql("SELECT * FROM transactions", empty_dir)
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE transactions (id TEXT, amount TEXT, currency TEXT, status TEXT, event_at TEXT)")
    conn.execute("INSERT INTO transactions VALUES ('T1', '100.00', 'USD', 'POSTED', '2026-07-15T10:00:00Z')")
    assert kernel_audit_sql("SELECT * FROM transactions", conn).status == "VERIFIED"
    conn.close()

    zip_out = tmp_path / "kernel_sealed.zip"
    sealed = kernel_seal(
        led,
        prop,
        signer=signer,
        policy=pack,
        out_path=zip_out,
        filing_config={"filing_institution_name": "Pacific Meridian Bank", "filing_institution_tin": "123456789"},
        compiled_at_utc="2026-07-15T16:00:00Z",
    )
    assert zip_out.is_file() and sealed.bundle_id

    cohort_case = HistoricalCohortCase(
        case_id=prop.case_id,
        subject_id=prop.subject_id,
        legacy_disposition="FILE_SAR",
        proposal=prop,
        ledger=led,
    )
    rep = kernel_replay([cohort_case], replayed_at_utc="2026-07-15T17:00:00Z")
    assert rep.total_cases == 1


# ── 2. MRM Examination Dossier Fail-Closed Coverage ─────────────────────────


def test_dossier_compile_and_verify_fail_closed_tamper_surface(tmp_path: Path) -> None:
    """Exercise every compile/verify rejection and cross-binding check in argus_verify/dossier.py."""
    signer = Ed25519Signer.generate()
    other_signer = Ed25519Signer.generate()
    pack = us_bsa_institutional_policy_pack()
    alt_pack = BankPolicyPack.model_validate({**pack.model_dump(mode="json"), "policy_id": "ALT-POL-99"})
    led, prop = _sample_structuring_case("TX-DOS")
    tlog_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("log-dos", tlog_signer)
    bundle = compile_signed_bundle(
        prop,
        led,
        signer,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog,
        compiled_at_utc="2026-07-15T16:00:00Z",
    )
    zpath = write_bundle_zip(bundle, tmp_path / "dos_case.zip")

    # Compile-time rejections
    with pytest.raises(DossierError, match="non-empty institution_id"):
        compile_mrm_examination_dossier(institution_id="   ", policy_pack=pack)
    with pytest.raises(DossierError, match="Unsupported MRM examination dossier audience"):
        compile_mrm_examination_dossier(institution_id="BANK-1", policy_pack=pack, audience="BOGUS")  # type: ignore[arg-type]

    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("manifest.json", "{}")
    with pytest.raises(DossierError, match="unverified bundle"):
        compile_mrm_examination_dossier(institution_id="BANK-1", policy_pack=pack, bundle_zip_paths=[bad_zip])

    # Build valid constituent artifacts for full compilation + subsequent tamper testing
    cohort_case = HistoricalCohortCase(
        case_id=prop.case_id,
        subject_id=prop.subject_id,
        legacy_disposition="FILE_SAR",
        proposal=prop,
        ledger=led,
    )
    btl_rep = compare_cohort_policies_btl([cohort_case], baseline_policy_pack=pack, candidate_policy_pack=pack, signer=signer)
    btl_alt = compare_cohort_policies_btl([cohort_case], baseline_policy_pack=alt_pack, candidate_policy_pack=alt_pack, signer=signer)
    drift_rep = evaluate_operational_drift(led, policy_pack=pack, evaluated_at_utc="2026-07-15T16:00:00Z", signer=signer)
    drift_alt = evaluate_operational_drift(led, policy_pack=alt_pack, evaluated_at_utc="2026-07-15T16:00:00Z", signer=signer)
    canary_rep = run_canary_evaluation()

    prior_anc = PriorCaseAnchor(
        case_id="CASE-PRIOR-01",
        subject_id=prop.subject_id,
        disposition="AUTO_DISPOSITION_NO_SAR",
        payload_digest=sha256_hex(b"p1"),
        ledger_digest=sha256_hex(b"l1"),
        window_start_utc="2026-06-01T00:00:00Z",
        window_end_utc="2026-06-30T00:00:00Z",
        cited_event_ids=(),
    )
    long_cert = prove_longitudinal_case_continuity(prop, led, [prior_anc], signer=signer, evaluated_at_utc="2026-07-15T16:00:00Z")
    ctr_cert = audit_ctr_cash_aggregation(led, prop.subject_id, signer=signer, evaluated_at_utc="2026-07-15T16:00:00Z")

    q_manifest = AlertQueueManifest(
        queue_id="Q-DOS",
        window_start_utc="2026-07-15T00:00:00Z",
        window_end_utc="2026-07-16T00:00:00Z",
        alerts=(AlertQueueEntry(case_id=prop.case_id, alerted_at_utc="2026-07-15T15:00:00Z", expected_ledger_digest=led.ledger_digest()),),
    )
    q_proof = build_queue_case_proof_from_bundle_zip(zpath)
    q_cert = prove_alert_queue_completeness(
        q_manifest,
        [q_proof],
        log_public_key_pem=tlog_signer.public_key_pem(),
        compiler_public_key_pem=signer.public_key_pem(),
        authorized_policy_digests=[pack.policy_digest()],
        signer=signer,
        audited_at_utc="2026-07-15T17:00:00Z",
    )
    q_cert_alt = prove_alert_queue_completeness(
        q_manifest,
        [q_proof],
        log_public_key_pem=tlog_signer.public_key_pem(),
        compiler_public_key_pem=signer.public_key_pem(),
        authorized_policy_digests=[alt_pack.policy_digest()],
        signer=signer,
        audited_at_utc="2026-07-15T17:00:00Z",
    )

    ps01 = audit_occ_part15_ps01_reserves(
        issuer_id="ISS-DOS",
        total_outstanding_token_liabilities="10000.00",
        reserve_holdings=(
            ReserveAssetHolding(
                holding_id="H1",
                asset_class="US_TREASURY_BILL_93D",
                custodian="BNY",
                currency="USD",
                market_value="12000.00",
                cusip_or_account_id="912797AA1",
                days_to_maturity=30,
            ),
            ReserveAssetHolding(
                holding_id="H2",
                asset_class="INSURED_DEMAND_DEPOSIT",
                custodian="BNY",
                currency="USD",
                market_value="2000.00",
                cusip_or_account_id="DDA-001",
                days_to_maturity=0,
            ),
        ),
        redemption_records=(
            StablecoinRedemptionRecord(
                redemption_id="R1",
                holder_id="HLD-1",
                requested_at_utc="2026-07-13T10:00:00Z",
                settled_at_utc="2026-07-14T10:00:00Z",
                redeemed_token_amount="500.00",
                fiat_paid_amount="500.00",
            ),
        ),
        reporting_period_end_utc="2026-07-15T16:00:00Z",
        signer=signer,
    )
    ps01_bad = audit_occ_part15_ps01_reserves(
        issuer_id="ISS-BAD",
        total_outstanding_token_liabilities="50000.00",
        reserve_holdings=(
            ReserveAssetHolding(
                holding_id="H1",
                asset_class="US_TREASURY_BILL_93D",
                custodian="BNY",
                currency="USD",
                market_value="1000.00",
                cusip_or_account_id="912797AA1",
                days_to_maturity=30,
            ),
        ),
        reporting_period_end_utc="2026-07-15T16:00:00Z",
        signer=signer,
    )
    with pytest.raises(DossierError, match="OCC Form PS-01"):
        compile_mrm_examination_dossier(
            institution_id="BANK-1",
            policy_pack=pack,
            ps01_attestation=ps01_bad,
            signer=signer,
        )

    # Compile-time constituent cross-binding & restricted-audience rejections
    with pytest.raises(DossierError, match="BTL candidate_policy_digest"):
        compile_mrm_examination_dossier(institution_id="BANK-1", policy_pack=pack, btl_report=btl_alt, signer=signer)
    with pytest.raises(DossierError, match="OperationalDriftReport policy_digest"):
        compile_mrm_examination_dossier(institution_id="BANK-1", policy_pack=pack, drift_report=drift_alt, signer=signer)
    with pytest.raises(DossierError, match="LongitudinalContinuityCertificate"):
        compile_mrm_examination_dossier(
            institution_id="BANK-1",
            policy_pack=pack,
            audience="SECTION_314B_PARTNER",
            longitudinal_cert=long_cert,
            signer=signer,
        )
    with pytest.raises(DossierError, match="Invalid or failed QueueCompletenessCertificate"):
        compile_mrm_examination_dossier(
            institution_id="BANK-1",
            policy_pack=pack,
            queue_completeness_cert=q_cert_alt,
            signer=signer,
        )
    with pytest.raises(DossierError, match="Invalid FORECASTS.md"):
        compile_mrm_examination_dossier(
            institution_id="BANK-1",
            policy_pack=pack,
            forecasts_source="not valid forecasts markdown",
            signer=signer,
        )

    # Restricted audience SECTION_314B_PARTNER compiles cleanly with redacted receipt
    res_dos = compile_mrm_examination_dossier(
        institution_id="BANK-1",
        policy_pack=pack,
        audience="SECTION_314B_PARTNER",
        bundle_zip_paths=[zpath],
        compiler_public_key_pem=signer.public_key_pem(),
        signer=signer,
        compiled_at_utc="2026-07-15T17:00:00Z",
    )
    ok_r, errs_r, _ = verify_mrm_examination_dossier(
        res_dos,
        public_key_pem=signer.public_key_pem(),
        expected_audience="SECTION_314B_PARTNER",
    )
    assert ok_r and not errs_r

    # Full SOVEREIGN_EXAMINER dossier with ALL artifact kinds -> export -> systematically tamper
    full_dos = compile_mrm_examination_dossier(
        institution_id="BANK-1",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        bundle_zip_paths=[zpath],
        compiler_public_key_pem=signer.public_key_pem(),
        btl_report=btl_rep,
        drift_report=drift_rep,
        canary_report=canary_rep,
        longitudinal_cert=long_cert,
        ctr_cert=ctr_cert,
        queue_completeness_cert=q_cert,
        ps01_attestation=ps01,
        forecasts_source=load_default_forecasts_path(),
        signer=signer,
        compiled_at_utc="2026-07-15T17:00:00Z",
    )
    dos_dir = tmp_path / "full_dossier"
    export_mrm_examination_dossier(full_dos, dos_dir)
    ok_f, errs_f, _ = verify_mrm_examination_dossier(
        dos_dir,
        public_key_pem=signer.public_key_pem(),
        compiler_public_key_pem=signer.public_key_pem(),
    )
    assert ok_f and not errs_f

    # Missing & malformed manifest paths
    ok_miss, errs_miss, _ = verify_mrm_examination_dossier(tmp_path / "nonexistent_dir")
    assert not ok_miss and "not found" in errs_miss[0]
    bad_mf_file = tmp_path / "bad_manifest.json"
    bad_mf_file.write_text("{broken json", encoding="utf-8")
    ok_mal, errs_mal, _ = verify_mrm_examination_dossier(bad_mf_file)
    assert not ok_mal and "Malformed" in errs_mal[0]

    # Mapping verification errors: bad version, bad audience, audience mismatch, digest mismatch, sig missing/bad/unsigned, empty artifacts
    raw_mf = full_dos.to_dict()
    ok_e1, errs_e1, _ = verify_mrm_examination_dossier(
        {**raw_mf, "dossier_version": "0.0", "audience": "BAD_AUD", "artifacts": []},
        public_key_pem=other_signer.public_key_pem(),
        expected_audience="SOVEREIGN_EXAMINER",
    )
    assert not ok_e1 and len(errs_e1) >= 4
    ok_e2, errs_e2, _ = verify_mrm_examination_dossier(raw_mf, public_key_pem=None)
    assert not ok_e2 and any("public_key_pem required" in e for e in errs_e2)
    unsigned_mf = {k: v for k, v in raw_mf.items() if k != "signature"}
    ok_e3, errs_e3, _ = verify_mrm_examination_dossier(unsigned_mf, public_key_pem=signer.public_key_pem())
    assert not ok_e3 and any("unsigned" in e for e in errs_e3)

    # Disk tamper tests across every constituent artifact type
    def _clone_dir(name: str) -> Path:
        dst = tmp_path / name
        dst.mkdir()
        for src in dos_dir.rglob("*"):
            rel = src.relative_to(dos_dir)
            if src.is_dir():
                (dst / rel).mkdir(parents=True, exist_ok=True)
            else:
                (dst / rel).write_bytes(src.read_bytes())
        return dst

    # Missing file + SHA mismatch + private key marker + bad rel path + malformed artifact record
    d_miss = _clone_dir("d_miss")
    (d_miss / "artifacts/canary_report.json").unlink()
    ok_dm, errs_dm, _ = verify_mrm_examination_dossier(d_miss, public_key_pem=signer.public_key_pem())
    assert not ok_dm and any("Missing dossier artifact file" in e for e in errs_dm)

    d_sha = _clone_dir("d_sha")
    (d_sha / "artifacts/canary_report.json").write_bytes(b"{}")
    ok_ds, errs_ds, _ = verify_mrm_examination_dossier(d_sha, public_key_pem=signer.public_key_pem())
    assert not ok_ds and any("Artifact integrity mismatch" in e for e in errs_ds)

    d_pk = _clone_dir("d_pk")
    _update_manifest_artifact_file(
        d_pk,
        "artifacts/canary_report.json",
        b'{"gate_passed":false,"false_rejections":1,"false_acceptances":0,"leak":"BEGIN PRIVATE KEY"}',
        signer,
    )
    ok_pk, errs_pk, _ = verify_mrm_examination_dossier(d_pk, public_key_pem=signer.public_key_pem())
    assert not ok_pk and any("Private key material" in e for e in errs_pk) and any("canary_report.json fails" in e for e in errs_pk)

    # Corrupted constituent JSONs for policy, btl, drift, longitudinal, ctr, queue, ps01, bundle zip
    d_bad_arts = _clone_dir("d_bad_arts")
    for rel in (
        "artifacts/policy_pack.json",
        "artifacts/btl_report.json",
        "artifacts/drift_report.json",
        "artifacts/canary_report.json",
        "artifacts/longitudinal_cert.json",
        "artifacts/ctr_cert.json",
        "artifacts/queue_completeness_cert.json",
        "artifacts/occ_ps01_attestation.json",
        "artifacts/cases/case-001.zip",
    ):
        _update_manifest_artifact_file(d_bad_arts, rel, b"not-valid-payload", signer)
    ok_ba, errs_ba, _ = verify_mrm_examination_dossier(d_bad_arts, public_key_pem=signer.public_key_pem())
    assert not ok_ba and len(errs_ba) >= 8

    # Missing BANK_POLICY_PACK + bad path + restricted tipping-off artifact kind
    d_nopol = _clone_dir("d_nopol")
    mf_np = json.loads((d_nopol / "dossier_manifest.json").read_text(encoding="utf-8"))
    mf_np["audience"] = "PUBLIC_SCITT_VERIFIER"
    mf_np["artifacts"] = [
        "not-a-dict",
        {
            "artifact_id": "badpath",
            "kind": "CANARY_EVALUATION_REPORT",
            "relative_path": "../escape.json",
            "sha256": "0" * 64,
            "size_bytes": 2,
        },
        next(a for a in mf_np["artifacts"] if a["kind"] == "VERIFIED_BUNDLE_ZIP"),
    ]
    _resign_dossier_manifest(d_nopol / "dossier_manifest.json", mf_np, signer)
    ok_np, errs_np, _ = verify_mrm_examination_dossier(d_nopol, public_key_pem=signer.public_key_pem())
    assert not ok_np and any("tipping-off violation" in e for e in errs_np) and any("BANK_POLICY_PACK" in e for e in errs_np)


# ── 3. Queue Completeness (pi_QUEUE) Coverage ───────────────────────────────


def test_queue_completeness_all_violation_and_certificate_tamper_paths(tmp_path: Path) -> None:
    """Exercise every CSV load, violation code, quorum, and certificate check in queue_completeness.py."""
    with pytest.raises(ValueError, match="blank"):
        AlertQueueEntry(case_id="   ", alerted_at_utc="2026-07-15T10:00:00Z")
    with pytest.raises(QueueCompletenessError):
        QueueCaseProofEntry.from_dict({"disclosure_proof": "not-a-map"})

    # CSV loading valid & errors + JSON loading
    bad_hdr_csv = tmp_path / "bad_hdr.csv"
    bad_hdr_csv.write_text("foo,bar\n1,2\n", encoding="utf-8")
    with pytest.raises(QueueCompletenessError, match="headers"):
        load_alert_queue_manifest(bad_hdr_csv)

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("case_id,alerted_at_utc\n,\n", encoding="utf-8")
    with pytest.raises(QueueCompletenessError, match="zero alert rows"):
        load_alert_queue_manifest(empty_csv)

    good_csv = tmp_path / "queue_good.csv"
    good_csv.write_text(
        "case_id,alerted_at_utc,expected_ledger_digest\n"
        "CASE-TX-Q1,2026-07-15T10:00:00Z,\n",
        encoding="utf-8",
    )
    qm_csv = load_alert_queue_manifest(good_csv)
    assert qm_csv.queue_id == "queue_good" and len(qm_csv.alerts) == 1

    bad_json = tmp_path / "bad_q.json"
    bad_json.write_text("[]", encoding="utf-8")
    with pytest.raises(QueueCompletenessError, match="must be an object"):
        load_alert_queue_manifest(bad_json)
    good_json = tmp_path / "good_q.json"
    good_json.write_text(json.dumps(qm_csv.model_dump(mode="json")), encoding="utf-8")
    assert load_alert_queue_manifest(good_json).queue_id == "queue_good"

    # Bundle missing scitt_receipt.json
    compiler = Ed25519Signer.generate()
    other_compiler = Ed25519Signer.generate()
    log1_signer = Ed25519Signer.generate()
    log2_signer = Ed25519Signer.generate()
    log1 = TransparencyLog("log-q1", log1_signer)
    log2 = TransparencyLog("log-q2", log2_signer)
    pack = us_bsa_institutional_policy_pack()
    led, prop = _sample_structuring_case("TX-Q1")
    unlogged_bundle = compile_signed_bundle(prop, led, compiler, compiled_at_utc="2026-07-15T16:00:00Z")
    unlogged_zip = write_bundle_zip(unlogged_bundle, tmp_path / "unlogged.zip")
    with pytest.raises(QueueCompletenessError, match="missing required member"):
        build_queue_case_proof_from_bundle_zip(unlogged_zip)

    # Logged valid bundle
    logged_bundle = compile_signed_bundle(
        prop,
        led,
        compiler,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=log1,
        compiled_at_utc="2026-07-15T16:00:00Z",
    )
    logged_zip = write_bundle_zip(logged_bundle, tmp_path / "logged.zip")
    valid_proof = build_queue_case_proof_from_bundle_zip(logged_zip)

    with pytest.raises(QueueCompletenessError, match=">= 1"):
        prove_alert_queue_completeness(
            qm_csv,
            [valid_proof],
            log_public_key_pem=log1_signer.public_key_pem(),
            max_decision_latency_hours=0,
        )
    with pytest.raises(QueueCompletenessError, match="Unsupported queue case proof"):
        prove_alert_queue_completeness(
            qm_csv,
            [12345],  # type: ignore[list-item]
            log_public_key_pem=log1_signer.public_key_pem(),
        )

    # Construct proof variants hitting every QueueViolation code
    salts = json.loads(logged_bundle.salts_bytes.decode("utf-8"))
    sigs = json.loads(logged_bundle.signatures_bytes.decode("utf-8"))
    receipt = json.loads(logged_bundle.audit_receipt_bytes.decode("utf-8"))
    tree = SaltedClaimTree.from_salts_dict(salts)

    missing_fields_proof = create_selective_disclosure(
        str(sigs["bundle_id"]),
        tree,
        ["case_id"],
        scitt_leaf_payload=receipt,
        scitt_inclusion_proof=logged_bundle.scitt_inclusion_proof,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    no_scitt_proof = create_selective_disclosure(
        str(sigs["bundle_id"]),
        tree,
        ["case_id", "ledger_digest", "policy_digest", "verification_status"],
        audience="INTERNAL_MRM_VALIDATOR",
    )
    # Valid proof logged under log2 to trigger QUEUE_SCITT_LOG_ID_MISMATCH
    logged_bundle_2 = compile_signed_bundle(
        prop,
        led,
        compiler,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=log2,
        compiled_at_utc="2026-07-15T16:00:00Z",
    )
    z2 = write_bundle_zip(logged_bundle_2, tmp_path / "logged2.zip")
    proof_log2 = build_queue_case_proof_from_bundle_zip(z2)

    # Duplicate manifest alert + wrong compiler key + missing fields + missing scitt + crypto invalid + witness quorum fail
    dup_manifest = AlertQueueManifest(
        queue_id="Q-DUP",
        window_start_utc="2026-07-15T00:00:00Z",
        window_end_utc="2026-07-16T00:00:00Z",
        alerts=(
            AlertQueueEntry(case_id=prop.case_id, alerted_at_utc="2026-07-15T18:00:00Z"),
            AlertQueueEntry(case_id=prop.case_id, alerted_at_utc="2026-07-15T18:00:00Z"),
        ),
    )
    w1 = SCITTWitness("w1", Ed25519Signer.generate())
    w_policy = WitnessQuorumPolicy(
        policy_id="WQP-Q",
        threshold=1,
        witnesses=(WitnessDescriptor(witness_id="w1", public_key_pem=w1.public_key_pem.decode("ascii")),),
    )

    c_bad_comp = prove_alert_queue_completeness(
        dup_manifest,
        [valid_proof.to_dict(), missing_fields_proof, no_scitt_proof, proof_log2],
        log_public_key_pem=log1_signer.public_key_pem(),
        compiler_public_key_pem=other_compiler.public_key_pem(),
        witness_quorum_policy=w_policy,
        witness_cosignatures=(),
        audited_at_utc="2026-07-15T19:00:00Z",
    )
    codes_1 = {v.code for v in c_bad_comp.violations}
    assert {
        "DUPLICATE_QUEUE_ALERT_ID",
        "QUEUE_PROOF_MISSING_REQUIRED_FIELDS",
        "QUEUE_PROOF_MISSING_SCITT_INCLUSION",
        "QUEUE_RECEIPT_SIGNATURE_INVALID",
        "QUEUE_PROOF_CRYPTO_INVALID",
        "QUEUE_WITNESS_QUORUM_FAILED",
    }.issubset(codes_1)

    # Duplicate receipt reuse + decision precedes alert + witness quorum failed on existing STH
    c_reuse = prove_alert_queue_completeness(
        AlertQueueManifest(
            queue_id="Q-REUSE",
            window_start_utc="2026-07-15T00:00:00Z",
            window_end_utc="2026-07-16T00:00:00Z",
            alerts=(AlertQueueEntry(case_id=prop.case_id, alerted_at_utc="2026-07-15T19:00:00Z"),),
        ),
        [valid_proof, valid_proof],
        log_public_key_pem=log1_signer.public_key_pem(),
        compiler_public_key_pem=compiler.public_key_pem(),
        witness_quorum_policy=w_policy,
        witness_cosignatures=(),
        audited_at_utc="2026-07-15T20:00:00Z",
    )
    codes_2 = {v.code for v in c_reuse.violations}
    assert {"DUPLICATE_CASE_RECEIPT_REUSE", "DECISION_PRECEDES_ALERT_TIMESTAMP", "QUEUE_WITNESS_QUORUM_FAILED"}.issubset(codes_2)

    # Unauthorized shadow policy + certificate verify tamper checks
    cert_signed = prove_alert_queue_completeness(
        qm_csv,
        [valid_proof],
        log_public_key_pem=log1_signer.public_key_pem(),
        authorized_policy_digests=["0" * 64],
        signer=compiler,
        audited_at_utc="2026-07-15T20:00:00Z",
    )
    assert any(v.code == "QUEUE_UNAUTHORIZED_SHADOW_POLICY" for v in cert_signed.violations)
    d_cert = cert_signed.to_dict()
    ok_q1, errs_q1 = verify_queue_completeness_certificate(
        {**d_cert, "certificate_version": "0.0", "certificate_digest": "0" * 64, "zero_sar_existence_disclosed": False},
        public_key_pem=None,
    )
    assert not ok_q1 and len(errs_q1) >= 4
    ok_q2, errs_q2 = verify_queue_completeness_certificate(d_cert, public_key_pem=other_compiler.public_key_pem())
    assert not ok_q2 and any("signature invalid" in e for e in errs_q2)
    ok_q3, errs_q3 = verify_queue_completeness_certificate(
        {k: v for k, v in d_cert.items() if k != "signature"},
        public_key_pem=compiler.public_key_pem(),
    )
    assert not ok_q3 and any("unsigned" in e for e in errs_q3)


# ── 4. Longitudinal Continuity & CTR Aggregation Coverage ───────────────────


def test_longitudinal_and_ctr_all_validation_and_tamper_paths(tmp_path: Path) -> None:
    """Exercise every validation, merge conflict, CTR CASH_OUT, and tamper branch in longitudinal.py."""
    assert _normalize_longitudinal_disposition("FILE_SAR") == "SAR_ESCALATION_DRAFT"
    assert _normalize_longitudinal_disposition("AUTO_DISPOSITION_NO_SAR") == "AUTO_DISPOSITION_NO_SAR"
    assert _normalize_longitudinal_disposition("ESCALATE_HUMAN_REVIEW") == "ESCALATE_HUMAN_REVIEW"
    with pytest.raises(LongitudinalError):
        _normalize_longitudinal_disposition("UNKNOWN_DISP")

    h64 = "a" * 64
    base_kw: dict[str, Any] = {
        "case_id": "C1",
        "subject_id": "S1",
        "disposition": "SAR_ESCALATION_DRAFT",
        "payload_digest": h64,
        "ledger_digest": h64,
        "window_start_utc": "2026-06-01T00:00:00Z",
        "window_end_utc": "2026-06-10T00:00:00Z",
        "cited_event_ids": (),
    }
    for overrides in (
        {"case_id": "  "},
        {"subject_id": "  "},
        {"disposition": "BAD"},
        {"payload_digest": "short"},
        {"ledger_digest": "short"},
        {"window_start_utc": "2026-06-20T00:00:00Z", "window_end_utc": "2026-06-10T00:00:00Z"},
        {"whole_dollar_usd": "-5"},
        {"bsa_document_number": "12345"},
    ):
        with pytest.raises(LongitudinalError):
            PriorCaseAnchor(**{**base_kw, **overrides})

    with pytest.raises(LongitudinalError):
        PriorCaseAnchor.from_dict({**base_kw, "cited_event_ids": "not-a-seq"})
    with pytest.raises(LongitudinalError):
        PriorCaseAnchor.from_dict({**base_kw, "prior_transactions": "not-a-seq"})

    # extract_prior_case_anchor_from_bundle_zip errors & prior_ledger path
    signer = Ed25519Signer.generate()
    other_signer = Ed25519Signer.generate()
    led1, prop1 = _sample_structuring_case("TX-LN1", day="2026-06-10")
    led2, prop2 = _sample_structuring_case("TX-LN2", day="2026-07-15")
    b1 = compile_signed_bundle(prop1, led1, signer, compiled_at_utc="2026-06-11T00:00:00Z")
    z1 = write_bundle_zip(b1, tmp_path / "ln1.zip")

    anc_ok = extract_prior_case_anchor_from_bundle_zip(
        z1,
        compiler_public_key_pem=signer.public_key_pem(),
        prior_ledger=led1,
        bsa_document_number="31000123456789",
    )
    assert anc_ok.case_id == prop1.case_id and len(anc_ok.prior_transactions) == 3
    with pytest.raises(LongitudinalError, match="does not match bundle"):
        extract_prior_case_anchor_from_bundle_zip(z1, compiler_public_key_pem=signer.public_key_pem(), prior_ledger=led2)
    with pytest.raises(LongitudinalError, match="unverified prior bundle"):
        extract_prior_case_anchor_from_bundle_zip(z1, compiler_public_key_pem=other_signer.public_key_pem())

    # Longitudinal continuity violations: subject mismatch, dup case_id, window regression, missing prior SAR,
    # bad XML, conflicting prior_ledger & malformed/conflicting prior_transactions
    led_conflict = CanonicalLedger.build(
        namespace="ns_conflict",
        entities=list(led2.entities.values()),
        accounts=list(led2.accounts.values()),
        relationships=list(led2.relationships),
        transactions=[
            {
                **led2.transactions["TX-LN2-01"].model_dump(mode="json"),
                "amount": "9999.00",
            }
        ],
    )
    bad_anc_1 = PriorCaseAnchor(
        case_id=prop2.case_id,
        subject_id="ENT-WRONG",
        disposition="AUTO_DISPOSITION_NO_SAR",
        payload_digest=h64,
        ledger_digest=h64,
        window_start_utc="2026-07-01T00:00:00Z",
        window_end_utc="2026-07-10T00:00:00Z",
        cited_event_ids=(),
        prior_transactions=(
            {"id": "BAD-TX-MISSING-FIELDS"},
            {**led2.transactions["TX-LN2-01"].model_dump(mode="json"), "amount": "8888.00"},
            {
                "id": "TX-PRIOR-NEW-ACCT",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-SUBJ-01",
                "target_account_id": "ACCT-NEW-99",
                "amount": "100.00",
                "currency": "USD",
                "event_at": "2026-07-02T10:00:00Z",
                "posted_at": "2026-07-02T10:00:05Z",
            },
        ),
    )
    bad_anc_2 = PriorCaseAnchor(
        case_id="CASE-REG",
        subject_id=prop2.subject_id,
        disposition="AUTO_DISPOSITION_NO_SAR",
        payload_digest=h64,
        ledger_digest=h64,
        window_start_utc="2026-06-01T00:00:00Z",
        window_end_utc="2026-06-05T00:00:00Z",
        cited_event_ids=(),
    )
    lc_fail = prove_longitudinal_case_continuity(
        prop2,
        led2,
        [bad_anc_1, bad_anc_2],
        is_continuing_activity=True,
        prior_ledgers=[led_conflict],
        fincen_xml_bytes=b"<not-fincen/>",
        signer=signer,
        evaluated_at_utc="2026-07-15T18:00:00Z",
    )
    lc_codes = {v.code for v in lc_fail.violations}
    assert {
        "PRIOR_CASE_SUBJECT_MISMATCH",
        "PRIOR_CASE_DUPLICATE_ID",
        "PRIOR_CASE_WINDOW_REGRESSION",
        "CONTINUING_SAR_MISSING_PRIOR_SAR",
        "CONTINUING_SAR_CUMULATIVE_AMOUNT_MISMATCH",
    }.issubset(lc_codes)

    # Trigger _merge_longitudinal_ledger with AUTO_DISPOSITION_NO_SAR proposal
    benign_led, benign_prop = _sample_benign_case("TX-LNB", day="2026-07-15")
    benign_conflict = CanonicalLedger.build(
        namespace="ns_bconf",
        entities=list(benign_led.entities.values()),
        accounts=list(benign_led.accounts.values()),
        relationships=list(benign_led.relationships),
        transactions=[{**benign_led.transactions["TX-LNB-01"].model_dump(mode="json"), "amount": "999.00"}],
    )
    benign_anc = PriorCaseAnchor(
        case_id="CASE-BEN-PRIOR",
        subject_id=benign_prop.subject_id,
        disposition="AUTO_DISPOSITION_NO_SAR",
        payload_digest=h64,
        ledger_digest=h64,
        window_start_utc="2026-07-01T00:00:00Z",
        window_end_utc="2026-07-10T00:00:00Z",
        cited_event_ids=(),
        prior_transactions=(
            {"id": "BROKEN"},
            {**benign_led.transactions["TX-LNB-01"].model_dump(mode="json"), "amount": "777.00"},
            {
                "id": "TX-EXTRA-99",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-SUBJ-01",
                "target_account_id": "ACCT-FRESH-1",
                "amount": "200.00",
                "currency": "USD",
                "event_at": "2026-07-05T10:00:00Z",
                "posted_at": "2026-07-05T10:00:05Z",
            },
        ),
    )
    lc_merge = prove_longitudinal_case_continuity(
        benign_prop,
        benign_led,
        [benign_anc],
        prior_ledgers=[benign_conflict],
        evaluated_at_utc="2026-07-15T18:00:00Z",
    )
    merge_codes = {v.code for v in lc_merge.violations}
    assert {"PRIOR_CASE_LEDGER_CONFLICT", "PRIOR_CASE_MALFORMED_TRANSACTION"}.issubset(merge_codes)

    # verify_longitudinal_continuity_certificate tamper & from_dict errors
    with pytest.raises(LongitudinalError):
        LongitudinalContinuityCertificate.from_dict({**lc_fail.to_dict(), "status": "BOGUS"})
    ok_lmal, _ = verify_longitudinal_continuity_certificate({"bad": 1})
    assert not ok_lmal
    tampered_lc = {
        **lc_fail.to_dict(),
        "certificate_version": "0.0",
        "status": "VERIFIED",
        "double_counted_event_ids": ["TX-1"],
    }
    ok_lt1, errs_lt1 = verify_longitudinal_continuity_certificate(tampered_lc, public_key_pem=None)
    assert not ok_lt1 and len(errs_lt1) >= 4
    ok_lt2, errs_lt2 = verify_longitudinal_continuity_certificate(lc_fail, public_key_pem=other_signer.public_key_pem())
    assert not ok_lt2 and any("signature invalid" in e for e in errs_lt2)
    ok_lt3, errs_lt3 = verify_longitudinal_continuity_certificate(
        {k: v for k, v in lc_fail.to_dict().items() if k != "signature"},
        public_key_pem=signer.public_key_pem(),
    )
    assert not ok_lt3 and any("unsigned" in e for e in errs_lt3)

    # CTR cash aggregation errors, CASH_OUT > $10k, unowned/unknown-ccy txs, tamper checks
    with pytest.raises(LongitudinalError):
        CTRBusinessDaySummary.from_dict({"direction": "BAD"})
    with pytest.raises(LongitudinalError):
        audit_ctr_cash_aggregation(led1, "  ")
    with pytest.raises(LongitudinalError):
        audit_ctr_cash_aggregation(led1, "ENT-SUBJ-01", business_day_tz="Mars/Olympus")
    with pytest.raises(LongitudinalError):
        audit_ctr_cash_aggregation(led1, "ENT-SUBJ-01", ctr_threshold_usd="0")

    ctr_led = CanonicalLedger.build(
        namespace="ns_ctr_cov",
        entities=[
            {"id": "ENT-SUBJ-01", "entity_type": "PERSON", "name": "Alice", "country": "US"},
            {"id": "ENT-OTHER", "entity_type": "PERSON", "name": "Bob", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SUBJ-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-OTHER", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-ZZZ", "account_type": "CHECKING", "currency": "ZZZ"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-SUBJ-01", "account_id": "ACCT-SUBJ-01", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-OTHER", "account_id": "ACCT-OTHER", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R3", "entity_id": "ENT-SUBJ-01", "account_id": "ACCT-ZZZ", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "CW-1",
                "event_type": "CASH_WITHDRAWAL",
                "source_account_id": "ACCT-SUBJ-01",
                "target_account_id": None,
                "amount": "6000.00",
                "currency": "USD",
                "event_at": "2026-07-15T14:00:00Z",
                "posted_at": "2026-07-15T14:00:01Z",
            },
            {
                "id": "CW-2",
                "event_type": "CASH_WITHDRAWAL",
                "source_account_id": "ACCT-SUBJ-01",
                "target_account_id": None,
                "amount": "5500.00",
                "currency": "USD",
                "event_at": "2026-07-15T15:00:00Z",
                "posted_at": "2026-07-15T15:00:01Z",
            },
            {
                "id": "CD-OTHER",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACCT-OTHER",
                "amount": "15000.00",
                "currency": "USD",
                "event_at": "2026-07-15T16:00:00Z",
                "posted_at": "2026-07-15T16:00:01Z",
            },
            {
                "id": "CD-ZZZ",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACCT-ZZZ",
                "amount": "15000.00",
                "currency": "ZZZ",
                "event_at": "2026-07-15T16:00:00Z",
                "posted_at": "2026-07-15T16:00:01Z",
            },
            {
                "id": "CD-PEND",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACCT-SUBJ-01",
                "amount": "15000.00",
                "currency": "USD",
                "status": "PENDING",
                "event_at": "2026-07-15T16:00:00Z",
                "posted_at": "2026-07-15T16:00:01Z",
            },
        ],
    )
    ctr_c = audit_ctr_cash_aggregation(ctr_led, "ENT-SUBJ-01", signer=signer, evaluated_at_utc="2026-07-16T00:00:00Z")
    assert ctr_c.status == "CTR_REQUIRED_UNDECLARED" and "2026-07-15:CASH_OUT" in ctr_c.undeclared_ctr_days
    rt_ctr = CTRAggregationCertificate.from_dict(ctr_c.to_dict())
    assert rt_ctr.certificate_digest == ctr_c.certificate_digest
    with pytest.raises(LongitudinalError):
        CTRAggregationCertificate.from_dict({**ctr_c.to_dict(), "status": "BAD"})
    ok_cm, _ = verify_ctr_aggregation_certificate({"bad": 1})
    assert not ok_cm
    ok_ct1, errs_ct1 = verify_ctr_aggregation_certificate(
        {**ctr_c.to_dict(), "certificate_version": "0.0", "status": "VERIFIED"},
        public_key_pem=None,
    )
    assert not ok_ct1 and len(errs_ct1) >= 4
    ok_ct2, errs_ct2 = verify_ctr_aggregation_certificate(ctr_c, public_key_pem=other_signer.public_key_pem())
    assert not ok_ct2 and any("signature invalid" in e for e in errs_ct2)
    ok_ct3, errs_ct3 = verify_ctr_aggregation_certificate(
        {k: v for k, v in ctr_c.to_dict().items() if k != "signature"},
        public_key_pem=signer.public_key_pem(),
    )
    assert not ok_ct3 and any("unsigned" in e for e in errs_ct3)


# ── 5. Agent Trajectory (pi_TRACE) Coverage ─────────────────────────────────


def test_trajectory_all_validation_tamper_and_evasion_paths() -> None:
    """Exercise every step/trace validation, tamper, self-clearance, and window-shrink path in trajectory.py."""
    signer = Ed25519Signer.generate()
    other = Ed25519Signer.generate()
    led, prop = _sample_benign_case("TX-TR")

    # AgentTraceStep.from_dict errors
    base_step: dict[str, Any] = {
        "step_index": 0,
        "kind": "SQL_AUDIT",
        "recorded_at_utc": "2026-07-15T10:00:00Z",
        "status": "PASSED",
    }
    for bad in (
        {"kind": "BOGUS"},
        {"status": "BOGUS"},
        {"step_index": -1},
        {"step_index": True},
        {"observed_window_start_utc": "2026-07-16T00:00:00Z", "observed_window_end_utc": "2026-07-15T00:00:00Z"},
        {"violation_codes": "not-a-seq"},
        {"provisional_hole_ids": "not-a-seq"},
    ):
        with pytest.raises(TrajectoryError):
            AgentTraceStep.from_dict({**base_step, **bad})

    with pytest.raises(TrajectoryError):
        AgentInvestigationTrace.start("", "C1", "S1")

    tr = AgentInvestigationTrace.start("SES-1", prop.case_id, prop.subject_id, created_at_utc="2026-07-15T09:00:00Z")
    with pytest.raises(TrajectoryError):
        tr.append_step("BAD_KIND")  # type: ignore[arg-type]
    with pytest.raises(TrajectoryError):
        tr.append_step("SQL_AUDIT", status="BAD")  # type: ignore[arg-type]
    with pytest.raises(TrajectoryError):
        tr.append_step(
            "SQL_AUDIT",
            observed_window_start_utc="2026-07-16T00:00:00Z",
            observed_window_end_utc="2026-07-15T00:00:00Z",
        )

    # from_dict errors
    with pytest.raises(TrajectoryError):
        AgentInvestigationTrace.from_dict("not-a-map")  # type: ignore[arg-type]
    with pytest.raises(TrajectoryError):
        AgentInvestigationTrace.from_dict({**tr.to_dict(), "spec_version": "0.0"})
    with pytest.raises(TrajectoryError):
        AgentInvestigationTrace.from_dict({**tr.to_dict(), "session_id": ""})
    with pytest.raises(TrajectoryError):
        AgentInvestigationTrace.from_dict({**tr.to_dict(), "steps": "bad"})

    # sign_agent_trace stale digest rejection
    stale_tr = AgentInvestigationTrace.from_dict({**tr.to_dict(), "trace_digest": "0" * 64})
    with pytest.raises(TrajectoryError, match="stale or tampered"):
        sign_agent_trace(stale_tr, signer)

    # verify_agent_trace_integrity: malformed, index/prev/hash/root/sig/unsigned
    ok_m, _ = verify_agent_trace_integrity({"spec_version": "bad"})
    assert not ok_m

    tr_full = (
        tr.append_step(
            "SQL_AUDIT",
            status="FAILED",
            ledger_digest=led.ledger_digest(),
            violation_codes=("SQL_TRUNCATED",),
            observed_window_start_utc="2026-07-10T00:00:00Z",
            observed_window_end_utc="2026-07-20T00:00:00Z",
            recorded_at_utc="2026-07-15T10:00:00Z",
        )
        .append_step(
            "PROPOSAL_ATTEMPT",
            status="INFO",
            ledger_digest="f" * 64,
            recorded_at_utc="2026-07-15T11:00:00Z",
        )
    )
    signed_tr = sign_agent_trace(tr_full, signer)

    ok_uns, errs_uns = verify_agent_trace_integrity(tr_full, require_signature=True)
    assert not ok_uns and any("unsigned" in e for e in errs_uns)
    ok_bsig, errs_bsig = verify_agent_trace_integrity(signed_tr, public_key_pem=other.public_key_pem())
    assert not ok_bsig and any("signature" in e for e in errs_bsig)

    bad_steps_dict = signed_tr.to_dict()
    bad_steps_dict["steps"][0]["step_index"] = 5
    bad_steps_dict["steps"][0]["prev_step_hash"] = "0" * 64
    bad_steps_dict["steps"][0]["step_hash"] = "1" * 64
    ok_ch, errs_ch = verify_agent_trace_integrity(bad_steps_dict)
    assert not ok_ch and len(errs_ch) >= 4

    # audit_proposal_against_trajectory: malformed, sig invalid, case swap, ledger swap,
    # agent_delegation self-clearance blocked, and window shrink evasion (both start & end)
    viols_mal = audit_proposal_against_trajectory(prop, led, {"spec_version": "bad"})
    assert viols_mal[0].code == "TRACE_HASH_CHAIN_BROKEN"
    assert viols_mal[0].to_dict()["code"] == "TRACE_HASH_CHAIN_BROKEN"

    prop_evasion = prop.model_copy(
        update={
            "case_id": "CASE-OTHER",
            "declared_window_start_utc": "2026-07-12T00:00:00Z",
            "declared_window_end_utc": "2026-07-18T00:00:00Z",
            "agent_delegation": AgentDelegation(
                agent_id="AGENT-SELF",
                delegator_principal_id="MLRO-1",
                allowed_scopes=["DRAFT_INVESTIGATION"],
            ),
            "typed_holes": [
                TypedHole(
                    hole_id="HOLE-SELF",
                    hole_kind="OFF_LEDGER_EVIDENCE",
                    section="WHY",
                    summary="Agent tried to resolve its own hole",
                    required_approver_role="MLRO",
                    resolved_by="AGENT-SELF",
                    resolution_rationale="Self cleared.",
                )
            ],
        }
    )
    viols = audit_proposal_against_trajectory(
        prop_evasion,
        led,
        signed_tr,
        public_key_pem=other.public_key_pem(),
    )
    v_codes = {v.code for v in viols}
    assert {
        "TRACE_SIGNATURE_INVALID",
        "TRACE_SUBJECT_OR_LEDGER_SWAP",
        "AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG",
        "TRACE_WINDOW_SHRINK_EVASION",
    }.issubset(v_codes)
    assert sum(1 for v in viols if v.code == "TRACE_WINDOW_SHRINK_EVASION") == 2


# ── 6. Operational & Federated Drift Coverage ───────────────────────────────


def test_drift_forecast_audit_and_federated_consensus_edges(tmp_path: Path) -> None:
    """Exercise all forecast audit errors, FX staleness, override spikes, and federated consensus regimes."""
    # audit_forecast_registry error paths
    f_miss = audit_forecast_registry(tmp_path / "missing_forecasts.md", as_of_utc="2026-07-15T00:00:00Z")
    assert not f_miss.valid and "not found" in f_miss.errors[0]
    f_noblock = audit_forecast_registry("# No block", as_of_utc="2026-07-15T00:00:00Z")
    assert not f_noblock.valid
    f_badjson = audit_forecast_registry(
        "<!-- ARGUS-FORECASTS-JSON-START -->\n```json\n{bad\n```\n<!-- ARGUS-FORECASTS-JSON-END -->",
        as_of_utc="2026-07-15T00:00:00Z",
    )
    assert not f_badjson.valid
    f_empty = audit_forecast_registry(
        "<!-- ARGUS-FORECASTS-JSON-START -->\n```json\n[]\n```\n<!-- ARGUS-FORECASTS-JSON-END -->",
        as_of_utc="2026-07-15T00:00:00Z",
    )
    assert not f_empty.valid

    malformed_entries = [
        "not-a-dict",
        {
            "forecast_id": "BADID",
            "epistemic_label": "WRONG",
            "statement": "short",
            "evidence": "short",
            "failure_condition": "short",
            "review_by_utc": "not-a-date",
            "justified_change": "short",
            "status": "BOGUS",
        },
        {
            "forecast_id": "FC-99",
            "epistemic_label": "HYPOTHESIS",
            "statement": "Substantive forecast statement for testing.",
            "evidence": "Substantive evidence citation for testing.",
            "failure_condition": "Substantive failure condition for testing.",
            "review_by_utc": "2026-07-01T00:00:00Z",
            "justified_change": "Substantive justified change for testing.",
            "status": "ACTIVE",
        },
        {
            "forecast_id": "FC-99",
            "epistemic_label": "HYPOTHESIS",
            "statement": "Duplicate forecast id entry for testing.",
            "evidence": "Duplicate forecast evidence citation.",
            "failure_condition": "Duplicate forecast failure condition.",
            "review_by_utc": "2026-08-01T00:00:00Z",
            "justified_change": "Duplicate forecast justified change.",
            "status": "ACTIVE",
        },
    ]
    md_bad_entries = (
        "<!-- ARGUS-FORECASTS-JSON-START -->\n```json\n"
        + json.dumps(malformed_entries)
        + "\n```\n<!-- ARGUS-FORECASTS-JSON-END -->"
    )
    f_ent = audit_forecast_registry(md_bad_entries, as_of_utc="2026-07-15T00:00:00Z")
    assert not f_ent.valid and "FC-99" in f_ent.due_forecast_ids and len(f_ent.errors) >= 8

    assert compute_psi_and_jsd({}, {}) == ("0.0000", "0.0000")

    # evaluate_operational_drift: invalid threshold, FX_CONVERSION non-stablecoin staleness,
    # unknown currency skip, override validation & spike, forecasts invalid & due
    fx_led = CanonicalLedger.build(
        namespace="ns_fx_drift",
        entities=[{"id": "E1", "entity_type": "BUSINESS", "name": "FX Co", "country": "US"}],
        accounts=[
            {"id": "A-EUR", "account_type": "CHECKING", "currency": "EUR"},
            {"id": "A-USD", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-ZZZ", "account_type": "CHECKING", "currency": "ZZZ"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A-EUR", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E1", "account_id": "A-USD", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R3", "entity_id": "E1", "account_id": "A-ZZZ", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "FX-STALE-1",
                "event_type": "FX_CONVERSION",
                "source_account_id": "A-EUR",
                "target_account_id": "A-USD",
                "amount": "1000.00",
                "currency": "EUR",
                "fx_counter_currency": "USD",
                "fx_counter_amount": "1400.00",
                "event_at": "2026-07-15T10:00:00Z",
                "posted_at": "2026-07-15T10:00:01Z",
            },
            {
                "id": "FX-UNKNOWN",
                "event_type": "FX_CONVERSION",
                "source_account_id": "A-ZZZ",
                "target_account_id": "A-USD",
                "amount": "100.00",
                "currency": "ZZZ",
                "fx_counter_currency": "USD",
                "fx_counter_amount": "100.00",
                "event_at": "2026-07-15T10:02:00Z",
                "posted_at": "2026-07-15T10:02:01Z",
            },
            {
                "id": "TX-BAND-MID",
                "event_type": "TRANSFER",
                "source_account_id": "A-USD",
                "target_account_id": "A-USD",
                "amount": "6000.00",
                "currency": "USD",
                "event_at": "2026-07-15T10:03:00Z",
                "posted_at": "2026-07-15T10:03:01Z",
            },
            {
                "id": "TX-PEND-SKIP",
                "event_type": "TRANSFER",
                "source_account_id": "A-USD",
                "target_account_id": "A-USD",
                "amount": "12000.00",
                "currency": "USD",
                "status": "PENDING",
                "event_at": "2026-07-15T10:04:00Z",
                "posted_at": "2026-07-15T10:04:01Z",
            },
        ],
    )
    signer = Ed25519Signer.generate()
    other = Ed25519Signer.generate()
    with pytest.raises(ValueError, match="threshold_usd"):
        evaluate_operational_drift(fx_led, threshold_usd="0")
    with pytest.raises(ValueError, match="mlro_override_count"):
        evaluate_operational_drift(fx_led, mlro_override_count=15, total_reviewed_cases=10)

    dr = evaluate_operational_drift(
        fx_led,
        mlro_override_count=5,
        total_reviewed_cases=10,
        forecasts_source=md_bad_entries,
        evaluated_at_utc="2026-07-15T12:00:00Z",
        signer=signer,
    )
    dr_codes = {s.code for s in dr.signals}
    assert {
        "FX_IMPLIED_DEPEG_OR_STALE_RATE",
        "MLRO_OVERRIDE_DISAGREEMENT_SPIKE",
        "FORECAST_REGISTRY_INVALID",
        "FORECAST_REVIEW_DUE",
    }.issubset(dr_codes)

    # verify_operational_drift_report tamper checks
    ok_d0, _ = verify_operational_drift_report("not-a-report")  # type: ignore[arg-type]
    assert not ok_d0
    ok_d1, errs_d1 = verify_operational_drift_report(
        {**dr.to_dict(), "report_version": "0.0", "status": "NOMINAL"},
        public_key_pem=None,
    )
    assert not ok_d1 and len(errs_d1) >= 4
    ok_d2, errs_d2 = verify_operational_drift_report(dr, public_key_pem=other.public_key_pem())
    assert not ok_d2 and any("signature invalid" in e for e in errs_d2)
    ok_d3, errs_d3 = verify_operational_drift_report(
        {k: v for k, v in dr.to_dict().items() if k != "signature"},
        public_key_pem=signer.public_key_pem(),
    )
    assert not ok_d3 and any("unsigned" in e for e in errs_d3)

    # Federated drift consensus: Sybil, duplicate, insufficient peers, SYSTEMIC_STABLECOIN_DEPEG, LOCAL_POLICY_MISCALIBRATION
    dir_signer = Ed25519Signer.generate()
    w1 = SCITTWitness("w1", Ed25519Signer.generate())
    q_pol = WitnessQuorumPolicy(
        policy_id="WQP-FED",
        threshold=1,
        witnesses=(WitnessDescriptor(witness_id="w1", public_key_pem=w1.public_key_pem.decode("ascii")),),
    )
    fed_dir = FederatedComplianceDirectory(TransparencyLog("dir-fed", dir_signer))

    def _publish_peer(inst_id: str, p_signer: Ed25519Signer, buckets: dict[str, int], fx_div: str = "0.0000") -> Any:
        tel = build_zero_pii_drift_telemetry(
            institution_id=inst_id,
            window_start_utc="2026-07-01T00:00:00Z",
            window_end_utc="2026-07-15T12:00:00Z",
            cohort_subject_count=50,
            cohort_tx_count=sum(buckets.values()),
            threshold_usd="10000",
            bucket_counts=buckets,
            max_fx_divergence_ratio=fx_div,
            signer=p_signer,
            min_k_anonymity=25,
            published_at_utc="2026-07-15T12:00:00Z",
        )
        idx, _, _ = fed_dir.publish_zero_pii_drift_telemetry(tel)
        return fed_dir.export_directory_proof(idx, witnesses=[w1], quorum_policy=q_pol)

    p1_s, p2_s, p3_s = Ed25519Signer.generate(), Ed25519Signer.generate(), Ed25519Signer.generate()
    depeg_buckets = {
        "under_50pct": 30,
        "band_50_to_80pct": 10,
        "near_miss_80_to_95pct": 5,
        "near_miss_95_to_100pct": 5,
        "at_or_above_100pct": 10,
    }
    pr1 = _publish_peer("PEER-1", p1_s, depeg_buckets, fx_div="0.0800")
    pr2 = _publish_peer("PEER-2", p2_s, depeg_buckets, fx_div="0.0900")
    pr_sybil = _publish_peer("PEER-SYBIL", p1_s, depeg_buckets, fx_div="0.0800")

    with pytest.raises(ValueError, match="local_institution_id"):
        evaluate_federated_drift_consensus(
            dr, [pr1], local_institution_id="  ", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem
        )
    with pytest.raises(ValueError, match="min_peer_institutions"):
        evaluate_federated_drift_consensus(
            dr, [pr1], local_institution_id="LOCAL", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem, min_peer_institutions=0
        )
    with pytest.raises(FederationError, match="Duplicate or self-referenced"):
        evaluate_federated_drift_consensus(
            dr, [pr1], local_institution_id="PEER-1", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem, min_peer_institutions=1
        )
    with pytest.raises(FederationError, match="Sybil peer key reuse"):
        evaluate_federated_drift_consensus(
            dr, [pr1, pr_sybil], local_institution_id="LOCAL", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem, min_peer_institutions=2
        )
    with pytest.raises(FederationError, match="Insufficient distinct"):
        evaluate_federated_drift_consensus(
            dr, [pr1], local_institution_id="LOCAL", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem, min_peer_institutions=2
        )

    # SYSTEMIC_STABLECOIN_DEPEG with even peer count (exercises even median branch)
    fed_depeg = evaluate_federated_drift_consensus(
        dr,
        [pr1, pr2],
        local_institution_id="LOCAL",
        expected_quorum_policy=q_pol,
        expected_log_public_key_pem=fed_dir.log_public_key_pem,
        min_peer_institutions=2,
        signer=signer,
        evaluated_at_utc="2026-07-15T13:00:00Z",
    )
    assert fed_depeg.regime == "SYSTEMIC_STABLECOIN_DEPEG"

    # LOCAL_POLICY_MISCALIBRATION (calm peers, high local JSD)
    calm_pr = _publish_peer(
        "PEER-CALM",
        p3_s,
        {"under_50pct": 50, "band_50_to_80pct": 0, "near_miss_80_to_95pct": 0, "near_miss_95_to_100pct": 0, "at_or_above_100pct": 0},
        fx_div="0.0000",
    )
    fed_mis = evaluate_federated_drift_consensus(
        dr,
        [calm_pr],
        local_institution_id="LOCAL",
        expected_quorum_policy=q_pol,
        expected_log_public_key_pem=fed_dir.log_public_key_pem,
        min_peer_institutions=1,
        evaluated_at_utc="2026-07-15T13:00:00Z",
    )
    assert fed_mis.regime == "LOCAL_POLICY_MISCALIBRATION"

    # Non-telemetry directory entry & k-anonymity privacy error
    key_idx, _, _ = fed_dir.anchor_statutory_floor_pack("PEER-K", us_bsa_institutional_policy_pack())
    key_proof = fed_dir.export_directory_proof(key_idx, witnesses=[w1], quorum_policy=q_pol)
    with pytest.raises(FederationError, match="PUBLISH_ZERO_PII_DRIFT_TELEMETRY"):
        evaluate_federated_drift_consensus(
            dr, [key_proof], local_institution_id="LOCAL", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem, min_peer_institutions=1
        )
    with pytest.raises(FederationPrivacyError):
        evaluate_federated_drift_consensus(
            dr, [calm_pr], local_institution_id="LOCAL", expected_quorum_policy=q_pol, expected_log_public_key_pem=fed_dir.log_public_key_pem, min_peer_institutions=1, min_k_anonymity=100
        )

    # verify_federated_drift_consensus_report tamper checks
    ok_f0, _ = verify_federated_drift_consensus_report("bad")  # type: ignore[arg-type]
    assert not ok_f0
    ok_f1, errs_f1 = verify_federated_drift_consensus_report(
        {**fed_depeg.to_dict(), "report_version": "0.0"},
        public_key_pem=None,
    )
    assert not ok_f1 and len(errs_f1) >= 3
    ok_f2, errs_f2 = verify_federated_drift_consensus_report(fed_depeg, public_key_pem=other.public_key_pem())
    assert not ok_f2 and any("signature invalid" in e for e in errs_f2)
    ok_f3, errs_f3 = verify_federated_drift_consensus_report(
        {k: v for k, v in fed_depeg.to_dict().items() if k != "signature"},
        public_key_pem=signer.public_key_pem(),
    )
    assert not ok_f3 and any("unsigned" in e for e in errs_f3)
