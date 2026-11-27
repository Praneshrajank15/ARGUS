"""Tests for Pillar 1: Material Completeness Auditing & Counterfactual Auto-Disposition Refutation."""
from __future__ import annotations

from pathlib import Path

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.bundle import compile_signed_bundle, verify_bundle_zip, write_bundle_zip
from argus_verify.completeness import CompletenessPolicy, CounterfactualPolicy
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger
from argus_verify.proposer import (
    NarrativeSections,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReconciliationStatusClaim,
    ReversalClearanceClaim,
    SumByCurrencyClaim,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal


def _benign_ledger_with_reversal() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="benign_auto_close_test",
        entities=[
            {"id": "ENT-CUST", "entity_type": "PERSON", "name": "Jane Doe", "country": "US"},
            {"id": "ENT-PAYROLL", "entity_type": "BUSINESS", "name": "Acme Payroll Inc", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-CUST", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-PAYROLL", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-1",
                "entity_id": "ENT-CUST",
                "account_id": "ACCT-CUST",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
            },
            {
                "id": "REL-2",
                "entity_id": "ENT-PAYROLL",
                "account_id": "ACCT-PAYROLL",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
            },
        ],
        transactions=[
            {
                "id": "TX-PAY-001",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-PAYROLL",
                "target_account_id": "ACCT-CUST",
                "amount": "2400.00",
                "currency": "USD",
                "event_at": "2025-05-01T09:00:00Z",
                "posted_at": "2025-05-01T09:00:00Z",
            },
            {
                "id": "TX-ERR-ORIG",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-PAYROLL",
                "target_account_id": "ACCT-CUST",
                "amount": "14500.00",
                "currency": "USD",
                "event_at": "2025-05-02T10:00:00Z",
                "posted_at": "2025-05-02T10:00:00Z",
            },
            {
                "id": "TX-ERR-REV",
                "event_type": "REVERSAL",
                "source_account_id": "ACCT-CUST",
                "target_account_id": "ACCT-PAYROLL",
                "amount": "14500.00",
                "currency": "USD",
                "event_at": "2025-05-02T11:00:00Z",
                "posted_at": "2025-05-02T11:00:00Z",
                "related_event_id": "TX-ERR-ORIG",
            },
        ],
    )


def test_material_omission_cherry_pick_caught_and_explicit_exclusion_clears() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]  # FAN-IN
    clean = build_clean_proposal(case)

    # Declare full-day window covering trap PG01 (4500 USD) + EUR01 (8800 EUR) without explaining them
    omitting = clean.model_copy(deep=True)
    omitting.declared_window_start_utc = "2025-03-01T09:00:00+00:00"
    omitting.declared_window_end_utc = "2025-03-01T23:59:00+00:00"

    res = verify_investigation(omitting, case.ledger)
    assert not res.passed
    codes = {v.code for v in res.violations}
    assert "MATERIAL_OMISSION_CHERRY_PICK" in codes
    assert res.completeness is not None
    assert res.completeness.material_omission_detected is True
    assert case.metadata["eur_tx_id"] in res.completeness.unexplained_omitted_event_ids

    # Supplying explicit documented excluded_event_explanations clears the cherry-picking violation
    explained = omitting.model_copy(deep=True)
    explained.excluded_event_explanations = {
        case.metadata["eur_tx_id"]: "Separate EUR settlement under secondary FX review.",
        case.metadata["double_posting_group_id"]: "Routine payroll reimbursement verified out of scope.",
    }
    res_ok = verify_investigation(explained, case.ledger)
    assert res_ok.passed, res_ok.violations
    assert res_ok.completeness is not None
    assert res_ok.completeness.material_omission_detected is False
    assert res_ok.completeness.explained_excluded_count == 2


def test_counterfactual_refutes_false_no_sar_dismissal_across_all_5_amlworld_typologies() -> None:
    cases = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)
    assert {c.typology for c in cases} == {"FAN-IN", "FAN-OUT", "CYCLE", "SCATTER-GATHER", "STACK"}

    for case in cases:
        dismissal = build_clean_proposal(case)
        dismissal.disposition = "AUTO_DISPOSITION_NO_SAR"
        dismissal.classification = "PRE_SAR_INVESTIGATION"
        res = verify_investigation(dismissal, case.ledger)
        assert not res.passed, f"Expected counterfactual refutation on {case.typology}"
        codes = {v.code for v in res.violations}
        assert "COUNTERFACTUAL_FALSE_DISMISSAL" in codes, f"Missing refutation on {case.typology}: {codes}"


def test_legitimate_benign_auto_disposition_passes_and_compiles_without_fincen_xml(tmp_path: Path) -> None:
    ledger = _benign_ledger_with_reversal()
    proposal = ProposedInvestigation(
        case_id="ALERT-BENIGN-001",
        subject_id="ENT-CUST",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        proposer_model="triage-agent-v1",
        declared_window_start_utc="2025-05-01T00:00:00Z",
        declared_window_end_utc="2025-05-03T00:00:00Z",
        cited_event_ids=["TX-PAY-001"],
        cited_entity_ids=["ENT-CUST", "ENT-PAYROLL"],
        cited_account_ids=["ACCT-CUST", "ACCT-PAYROLL"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-001",
                section="WHAT",
                statement="Eligible USD activity totals 2400 across 1 payroll transfer.",
                cited_event_ids=["TX-PAY-001"],
                currency="USD",
                claimed_total="2400.00",
                claimed_count=1,
            ),
            NoThresholdBreachClaim(
                claim_id="CLM-002",
                section="WHY",
                statement="Total eligible USD volume on ACCT-CUST remained under 5000.",
                account_ids=["ACCT-CUST"],
                currency="USD",
                window_start_utc="2025-05-01T00:00:00Z",
                window_end_utc="2025-05-03T00:00:00Z",
                max_claimed_volume="5000.00",
            ),
            ReversalClearanceClaim(
                claim_id="CLM-003",
                section="WHY",
                statement="Alerted wire TX-ERR-ORIG was reversed by a posted reversal.",
                reversed_event_ids=["TX-ERR-ORIG"],
            ),
            ReconciliationStatusClaim(
                claim_id="CLM-004",
                section="HOW",
                statement="Ledger reconciliation status is UNVERIFIED.",
                claimed_status="UNVERIFIED",
            ),
        ],
        sections=NarrativeSections(
            who="Subject ENT-CUST (ACCT-CUST) and payroll originator ENT-PAYROLL.",
            what="Routine payroll transfer TX-PAY-001 of USD 2400; erroneous wire TX-ERR-ORIG was fully reversed.",
            where="US accounts per source records.",
            when="2025-05-01T09:00:00+00:00 to 2025-05-02T11:00:00+00:00 UTC.",
            why="Reversal TX-ERR-REV cleared the alerted transfer and eligible volume remained USD 2400.",
            how="Deterministic counterfactual audit over pinned ledger benign_auto_close_test (UNVERIFIED).",
        ),
        contributors=["triage-bot"],
    )

    res = verify_investigation(
        proposal,
        ledger,
        policy=VerificationPolicy(
            completeness=CompletenessPolicy(),
            counterfactual=CounterfactualPolicy(),
        ),
    )
    assert res.passed, res.violations

    # Compile signed bundle: AUTO_DISPOSITION_NO_SAR omits FinCEN XML cleanly and verifies offline!
    signer = Ed25519Signer.generate()
    bundle = compile_signed_bundle(proposal, ledger, signer, include_fincen_xml=True)
    assert bundle.fincen_xml_bytes is None
    assert bundle.disposition == "AUTO_DISPOSITION_NO_SAR"

    zpath = write_bundle_zip(bundle, tmp_path / "benign_dismissal.zip")
    audit = verify_bundle_zip(zpath, compiler_public_key_pem=signer.public_key_pem())
    assert audit.verified, audit.errors
    assert audit.disposition == "AUTO_DISPOSITION_NO_SAR"
    assert audit.fincen_xml_status == "NOT_INCLUDED"


def test_no_threshold_breach_and_reversal_clearance_claims_refuted_when_false() -> None:
    ledger = _benign_ledger_with_reversal()
    bad_proposal = ProposedInvestigation(
        case_id="ALERT-LIE-001",
        subject_id="ENT-CUST",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        proposer_model="faulty-agent",
        cited_event_ids=["TX-PAY-001"],
        factual_claims=[
            NoThresholdBreachClaim(
                claim_id="CLM-CAP",
                section="WHY",
                statement="Claimed total volume <= 1000 USD (actual is 2400 USD).",
                account_ids=["ACCT-CUST"],
                currency="USD",
                window_start_utc="2025-05-01T00:00:00Z",
                window_end_utc="2025-05-03T00:00:00Z",
                max_claimed_volume="1000.00",
            ),
            ReversalClearanceClaim(
                claim_id="CLM-REV",
                section="WHY",
                statement="Falsely claims TX-PAY-001 was reversed.",
                reversed_event_ids=["TX-PAY-001"],
            ),
        ],
        sections=NarrativeSections(
            who="ENT-CUST",
            what="USD 2400 transfer.",
            where="US",
            when="2025-05-01",
            why="Attempted false clearance.",
            how="Ledger benign_auto_close_test.",
        ),
    )
    res = verify_investigation(bad_proposal, ledger)
    assert not res.passed
    codes = {v.code for v in res.violations}
    assert "COUNTERFACTUAL_VOLUME_CAP_BREACH" in codes
    assert "COUNTERFACTUAL_UNREVERSED_ACTIVITY" in codes
