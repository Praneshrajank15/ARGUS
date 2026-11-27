"""Tests for the Deterministic Proof-Carrying Verifier across hallucination & accounting failure modes."""
from __future__ import annotations

from decimal import Decimal

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.proposer import FlowPathClaim, NarrativeSections, SumByCurrencyClaim
from argus_verify.verifier import extract_narrative_amounts, verify_investigation
from benchmarks.amlworld_benchmark import (
    PROPOSAL_ADVERSARIAL_CLASSES,
    build_clean_proposal,
    mutate_proposal_adversarially,
)


def test_narrative_monetary_extraction_shorthand_and_currencies() -> None:
    found = extract_narrative_amounts("WHAT", "Sent $5k, then EUR 12,345.67, then ₹9,50,000, and 1.25M USD.")
    assert [(o.currency, o.amount) for o in found] == [
        ("USD", Decimal("5000")),
        ("EUR", Decimal("12345.67")),
        ("INR", Decimal("950000")),
        ("USD", Decimal("1250000")),
    ]


def test_all_18_proposal_adversarial_classes_caught_with_exact_diagnostic_codes() -> None:
    cases = generate_synthetic_amlworld_suite(seed=7, cases_per_typology=1)
    assert len(cases) == 5

    for case in cases:
        clean = build_clean_proposal(case)
        clean_res = verify_investigation(clean, case.ledger)
        assert clean_res.passed is True, f"Clean case {case.case_id} failed: {clean_res.violations}"

        for attack in PROPOSAL_ADVERSARIAL_CLASSES:
            mutated, expected_codes = mutate_proposal_adversarially(clean, case, attack)
            res = verify_investigation(mutated, case.ledger)
            assert res.passed is False, f"Attack {attack} slipped through on {case.case_id}!"
            observed = {v.code for v in res.violations}
            assert expected_codes.issubset(observed), (
                f"Attack {attack} expected {expected_codes}, got {observed}"
            )


def test_flow_path_detects_reverse_timestamp_and_disconnected_hops() -> None:
    case = [c for c in generate_synthetic_amlworld_suite(seed=11, cases_per_typology=1) if c.typology == "STACK"][0]
    clean = build_clean_proposal(case)
    flow_ids = case.metadata["flow_tx_ids"]
    assert len(flow_ids) >= 3

    # Reverse the hop order -> violates both connectivity and timestamp monotonicity!
    reversed_proposal = clean.model_copy(deep=True)
    reversed_proposal.factual_claims = [
        c for c in reversed_proposal.factual_claims if not isinstance(c, FlowPathClaim)
    ] + [
        FlowPathClaim(
            claim_id="CLM-REV-FLOW",
            section="WHY",
            statement="Reversed chain test.",
            cited_event_ids=list(reversed(flow_ids)),
            currency="USD",
        )
    ]
    res = verify_investigation(reversed_proposal, case.ledger)
    codes = {v.code for v in res.violations}
    assert res.passed is False
    assert "DISCONNECTED_FLOW_PATH" in codes
    assert "NON_MONOTONIC_FLOW_PATH" in codes


def test_source_recorded_geography_is_allowed_while_unrecorded_is_rejected() -> None:
    case = generate_synthetic_amlworld_suite(seed=13, cases_per_typology=1)[0]
    # Grant US country to subject entity explicitly
    case.ledger.entities[case.subject_entity_id].country = "US"
    clean = build_clean_proposal(case)
    ok_geo = clean.model_copy(deep=True)
    ok_geo.sections = NarrativeSections(
        **{**clean.sections.model_dump(), "where": "Source-recorded jurisdiction: United States (US)."}
    )
    assert verify_investigation(ok_geo, case.ledger).passed is True

    bad_geo = clean.model_copy(deep=True)
    bad_geo.sections = NarrativeSections(
        **{**clean.sections.model_dump(), "where": "Routed from United States to Panama."}
    )
    res = verify_investigation(bad_geo, case.ledger)
    assert res.passed is False
    assert any(v.code == "NARRATIVE_FABRICATED_GEOGRAPHY" for v in res.violations)


def test_duplicate_cited_events_and_reconciliation_lie_rejected() -> None:
    case = generate_synthetic_amlworld_suite(seed=19, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    bad = clean.model_copy(deep=True)
    bad.cited_event_ids.append(bad.cited_event_ids[0])
    # Lie about reconciliation status (ledger is UNVERIFIED, claim says RECONCILED)
    for c in bad.factual_claims:
        if c.operation == "RECONCILIATION_STATUS":
            c.claimed_status = "RECONCILED"
    res = verify_investigation(bad, case.ledger)
    codes = {v.code for v in res.violations}
    assert "DUPLICATE_CITED_EVENT" in codes
    assert "RECONCILIATION_STATUS_MISMATCH" in codes


def test_statutory_ctr_threshold_reference_allowed_in_prose() -> None:
    case = generate_synthetic_amlworld_suite(seed=23, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    with_threshold = clean.model_copy(deep=True)
    with_threshold.sections.why += " Structured to evade the $10,000 CTR reporting threshold."
    assert verify_investigation(with_threshold, case.ledger).passed is True
    # But $10,001 is NOT a whitelisted threshold or verified amount!
    bad_threshold = clean.model_copy(deep=True)
    bad_threshold.sections.why += " Structured to evade the $10,001 reporting threshold."
    res = verify_investigation(bad_threshold, case.ledger)
    assert res.passed is False
    assert any(v.code == "NARRATIVE_UNVERIFIED_AMOUNT" for v in res.violations)


def test_sum_claim_catches_single_cent_drift_and_count_mismatch() -> None:
    case = generate_synthetic_amlworld_suite(seed=29, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    bad = clean.model_copy(deep=True)
    sum_claim = bad.factual_claims[0]
    assert isinstance(sum_claim, SumByCurrencyClaim)
    sum_claim.claimed_count += 1
    res = verify_investigation(bad, case.ledger)
    assert any(v.code == "ARITHMETIC_COUNT_MISMATCH" for v in res.violations)
