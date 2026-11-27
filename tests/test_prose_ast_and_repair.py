"""Tests for Pillar 2: Deep Semantic Prose Auditor, Unicode Smuggling Defense, Grounded Prose AST & Repair Loop."""
from __future__ import annotations

from decimal import Decimal

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.proposer import ProposedInvestigation
from argus_verify.prose_ast import (
    compile_grounded_prose,
    extract_prose_counts,
    extract_prose_dates,
    extract_spelled_amounts,
    parse_english_number,
    scan_unicode_smuggling,
)
from argus_verify.repair import (
    RepairFeedback,
    apply_deterministic_repair_directives,
    verify_and_repair,
)
from argus_verify.verifier import verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal, mutate_proposal_adversarially


def test_english_number_parser_and_spelled_amounts_and_unicode_smuggling() -> None:
    assert parse_english_number("ninety-five thousand") == 95000
    assert parse_english_number("two hundred and forty-three thousand five hundred") == 243500
    assert parse_english_number("one million two hundred thousand") == 1200000

    spelled = extract_spelled_amounts(
        "WHAT", "Suspect transferred ninety-five thousand dollars and twelve thousand euros."
    )
    assert ("USD", Decimal("95000")) in [(c, a) for c, a, _, _ in spelled]
    assert ("EUR", Decimal("12000")) in [(c, a) for c, a, _, _ in spelled]

    counts = extract_prose_counts("Observed nineteen suspicious transfers and 4 hops.")
    assert 19 in [n for n, _, _ in counts]
    assert 4 in [n for n, _, _ in counts]

    dates = extract_prose_dates("Activity occurred on January 15, 2029, 2 March 2025, and 2025-03-01.")
    assert {d.isoformat() for d, _, _ in dates} == {"2029-01-15", "2025-03-02", "2025-03-01"}

    assert scan_unicode_smuggling("WHAT", "Clean ASCII prose with $9,500.00.") == []
    zw_diags = scan_unicode_smuggling("WHAT", "Hidden\u200bzero-width space")
    assert len(zw_diags) == 1 and zw_diags[0].code == "UNICODE_SMUGGLING_DETECTED"
    bidi_diags = scan_unicode_smuggling("WHY", "BiDi \u202e override")
    assert len(bidi_diags) == 1 and bidi_diags[0].code == "UNICODE_SMUGGLING_DETECTED"
    homoglyph_diags = scan_unicode_smuggling("HOW", "st\u0430ndard Cyrillic a")
    assert len(homoglyph_diags) == 1 and homoglyph_diags[0].code == "UNICODE_SMUGGLING_DETECTED"


def test_prose_evasion_attacks_caught_by_verifier() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)

    attacks = [
        ("SPELLED_OUT_AMOUNT_HALLUCINATION", "NARRATIVE_UNVERIFIED_SPELLED_AMOUNT"),
        ("PROSE_DATE_WINDOW_HALLUCINATION", "NARRATIVE_DATE_OUT_OF_SCOPE"),
        ("PROSE_COUNT_HALLUCINATION", "NARRATIVE_COUNT_MISMATCH"),
        ("DIRECTION_SWAP_ATTRIBUTION", "NARRATIVE_DIRECTION_SWAP"),
        ("UNICODE_HOMOGLYPH_SMUGGLING", "UNICODE_SMUGGLING_DETECTED"),
    ]
    for attack_name, expected_code in attacks:
        mutated, _ = mutate_proposal_adversarially(clean, case, attack_name)
        res = verify_investigation(mutated, case.ledger)
        assert not res.passed, f"{attack_name} should have been rejected"
        codes = {v.code for v in res.violations}
        assert expected_code in codes, f"{attack_name}: expected {expected_code}, got {codes}"


def test_bidirectional_account_amount_direction_swap_caught() -> None:
    """On real bidirectional accounts (A->B EUR 9301.71 AND B->A EUR 10813.95), swapping amount direction MUST fail."""
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.prose_ast import audit_prose_directions

    ledger = CanonicalLedger.build(
        namespace="bidir_direction_test",
        entities=[
            {"id": "ENT-A", "entity_type": "BUSINESS", "name": "Alpha", "country": None},
            {"id": "ENT-B", "entity_type": "BUSINESS", "name": "Beta", "country": None},
        ],
        accounts=[
            {"id": "ACCT-A", "account_type": "CHECKING", "currency": "EUR"},
            {"id": "ACCT-B", "account_type": "CHECKING", "currency": "EUR"},
        ],
        relationships=[
            {"id": "REL-A", "entity_id": "ENT-A", "account_id": "ACCT-A", "role": "OWNER", "valid_from": "2022-01-01T00:00:00Z"},
            {"id": "REL-B", "entity_id": "ENT-B", "account_id": "ACCT-B", "role": "OWNER", "valid_from": "2022-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-AB", "event_type": "TRANSFER", "source_account_id": "ACCT-A", "target_account_id": "ACCT-B",
                "amount": "9301.71", "currency": "EUR", "event_at": "2022-09-04T17:25:00Z", "posted_at": "2022-09-04T17:25:00Z",
            },
            {
                "id": "TX-BA", "event_type": "TRANSFER", "source_account_id": "ACCT-B", "target_account_id": "ACCT-A",
                "amount": "10813.95", "currency": "EUR", "event_at": "2022-09-08T00:07:00Z", "posted_at": "2022-09-08T00:07:00Z",
            },
        ],
    )
    cited = {"TX-AB", "TX-BA"}
    # True directions + amounts pass cleanly
    assert audit_prose_directions("WHY", "ACCT-A wired EUR 9301.71 to ACCT-B.", ledger, cited) == []
    assert audit_prose_directions("WHY", "ACCT-B wired EUR 10813.95 to ACCT-A.", ledger, cited) == []
    # Swapped amount direction on bidirectional pair MUST be caught!
    swapped = audit_prose_directions("WHY", "ACCT-B wired EUR 9301.71 to ACCT-A.", ledger, cited)
    assert len(swapped) == 1
    assert swapped[0].code == "NARRATIVE_DIRECTION_SWAP"


def test_proof_carrying_prose_ast_compiler_produces_verified_sections_and_exact_span_proofs() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    first_tx = case.ground_truth_event_ids[0]

    templates = {
        "who": "Subject {{entity:" + case.subject_entity_id + ".name}} (" + case.subject_entity_id + ") controls " + case.subject_account_id + ".",
        "what": "Observed {{sum:CLM-001}} across {{count:CLM-002}} eligible posted transactions.",
        "where": "{{entity:" + case.subject_entity_id + ".country}}.",
        "when": "Verified timeframe: {{window:CLM-003}}.",
        "why": "First wire " + first_tx + " transferred {{tx:" + first_tx + ".amount}} at {{tx:" + first_tx + ".event_at}}.",
        "how": "Reconciliation status is {{reconciliation:status}}.",
    }
    compiled_sections, proofs = compile_grounded_prose(templates, clean, case.ledger)
    assert len(proofs) == 8

    sec_map = compiled_sections.model_dump()
    for prf in proofs:
        text = sec_map[prf.section.lower()]
        assert text[prf.span_start:prf.span_end] == prf.rendered_text
        assert len(prf.source_digest) == 64
        assert prf.to_dict()["slot_expression"] == prf.slot_expression

    grounded_proposal = clean.model_copy(deep=True)
    grounded_proposal.sections = compiled_sections
    res = verify_investigation(grounded_proposal, case.ledger)
    assert res.passed, res.violations


def test_verifier_guided_self_healing_repair_loop_recovers_and_fails_closed() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    broken, _ = mutate_proposal_adversarially(clean, case, "ARITHMETIC_DRIFT")

    seen_prompts: list[str] = []

    def recovering_proposer(attempt: int, feedback: RepairFeedback | None) -> ProposedInvestigation:
        if attempt == 1:
            assert feedback is None
            return broken
        assert feedback is not None
        seen_prompts.append(feedback.to_prompt_text())
        assert any(d.code == "ARITHMETIC_TOTAL_MISMATCH" for d in feedback.directives)
        return apply_deterministic_repair_directives(broken, case.ledger, feedback)

    run = verify_and_repair(recovering_proposer, case.ledger, max_retries=3)
    assert run.succeeded is True
    assert run.attempts_used == 2
    assert run.passed_on_first_try is False
    assert run.repaired is True
    assert run.proposal is not None
    assert run.final_verification.passed is True
    assert "ARITHMETIC_TOTAL_MISMATCH" in seen_prompts[0]

    # Stubborn proposer that never fixes the bug MUST fail closed with proposal=None
    stuck = verify_and_repair(lambda attempt, fb: broken, case.ledger, max_retries=2)
    assert stuck.succeeded is False
    assert stuck.attempts_used == 2
    assert stuck.proposal is None
    assert stuck.final_verification.passed is False
