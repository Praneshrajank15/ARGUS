"""Comprehensive Zero-Mock Tests for Declarative Bank Policy AST & Z3 Formal SMT Engine (`argus-verify[smt]`).

Tests real Z3 QF_LIA solving, static policy audits (contradictions, dead rules, statutory floor bypasses,
regression diffs), exact 10^10 fixed-point arithmetic ($0.01 boundary precision, ratio 0/0 guard),
bounded 0-1 integer linear UBO subset witness synthesis, irreducible minimal UNSAT cores -> Pass@2
self-healing repair, deterministic rlimit fail-closed escalation, 4-thread concurrency safety,
cryptographic `policy_digest` pinning + tamper rejection, CLI/Sidecar endpoints, and an isolated
core-without-Z3 subprocess purity proof.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.bundle import (
    compile_signed_bundle,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import canonical_json
from argus_verify.cli import main as cli_main
from argus_verify.completeness import CounterfactualPolicy
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
)
from argus_verify.policy import (
    MAX_AST_DEPTH,
    MAX_AST_NODES,
    AllOfExpr,
    BankPolicyPack,
    MetricComparison,
    NotExpr,
    PolicyError,
    PolicyExpr,
    PolicyRule,
    RatioComparison,
    amlworld_tuned_policy_pack,
    ast_metrics,
    baas_sponsor_bank_policy_pack,
    extract_subject_policy_metrics,
    parse_policy_expr,
    us_bsa_institutional_policy_pack,
)
from argus_verify.proposer import (
    FactualClaim,
    NarrativeSections,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReconciliationStatusClaim,
)
from argus_verify.repair import (
    RepairFeedback,
    apply_deterministic_repair_directives,
    verify_and_repair,
)
from argus_verify.selective_disclosure import create_selective_disclosure, verify_selective_disclosure
from argus_verify.server import create_sidecar_app
from argus_verify.smt_policy import (
    SMTConfig,
    check_policy_regression_smt,
    is_smt_available,
    verify_policy_pack_smt,
)
from argus_verify.transparency import TransparencyLog
from argus_verify.verifier import VerificationPolicy, verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal

requires_smt = pytest.mark.skipif(not is_smt_available(), reason="z3-solver not installed")


def _make_simple_ledger(
    *,
    txs: list[TransactionRecord],
    subject_country: str | None = "US",
    counterparty_country: str | None = "US",
    extra_accounts: list[tuple[str, str]] | None = None,
) -> CanonicalLedger:
    entities = [
        EntityRecord(id="ENT-SUBJ", entity_type="BUSINESS", name="Subject Corp LLC", country=subject_country),
        EntityRecord(id="ENT-EXT1", entity_type="BUSINESS", name="Counterparty One", country=counterparty_country),
        EntityRecord(id="ENT-EXT2", entity_type="BUSINESS", name="Counterparty Two", country=counterparty_country),
    ]
    accounts = [
        AccountRecord(id="ACCT-SUBJ-1", account_type="CHECKING", currency="USD"),
        AccountRecord(id="ACCT-EXT-1", account_type="CHECKING", currency="USD"),
        AccountRecord(id="ACCT-EXT-2", account_type="CHECKING", currency="USD"),
    ]
    relationships = [
        RelationshipRecord(
            id="REL-SUBJ-1", entity_id="ENT-SUBJ", account_id="ACCT-SUBJ-1",
            role="OWNER", valid_from="2024-01-01T00:00:00Z",
        ),
        RelationshipRecord(
            id="REL-EXT-1", entity_id="ENT-EXT1", account_id="ACCT-EXT-1",
            role="OWNER", valid_from="2024-01-01T00:00:00Z",
        ),
        RelationshipRecord(
            id="REL-EXT-2", entity_id="ENT-EXT2", account_id="ACCT-EXT-2",
            role="OWNER", valid_from="2024-01-01T00:00:00Z",
        ),
    ]
    for aid, owner_eid in (extra_accounts or []):
        accounts.append(AccountRecord(id=aid, account_type="CHECKING", currency="USD"))
        relationships.append(
            RelationshipRecord(
                id=f"REL-{aid}", entity_id=owner_eid, account_id=aid,
                role="OWNER", valid_from="2024-01-01T00:00:00Z",
            )
        )
    return CanonicalLedger.build(
        namespace="smt_unit_test",
        entities=entities,
        accounts=accounts,
        relationships=relationships,
        transactions=txs,
        validate_references=True,
    )


def _make_no_sar_proposal(
    ledger: CanonicalLedger,
    *,
    subject_id: str = "ENT-SUBJ",
    cited_events: list[str] | None = None,
    extra_claims: Sequence[FactualClaim] | None = None,
    why_text: str | None = None,
) -> ProposedInvestigation:
    ev_ids = cited_events if cited_events is not None else sorted(
        tid for tid in ledger.transactions if ledger.eligibility(tid)[0]
    )
    claims: list[FactualClaim] = [
        ReconciliationStatusClaim(
            claim_id="CLM-REC",
            section="HOW",
            statement="Ledger reconciliation status is UNVERIFIED.",
            claimed_status="UNVERIFIED",
        )
    ]
    if extra_claims:
        claims.extend(extra_claims)
    return ProposedInvestigation(
        case_id="CASE-SMT-001",
        subject_id=subject_id,
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        typologies=[],
        proposer_model="untrusted-ai-triage-v1",
        cited_event_ids=ev_ids,
        cited_entity_ids=[subject_id],
        cited_account_ids=["ACCT-SUBJ-1"],
        factual_claims=claims,
        sections=NarrativeSections(
            who=f"Subject entity {subject_id} holding ACCT-SUBJ-1.",
            what="Reviewed posted transactions on subject account.",
            where="United States jurisdiction.",
            when="2026-04-01T00:00:00+00:00 to 2026-04-02T23:59:00+00:00 UTC.",
            why=why_text or "Autonomous triage proposes closing alert as verified benign payroll activity.",
            how="Deterministic ledger inspection.",
        ),
        contributors=["ai-agent-1"],
    )


def test_policy_ast_safe_parser_dos_bounds_and_rfc8785_digest() -> None:
    expr = parse_policy_expr(
        "(rapid_pass_through_outflow / total_inflow >= 0.85 WHERE total_inflow >= 25000 "
        "AND NOT verified_payroll) OR (high_risk_jurisdiction == true -> total_volume >= 5000)"
    )
    depth, nodes = ast_metrics(expr)
    assert depth <= MAX_AST_DEPTH and nodes <= MAX_AST_NODES

    # Zero-eval security: Python code injection, scientific notation, invalid identifiers rejected
    for bad in (
        "__import__('os').system('echo pwned')",
        "eval('1+1')",
        "total_volume >= 1e5",
        "total_volume >= -50",
        "tx_count >= 2.5",
        "rapid_pass_through_outflow / total_inflow >= 0.85 WHERE total_outflow >= 10",
        "unknown_metric >= 100",
        "",
    ):
        with pytest.raises((PolicyError, ValidationError, ValueError)):
            parse_policy_expr(bad)

    # AST depth DoS rejected cleanly
    deep_node: PolicyExpr = MetricComparison(metric="total_volume", op=">=", value="100")
    for _ in range(MAX_AST_DEPTH + 2):
        deep_node = NotExpr(child=deep_node)
    with pytest.raises(ValidationError):
        PolicyRule(
            rule_id="DOS-DEEP",
            effect="MANDATORY_ESCALATE",
            description="Too deep",
            condition=deep_node,
        )

    # AST node count DoS rejected cleanly
    wide_children: list[PolicyExpr] = [
        MetricComparison(metric="total_volume", op=">=", value=str(i)) for i in range(MAX_AST_NODES + 5)
    ]
    with pytest.raises(ValidationError):
        PolicyRule(
            rule_id="DOS-WIDE",
            effect="MANDATORY_ESCALATE",
            description="Too wide",
            condition=AllOfExpr(children=wide_children),
        )

    # RFC-8785 policy_digest stability & sensitivity to $0.01 or exempt registry changes
    p1 = us_bsa_institutional_policy_pack()
    p1_reloaded = BankPolicyPack.model_validate_json(p1.model_dump_json())
    assert p1.policy_digest() == p1_reloaded.policy_digest()
    assert len(p1.policy_digest()) == 64

    p2 = us_bsa_institutional_policy_pack(verified_payroll_entities=["ENT-PAYROLL-99"])
    assert p1.policy_digest() != p2.policy_digest()


@requires_smt
def test_z3_static_audit_prebuilt_packs_contradictions_dead_rules_and_statutory_bypass() -> None:
    # 1. All 3 prebuilt institutional packs MUST be formally contradiction-free & preserve statutory floor
    for pack in (
        us_bsa_institutional_policy_pack(),
        baas_sponsor_bank_policy_pack(),
        amlworld_tuned_policy_pack(),
    ):
        audit = verify_policy_pack_smt(pack)
        assert audit.passed is True, audit.to_dict()
        assert audit.status == "PASSED"
        assert audit.floor_preserved_proof is True
        assert audit.contradictions == []
        assert audit.statutory_floor_bypasses == []
        assert audit.dead_rules == []

    # 2. Contradiction fault injection (MANDATORY_ESCALATE overlaps AUTO_EXEMPT)
    contradictory = BankPolicyPack(
        policy_id="fault-contradiction",
        policy_version="1.0",
        rules=[
            PolicyRule(
                rule_id="ESC-HIGH-VOL",
                effect="MANDATORY_ESCALATE",
                description="Escalate volume >= 50000",
                condition=parse_policy_expr("total_volume >= 50000"),
            ),
            PolicyRule(
                rule_id="EXEMPT-MERCHANT",
                effect="AUTO_EXEMPT",
                description="Exempt verified merchant up to 100000 (BUG: overlaps >=50000!)",
                condition=parse_policy_expr("verified_merchant AND total_volume <= 100000"),
            ),
        ],
    )
    c_audit = verify_policy_pack_smt(contradictory)
    assert c_audit.passed is False
    assert c_audit.status == "FAILED"
    assert len(c_audit.contradictions) == 1
    ce = c_audit.contradictions[0].counterexample
    assert ce is not None
    assert Decimal(ce["metrics"]["total_volume"]) >= Decimal("50000")
    assert Decimal(ce["metrics"]["total_volume"]) <= Decimal("100000")
    assert ce["attributes"].get("verified_merchant") is True

    # 3. Dead / unreachable rule fault injection (mathematically impossible under accounting axioms)
    dead_pack = BankPolicyPack(
        policy_id="fault-dead-rule",
        policy_version="1.0",
        structuring_min_amount="9000",
        structuring_max_amount="9999.99",
        rules=[
            PolicyRule(
                rule_id="DEAD-IMPOSSIBLE-STRUCTURING",
                effect="MANDATORY_ESCALATE",
                description="Impossible: >=4 sub-CTR transfers (>=36k) while total_volume <= 20000",
                condition=parse_policy_expr("rolling_48h_structuring_count >= 4 AND total_volume <= 20000"),
            ),
        ],
    )
    d_audit = verify_policy_pack_smt(dead_pack)
    assert d_audit.passed is False
    assert len(d_audit.dead_rules) == 1
    assert d_audit.dead_rules[0].unsat_core is not None
    assert len(d_audit.dead_rules[0].unsat_core) >= 2

    # 4. Statutory floor bypass fault injection
    bypass_pack = BankPolicyPack(
        policy_id="fault-statutory-bypass",
        policy_version="1.0",
        rules=[
            PolicyRule(
                rule_id="FLOOR-CTR-STRUCTURING",
                effect="STATUTORY_FLOOR",
                description="Statutory floor: >=3 sub-CTR transfers totaling >=27000",
                condition=parse_policy_expr(
                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 27000"
                ),
            ),
            PolicyRule(
                rule_id="EXEMPT-UNSAFE-PAYROLL",
                effect="AUTO_EXEMPT",
                description="BUG: forgets rolling_48h_structuring_count == 0 guard!",
                condition=parse_policy_expr("verified_payroll AND total_volume <= 100000"),
            ),
        ],
    )
    b_audit = verify_policy_pack_smt(bypass_pack)
    assert b_audit.passed is False
    assert b_audit.floor_preserved_proof is False
    assert len(b_audit.statutory_floor_bypasses) == 1
    b_ce = b_audit.statutory_floor_bypasses[0].counterexample
    assert b_ce is not None
    assert b_ce["metrics"]["rolling_48h_structuring_count"] >= 3
    assert b_ce["attributes"].get("verified_payroll") is True


@requires_smt
def test_z3_policy_regression_diff_detects_equivalent_stricter_and_relaxation() -> None:
    base = BankPolicyPack(
        policy_id="policy-base",
        policy_version="1.0",
        rules=[
            PolicyRule(
                rule_id="ESC-PASSTHROUGH",
                effect="MANDATORY_ESCALATE",
                description=">=85% pass-through over >=25000",
                condition=parse_policy_expr(
                    "rapid_pass_through_outflow / total_inflow >= 0.85 WHERE total_inflow >= 25000"
                ),
            )
        ],
    )
    # Semantically equivalent rewrite (different rule_id, identical QF_LIA semantics)
    equiv = BankPolicyPack(
        policy_id="policy-equiv",
        policy_version="1.1",
        rules=[
            PolicyRule(
                rule_id="ESC-PT-RENAMED",
                effect="MANDATORY_ESCALATE",
                description="Same condition",
                condition=RatioComparison(
                    numerator="rapid_pass_through_outflow",
                    denominator="total_inflow",
                    op=">=",
                    threshold="0.8500",
                    min_denominator="25000.00",
                ),
            )
        ],
    )
    d_eq = check_policy_regression_smt(base, equiv)
    assert d_eq.status == "EQUIVALENT"
    assert d_eq.semantically_equivalent is True
    assert d_eq.regression_detected is False

    # Strictly tighter candidate ($20k floor catches everything $25k catches plus [$20k, $25k))
    stricter = BankPolicyPack(
        policy_id="policy-stricter",
        policy_version="1.2",
        rules=[
            PolicyRule(
                rule_id="ESC-PASSTHROUGH",
                effect="MANDATORY_ESCALATE",
                description=">=85% pass-through over >=20000",
                condition=parse_policy_expr(
                    "rapid_pass_through_outflow / total_inflow >= 0.85 WHERE total_inflow >= 20000"
                ),
            )
        ],
    )
    d_strict = check_policy_regression_smt(base, stricter)
    assert d_strict.status == "STRICTER_ONLY"
    assert d_strict.regression_detected is False
    assert d_strict.tightening_witness is not None
    assert Decimal("20000") <= Decimal(d_strict.tightening_witness["metrics"]["total_inflow"]) < Decimal("25000")

    # Regressive / loosened candidate ($30k floor drops coverage on [$25k, $30k))
    loosened = BankPolicyPack(
        policy_id="policy-loosened",
        policy_version="1.3",
        rules=[
            PolicyRule(
                rule_id="ESC-PASSTHROUGH",
                effect="MANDATORY_ESCALATE",
                description=">=85% pass-through over >=30000",
                condition=parse_policy_expr(
                    "rapid_pass_through_outflow / total_inflow >= 0.85 WHERE total_inflow >= 30000"
                ),
            )
        ],
    )
    d_reg = check_policy_regression_smt(base, loosened)
    assert d_reg.status == "REGRESSION_DETECTED"
    assert d_reg.regression_detected is True
    assert d_reg.relaxation_counterexample is not None
    assert Decimal("25000") <= Decimal(d_reg.relaxation_counterexample["metrics"]["total_inflow"]) < Decimal("30000")


@requires_smt
def test_ratio_zero_over_zero_guard_and_exact_single_cent_precision() -> None:
    pack = us_bsa_institutional_policy_pack()
    pol = VerificationPolicy(
        counterfactual=CounterfactualPolicy(enabled=False),
        bank_policy_pack=pack,
    )

    # 1. Zero inflow / zero outflow MUST NOT trigger 0/0 false positive on ratio rule
    empty_ledger = _make_simple_ledger(txs=[])
    empty_prop = _make_no_sar_proposal(empty_ledger, cited_events=[])
    res_zero = verify_investigation(empty_prop, empty_ledger, policy=pol)
    assert res_zero.passed is True, res_zero.violations
    assert res_zero.smt_status == "SAT"

    # 2. Exact $0.01 boundary below 85% of $25,000 ($21,249.99 / $25,000 = 0.8499996 < 0.85) -> PASSES
    tx_below = [
        TransactionRecord(
            id="TX-IN-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="25000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-OUT-1", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="21249.99", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
        ),
    ]
    ledger_below = _make_simple_ledger(txs=tx_below)
    res_below = verify_investigation(_make_no_sar_proposal(ledger_below), ledger_below, policy=pol)
    assert res_below.passed is True, res_below.violations
    assert res_below.smt_status == "SAT"

    # 3. Exact $0.01 boundary AT 85% of $25,000 ($21,250.00 / $25,000 = 0.8500000 >= 0.85) -> REFUTED UNSAT
    tx_exact = [
        tx_below[0],
        TransactionRecord(
            id="TX-OUT-1", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="21250.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
        ),
    ]
    ledger_exact = _make_simple_ledger(txs=tx_exact)
    res_exact = verify_investigation(_make_no_sar_proposal(ledger_exact), ledger_exact, policy=pol)
    assert res_exact.passed is False
    assert res_exact.smt_status == "UNSAT"
    assert any(v.code == "SMT_POLICY_VIOLATION" for v in res_exact.violations)
    assert "policy:BSA-ESC-RAPID-PASSTHROUGH" in res_exact.smt_unsat_core
    # Minimal UNSAT core MUST NOT include unrelated non-violating rules
    assert "statutory:BSA-FLOOR-STRUCTURING" not in res_exact.smt_unsat_core

    # 4. Untrusted LLM prose CANNOT self-certify verified_payroll (only BankPolicyPack registry grants it)
    assert "verified benign payroll" in _make_no_sar_proposal(ledger_exact).sections.why
    assert res_exact.passed is False
    # Now register ENT-SUBJ in BankPolicyPack.verified_payroll_entities -> safe harbor applies cleanly
    pack_with_payroll = us_bsa_institutional_policy_pack(verified_payroll_entities=["ENT-SUBJ"])
    pol_payroll = VerificationPolicy(
        counterfactual=CounterfactualPolicy(enabled=False),
        bank_policy_pack=pack_with_payroll,
    )
    res_payroll = verify_investigation(_make_no_sar_proposal(ledger_exact), ledger_exact, policy=pol_payroll)
    assert res_payroll.passed is True, res_payroll.violations
    assert res_payroll.policy_digest == pack_with_payroll.policy_digest()


@requires_smt
def test_ubo_01_subset_witness_synthesis_truncation_and_high_risk_counterparty_blind_detection() -> None:
    # UBO ENT-SUBJ owns 2 accounts (ACCT-SUBJ-1 and ACCT-SUBJ-2).
    # 3 transfers across the 2 accounts inside 48h sum to EXACTLY $10,000.01 (3400.00 + 3300.00 + 3300.01),
    # while a 4th distractor transfer is 5 days later.
    txs = [
        TransactionRecord(
            id="TX-UBO-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="3400.00", currency="USD", event_at="2026-04-01T08:00:00Z", posted_at="2026-04-01T08:00:00Z",
        ),
        TransactionRecord(
            id="TX-UBO-2", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-2",
            amount="3300.00", currency="USD", event_at="2026-04-01T14:00:00Z", posted_at="2026-04-01T14:00:00Z",
        ),
        TransactionRecord(
            id="TX-UBO-3", event_type="TRANSFER", source_account_id="ACCT-EXT-2", target_account_id="ACCT-SUBJ-2",
            amount="3300.01", currency="USD", event_at="2026-04-02T09:00:00Z", posted_at="2026-04-02T09:00:00Z",
        ),
        TransactionRecord(
            id="TX-DIST-OUTSIDE", event_type="TRANSFER", source_account_id="ACCT-EXT-2", target_account_id="ACCT-SUBJ-1",
            amount="3500.00", currency="USD", event_at="2026-04-10T09:00:00Z", posted_at="2026-04-10T09:00:00Z",
        ),
    ]
    ledger = _make_simple_ledger(
        txs=txs,
        extra_accounts=[("ACCT-SUBJ-2", "ENT-SUBJ")],
        counterparty_country="KP",  # High-risk counterparty NOT cited in proposal.cited_entity_ids!
    )
    pack = us_bsa_institutional_policy_pack()
    prop = _make_no_sar_proposal(ledger)
    pol = VerificationPolicy(counterfactual=CounterfactualPolicy(enabled=False), bank_policy_pack=pack)
    res = verify_investigation(prop, ledger, policy=pol)
    assert res.passed is False
    assert res.smt_status == "WITNESS_VIOLATION"
    assert res.smt_witness_event_ids == ["TX-UBO-1", "TX-UBO-2", "TX-UBO-3"]
    assert any(v.code == "SMT_POLICY_VIOLATION" for v in res.violations)

    # Exact $0.01 lower ($10,000.00) MUST NOT falsely trigger min_subset_total="10000.01"
    txs_below = [*txs[:2], TransactionRecord(
        id="TX-UBO-3", event_type="TRANSFER", source_account_id="ACCT-EXT-2", target_account_id="ACCT-SUBJ-2",
        amount="3300.00", currency="USD", event_at="2026-04-02T09:00:00Z", posted_at="2026-04-02T09:00:00Z",
    ), txs[3]]
    ledger_below = _make_simple_ledger(txs=txs_below, extra_accounts=[("ACCT-SUBJ-2", "ENT-SUBJ")])
    res_below = verify_investigation(_make_no_sar_proposal(ledger_below), ledger_below, policy=pol)
    assert res_below.passed is True, res_below.violations

    # Bounded subset candidate truncation MUST fail closed (`SMT_SOLVER_UNKNOWN_ESCALATE`)
    pol_trunc = VerificationPolicy(
        counterfactual=CounterfactualPolicy(enabled=False),
        bank_policy_pack=pack,
        smt_config=SMTConfig(max_subset_candidates=2),  # 4 candidates > 2, no witness possible -> fail closed!
    )
    res_trunc = verify_investigation(_make_no_sar_proposal(ledger_below), ledger_below, policy=pol_trunc)
    assert res_trunc.passed is False
    assert res_trunc.smt_status == "UNKNOWN_ESCALATE"
    assert any(v.code == "SMT_SOLVER_UNKNOWN_ESCALATE" for v in res_trunc.violations)

    # High-risk counterparty country ('KP') MUST be detected from pinned ledger even when LLM omits it from cited_entity_ids
    baas_pack = baas_sponsor_bank_policy_pack()
    baas_pol = VerificationPolicy(counterfactual=CounterfactualPolicy(enabled=False), bank_policy_pack=baas_pack)
    res_hr = verify_investigation(_make_no_sar_proposal(ledger), ledger, policy=baas_pol)
    assert res_hr.passed is False
    assert "policy:BAAS-ESC-HIGH-RISK-CORRIDOR" in res_hr.smt_unsat_core


@requires_smt
def test_minimal_unsat_core_repair_pass_at_2_and_forced_rlimit_fail_closed() -> None:
    txs = [
        TransactionRecord(
            id="TX-IN-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="30000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-OUT-1", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="28500.00", currency="USD", event_at="2026-04-01T14:00:00Z", posted_at="2026-04-01T14:00:00Z",
        ),
    ]
    ledger = _make_simple_ledger(txs=txs)
    pack = us_bsa_institutional_policy_pack()
    pol = VerificationPolicy(counterfactual=CounterfactualPolicy(enabled=False), bank_policy_pack=pack)

    bad_nosar = _make_no_sar_proposal(ledger)
    captured_prompts: list[str] = []

    def repair_proposer(attempt: int, fb: RepairFeedback | None) -> ProposedInvestigation:
        if attempt == 1:
            return bad_nosar
        assert fb is not None
        assert fb.policy_digest == pack.policy_digest()
        assert "policy:BSA-ESC-RAPID-PASSTHROUGH" in fb.smt_unsat_core
        captured_prompts.append(fb.to_prompt_text())
        return apply_deterministic_repair_directives(bad_nosar, ledger, fb)

    run = verify_and_repair(repair_proposer, ledger, max_retries=3, policy=pol)
    assert run.succeeded is True
    assert run.attempts_used == 2
    assert run.repaired is True
    assert run.proposal is not None
    assert run.proposal.disposition == "SAR_ESCALATION_DRAFT"
    assert "Minimal Z3 UNSAT core" in captured_prompts[0]
    assert pack.policy_digest() in captured_prompts[0]

    # NoThresholdBreachClaim contradiction produces surgical claim-level UNSAT core
    bad_claim_prop = run.proposal.model_copy(deep=True)
    bad_claim_prop.factual_claims = [
        *bad_claim_prop.factual_claims,
        NoThresholdBreachClaim(
            claim_id="CLM-CAP",
            section="WHY",
            statement="Volume did not exceed $10,000.",
            account_ids=["ACCT-SUBJ-1"],
            currency="USD",
            window_start_utc="2026-04-01T00:00:00Z",
            window_end_utc="2026-04-02T00:00:00Z",
            max_claimed_volume="10000",
        ),
    ]
    res_claim = verify_investigation(bad_claim_prop, ledger, policy=pol)
    assert res_claim.passed is False
    assert any(lbl.startswith("claim:CLM-CAP:") for lbl in res_claim.smt_unsat_core)

    # Deterministic rlimit=1 fail-closed -> MUST return UNKNOWN_ESCALATE (0.0% fail-open!)
    pol_rlimit = VerificationPolicy(
        counterfactual=CounterfactualPolicy(enabled=False),
        bank_policy_pack=pack,
        smt_config=SMTConfig(rlimit=1, timeout_ms=500),
    )
    res_unk = verify_investigation(bad_nosar, ledger, policy=pol_rlimit)
    assert res_unk.passed is False
    assert res_unk.smt_status == "UNKNOWN_ESCALATE"
    assert any(v.code == "SMT_SOLVER_UNKNOWN_ESCALATE" for v in res_unk.violations)

    # Static audit under rlimit=1 also fails closed
    sa_unk = verify_policy_pack_smt(pack, config=SMTConfig(rlimit=1, timeout_ms=500))
    assert sa_unk.passed is False
    assert sa_unk.status == "UNKNOWN_FAIL_CLOSED"
    assert sa_unk.floor_preserved_proof is False


@requires_smt
def test_z3_4_thread_parallel_concurrency_isolated_contexts() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    nosar = clean.model_copy(deep=True)
    nosar.disposition = "AUTO_DISPOSITION_NO_SAR"
    nosar.classification = "PRE_SAR_INVESTIGATION"
    pack = amlworld_tuned_policy_pack()
    pol = VerificationPolicy(counterfactual=CounterfactualPolicy(enabled=False), bank_policy_pack=pack)

    def _worker(i: int) -> tuple[bool, str | None, bool]:
        r1 = verify_investigation(clean if i % 2 == 0 else nosar, case.ledger, policy=pol)
        sa = verify_policy_pack_smt(pack)
        return r1.passed, r1.smt_status, sa.passed

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_worker, range(16)))

    for idx, (passed, st, sa_ok) in enumerate(outcomes):
        assert sa_ok is True
        if idx % 2 == 0:
            assert passed is True and st == "SAT"
        else:
            assert passed is False and st == "UNSAT"


@requires_smt
def test_policy_digest_pinning_tamper_detection_cli_and_sidecar_roundtrip(tmp_path: Path) -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    pack = us_bsa_institutional_policy_pack()
    tampered_pack = us_bsa_institutional_policy_pack(verified_payroll_entities=["ENT-TAMPERED"])
    assert pack.policy_digest() != tampered_pack.policy_digest()

    compiler = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-smt-bundle-log", log_signer)

    # 1. Compile bundle with pinned BankPolicyPack
    pol = VerificationPolicy(bank_policy_pack=pack)
    bundle = compile_signed_bundle(clean, case.ledger, compiler, policy=pol, transparency_log=tlog)
    assert bundle.policy_digest == pack.policy_digest()
    assert bundle.manifest["verification"]["policy_digest"] == pack.policy_digest()
    assert bundle.audit_receipt["policy_digest"] == pack.policy_digest()
    assert bundle.signatures["policy_digest"] == pack.policy_digest()

    # Zero-PII selective disclosure of policy_digest bound to SCITT log
    sd_proof = create_selective_disclosure(
        bundle.bundle_id,
        bundle.claim_tree,
        ["policy_digest", "verification_status"],
        scitt_leaf_payload=bundle.audit_receipt,
        scitt_inclusion_proof=bundle.scitt_inclusion_proof,
    )
    sd_ok, sd_errs = verify_selective_disclosure(
        sd_proof,
        expected_field_root=bundle.field_merkle_root,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert sd_ok, sd_errs
    assert any(d.field_name == "policy_digest" and d.value == pack.policy_digest() for d in sd_proof.disclosed_fields)

    zpath = write_bundle_zip(bundle, tmp_path / "policy_pinned.zip")
    ok_rep = verify_bundle_zip(
        zpath,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        policy_pack=pack,
        require_scitt=True,
    )
    assert ok_rep.verified is True, ok_rep.errors
    assert ok_rep.policy_status == "VERIFIED"
    assert ok_rep.policy_digest == pack.policy_digest()

    # Tamper 1: verify with altered policy pack -> MUST FAIL
    bad_pack_rep = verify_bundle_zip(
        zpath,
        compiler_public_key_pem=compiler.public_key_pem(),
        policy_pack=tampered_pack,
    )
    assert bad_pack_rep.verified is False
    assert bad_pack_rep.policy_status == "FAILED"

    # Tamper 2: mutate policy_digest in audit_receipt.json -> MUST FAIL
    forged_rcpt = json.loads(bundle.audit_receipt_bytes.decode("utf-8"))
    forged_rcpt["policy_digest"] = "0" * 64
    bad_rcpt_rep = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        audit_receipt_bytes=canonical_json(forged_rcpt),
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    assert bad_rcpt_rep.verified is False
    assert bad_rcpt_rep.policy_status == "FAILED"

    # 2. CLI `policy-check`, `verify-proposal --policy-pack`, `compile --policy-pack`, `verify-bundle --policy-pack`
    pack_path = tmp_path / "pack.json"
    bad_pack_path = tmp_path / "bad_pack.json"
    ledger_path = tmp_path / "ledger.json"
    prop_path = tmp_path / "proposal.json"
    keys_dir = tmp_path / "keys"
    cli_zip = tmp_path / "cli_policy.zip"

    pack_path.write_text(pack.model_dump_json(indent=2), encoding="utf-8")
    # Build a loosened pack for CLI regression diff test
    relaxed = pack.model_copy(deep=True)
    relaxed.rules = [r for r in relaxed.rules if r.rule_id != "BSA-ESC-RAPID-PASSTHROUGH"]
    bad_pack_path.write_text(relaxed.model_dump_json(indent=2), encoding="utf-8")
    ledger_path.write_text(json.dumps(case.ledger.to_dict()), encoding="utf-8")
    prop_path.write_text(clean.model_dump_json(), encoding="utf-8")

    assert cli_main(["policy-check", "--policy-pack", str(pack_path)]) == 0
    assert cli_main(["policy-check", "--policy-pack", str(bad_pack_path), "--diff-against", str(pack_path)]) == 1
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "comp"]) == 0
    assert cli_main(["verify-proposal", "--ledger", str(ledger_path), "--proposal", str(prop_path), "--policy-pack", str(pack_path)]) == 0
    assert cli_main([
        "compile", "--ledger", str(ledger_path), "--proposal", str(prop_path),
        "--key", str(keys_dir / "comp.pem"), "--out", str(cli_zip), "--policy-pack", str(pack_path),
    ]) == 0
    assert cli_main([
        "verify-bundle", "--bundle", str(cli_zip),
        "--compiler-pub", str(keys_dir / "comp.pub.pem"), "--policy-pack", str(pack_path),
    ]) == 0
    assert cli_main([
        "verify-bundle", "--bundle", str(cli_zip),
        "--compiler-pub", str(keys_dir / "comp.pub.pem"), "--policy-pack", str(bad_pack_path),
    ]) == 1

    # 3. FastAPI Sidecar `POST /v1/policy/check` & policy-pinned `/v1/verify`, `/v1/verify-disposition`, `/v1/compile`, `/v1/verify-bundle`
    app = create_sidecar_app()
    client = TestClient(app)
    assert client.get("/health").json()["smt_available"] is True

    pc_ok = client.post("/v1/policy/check", json={"policy_pack": pack.canonical_dict()})
    assert pc_ok.status_code == 200
    assert pc_ok.json()["static_audit"]["passed"] is True

    pc_diff = client.post(
        "/v1/policy/check",
        json={"policy_pack": relaxed.canonical_dict(), "baseline_policy_pack": pack.canonical_dict()},
    )
    assert pc_diff.status_code == 200
    assert pc_diff.json()["regression_diff"]["regression_detected"] is True

    pc_bad = client.post("/v1/policy/check", json={"policy_pack": {"invalid": True}})
    assert pc_bad.status_code == 400

    # Sidecar DoS protection: reject excessive caller-supplied smt_rlimit / smt_timeout_ms
    pc_dos = client.post(
        "/v1/policy/check",
        json={"policy_pack": pack.canonical_dict(), "smt_rlimit": 999_999_999, "smt_timeout_ms": 600_000},
    )
    assert pc_dos.status_code == 422

    v_ok = client.post(
        "/v1/verify",
        json={"ledger": case.ledger.to_dict(), "proposal": clean.model_dump(), "policy_pack": pack.canonical_dict()},
    )
    assert v_ok.status_code == 200
    assert v_ok.json()["passed"] is True
    assert v_ok.json()["policy_digest"] == pack.policy_digest()

    nosar = clean.model_copy(deep=True)
    nosar.disposition = "AUTO_DISPOSITION_NO_SAR"
    nosar.classification = "PRE_SAR_INVESTIGATION"
    vd = client.post(
        "/v1/verify-disposition",
        json={"ledger": case.ledger.to_dict(), "proposal": nosar.model_dump(), "policy_pack": pack.canonical_dict()},
    )
    assert vd.status_code == 200
    assert vd.json()["passed"] is False
    assert len(vd.json()["smt_unsat_core"]) >= 1

    comp = client.post(
        "/v1/compile",
        json={"ledger": case.ledger.to_dict(), "proposal": clean.model_dump(), "policy_pack": pack.canonical_dict()},
    )
    assert comp.status_code == 200
    cbody = comp.json()
    assert cbody["policy_digest"] == pack.policy_digest()
    vb = client.post(
        "/v1/verify-bundle",
        json={
            "narrative_b64": cbody["narrative_b64"],
            "manifest_b64": cbody["manifest_b64"],
            "signatures_b64": cbody["signatures_b64"],
            "fincen_xml_b64": cbody["fincen_xml_b64"],
            "audit_receipt_b64": cbody["audit_receipt_b64"],
            "policy_pack": pack.canonical_dict(),
        },
    )
    assert vb.status_code == 200
    assert vb.json()["verified"] is True
    assert vb.json()["policy_status"] == "VERIFIED"

    # Mismatched policy_pack on /v1/verify-bundle fails cleanly
    vb_bad = client.post(
        "/v1/verify-bundle",
        json={
            "narrative_b64": cbody["narrative_b64"],
            "manifest_b64": cbody["manifest_b64"],
            "signatures_b64": cbody["signatures_b64"],
            "fincen_xml_b64": cbody["fincen_xml_b64"],
            "audit_receipt_b64": cbody["audit_receipt_b64"],
            "policy_pack": tampered_pack.canonical_dict(),
        },
    )
    assert vb_bad.status_code == 200
    assert vb_bad.json()["verified"] is False
    assert vb_bad.json()["policy_status"] == "FAILED"
    assert base64.b64decode(cbody["manifest_b64"])


def test_core_4dep_purity_without_z3_subprocess() -> None:
    """Verify core argus-verify runs 100% cleanly when `z3` is absent and raises SMTUnavailableError."""
    script = r"""
import sys

class _BlockZ3:
    def find_spec(self, fullname, path, target=None):
        if fullname == "z3" or fullname.startswith("z3."):
            raise ModuleNotFoundError("No module named 'z3' (blocked for 4-dep purity test)")
        return None

sys.meta_path.insert(0, _BlockZ3())

import argus_verify
from argus_verify import (
    Ed25519Signer,
    SMTUnavailableError,
    VerificationPolicy,
    compile_signed_bundle,
    generate_synthetic_amlworld_suite,
    us_bsa_institutional_policy_pack,
    verify_bundle_files,
    verify_investigation,
    verify_policy_pack_smt,
)
from benchmarks.amlworld_benchmark import build_clean_proposal

assert "z3" not in sys.modules
assert argus_verify.__version__ == "1.1.0"

# Pure-Python BankPolicyPack construction & RFC-8785 digest work with ZERO Z3
pack = us_bsa_institutional_policy_pack()
assert len(pack.policy_digest()) == 64

# Core verification + Ed25519 compilation + offline audit work with ZERO Z3
cases = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=2)
lats = []
signer = Ed25519Signer.generate()
for c in cases:
    prop = build_clean_proposal(c)
    res = verify_investigation(prop, c.ledger)
    assert res.passed, res.violations
    assert res.smt_status is None
    lats.append(res.duration_ms)

bundle = compile_signed_bundle(build_clean_proposal(cases[0]), cases[0].ledger, signer)
audit = verify_bundle_files(
    narrative_bytes=bundle.narrative_bytes,
    manifest_bytes=bundle.manifest_bytes,
    signatures_bytes=bundle.signatures_bytes,
    fincen_xml_bytes=bundle.fincen_xml_bytes,
    compiler_public_key_pem=signer.public_key_pem(),
)
assert audit.verified, audit.errors

lats.sort()
p99 = lats[min(len(lats) - 1, int(round(0.99 * (len(lats) - 1))))]
assert len(lats) == len(cases) == 10
assert all(lat >= 0.0 for lat in lats)
assert p99 >= lats[0] >= 0.0

# Requesting Z3 SMT MUST raise SMTUnavailableError (never silently bypass!)
try:
    verify_policy_pack_smt(pack)
    raise AssertionError("Expected SMTUnavailableError")
except SMTUnavailableError:
    pass

try:
    verify_investigation(build_clean_proposal(cases[0]), cases[0].ledger, policy=VerificationPolicy(bank_policy_pack=pack))
    raise AssertionError("Expected SMTUnavailableError")
except SMTUnavailableError:
    pass

assert "z3" not in sys.modules
print(f"CORE_4DEP_OK p99_ms={p99:.3f}")
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "CORE_4DEP_OK" in proc.stdout


def test_genius_act_6_decimal_stablecoin_and_agentic_rails_plus_statutory_citations() -> None:
    pack = us_bsa_institutional_policy_pack()
    citations = {r.rule_id: (r.citation or "") for r in pack.rules}
    assert "FIN-2026-A001" not in " ".join(citations.values())
    assert "31 CFR § 1020.320(a)(2)(ii)–(iii)" in citations["BSA-ESC-LAYERING-CHAIN"]
    assert "31 CFR § 1020.320(a)(2)(ii)–(iii)" in citations["BSA-ESC-SCATTER-GATHER"]

    rails = ("usdc", "pyusd", "acp", "mpp", "x402", "upi", "rtp")
    txs = [
        TransactionRecord(
            id=f"TX-RAIL-{idx}",
            event_type="TRANSFER",
            source_account_id="ACCT-EXT-1",
            target_account_id="ACCT-SUBJ-1",
            amount="1000.123456",
            currency="USDC",
            event_at=f"2026-04-01T10:{idx:02d}:00Z",
            posted_at=f"2026-04-01T10:{idx:02d}:00Z",
            payment_format=rail,
        )
        for idx, rail in enumerate(rails, 1)
    ]
    ledger = CanonicalLedger.build(
        namespace="genius_6dec_rails",
        entities=[
            EntityRecord(id="ENT-SUBJ", entity_type="BUSINESS", name="Agentic Treasury LLC", country="US"),
            EntityRecord(id="ENT-EXT-1", entity_type="BUSINESS", name="PPSI Sender", country="US"),
        ],
        accounts=[
            AccountRecord(id="ACCT-SUBJ-1", account_type="STABLECOIN", currency="USDC"),
            AccountRecord(id="ACCT-EXT-1", account_type="STABLECOIN", currency="USDC"),
        ],
        relationships=[
            RelationshipRecord(
                id="REL-1", entity_id="ENT-SUBJ", account_id="ACCT-SUBJ-1",
                role="OWNER", valid_from="2025-01-01T00:00:00Z",
            ),
        ],
        transactions=txs,
    )
    prop = _make_no_sar_proposal(ledger)
    snaps = extract_subject_policy_metrics(prop, ledger, pack)
    usdc_snap = snaps["USDC"]
    assert usdc_snap.metrics["eft_rail_count"] == 7
    assert usdc_snap.metrics["eft_rail_volume"] == Decimal("7000.864192")
    assert usdc_snap.metrics["total_inflow"] == Decimal("7000.864192")
    assert usdc_snap.attributes["has_crypto_activity"] is True
