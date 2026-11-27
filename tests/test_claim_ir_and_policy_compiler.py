"""Comprehensive Zero-Mock Layer-1 Verification Tests:
Zero-Token Policy-Compiler, ClaimIR & Cyrus Omar TypedHoles (MLRO),
Bidirectional Z3 Kernel, 3-Tier Deontic Lattice, Multi-Currency FX,
FIFO Pass-Through Conservation, Temporal Ownership, Semantic Prose Closure,
and Surviving-Mutant Killers (M01, M03, M04, M05, M13b, M14).
"""
from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from decimal import Decimal
from pathlib import Path
from typing import Literal

import pytest
from pydantic import ValidationError

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.bundle import (
    compile_signed_bundle,
    sign_approval_envelope,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    ClaimIRError,
    EventLegBinding,
    FlowChainBinding,
    StructuredExclusion,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_claims,
    compile_claim_ir_to_sections,
)
from argus_verify.completeness import (
    CompletenessPolicy,
    CounterfactualPolicy,
    resolve_subject_accounts,
)
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
)
from argus_verify.policy import (
    BankPolicyPack,
    PolicyRule,
    _rapid_pass_through_outflow,
    amlworld_tuned_policy_pack,
    extract_subject_policy_metrics,
    parse_policy_expr,
    resolve_ubo_cluster_accounts,
    us_bsa_institutional_policy_pack,
)
from argus_verify.policy_compiler import (
    MAX_SOP_BYTES,
    PolicyCompilationError,
    compile_policy_from_csv,
    compile_policy_from_json,
    compile_policy_from_yaml,
    compile_sop_policy,
)
from argus_verify.proposer import (
    FactualClaim,
    NarrativeSections,
    ProposedInvestigation,
    ReconciliationStatusClaim,
    SumByCurrencyClaim,
)
from argus_verify.prose_ast import audit_prose_directions, compile_grounded_prose, scan_unicode_smuggling
from argus_verify.repair import (
    RepairFeedback,
    apply_deterministic_repair_directives,
    build_repair_feedback,
    verify_and_repair,
)
from argus_verify.smt_policy import (
    SMTConfig,
    check_policy_regression_smt,
    is_smt_available,
    verify_policy_pack_smt,
    verify_proposal_with_policy_smt,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal

requires_smt = pytest.mark.skipif(not is_smt_available(), reason="z3-solver not installed")


def _build_basic_ledger(
    *,
    txs: list[TransactionRecord],
    subject_country: str | None = "US",
    counterparty_country: str | None = "US",
    subject_name: str = "Apex Trading 00 LLC",
    ext1_name: str = "Depositor 0 Corp",
    ext2_name: str = "Receiver Two Inc",
    extra_accounts: list[tuple[str, str, str, str | None]] | None = None,
    extra_entities: list[EntityRecord] | None = None,
    subject_currency: str = "USD",
) -> CanonicalLedger:
    entities = [
        EntityRecord(id="ENT-SUBJ", entity_type="BUSINESS", name=subject_name, country=subject_country),
        EntityRecord(id="ENT-EXT1", entity_type="BUSINESS", name=ext1_name, country=counterparty_country),
        EntityRecord(id="ENT-EXT2", entity_type="BUSINESS", name=ext2_name, country="US"),
        *(extra_entities or []),
    ]
    accounts = [
        AccountRecord(id="ACCT-SUBJ-1", account_type="CHECKING", currency=subject_currency),
        AccountRecord(id="ACCT-EXT-1", account_type="CHECKING", currency=subject_currency),
        AccountRecord(id="ACCT-EXT-2", account_type="CHECKING", currency=subject_currency),
    ]
    relationships = [
        RelationshipRecord(
            id="REL-SUBJ-1", entity_id="ENT-SUBJ", account_id="ACCT-SUBJ-1",
            role="OWNER", valid_from="2020-01-01T00:00:00Z",
        ),
        RelationshipRecord(
            id="REL-EXT-1", entity_id="ENT-EXT1", account_id="ACCT-EXT-1",
            role="OWNER", valid_from="2020-01-01T00:00:00Z",
        ),
        RelationshipRecord(
            id="REL-EXT-2", entity_id="ENT-EXT2", account_id="ACCT-EXT-2",
            role="OWNER", valid_from="2020-01-01T00:00:00Z",
        ),
    ]
    for idx, (aid, eid, vfrom, vto) in enumerate(extra_accounts or [], 1):
        accounts.append(AccountRecord(id=aid, account_type="CHECKING", currency=subject_currency))
        relationships.append(
            RelationshipRecord(
                id=f"REL-X-{idx}",
                entity_id=eid,
                account_id=aid,
                role="CONTROLLING_PERSON",
                valid_from=vfrom,
                valid_to=vto,
            )
        )
    return CanonicalLedger.build(
        namespace="layer1_test_bank",
        entities=entities,
        accounts=accounts,
        relationships=relationships,
        transactions=txs,
    )


def _make_proposal(
    ledger: CanonicalLedger,
    *,
    disposition: str = "AUTO_DISPOSITION_NO_SAR",
    cited_ids: list[str] | None = None,
    declared_start: str | None = None,
    declared_end: str | None = None,
    excluded_explanations: dict[str, str] | None = None,
    structured_exclusions: list[StructuredExclusion] | None = None,
    typed_holes: list[TypedHole] | None = None,
    contributors: list[str] | None = None,
) -> ProposedInvestigation:
    elig_ids = cited_ids if cited_ids is not None else sorted(
        tid for tid in ledger.transactions if ledger.eligibility(tid)[0]
    )
    by_cur: dict[str, Decimal] = {}
    cnt_by_cur: dict[str, int] = {}
    for tid in elig_ids:
        tx = ledger.transactions[tid]
        by_cur[tx.currency] = by_cur.get(tx.currency, Decimal("0")) + ledger.net_amount(tid)
        cnt_by_cur[tx.currency] = cnt_by_cur.get(tx.currency, 0) + 1
    claims: list[FactualClaim] = []
    for idx, (cur, tot) in enumerate(sorted(by_cur.items()), 1):
        cur_ids = [tid for tid in elig_ids if ledger.transactions[tid].currency == cur]
        claims.append(
            SumByCurrencyClaim(
                claim_id=f"CLM-SUM-{idx}",
                section="WHAT",
                statement=f"Verified {cur} total {tot}.",
                cited_event_ids=cur_ids,
                currency=cur,
                claimed_total=str(tot),
                claimed_count=cnt_by_cur[cur],
            )
        )
    claims.append(
        ReconciliationStatusClaim(
            claim_id="CLM-REC",
            section="HOW",
            statement="Ledger reconciliation status verified as UNVERIFIED.",
            claimed_status="UNVERIFIED",
        )
    )
    disp: Literal["AUTO_DISPOSITION_NO_SAR", "SAR_ESCALATION_DRAFT", "ESCALATE_HUMAN_REVIEW"] = (
        "SAR_ESCALATION_DRAFT"
        if disposition == "SAR_ESCALATION_DRAFT"
        else ("ESCALATE_HUMAN_REVIEW" if disposition == "ESCALATE_HUMAN_REVIEW" else "AUTO_DISPOSITION_NO_SAR")
    )
    cls_val: Literal["PRE_SAR_INVESTIGATION", "BSA_PRIVILEGED_SAR_DRAFT"] = (
        "BSA_PRIVILEGED_SAR_DRAFT" if disp == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION"
    )
    return ProposedInvestigation(
        case_id="L1-CASE-001",
        subject_id="ENT-SUBJ",
        disposition=disp,
        classification=cls_val,
        cited_event_ids=elig_ids,
        cited_entity_ids=["ENT-SUBJ"],
        declared_window_start_utc=declared_start,
        declared_window_end_utc=declared_end,
        excluded_event_explanations=excluded_explanations or {},
        structured_exclusions=structured_exclusions or [],
        typed_holes=typed_holes or [],
        contributors=contributors or [],
        factual_claims=claims,
        sections=NarrativeSections(
            who="Subject ENT-SUBJ reviewed.",
            what=f"Reviewed {len(elig_ids)} posted transactions.",
            where="Source-recorded jurisdiction US.",
            when="Pinned UTC activity window.",
            why="Disposition grounded in verified ledger evidence.",
            how="Deterministic Layer-1 verification check.",
        ),
    )


# ─────────────────────────────────────────────────────────────────────────────
# 1. Zero-Token Policy-Compiler (JSON, CSV, Bounded YAML + Atomic Z3 Audit)
# ─────────────────────────────────────────────────────────────────────────────


def test_zero_token_policy_compiler_json_csv_yaml_and_security_rejections(tmp_path: Path) -> None:
    pack = us_bsa_institutional_policy_pack()
    json_raw = pack.model_dump_json()
    art_json = compile_policy_from_json(json_raw, require_smt_audit=False)
    assert art_json.policy_digest == pack.policy_digest()
    assert art_json.source_format == "JSON"

    # IEEE-754 float in JSON SOP MUST fail closed
    bad_json = json.loads(json_raw)
    bad_json["structuring_min_amount"] = 9000.0
    with pytest.raises(PolicyCompilationError, match="float"):
        compile_policy_from_json(json.dumps(bad_json), require_smt_audit=False)

    # Canonical CSV with BOTH condition-expression AND tabular metric/op/threshold + ratio + UBO_SUBSET_RULE
    csv_sop = "\n".join([
        "rule_id,rule_type,effect,currency,condition,metric,op,threshold,denominator,min_denominator,description,citation,min_distinct_accounts,min_subset_total,window_seconds",
        'BSA-FLOOR-STRUCT,POLICY_RULE,STATUTORY_FLOOR,USD,"(rolling_48h_structuring_count >= 3) AND (rolling_48h_structuring_volume >= 27000)",,,,,,FinCEN structuring floor,31 U.S.C. § 5324,,,',
        "BANK-ESC-HIGH-VOL,POLICY_RULE,MANDATORY_ESCALATE,USD,,total_volume,>=,150000,,,High volume trigger,Bank SOP § 4.1,,,",
        "BANK-ESC-RAPID-RATIO,POLICY_RULE,MANDATORY_ESCALATE,USD,,rapid_pass_through_outflow,>=,0.85,total_inflow,25000,Rapid pass-through ratio,Bank SOP § 4.2,,,",
        'BANK-EXEMPT-PAYROLL,POLICY_RULE,AUTO_EXEMPT,USD,"verified_payroll == true AND rolling_48h_structuring_count == 0 AND total_volume < 150000 AND rapid_pass_through_outflow < 20000",,,,,,Verified payroll safe harbor,Bank SOP § 5.2,,,',
        "BANK-UBO-SPLIT,UBO_SUBSET_RULE,MANDATORY_ESCALATE,USD,,,,,,,Split UBO smurfing,31 CFR § 1020.320,2,10000.01,172800",
    ])
    art_csv = compile_policy_from_csv(
        csv_sop,
        policy_id="bank-csv-sop-v1",
        pack_overrides={"verified_payroll_entities": ["ENT-PAYROLL-1"]},
        require_smt_audit=False,
    )
    assert len(art_csv.pack.rules) == 4
    assert len(art_csv.pack.ubo_subset_rules) == 1
    assert art_csv.pack.ubo_subset_rules[0].min_subset_total == "10000.01"
    assert art_csv.pack.verified_payroll_entities == ["ENT-PAYROLL-1"]

    # Bounded zero-dep YAML subset: MUST keep Norway "NO" as string (never False!), support FX map & lists
    yaml_sop = """
# Institutional Nordic SOP YAML
policy_id: nordic-bank-sop-v1
policy_version: "2.0"
institution_name: "Nordic Compliance Bank"
low_risk_countries:
  - US
  - NO
  - GB
high_risk_countries: [KP, IR, SY]
fx_rates_to_usd:
  USD: "1"
  EUR: "1.08"
  NOK: "0.095"
rules:
  - rule_id: NORDIC-FLOOR-STRUCT
    effect: STATUTORY_FLOOR
    currency: USD
    condition: "(rolling_48h_structuring_count >= 3) AND (rolling_48h_structuring_volume >= 27000)"
    description: "Structuring floor"
  - rule_id: NORDIC-ESC-RAPID
    effect: MANDATORY_ESCALATE
    currency: USD
    condition: "(rapid_pass_through_outflow >= 25000) AND (rapid_pass_through_outflow / total_inflow >= 0.80 WHERE total_inflow >= 1)"
    description: "Rapid pass-through"
ubo_subset_rules:
  - rule_id: NORDIC-UBO-SPLIT
    effect: MANDATORY_ESCALATE
    currency: USD
    min_distinct_accounts: 2
    min_subset_total: "10000.01"
    window_seconds: 172800
    description: "Multi-account split"
"""
    art_yaml = compile_policy_from_yaml(yaml_sop, require_smt_audit=False)
    assert "NO" in art_yaml.pack.low_risk_countries  # Zero Norway problem!
    assert art_yaml.pack.fx_rates_to_usd["NOK"] == "0.095"
    assert len(art_yaml.pack.rules) == 2

    # File auto-detection via compile_sop_policy across YAML, JSON, and CSV
    ypath = tmp_path / "sop.yaml"
    ypath.write_text(yaml_sop, encoding="utf-8")
    art_auto = compile_sop_policy(ypath, require_smt_audit=False)
    assert art_auto.policy_digest == art_yaml.policy_digest

    jpath = tmp_path / "sop.json"
    jpath.write_text(json_raw, encoding="utf-8")
    assert compile_sop_policy(jpath, require_smt_audit=False).policy_digest == pack.policy_digest()

    cpath = tmp_path / "sop.csv"
    cpath.write_text(csv_sop, encoding="utf-8")
    assert compile_sop_policy(cpath, policy_id="bank-csv-sop-v1", require_smt_audit=False).source_format == "CSV"

    # Security rejections: anchors/aliases, unquoted floats, NUL bytes, empty input, oversized DoS (> 1 MiB)
    with pytest.raises(PolicyCompilationError, match="anchor"):
        compile_policy_from_yaml("policy_id: &a evil\nrules: []\n", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="float"):
        compile_policy_from_yaml("policy_id: bad\nstructuring_min_amount: 9000.50\nrules: []\n", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="NUL"):
        compile_policy_from_json(b'{"policy_id": "x"\x00}', require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="empty"):
        compile_policy_from_json("   ", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="Malformed JSON"):
        compile_policy_from_json("{bad json", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="MAX_SOP_BYTES"):
        compile_policy_from_json(" " * (MAX_SOP_BYTES + 1), require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="not found"):
        compile_sop_policy(tmp_path / "does_not_exist.yaml", require_smt_audit=False)


@requires_smt
def test_zero_token_policy_compiler_smt_atomic_audit_and_regression_diff() -> None:
    baseline = us_bsa_institutional_policy_pack()
    compiled = compile_policy_from_json(baseline.model_dump_json(), require_smt_audit=True)
    assert compiled.smt_verified is True
    assert compiled.smt_audit is not None and compiled.smt_audit.passed is True

    # Contradictory/dead SOP rule MUST be rejected atomically at compile time
    dead_yaml = """
policy_id: dead-sop-v1
policy_version: "1.0"
rules:
  - rule_id: DEAD-RULE
    effect: MANDATORY_ESCALATE
    currency: USD
    condition: "(total_volume >= 50000) AND (total_volume <= 10000)"
    description: "Impossible rule"
"""
    with pytest.raises(PolicyCompilationError, match="Atomic Z3 policy audit rejected") as exc_dead:
        compile_policy_from_yaml(dead_yaml, require_smt_audit=True)
    assert exc_dead.value.smt_audit is not None
    assert any("DEAD-RULE" in f.rule_ids for f in exc_dead.value.smt_audit.dead_rules)

    # Regression against baseline (gutted structuring threshold) MUST fail atomically unless allow_regression=True
    gutted = baseline.model_copy(deep=True)
    gutted.structuring_min_amount = "9999.00"
    with pytest.raises(PolicyCompilationError, match="regression") as exc_reg:
        compile_policy_from_json(
            gutted.model_dump_json(),
            baseline_pack=baseline,
            require_smt_audit=True,
        )
    assert exc_reg.value.regression_diff is not None
    assert exc_reg.value.regression_diff.regression_detected is True


# ─────────────────────────────────────────────────────────────────────────────
# 2. ClaimIR & Cyrus Omar TypedHoles (MLRO)
# ─────────────────────────────────────────────────────────────────────────────


def test_claim_ir_exact_net_amounts_fx_counter_and_ineligible_rejection() -> None:
    txs = [
        TransactionRecord(
            id="TX-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="10000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-1-PARTREV", event_type="REVERSAL", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-1",
            amount="1000.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
            related_event_id="TX-1",
        ),
        TransactionRecord(
            id="TX-FX", event_type="FX_CONVERSION", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="9000.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
            fx_counter_amount="8280.00", fx_counter_currency="EUR", fx_rate="0.92",
        ),
        TransactionRecord(
            id="TX-PEND", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="500.00", currency="USD", event_at="2026-04-01T13:00:00Z", posted_at="2026-04-01T13:00:00Z",
            status="PENDING",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    ir = ClaimIR(
        case_id="CIR-001",
        subject_id="ENT-SUBJ",
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1", entity_id="ENT-SUBJ", account_id="ACCT-SUBJ-1", event_id="TX-1"
            ),
        ),
        event_legs=(
            EventLegBinding(binding_id="LEG-1", event_id="TX-1", section="WHY"),
            EventLegBinding(binding_id="LEG-FX", event_id="TX-FX", section="WHY", use_counter_leg=True),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USD", metric="SUM_BY_CURRENCY", event_ids=("TX-1", "TX-FX"), currency="USD"
            ),
            AggregateMetricBinding(
                binding_id="AGG-CNT", metric="COUNT_EVENTS", event_ids=("TX-1", "TX-FX")
            ),
            AggregateMetricBinding(
                binding_id="AGG-WIN", section="WHEN", metric="TIME_WINDOW", event_ids=("TX-1", "TX-FX")
            ),
        ),
        flow_chains=(
            FlowChainBinding(binding_id="FC-1", event_ids=("TX-1", "TX-FX"), currency="USD"),
        ),
    )
    sections, proofs = compile_claim_ir_to_sections(ir, ledger)
    claims = compile_claim_ir_to_claims(ir, ledger)
    # Net conserved amounts: TX-1 is 9000 (NOT gross 10000!), sum is 18000, FX counter leg is EUR 8280
    assert "USD 9000" in sections.why
    assert "EUR 8280" in sections.why
    assert "USD 18000" in sections.what
    assert isinstance(claims[0], SumByCurrencyClaim)
    assert claims[0].claimed_total == "18000"

    sec_map = sections.model_dump()
    for p in proofs:
        assert sec_map[p.section.lower()][p.span_start:p.span_end] == p.rendered_text

    # Binding an ineligible PENDING tx MUST raise ClaimIRError
    bad_ir = ClaimIR(
        case_id="CIR-BAD",
        subject_id="ENT-SUBJ",
        event_legs=(EventLegBinding(binding_id="LEG-P", event_id="TX-PEND"),),
    )
    with pytest.raises(ClaimIRError, match="ineligible"):
        compile_claim_ir_to_sections(bad_ir, ledger)

    # Unicode smuggling in TypedHole.summary MUST be rejected by schema
    with pytest.raises(ValidationError, match="Unicode"):
        TypedHole(
            hole_id="HOLE-BAD",
            hole_kind="OFF_LEDGER_EVIDENCE",
            summary="Suspicious\u200b off-ledger intelligence memo from field agent.",
        )


@requires_smt
def test_typed_hole_mlro_workflow_and_bundle_approval_gate(tmp_path: Path) -> None:
    """Off-ledger $3,200 SAR with TypedHole(OFF_LEDGER_EVIDENCE):
    - Unresolved hole FORBIDS AUTO_DISPOSITION_NO_SAR.
    - Permits SAR_ESCALATION_DRAFT even below $27k Z3 threshold without UNGROUNDED_DEFENSIVE_SAR.
    - Omits fincen_sar.xml and mandates independent MLRO approval in verify_bundle_zip until resolved.
    - Rejects contributor self-resolution (TYPED_HOLE_SELF_APPROVAL_FORBIDDEN).
    - Once resolved by independent MLRO, emits FinCEN SAR XML 2.0 cleanly.
    """
    txs = [
        TransactionRecord(
            id="TX-3200", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="3200.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    pack = us_bsa_institutional_policy_pack()
    pol = VerificationPolicy(bank_policy_pack=pack)

    unresolved_hole = TypedHole(
        hole_id="HOLE-OFAC-3200",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger adverse media and law-enforcement subpoena nexus for $3,200 payment.",
        statutory_basis="31 CFR § 1020.320(a)(2)(iii)",
    )

    # 1. Unresolved hole MUST block AUTO_DISPOSITION_NO_SAR
    nosar_with_hole = _make_proposal(ledger, disposition="AUTO_DISPOSITION_NO_SAR", typed_holes=[unresolved_hole])
    res_nosar = verify_investigation(nosar_with_hole, ledger, policy=pol)
    assert res_nosar.passed is False
    assert any(v.code == "UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL" for v in res_nosar.violations)

    # 2. Without a TypedHole, $3,200 untriggered SAR_ESCALATION_DRAFT fails UNGROUNDED_DEFENSIVE_SAR
    ungrounded_sar = _make_proposal(ledger, disposition="SAR_ESCALATION_DRAFT")
    res_ungrounded = verify_investigation(ungrounded_sar, ledger, policy=pol)
    assert res_ungrounded.passed is False
    assert any(v.code == "UNGROUNDED_DEFENSIVE_SAR" for v in res_ungrounded.violations)

    # 3. With qualitative TypedHole, $3,200 SAR_ESCALATION_DRAFT PASSES verification!
    sar_with_hole = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        typed_holes=[unresolved_hole],
        contributors=["agent-proposer-1"],
    )
    res_sar = verify_investigation(sar_with_hole, ledger, policy=pol)
    assert res_sar.passed is True, res_sar.violations

    # 4. Self-resolution by proposer contributor MUST fail closed
    self_resolved = unresolved_hole.resolve(
        "agent-proposer-1", "Self-approved by originating contributor agent."
    )
    sar_self = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        typed_holes=[self_resolved],
        contributors=["agent-proposer-1"],
    )
    res_self = verify_investigation(sar_self, ledger, policy=pol)
    assert res_self.passed is False
    assert any(v.code == "TYPED_HOLE_SELF_APPROVAL_FORBIDDEN" for v in res_self.violations)

    # 5. Bundle with unresolved TypedHole omits fincen_sar.xml & enforces approval automatically
    compiler = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    bundle_unres = compile_signed_bundle(sar_with_hole, ledger, compiler, policy=pol)
    assert bundle_unres.fincen_xml_bytes is None
    assert bundle_unres.manifest["case"]["unresolved_typed_hole_count"] == 1
    zpath = write_bundle_zip(bundle_unres, tmp_path / "unresolved_hole.zip")
    with zipfile.ZipFile(zpath, "r") as zf:
        assert "fincen_sar.xml" not in zf.namelist()

    # Even with require_approval=False, offline verifier refuses unapproved unresolved-hole bundle!
    rep_no_app = verify_bundle_zip(zpath, compiler_public_key_pem=compiler.public_key_pem(), policy_pack=pack)
    assert rep_no_app.verified is False
    assert any("approval" in e.lower() for e in rep_no_app.errors)

    # Attaching independent MLRO Ed25519 approval makes the review bundle verify!
    approval = sign_approval_envelope(
        bundle_unres,
        "mlro-jane-doe",
        mlro,
        decision="APPROVED",
        review_note="Verified off-ledger subpoena memo for HOLE-OFAC-3200.",
    )
    approved_zip = write_bundle_zip(bundle_unres, tmp_path / "approved_hole.zip", approval=approval)
    rep_with_app = verify_bundle_zip(
        approved_zip,
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        policy_pack=pack,
    )
    assert rep_with_app.verified is True, rep_with_app.errors

    # 6. Once TypedHole is resolved by independent MLRO, compile_signed_bundle emits FinCEN XML 2.0!
    resolved_hole = unresolved_hole.resolve(
        "mlro-jane-doe", "Independent MLRO confirmed subpoena nexus and authorized SAR filing."
    )
    sar_resolved = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        typed_holes=[resolved_hole],
        contributors=["agent-proposer-1"],
    )
    bundle_res = compile_signed_bundle(sar_resolved, ledger, compiler, policy=pol)
    assert bundle_res.fincen_xml_bytes is not None
    assert bundle_res.manifest["case"]["unresolved_typed_hole_count"] == 0


# ─────────────────────────────────────────────────────────────────────────────
# 3. BUG_2: 3-Tier Deontic Lattice, Complete Regression Diff, Axioms & UBO
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_bug2_three_tier_deontic_lattice_and_complete_regression_diff() -> None:
    """Prove STATUTORY_FLOOR > AUTO_EXEMPT > MANDATORY_ESCALATE at runtime AND complete regression diff."""
    # Case A & B: Pure 3-tier deontic pack (MANDATORY_ESCALATE has NO inline `AND NOT verified_payroll`,
    # and AUTO_EXEMPT triggers unconditionally on `verified_payroll`, proving BOTH runtime AUTO_EXEMPT
    # suppression of MANDATORY_ESCALATE AND strict STATUTORY_FLOOR dominance over AUTO_EXEMPT!)
    pure_3tier_pack = BankPolicyPack(
        policy_id="pure-3tier-deontic-v1",
        policy_version="1.0",
        verified_payroll_entities=["ENT-SUBJ"],
        rules=[
            PolicyRule(
                rule_id="FLOOR-STRUCT",
                effect="STATUTORY_FLOOR",
                currency="USD",
                condition=parse_policy_expr(
                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 27000"
                ),
                description="Statutory structuring floor",
            ),
            PolicyRule(
                rule_id="ESC-RAPID-RAW",
                effect="MANDATORY_ESCALATE",
                currency="USD",
                condition=parse_policy_expr("rapid_pass_through_outflow >= 25000"),
                description="Unqualified rapid pass-through escalation",
            ),
            PolicyRule(
                rule_id="EXEMPT-PAYROLL-PURE",
                effect="AUTO_EXEMPT",
                currency="USD",
                condition=parse_policy_expr("verified_payroll"),
                description="Pure verified payroll safe harbor",
            ),
        ],
    )
    pol_3tier = VerificationPolicy(bank_policy_pack=pure_3tier_pack)

    # Case A: Verified payroll entity with $30k rapid pass-through -> AUTO_EXEMPT suppresses MANDATORY_ESCALATE!
    txs_payroll = [
        TransactionRecord(
            id="TX-P-IN", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="30000.00", currency="USD", event_at="2026-04-01T09:00:00Z", posted_at="2026-04-01T09:00:00Z",
        ),
        TransactionRecord(
            id="TX-P-OUT", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="28500.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
        ),
    ]
    ledger_payroll = _build_basic_ledger(txs=txs_payroll)
    nosar_payroll = _make_proposal(ledger_payroll, disposition="AUTO_DISPOSITION_NO_SAR")
    res_exempt = verify_investigation(nosar_payroll, ledger_payroll, policy=pol_3tier)
    assert res_exempt.passed is True, res_exempt.violations
    assert res_exempt.smt_status == "SAT"

    # Case B: Same verified payroll entity structuring $9,500 x 3 = $28,500 -> STATUTORY_FLOOR overrides AUTO_EXEMPT!
    txs_struct = [
        TransactionRecord(
            id=f"TX-ST-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="USD", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    ledger_struct = _build_basic_ledger(txs=txs_struct)
    res_floor = verify_investigation(
        _make_proposal(ledger_struct, disposition="AUTO_DISPOSITION_NO_SAR"), ledger_struct, policy=pol_3tier
    )
    assert res_floor.passed is False
    assert "statutory:FLOOR-STRUCT" in res_floor.smt_unsat_core

    # Also verify institutional US BSA pack rejects structuring even for verified payroll
    pack_with_exempt = us_bsa_institutional_policy_pack(verified_payroll_entities=["ENT-SUBJ"])
    res_bsa_floor = verify_investigation(
        _make_proposal(ledger_struct, disposition="AUTO_DISPOSITION_NO_SAR"),
        ledger_struct,
        policy=VerificationPolicy(bank_policy_pack=pack_with_exempt),
    )
    assert res_bsa_floor.passed is False
    assert "statutory:BSA-FLOOR-STRUCTURING" in res_bsa_floor.smt_unsat_core

    # Case C: Complete Regression Diff catches ALL previously blind mutations!
    base = us_bsa_institutional_policy_pack()
    mutations: list[tuple[str, BankPolicyPack]] = []

    p_smin = base.model_copy(deep=True)
    p_smin.structuring_min_amount = "9999.00"
    mutations.append(("structuring_min_amount", p_smin))

    p_ubo = base.model_copy(deep=True)
    p_ubo.ubo_subset_rules = []
    mutations.append(("ubo_subset_rules_dropped", p_ubo))

    p_pay = base.model_copy(deep=True)
    p_pay.verified_payroll_entities = ["ENT-ANYBODY"]
    mutations.append(("verified_payroll_entities", p_pay))

    p_hr = base.model_copy(deep=True)
    p_hr.high_risk_countries = [c for c in base.high_risk_countries if c != "KP"]
    mutations.append(("high_risk_countries_removed", p_hr))

    p_fx = base.model_copy(deep=True)
    p_fx.fx_rates_to_usd = {**base.fx_rates_to_usd, "EUR": "0.50"}
    mutations.append(("fx_rates_to_usd_lowered", p_fx))

    for label, cand in mutations:
        diff = check_policy_regression_smt(base, cand)
        assert diff.regression_detected is True, f"Regression diff missed {label}: {diff}"
        assert diff.status in ("REGRESSION_DETECTED", "INCOMPARABLE"), f"{label}: {diff.status}"
        assert diff.relaxation_counterexample is not None, f"{label} lacked witness"


@requires_smt
def test_bug2c_domain_axioms_and_external_boundary_ubo_subset() -> None:
    """Tightened _domain_axioms reject impossible profiles; UBO subset excludes internal self-transfers."""
    # Impossible rule requiring rapid_pass_through_outflow > total_inflow MUST be flagged as dead!
    impossible_pack = BankPolicyPack(
        policy_id="impossible-axiom-check",
        policy_version="1.0",
        rules=[
            PolicyRule(
                rule_id="DEAD-RAPID-GT-INFLOW",
                effect="MANDATORY_ESCALATE",
                currency="USD",
                condition=parse_policy_expr(
                    "(total_inflow == 0) AND (rapid_pass_through_outflow >= 100)"
                ),
                description="Impossible: rapid pass-through with zero inflow",
            ),
            PolicyRule(
                rule_id="DEAD-SINGLE-TX-MAX-LT-VOL",
                effect="MANDATORY_ESCALATE",
                currency="USD",
                condition=parse_policy_expr(
                    "(tx_count == 1) AND (total_volume >= 5000) AND (max_tx_amount <= 4000)"
                ),
                description="Impossible: 1 tx has max < total",
            ),
        ],
    )
    sa = verify_policy_pack_smt(impossible_pack)
    assert sa.passed is False
    assert any("DEAD-RAPID-GT-INFLOW" in f.rule_ids for f in sa.dead_rules)
    assert any("DEAD-SINGLE-TX-MAX-LT-VOL" in f.rule_ids for f in sa.dead_rules)

    # External-boundary UBO subset: internal sweep ACCT-SUBJ-1 -> ACCT-SUBJ-2 ($3,500 >= min_tx $3,000)
    # MUST NOT satisfy min_distinct_accounts=2!
    txs_internal = [
        TransactionRecord(
            id="T1-EXT", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="4000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="T2-EXT", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="3500.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
        ),
        TransactionRecord(
            id="T3-INT", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-SUBJ-2",
            amount="3500.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
        ),
    ]
    ledger_int = _build_basic_ledger(
        txs=txs_internal,
        extra_accounts=[("ACCT-SUBJ-2", "ENT-SUBJ", "2020-01-01T00:00:00Z", None)],
    )
    pack = us_bsa_institutional_policy_pack()
    res_int = verify_investigation(
        _make_proposal(ledger_int, disposition="AUTO_DISPOSITION_NO_SAR"),
        ledger_int,
        policy=VerificationPolicy(bank_policy_pack=pack),
    )
    # T3-INT is purely internal -> only 1 distinct UBO account touched external boundary -> PASSES NO_SAR!
    assert res_int.passed is True, res_int.violations

    # Contrast: true external inflow ($3,500 >= min_tx $3,000) to ACCT-SUBJ-2 triggers UBO subset witness!
    txs_ext_ubo = [
        *txs_internal[:2],
        TransactionRecord(
            id="T3-EXT-2", event_type="TRANSFER", source_account_id="ACCT-EXT-2", target_account_id="ACCT-SUBJ-2",
            amount="3500.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
        ),
    ]
    ledger_ext_ubo = _build_basic_ledger(
        txs=txs_ext_ubo,
        extra_accounts=[("ACCT-SUBJ-2", "ENT-SUBJ", "2020-01-01T00:00:00Z", None)],
    )
    res_ext_nosar = verify_investigation(
        _make_proposal(ledger_ext_ubo, disposition="AUTO_DISPOSITION_NO_SAR"),
        ledger_ext_ubo,
        policy=VerificationPolicy(bank_policy_pack=pack),
    )
    assert res_ext_nosar.passed is False
    assert res_ext_nosar.smt_status == "WITNESS_VIOLATION"
    assert set(res_ext_nosar.smt_witness_event_ids) == {"T1-EXT", "T2-EXT", "T3-EXT-2"}

    # Legitimate UBO-triggered SAR_ESCALATION_DRAFT MUST PASS (not falsely hit UNGROUNDED_DEFENSIVE_SAR)!
    res_ext_sar = verify_investigation(
        _make_proposal(ledger_ext_ubo, disposition="SAR_ESCALATION_DRAFT"),
        ledger_ext_ubo,
        policy=VerificationPolicy(bank_policy_pack=pack),
    )
    assert res_ext_sar.passed is True, res_ext_sar.violations
    assert "BSA-UBO-SPLIT-STRUCTURING" in res_ext_sar.smt_triggered_rule_ids


# ─────────────────────────────────────────────────────────────────────────────
# 4. BUG_3: Temporal Ownership Window Filtering & Bi-Temporal Knowledge Cutoff
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_bug3_temporal_ownership_and_bitemporal_knowledge_cutoff() -> None:
    txs = [
        TransactionRecord(
            id="TX-2026", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SHARED",
            amount="28000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        # T+1 late reversal posted on 2026-04-02 (unknown at 2026-04-01T23:59:59Z cutoff!)
        TransactionRecord(
            id="TX-2026-REV", event_type="REVERSAL", source_account_id="ACCT-SHARED", target_account_id="ACCT-EXT-1",
            amount="28000.00", currency="USD", event_at="2026-04-01T18:00:00Z", posted_at="2026-04-02T09:00:00Z",
            related_event_id="TX-2026",
        ),
    ]
    ledger = CanonicalLedger.build(
        namespace="bug3_temporal",
        entities=[
            EntityRecord(id="E-OLD", entity_type="BUSINESS", name="Former Owner Corp", country="US"),
            EntityRecord(id="E-NEW", entity_type="BUSINESS", name="Current Owner LLC", country="US"),
            EntityRecord(id="ENT-EXT1", entity_type="BUSINESS", name="Sender Corp", country="US"),
        ],
        accounts=[
            AccountRecord(id="ACCT-SHARED", account_type="CHECKING", currency="USD"),
            AccountRecord(id="ACCT-EXT-1", account_type="CHECKING", currency="USD"),
        ],
        relationships=[
            RelationshipRecord(
                id="R-OLD", entity_id="E-OLD", account_id="ACCT-SHARED", role="OWNER",
                valid_from="2020-01-01T00:00:00Z", valid_to="2021-12-31T23:59:59Z",
            ),
            RelationshipRecord(
                id="R-NEW", entity_id="E-NEW", account_id="ACCT-SHARED", role="OWNER",
                valid_from="2022-01-01T00:00:00Z",
            ),
            RelationshipRecord(
                id="R-EXT", entity_id="ENT-EXT1", account_id="ACCT-EXT-1", role="OWNER",
                valid_from="2020-01-01T00:00:00Z",
            ),
        ],
        transactions=txs,
    )
    from datetime import UTC, datetime

    win_s = datetime(2026, 4, 1, 0, 0, tzinfo=UTC)
    win_e = datetime(2026, 4, 2, 0, 0, tzinfo=UTC)
    assert resolve_subject_accounts("E-OLD", ledger, window_start=win_s, window_end=win_e) == []
    old_ubo_accts, _ = resolve_ubo_cluster_accounts("E-OLD", ledger, window_start=win_s, window_end=win_e)
    assert old_ubo_accts == []
    assert resolve_subject_accounts("E-NEW", ledger, window_start=win_s, window_end=win_e) == ["ACCT-SHARED"]

    # Bi-temporal knowledge_cutoff_utc: at 2026-04-01T23:59:59Z, TX-2026-REV (posted 2026-04-02) does NOT exist yet!
    prop_at_t1 = ProposedInvestigation(
        case_id="BITEMP-001",
        subject_id="E-NEW",
        disposition="SAR_ESCALATION_DRAFT",
        cited_event_ids=["TX-2026"],
        cited_entity_ids=["E-NEW"],
        declared_window_start_utc="2026-04-01T00:00:00Z",
        declared_window_end_utc="2026-04-01T23:59:59Z",
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-1", section="WHAT", statement="Total USD 28000.",
                cited_event_ids=["TX-2026"], currency="USD", claimed_total="28000", claimed_count=1,
            ),
            ReconciliationStatusClaim(
                claim_id="CLM-R",
                section="HOW",
                statement="Reconciliation status UNVERIFIED.",
                claimed_status="UNVERIFIED",
            ),
        ],
        sections=NarrativeSections(
            who="E-NEW reviewed.",
            what="One transfer totaling USD 28000.",
            where="Jurisdiction US.",
            when="2026-04-01 UTC.",
            why="Unreversed as of April 1 cutoff.",
            how="Bi-temporal snapshot verification.",
        ),
    )
    # Without cutoff (full ledger), TX-2026 is reversed -> FAILS!
    assert verify_investigation(prop_at_t1, ledger).passed is False
    # With knowledge_cutoff_utc="2026-04-01T23:59:59Z", TX-2026 IS eligible -> PASSES!
    res_t1 = verify_investigation(
        prop_at_t1,
        ledger,
        policy=VerificationPolicy(knowledge_cutoff_utc="2026-04-01T23:59:59Z"),
    )
    assert res_t1.passed is True, res_t1.violations


# ─────────────────────────────────────────────────────────────────────────────
# 5. BUG_4 & M05: All-Section Prose Audit, OFAC Geo, Multi-Word Swap, Greek Homoglyphs
# ─────────────────────────────────────────────────────────────────────────────


def test_bug4_and_m05_all_section_prose_audit_ofac_multiword_and_unicode() -> None:
    txs = [
        TransactionRecord(
            id="TX-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9175.25", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-PEND", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="500.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
            status="PENDING",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    clean = _make_proposal(ledger, disposition="SAR_ESCALATION_DRAFT", cited_ids=["TX-1"])

    # 1. OFAC/FATF geographies in ANY section (WHO/WHY/HOW/WHERE) MUST fail
    for code_or_name, sec_field in [
        ("North Korea", "why"),
        ("Iran", "who"),
        ("Syria", "how"),
        ("Cuba", "what"),
        ("Belarus", "where"),
        ("Venezuela", "why"),
        ("Myanmar", "when"),
        ("KP", "why"),
    ]:
        bad = clean.model_copy(deep=True)
        setattr(bad.sections, sec_field, f"Activity tied to {code_or_name} observed.")
        r = verify_investigation(bad, ledger)
        assert not r.passed and any(v.code == "NARRATIVE_FABRICATED_GEOGRAPHY" for v in r.violations), (
            f"Missed fabricated OFAC geo {code_or_name} in {sec_field}"
        )

    # 2. Fabricated counts & dates in WHO and HOW MUST be caught
    bad_who = clean.model_copy(deep=True)
    bad_who.sections.who = "Subject ENT-SUBJ executed 999 wires on 2029-12-31."
    r_who = verify_investigation(bad_who, ledger)
    who_codes = {v.code for v in r_who.violations}
    assert "NARRATIVE_COUNT_MISMATCH" in who_codes
    assert "NARRATIVE_DATE_OUT_OF_SCOPE" in who_codes

    # 3. Multi-word EntityRecord.name direction swap MUST be caught (real direction is Depositor 0 Corp -> Apex Trading 00 LLC)
    ok_dirs = audit_prose_directions(
        "WHY", "Depositor 0 Corp wired USD 9175.25 to Apex Trading 00 LLC.", ledger, {"TX-1"}
    )
    assert ok_dirs == []
    swap_dirs = audit_prose_directions(
        "WHY", "Apex Trading 00 LLC wired USD 9175.25 to Depositor 0 Corp.", ledger, {"TX-1"}
    )
    assert len(swap_dirs) == 1 and swap_dirs[0].code == "NARRATIVE_DIRECTION_SWAP"

    # 4. Greek omicron \u03bf (M05 killer) & Fullwidth confusables MUST be caught
    greek_diags = scan_unicode_smuggling("WHY", "st\u03bfp structuring review")
    assert len(greek_diags) == 1 and greek_diags[0].code == "UNICODE_SMUGGLING_DETECTED"
    fw_diags = scan_unicode_smuggling("WHAT", "Amount \uff049,500")
    assert len(fw_diags) == 1 and fw_diags[0].code == "UNICODE_SMUGGLING_DETECTED"

    # 5. compile_grounded_prose MUST reject PENDING tx slot
    with pytest.raises(ValueError, match="ineligible"):
        compile_grounded_prose(
            {"who": "S", "what": "{{tx:TX-PEND.amount}}", "where": "US", "when": "2026-04-01", "why": "W", "how": "H"},
            clean,
            ledger,
        )


# ─────────────────────────────────────────────────────────────────────────────
# 6. BUG_7: Window Truncation, Structured Exclusions & Fail-Closed DFS Budget
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_bug7_window_truncation_structured_exclusions_and_fail_closed_dfs_budget() -> None:
    txs = [
        TransactionRecord(
            id="TX-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="5000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-2", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9000.00", currency="USD", event_at="2026-04-05T10:00:00Z", posted_at="2026-04-05T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-3", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="8000.00", currency="USD", event_at="2026-04-10T10:00:00Z", posted_at="2026-04-10T10:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)

    # 1. Omitting declared_window_* MUST default to FULL subject ledger span -> catches omitted TX-2 & TX-3!
    p_omit = _make_proposal(ledger, disposition="SAR_ESCALATION_DRAFT", cited_ids=["TX-1"])
    r_omit = verify_investigation(p_omit, ledger)
    assert r_omit.passed is False
    assert r_omit.completeness is not None and r_omit.completeness.material_omission_detected is True
    assert any(v.code == "MATERIAL_OMISSION_CHERRY_PICK" for v in r_omit.violations)

    # 2. Explicitly narrowing declared_window_* to hide TX-2 & TX-3 triggers WINDOW_TRUNCATION_OMISSION!
    p_trunc = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        cited_ids=["TX-1"],
        declared_start="2026-04-01T00:00:00Z",
        declared_end="2026-04-01T23:59:59Z",
    )
    r_trunc = verify_investigation(p_trunc, ledger)
    assert r_trunc.passed is False
    assert any(v.code == "WINDOW_TRUNCATION_OMISSION" for v in r_trunc.violations)

    # 3. Trivial "x" waiver MUST fail with INVALID_EXCLUSION_EXPLANATION!
    p_trivial = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        cited_ids=["TX-1"],
        excluded_explanations={"TX-2": "x", "TX-3": "ok"},
    )
    r_triv = verify_investigation(p_trivial, ledger)
    assert r_triv.passed is False
    assert any(v.code == "INVALID_EXCLUSION_EXPLANATION" for v in r_triv.violations)

    # 4. Typed StructuredExclusion clears omissions cleanly!
    p_typed = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        cited_ids=["TX-1"],
        structured_exclusions=[
            StructuredExclusion(
                event_id="TX-2",
                reason_code="VERIFIED_PAYROLL_BATCH",
                rationale="Verified ADP biweekly payroll disbursement batch.",
            ),
            StructuredExclusion(
                event_id="TX-3",
                reason_code="RECONCILED_TREASURY_SWEEP",
                rationale="Automated end-of-day treasury liquidity sweep.",
            ),
        ],
    )
    r_typed = verify_investigation(p_typed, ledger)
    assert r_typed.passed is True, r_typed.violations

    # 5. Dense decoy graph exceeding DFS budget MUST fail CLOSED (never return passed=True!)
    accts = [AccountRecord(id="ACCT-SUBJ-1", account_type="CHECKING", currency="USD")]
    decoy_txs: list[TransactionRecord] = []
    for i in range(1, 25):
        a_mid = f"ACCT-M-{i:03d}"
        accts.append(AccountRecord(id=a_mid, account_type="CHECKING", currency="USD"))
        decoy_txs.append(
            TransactionRecord(
                id=f"TX-AA-{i:03d}", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id=a_mid,
                amount="15000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
            )
        )
        for j in range(1, 25):
            a_leaf = f"ACCT-L-{i:03d}-{j:03d}"
            accts.append(AccountRecord(id=a_leaf, account_type="CHECKING", currency="USD"))
            decoy_txs.append(
                TransactionRecord(
                    id=f"TX-AB-{i:03d}-{j:03d}", event_type="TRANSFER", source_account_id=a_mid, target_account_id=a_leaf,
                    amount="14500.00", currency="USD", event_at="2026-04-01T10:30:00Z", posted_at="2026-04-01T10:30:00Z",
                )
            )
    dense_ledger = CanonicalLedger.build(
        namespace="dense_dfs_budget",
        entities=[EntityRecord(id="ENT-SUBJ", entity_type="BUSINESS", name="Dense Corp", country="US")],
        accounts=accts,
        relationships=[
            RelationshipRecord(
                id="REL-D-1", entity_id="ENT-SUBJ", account_id="ACCT-SUBJ-1",
                role="OWNER", valid_from="2020-01-01T00:00:00Z",
            ),
        ],
        transactions=decoy_txs,
    )
    prop_dense = _make_proposal(
        dense_ledger,
        disposition="AUTO_DISPOSITION_NO_SAR",
        cited_ids=[t.id for t in decoy_txs if t.source_account_id == "ACCT-SUBJ-1"],
    )
    # Tight budget=50 triggers fail-closed COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED in pure Python
    r_cf_budget = verify_investigation(
        prop_dense,
        dense_ledger,
        policy=VerificationPolicy(
            completeness=CompletenessPolicy(enabled=False),
            counterfactual=CounterfactualPolicy(max_dfs_expansions=50),
        ),
    )
    assert r_cf_budget.passed is False
    assert any(v.code == "COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED" for v in r_cf_budget.violations)

    # And triggers fail-closed SMT_SOLVER_UNKNOWN_ESCALATE under Z3 BankPolicyPack
    r_smt_budget = verify_investigation(
        prop_dense,
        dense_ledger,
        policy=VerificationPolicy(
            completeness=CompletenessPolicy(enabled=False),
            bank_policy_pack=us_bsa_institutional_policy_pack(),
            smt_config=SMTConfig(max_dfs_expansions=50),
        ),
    )
    assert r_smt_budget.passed is False
    assert r_smt_budget.smt_status == "UNKNOWN_ESCALATE"
    assert any(v.code == "SMT_SOLVER_UNKNOWN_ESCALATE" for v in r_smt_budget.violations)


# ─────────────────────────────────────────────────────────────────────────────
# 7. BUG_11: Multi-Currency FX Scaling (EUR/GBP/BTC/USDC Caught, JPY Benign Passes)
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_bug11_multicurrency_eur_gbp_btc_usdc_and_jpy_anti_false_positive() -> None:
    pack = us_bsa_institutional_policy_pack()
    pol = VerificationPolicy(bank_policy_pack=pack)

    # 1. EUR 9,500 x 3 -> MUST BE CAUGHT!
    eur_txs = [
        TransactionRecord(
            id=f"TX-EUR-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="EUR", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    eur_ledger = _build_basic_ledger(txs=eur_txs, subject_currency="EUR")
    r_eur = verify_investigation(_make_proposal(eur_ledger, disposition="AUTO_DISPOSITION_NO_SAR"), eur_ledger, policy=pol)
    assert r_eur.passed is False
    assert "statutory:BSA-FLOOR-STRUCTURING" in r_eur.smt_unsat_core

    # 2. EUR 8,800 x 3 (= USD 28,512 at 1.08) -> USD_EQUIV catches cross-currency structuring!
    eur88_txs = [
        TransactionRecord(
            id=f"TX-E88-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="8800.00", currency="EUR", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    eur88_ledger = _build_basic_ledger(txs=eur88_txs, subject_currency="EUR")
    r_eur88 = verify_investigation(_make_proposal(eur88_ledger, disposition="AUTO_DISPOSITION_NO_SAR"), eur88_ledger, policy=pol)
    assert r_eur88.passed is False

    # 3. USDC 9,500.123456 x 3 -> 6-decimal GENIUS Act stablecoin structuring caught!
    usdc_txs = [
        TransactionRecord(
            id=f"TX-USDC-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.123456", currency="USDC", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
            payment_format="usdc",
        )
        for i in range(1, 4)
    ]
    usdc_ledger = _build_basic_ledger(txs=usdc_txs, subject_currency="USDC")
    r_usdc = verify_investigation(_make_proposal(usdc_ledger, disposition="AUTO_DISPOSITION_NO_SAR"), usdc_ledger, policy=pol)
    assert r_usdc.passed is False

    # 4. BTC 0.50 in + 0.48 out (= ~$31,200 USD rapid pass-through) -> caught via USD_EQUIV!
    btc_txs = [
        TransactionRecord(
            id="TX-BTC-IN", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="0.50", currency="BTC", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-BTC-OUT", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="0.48", currency="BTC", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
        ),
    ]
    btc_ledger = _build_basic_ledger(txs=btc_txs, subject_currency="BTC")
    r_btc = verify_investigation(_make_proposal(btc_ledger, disposition="AUTO_DISPOSITION_NO_SAR"), btc_ledger, policy=pol)
    assert r_btc.passed is False
    assert "policy:BSA-ESC-RAPID-PASSTHROUGH" in r_btc.smt_unsat_core

    # 5. JPY 9,500 x 3 (~$191 USD ramen!) MUST PASS AUTO_DISPOSITION_NO_SAR with ZERO false positives!
    jpy_txs = [
        TransactionRecord(
            id=f"TX-JPY-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500", currency="JPY", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    jpy_ledger = _build_basic_ledger(txs=jpy_txs, subject_currency="JPY")
    r_jpy_bsa = verify_investigation(_make_proposal(jpy_ledger, disposition="AUTO_DISPOSITION_NO_SAR"), jpy_ledger, policy=pol)
    assert r_jpy_bsa.passed is True, r_jpy_bsa.violations
    r_jpy_amlw = verify_investigation(
        _make_proposal(jpy_ledger, disposition="AUTO_DISPOSITION_NO_SAR"),
        jpy_ledger,
        policy=VerificationPolicy(bank_policy_pack=amlworld_tuned_policy_pack()),
    )
    assert r_jpy_amlw.passed is True, r_jpy_amlw.violations
    # Pure-Python CounterfactualPolicy ALSO lets JPY 9,500 x 3 pass!
    r_jpy_cf = verify_investigation(_make_proposal(jpy_ledger, disposition="AUTO_DISPOSITION_NO_SAR"), jpy_ledger)
    assert r_jpy_cf.passed is True, r_jpy_cf.violations


# ─────────────────────────────────────────────────────────────────────────────
# 8. BUG_12: Single-Engine Precedence & Ungrounded Defensive-SAR Rejection
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_bug12_single_engine_precedence_and_ungrounded_defensive_sar_gate() -> None:
    coffee_tx = [
        TransactionRecord(
            id="TX-COFFEE", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="5.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(txs=coffee_tx)
    coffee_sar = _make_proposal(ledger, disposition="SAR_ESCALATION_DRAFT")

    # 1. Z3 BankPolicyPack rejects $5.00 coffee SAR_ESCALATION_DRAFT with UNGROUNDED_DEFENSIVE_SAR
    r_smt = verify_investigation(
        coffee_sar, ledger, policy=VerificationPolicy(bank_policy_pack=us_bsa_institutional_policy_pack())
    )
    assert r_smt.passed is False
    assert any(v.code == "UNGROUNDED_DEFENSIVE_SAR" for v in r_smt.violations)

    # 2. Pure-Python 4-dep CounterfactualPolicy ALSO rejects $5.00 coffee SAR_ESCALATION_DRAFT!
    r_core = verify_investigation(coffee_sar, ledger)
    assert r_core.passed is False
    assert any(v.code == "UNGROUNDED_DEFENSIVE_SAR" for v in r_core.violations)

    # 3. ESCALATE_HUMAN_REVIEW (no SAR filing) IS permitted for $5.00 edge review
    coffee_review = _make_proposal(ledger, disposition="ESCALATE_HUMAN_REVIEW")
    r_rev = verify_investigation(
        coffee_review, ledger, policy=VerificationPolicy(bank_policy_pack=us_bsa_institutional_policy_pack())
    )
    assert r_rev.passed is True, r_rev.violations

    # 4. Single-Engine Precedence: custom BankPolicyPack with NO structuring rule supersedes default CounterfactualPolicy!
    custom_pack = BankPolicyPack(
        policy_id="high-threshold-corporate-v1",
        policy_version="1.0",
        rules=[
            PolicyRule(
                rule_id="CORP-ESC-1M",
                effect="MANDATORY_ESCALATE",
                currency="USD",
                condition=parse_policy_expr("total_volume >= 1000000"),
                description="Corporate wholesale floor only",
            ),
        ],
    )
    txs_30k = [
        TransactionRecord(
            id=f"TX-C-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="USD", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    ledger_30k = _build_basic_ledger(txs=txs_30k)
    # Without manually disabling CounterfactualPolicy, BankPolicyPack is the sole disposition authority
    r_single = verify_investigation(
        _make_proposal(ledger_30k, disposition="AUTO_DISPOSITION_NO_SAR"),
        ledger_30k,
        policy=VerificationPolicy(bank_policy_pack=custom_pack),
    )
    assert r_single.passed is True, r_single.violations


# ─────────────────────────────────────────────────────────────────────────────
# 9. BUG_15: FIFO Rapid Pass-Through Conservation & Pre-Window Balance Isolation
# ─────────────────────────────────────────────────────────────────────────────


def test_bug15_fifo_rapid_passthrough_conservation_and_old_balance_isolation() -> None:
    # Scenario A: $25,000 inflow + 10 x $25,000 outflows = $250,000 out -> rapid pass-through MUST cap at $25,000!
    txs_a = [
        TransactionRecord(
            id="TX-IN-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="25000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        *[
            TransactionRecord(
                id=f"TX-OUT-{i}", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
                amount="25000.00", currency="USD", event_at=f"2026-04-01T11:{i:02d}:00Z", posted_at=f"2026-04-01T11:{i:02d}:00Z",
            )
            for i in range(1, 11)
        ],
    ]
    ledger_a = _build_basic_ledger(txs=txs_a)
    pack = us_bsa_institutional_policy_pack()
    snaps_a = extract_subject_policy_metrics(_make_proposal(ledger_a), ledger_a, pack)
    assert snaps_a["USD"].metrics["rapid_pass_through_outflow"] == Decimal("25000")
    assert snaps_a["USD"].metrics["rapid_pass_through_outflow"] <= snaps_a["USD"].metrics["total_inflow"]

    # Scenario B: 30-day-old $25,000 balance + today's $10 deposit + 1h-later $25,000 rent -> rapid_out MUST be $10 (NOT $25,000)!
    txs_b = [
        TransactionRecord(
            id="TX-OLD", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="25000.00", currency="USD", event_at="2026-03-01T10:00:00Z", posted_at="2026-03-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-TINY", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="10.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-RENT", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
            amount="25000.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
        ),
    ]
    ledger_b = _build_basic_ledger(txs=txs_b)
    snaps_b = extract_subject_policy_metrics(_make_proposal(ledger_b), ledger_b, pack)
    assert snaps_b["USD"].metrics["rapid_pass_through_outflow"] == Decimal("10")

    # Direct boundary check of _rapid_pass_through_outflow: outflow BEFORE inflow is 0
    tx_late_in = TransactionRecord(
        id="TX-LATE-IN", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
        amount="1000.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
    )
    tx_early_out = TransactionRecord(
        id="TX-EARLY-OUT", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-2",
        amount="1000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
    )
    assert _rapid_pass_through_outflow(
        [(tx_late_in, Decimal("1000"))], [(tx_early_out, Decimal("1000"))], 86400
    ) == Decimal("0")


# ─────────────────────────────────────────────────────────────────────────────
# 10. Surviving Mutant Killers (M01, M03, M04, M13b, M14)
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_surviving_mutant_killers_m01_m03_m04_m13b_m14() -> None:
    # M01 killer: structuring at $9,900.00 x 3 (breaks if structuring_max_amount is weakened from 9999.99 to 9800.00!)
    txs_m01 = [
        TransactionRecord(
            id=f"TX-M01-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9900.00", currency="USD", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    ledger_m01 = _build_basic_ledger(txs=txs_m01)
    r_m01 = verify_investigation(_make_proposal(ledger_m01, disposition="AUTO_DISPOSITION_NO_SAR"), ledger_m01)
    assert r_m01.passed is False
    assert any(v.code == "COUNTERFACTUAL_FALSE_DISMISSAL" for v in r_m01.violations)

    # M03 killer: 3-hop layering with 10% per-hop fee decay (breaks if layering_decay_max is weakened from 0.15 to 0.05!)
    txs_m03 = [
        TransactionRecord(
            id="TX-M03-1", event_type="TRANSFER", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-1",
            amount="10000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-M03-2", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-EXT-2",
            amount="9000.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
        ),
        TransactionRecord(
            id="TX-M03-3", event_type="TRANSFER", source_account_id="ACCT-EXT-2", target_account_id="ACCT-SUBJ-1",
            amount="8100.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
        ),
    ]
    ledger_m03 = _build_basic_ledger(txs=txs_m03)
    r_m03 = verify_investigation(_make_proposal(ledger_m03, disposition="AUTO_DISPOSITION_NO_SAR"), ledger_m03)
    assert r_m03.passed is False
    assert any(v.code == "COUNTERFACTUAL_FALSE_DISMISSAL" for v in r_m03.violations)

    # M04 killer: exact minimal UNSAT core check MUST drop redundant policy rule when 2 rules both fire!
    redundant_pack = BankPolicyPack(
        policy_id="mus-irreducibility-test",
        policy_version="1.0",
        rules=[
            PolicyRule(
                rule_id="R-A",
                effect="MANDATORY_ESCALATE",
                currency="USD",
                condition=parse_policy_expr("total_volume >= 10000"),
                description="Trigger A",
            ),
            PolicyRule(
                rule_id="R-B",
                effect="MANDATORY_ESCALATE",
                currency="USD",
                condition=parse_policy_expr("total_volume >= 20000"),
                description="Trigger B",
            ),
        ],
    )
    txs_m04 = [
        TransactionRecord(
            id="TX-M04", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="25000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
    ]
    ledger_m04 = _build_basic_ledger(txs=txs_m04)
    smt_m04 = verify_proposal_with_policy_smt(
        _make_proposal(ledger_m04, disposition="AUTO_DISPOSITION_NO_SAR"),
        ledger_m04,
        redundant_pack,
        config=SMTConfig(minimize_core=False, exact_mus_check=True),
    )
    assert smt_m04.passed is False
    # Exact irreducible MUS of (R-A OR R-B) violated MUST contain EXACTLY 1 policy clause, NOT both!
    policy_core_clauses = [c for c in smt_m04.smt_unsat_core if c.startswith("policy:")]
    assert len(policy_core_clauses) == 1, f"Non-minimal core returned: {smt_m04.smt_unsat_core}"

    # Direct exact 1-pass deletion proof on an explicitly redundant 3-clause UNSAT core (kills M04!)
    import z3

    from argus_verify.smt_policy import _minimize_unsat_core_exact

    m04_ctx = z3.Context()
    vx = z3.Int("vx", ctx=m04_ctx)
    vy = z3.Int("vy", ctx=m04_ctx)
    tracked_m04 = {
        "c_ge_10": vx >= 10,
        "c_le_5": vx <= 5,
        "c_redundant_y": vy == 1,
    }
    reduced_m04 = _minimize_unsat_core_exact(
        z3,
        tracked_m04,
        ["c_ge_10", "c_le_5", "c_redundant_y"],
        SMTConfig(minimize_core=False, exact_mus_check=True),
        m04_ctx,
    )
    assert reduced_m04 == ["c_ge_10", "c_le_5"], f"Redundant clause survived MUS deletion: {reduced_m04}"

    # M13b & M14 killers: $9,050 x 3 = $27,150.00 structuring MUST trip BSA-FLOOR-STRUCTURING (>= 27000)!
    # Weakening floor from 27000 to 28600 (M13b) or structuring_min_amount from 9000 to 9200 (M14) breaks this!
    txs_27150 = [
        TransactionRecord(
            id=f"TX-27150-{i}", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9050.00", currency="USD", event_at=f"2026-04-01T1{i}:00:00Z", posted_at=f"2026-04-01T1{i}:00:00Z",
        )
        for i in range(1, 4)
    ]
    ledger_27150 = _build_basic_ledger(txs=txs_27150)
    r_27150 = verify_investigation(
        _make_proposal(ledger_27150, disposition="AUTO_DISPOSITION_NO_SAR"),
        ledger_27150,
        policy=VerificationPolicy(bank_policy_pack=us_bsa_institutional_policy_pack()),
    )
    assert r_27150.passed is False
    assert "statutory:BSA-FLOOR-STRUCTURING" in r_27150.smt_unsat_core


# ─────────────────────────────────────────────────────────────────────────────
# 11. 4-Dep Core Purity for ClaimIR & Policy-Compiler (No Z3 Subprocess)
# ─────────────────────────────────────────────────────────────────────────────


def test_claim_ir_and_policy_compiler_4dep_purity_without_z3_subprocess() -> None:
    script = r"""
import sys

class _BlockZ3:
    def find_spec(self, fullname, path, target=None):
        if fullname == "z3" or fullname.startswith("z3."):
            raise ModuleNotFoundError("No module named 'z3'")
        return None

sys.meta_path.insert(0, _BlockZ3())

from argus_verify import (
    ClaimIR,
    EventLegBinding,
    SMTUnavailableError,
    TypedHole,
    compile_policy_from_yaml,
)

yaml_sop = '''
policy_id: pure-4dep-sop
policy_version: "1.0"
low_risk_countries: [US, NO]
rules:
  - rule_id: R-1
    effect: MANDATORY_ESCALATE
    currency: USD
    condition: "total_volume >= 50000"
    description: "Pure Python AST compile"
'''
art = compile_policy_from_yaml(yaml_sop, require_smt_audit=False)
assert art.smt_verified is False
assert "NO" in art.pack.low_risk_countries
assert len(art.policy_digest) == 64

try:
    compile_policy_from_yaml(yaml_sop, require_smt_audit=True)
    raise AssertionError("Expected SMTUnavailableError")
except SMTUnavailableError:
    pass

ir = ClaimIR(
    case_id="P4-1",
    subject_id="ENT-1",
    event_legs=(EventLegBinding(binding_id="L1", event_id="TX-1"),),
    typed_holes=(TypedHole(hole_id="H1", hole_kind="OFF_LEDGER_EVIDENCE", summary="Off-ledger referral memo verified by counsel."),),
)
assert len(ir.typed_holes) == 1
assert "z3" not in sys.modules
print("LAYER1_4DEP_OK")
"""
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "LAYER1_4DEP_OK" in proc.stdout


# ─────────────────────────────────────────────────────────────────────────────
# 12. Deterministic Directive-Driven Repair with ClaimIR & Exclusions
# ─────────────────────────────────────────────────────────────────────────────


@requires_smt
def test_deterministic_directive_repair_with_claim_ir_and_exclusions() -> None:
    case = generate_synthetic_amlworld_suite(seed=7, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)
    # Corrupt multiple orthogonal aspects: disposition -> NO_SAR + wrong sum + fabricated geography
    corrupted = clean.model_copy(deep=True)
    corrupted.disposition = "AUTO_DISPOSITION_NO_SAR"
    corrupted.classification = "PRE_SAR_INVESTIGATION"
    assert isinstance(corrupted.factual_claims[0], SumByCurrencyClaim)
    corrupted.factual_claims[0].claimed_total = "999999.99"
    corrupted.sections.where = "Funds routed through North Korea and Cayman Islands."

    def directive_agent(attempt: int, fb: RepairFeedback | None) -> ProposedInvestigation:
        if attempt == 1:
            return corrupted
        assert fb is not None
        return apply_deterministic_repair_directives(corrupted, case.ledger, fb)

    run = verify_and_repair(
        directive_agent,
        case.ledger,
        max_retries=3,
        policy=VerificationPolicy(bank_policy_pack=us_bsa_institutional_policy_pack()),
    )
    assert run.succeeded is True
    assert run.attempts_used == 2
    assert run.proposal is not None
    assert run.proposal.disposition == "SAR_ESCALATION_DRAFT"
    assert run.final_verification.passed is True


# ─────────────────────────────────────────────────────────────────────────────
# 13. Additional Edge & Negative Contract Tests (Compiler, ClaimIR, Prose Net)
# ─────────────────────────────────────────────────────────────────────────────


def test_policy_compiler_csv_yaml_edge_errors_and_serialization() -> None:
    # Missing required CSV columns fails closed
    with pytest.raises(PolicyCompilationError, match="mandatory columns"):
        compile_policy_from_csv("foo,bar\n1,2\n", policy_id="bad-csv-1", require_smt_audit=False)
    # Invalid CSV metric fails closed
    with pytest.raises(PolicyCompilationError, match="unknown policy metric"):
        compile_policy_from_csv(
            "rule_id,effect,description,metric,op,threshold\nR1,MANDATORY_ESCALATE,Desc,bogus_metric,>=,100\n",
            policy_id="bad-csv-2",
            require_smt_audit=False,
        )
    # Valid artifact serializes cleanly via to_dict()
    art = compile_policy_from_csv(
        "rule_id,effect,currency,metric,op,threshold,description\n"
        "R1,MANDATORY_ESCALATE,USD,total_volume,>=,50000,High volume\n",
        policy_id="csv-ser-v1",
        require_smt_audit=False,
    )
    payload = art.to_dict()
    assert payload["policy_id"] == "csv-ser-v1"
    assert payload["source_format"] == "CSV"
    assert payload["policy_digest"] == art.policy_digest


def test_claim_ir_rejects_disconnected_flow_chain_and_expired_ownership() -> None:
    txs = [
        TransactionRecord(
            id="TX-A", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="5000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-B", event_type="TRANSFER", source_account_id="ACCT-EXT-2", target_account_id="ACCT-SUBJ-1",
            amount="4000.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(
        txs=txs,
        extra_accounts=[("ACCT-OLD", "ENT-SUBJ", "2020-01-01T00:00:00Z", "2021-12-31T23:59:59Z")],
    )
    # Disconnected flow chain (ACCT-SUBJ-1 != ACCT-EXT-2) MUST raise ClaimIRError
    bad_chain_ir = ClaimIR(
        case_id="CIR-DISCONN",
        subject_id="ENT-SUBJ",
        flow_chains=(FlowChainBinding(binding_id="FC-BAD", event_ids=("TX-A", "TX-B"), currency="USD"),),
    )
    with pytest.raises(ClaimIRError, match="disconnected"):
        compile_claim_ir_to_sections(bad_chain_ir, ledger)

    # Expired ownership in 2026 MUST raise ClaimIRError
    bad_own_ir = ClaimIR(
        case_id="CIR-EXPIRED",
        subject_id="ENT-SUBJ",
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-OLD", entity_id="ENT-SUBJ", account_id="ACCT-OLD", at_utc="2026-04-01T10:00:00Z"
            ),
        ),
    )
    with pytest.raises(ClaimIRError, match="did not own"):
        compile_claim_ir_to_sections(bad_own_ir, ledger)


def test_exclusion_unknown_code_and_bidi_smuggling_rejected() -> None:
    txs = [
        TransactionRecord(
            id="TX-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="5000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-2", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="6000.00", currency="USD", event_at="2026-04-02T10:00:00Z", posted_at="2026-04-02T10:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    # Unknown code prefix MUST be rejected
    p_unk = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        cited_ids=["TX-1"],
        excluded_explanations={"TX-2": "FAKE_WAIVER_CODE: Routine background transfer."},
    )
    r_unk = verify_investigation(p_unk, ledger)
    assert r_unk.passed is False
    assert any(v.code == "INVALID_EXCLUSION_EXPLANATION" for v in r_unk.violations)

    # BiDi control char in explanation MUST be rejected
    p_bidi = _make_proposal(
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        cited_ids=["TX-1"],
        excluded_explanations={"TX-2": "VERIFIED_PAYROLL_BATCH: BiDi\u202e payroll wire"},
    )
    r_bidi = verify_investigation(p_bidi, ledger)
    assert r_bidi.passed is False
    assert any(v.code == "INVALID_EXCLUSION_EXPLANATION" for v in r_bidi.violations)


def test_compile_grounded_prose_renders_conserved_net_amount_after_partial_reversal() -> None:
    txs = [
        TransactionRecord(
            id="TX-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="10000.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-1-REV", event_type="REVERSAL", source_account_id="ACCT-SUBJ-1", target_account_id="ACCT-EXT-1",
            amount="2500.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-01T12:00:00Z",
            related_event_id="TX-1",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    prop = _make_proposal(ledger, disposition="SAR_ESCALATION_DRAFT", cited_ids=["TX-1"])
    secs, proofs = compile_grounded_prose(
        {
            "who": "Subject {{entity:ENT-SUBJ.name}} reviewed.",
            "what": "Verified transfer TX-1 net amount {{tx:TX-1.amount}}.",
            "where": "{{entity:ENT-SUBJ.country}}.",
            "when": "{{tx:TX-1.event_at}}.",
            "why": "Net conserved exposure {{tx:TX-1.amount}}.",
            "how": "Reconciliation {{reconciliation:status}}.",
        },
        prop,
        ledger,
    )
    assert "USD 7500" in secs.what
    assert "10000" not in secs.what
    assert len(proofs) == 6
    prop_grounded = prop.model_copy(update={"sections": secs})
    res = verify_investigation(prop_grounded, ledger)
    assert res.passed is True, res.violations


@requires_smt
def test_bitemporal_cutoff_with_smt_policy_pack_prevents_future_structuring_leak() -> None:
    """Third structuring transfer posted T+2 MUST NOT leak into T+0 knowledge_cutoff_utc Z3 audit."""
    txs = [
        TransactionRecord(
            id="TX-S1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
        TransactionRecord(
            id="TX-S2", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="USD", event_at="2026-04-01T11:00:00Z", posted_at="2026-04-01T11:00:00Z",
        ),
        # Third leg posted 48h later -> unknown at 2026-04-01T23:59:59Z!
        TransactionRecord(
            id="TX-S3", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="USD", event_at="2026-04-01T12:00:00Z", posted_at="2026-04-03T12:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    pack = us_bsa_institutional_policy_pack()
    prop_t0 = _make_proposal(
        ledger,
        disposition="AUTO_DISPOSITION_NO_SAR",
        cited_ids=["TX-S1", "TX-S2"],
    )
    # At T+0 cutoff (before TX-S3 posted), only 2 deposits exist -> NO_SAR PASSES!
    res_t0 = verify_investigation(
        prop_t0,
        ledger,
        policy=VerificationPolicy(
            bank_policy_pack=pack,
            knowledge_cutoff_utc="2026-04-01T23:59:59Z",
        ),
    )
    assert res_t0.passed is True, res_t0.violations

    # Without cutoff (full ledger including TX-S3), 3 deposits total $28,500 -> FAILS BSA-FLOOR-STRUCTURING!
    prop_full = _make_proposal(ledger, disposition="AUTO_DISPOSITION_NO_SAR")
    res_full = verify_investigation(
        prop_full,
        ledger,
        policy=VerificationPolicy(bank_policy_pack=pack),
    )
    assert res_full.passed is False
    assert "statutory:BSA-FLOOR-STRUCTURING" in res_full.smt_unsat_core


def test_claim_ir_typed_hole_compilation_validation_edges_and_claim_ir_repair() -> None:
    """Exercise ClaimIR with TypedHole rendering, StructuredExclusion helpers, and ClaimIR-backed repair."""
    from argus_verify.claim_ir import validate_exclusion_explanation

    # Exclusion validation boundaries: blank, short code rationale, missing domain anchor, valid prefixed
    assert validate_exclusion_explanation("   ")[0] is False
    assert validate_exclusion_explanation("VERIFIED_PAYROLL_BATCH: short")[0] is False
    assert validate_exclusion_explanation("VERIFIED_PAYROLL_BATCH: valid verified payroll batch ok")[0] is True
    assert validate_exclusion_explanation("Routine item without prefix", require_code_prefix=True)[0] is False
    assert validate_exclusion_explanation("Random prose text of sufficient length without domain basis.")[0] is False

    se = StructuredExclusion(
        event_id="TX-99",
        reason_code="VERIFIED_PAYROLL_BATCH",
        rationale="Verified ADP payroll batch settlement transfer.",
    )
    assert se.as_prefixed_text().startswith("VERIFIED_PAYROLL_BATCH:")

    # TypedHole validation edges
    with pytest.raises(ValidationError):
        TypedHole(hole_id="bad id!", hole_kind="OFF_LEDGER_EVIDENCE", summary="Valid off-ledger referral memo text.")
    with pytest.raises(ValidationError):
        TypedHole(
            hole_id="H-BAD-PAIR",
            hole_kind="OFF_LEDGER_EVIDENCE",
            summary="Valid off-ledger referral memo text.",
            resolution_rationale="Cannot supply rationale without resolved_by.",
        )

    # Compile ClaimIR WITH TypedHole and verify ClaimIR-backed deterministic repair
    txs = [
        TransactionRecord(
            id="TX-CIR-1", event_type="TRANSFER", source_account_id="ACCT-EXT-1", target_account_id="ACCT-SUBJ-1",
            amount="9500.00", currency="USD", event_at="2026-04-01T10:00:00Z", posted_at="2026-04-01T10:00:00Z",
        ),
    ]
    ledger = _build_basic_ledger(txs=txs)
    hole = TypedHole(
        hole_id="H-CIR-1",
        hole_kind="OFF_LEDGER_EVIDENCE",
        summary="Off-ledger bank intelligence memo documenting cash origin.",
    )
    ir = ClaimIR(
        case_id="CIR-REP-1",
        subject_id="ENT-SUBJ",
        event_legs=(EventLegBinding(binding_id="L-1", event_id="TX-CIR-1"),),
        aggregates=(AggregateMetricBinding(binding_id="A-1", metric="SUM_BY_CURRENCY", event_ids=("TX-CIR-1",), currency="USD"),),
        typed_holes=(hole,),
    )
    secs, proofs = compile_claim_ir_to_sections(ir, ledger)
    assert "[TYPED_HOLE:H-CIR-1:OFF_LEDGER_EVIDENCE:UNRESOLVED:MLRO]" in secs.why
    assert any(p.source_kind == "typed_hole" for p in proofs)

    broken = _make_proposal(ledger, disposition="SAR_ESCALATION_DRAFT", typed_holes=[hole])
    broken.sections.where = "Funds routed via North Korea."
    r_fail = verify_investigation(broken, ledger)
    assert r_fail.passed is False
    fb = build_repair_feedback(1, r_fail)
    repaired = apply_deterministic_repair_directives(broken, ledger, fb, claim_ir=ir)
    assert verify_investigation(repaired, ledger).passed is True


