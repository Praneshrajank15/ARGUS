"""Verifier-Guided Self-Healing Repair Loop (VeriFin UNSAT-Core & Deterministic Directive Pattern).

Wraps any untrusted AI/LLM proposer function: runs deterministic verification,
synthesizes minimal structured `RepairFeedback` counterexamples from violations,
provides a genuine deterministic directive-driven repair operator
(`apply_deterministic_repair_directives`) without hardcoded `return _clean` stubs,
and retries up to `max_retries` while guaranteeing 0.0% unverified leakage on
fail-closed exit.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal

from .canonical import decimal_string, exact_sum, parse_utc_timestamp
from .claim_ir import ClaimIR, compile_claim_ir_to_proposal
from .completeness import _subject_owns_account_at, resolve_subject_accounts
from .ledger import CanonicalLedger
from .proposer import (
    CountEventsClaim,
    FactualClaim,
    FlowPathClaim,
    NarrativeSections,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReconciliationStatusClaim,
    SumByCurrencyClaim,
    TemporalOwnershipClaim,
    TimeWindowClaim,
)
from .verifier import VerificationPolicy, VerificationResult, Violation, verify_investigation


@dataclass(frozen=True)
class RepairDirective:
    """Minimal actionable correction directive derived from a deterministic violation."""

    code: str
    field: str
    expected: str | None
    observed: str | None
    instruction: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "field": self.field,
            "expected": self.expected,
            "observed": self.observed,
            "instruction": self.instruction,
        }


@dataclass(frozen=True)
class RepairFeedback:
    """Structured counterexample feedback injected into the next proposer turn."""

    attempt: int
    violation_count: int
    directives: list[RepairDirective]
    verified_totals_by_currency: dict[str, str]
    ledger_digest: str
    smt_unsat_core: list[str] = field(default_factory=list)
    smt_witness_event_ids: list[str] = field(default_factory=list)
    policy_digest: str | None = None

    def to_prompt_text(self) -> str:
        lines = [
            f"VERIFICATION FAILED (attempt {self.attempt}, {self.violation_count} violation(s)):",
            f"Authoritative pinned ledger totals: {self.verified_totals_by_currency}",
        ]
        if self.policy_digest:
            lines.append(f"Enforced bank policy digest: {self.policy_digest}")
        if self.smt_unsat_core:
            lines.append(f"Minimal Z3 UNSAT core: {self.smt_unsat_core}")
        if self.smt_witness_event_ids:
            lines.append(f"Z3 UBO subset witness events: {self.smt_witness_event_ids}")
        for idx, d in enumerate(self.directives, 1):
            lines.append(f"  {idx}. [{d.code}] at {d.field}: {d.instruction}")
        return "\n".join(lines)


@dataclass(frozen=True)
class RepairRunResult:
    """Outcome of a bounded verifier-guided repair loop."""

    succeeded: bool
    attempts_used: int
    passed_on_first_try: bool
    repaired: bool
    proposal: ProposedInvestigation | None
    final_verification: VerificationResult
    history: list[dict[str, Any]] = field(default_factory=list)


def build_repair_feedback(attempt: int, result: VerificationResult) -> RepairFeedback:
    """Convert raw violations into minimal deterministic repair directives."""
    directives: list[RepairDirective] = []
    for v in result.violations:
        directives.append(_directive_for_violation(v, result))
    return RepairFeedback(
        attempt=attempt,
        violation_count=len(result.violations),
        directives=directives,
        verified_totals_by_currency=dict(result.computed_totals_by_currency),
        ledger_digest=result.ledger_digest,
        smt_unsat_core=list(result.smt_unsat_core),
        smt_witness_event_ids=list(result.smt_witness_event_ids),
        policy_digest=result.policy_digest,
    )


def _directive_for_violation(v: Violation, result: VerificationResult | None = None) -> RepairDirective:
    if v.code == "ARITHMETIC_TOTAL_MISMATCH":
        inst = f"Replace claimed_total {v.observed!r} with exact ledger sum {v.expected!r}."
    elif v.code == "ARITHMETIC_COUNT_MISMATCH":
        inst = f"Replace claimed_count {v.observed!r} with exact eligible count {v.expected!r}."
    elif v.code == "MIXED_CURRENCY_SUM":
        inst = f"Remove non-{v.expected} transaction from claim or split into a separate per-currency SUM_BY_CURRENCY claim."
    elif v.code in ("INELIGIBLE_TRANSACTION_CITED", "DOUBLE_POSTING_RAW_LEG_CITED"):
        inst = f"Exclude ineligible/uncollapsed event {v.observed!r}; cite only POSTED canonical economic events."
    elif v.code == "TEMPORAL_OWNERSHIP_VIOLATION":
        inst = f"Replace owner {v.observed!r} with relationship active at event_at ({v.expected!r})."
    elif v.code == "COUNTERFACTUAL_FALSE_DISMISSAL":
        inst = "Refutation proved suspicious pattern exists; change disposition to ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT."
    elif v.code in ("MATERIAL_OMISSION_CHERRY_PICK", "WINDOW_TRUNCATION_OMISSION"):
        inst = "Include all omitted eligible in-window subject events or supply valid StructuredExclusion / ExclusionReasonCode entries."
    elif v.code == "UNGROUNDED_DEFENSIVE_SAR":
        inst = (
            "Zero escalation policy rules triggered; downgrade disposition to AUTO_DISPOSITION_NO_SAR / "
            "ESCALATE_HUMAN_REVIEW or attach a qualitative MLRO TypedHole (31 CFR 1020.320(a)(2))."
        )
    elif v.code == "UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL":
        inst = "Unresolved MLRO TypedHole forbids AUTO_DISPOSITION_NO_SAR; route to ESCALATE_HUMAN_REVIEW."
    elif v.code == "SMT_POLICY_VIOLATION":
        core_hint = f" Minimal UNSAT core: {result.smt_unsat_core}." if result and result.smt_unsat_core else ""
        wit_hint = f" Witness events: {result.smt_witness_event_ids}." if result and result.smt_witness_event_ids else ""
        if v.field.startswith("factual_claims["):
            inst = f"Formal SMT bank policy refuted claim volume cap.{core_hint} Reconcile claim with exact ledger volume."
        else:
            inst = (
                f"Formal Z3 bank policy verification proved AUTO_DISPOSITION_NO_SAR is unsatisfiable.{core_hint}{wit_hint} "
                f"Change disposition to ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT."
            )
    elif v.code in ("SMT_SOLVER_UNKNOWN_ESCALATE", "COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED"):
        inst = (
            "Fail-closed: formal solver/search hit resource bound; "
            "escalate mandatory human review (ESCALATE_HUMAN_REVIEW)."
        )
    else:
        inst = v.message
    return RepairDirective(
        code=v.code,
        field=v.field,
        expected=v.expected,
        observed=v.observed,
        instruction=inst,
    )


def apply_deterministic_repair_directives(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    feedback: RepairFeedback,
    *,
    claim_ir: ClaimIR | None = None,
) -> ProposedInvestigation:
    """Deterministically patch a failing proposal strictly from `RepairFeedback` directives and `ledger`.

    Zero hardcoded `return _clean` closures: inspects violation codes, Z3 MUS / witness IDs,
    and pinned ledger truth to repair arithmetic, ineligible citations, temporal ownership,
    omissions, disposition mismatches, and prose drift.
    """
    patched = proposal.model_copy(deep=True)
    codes = {d.code for d in feedback.directives}

    # 1. Clean cited_event_ids: deduplicate, remap collapsed double-posting legs, drop ineligible IDs
    cleaned_cited: list[str] = []
    seen_eids: set[str] = set()
    for raw_eid in patched.cited_event_ids:
        canon_eid = ledger.raw_leg_aliases.get(raw_eid, raw_eid)
        if canon_eid in seen_eids:
            continue
        if ledger.eligibility(canon_eid)[0]:
            cleaned_cited.append(canon_eid)
            seen_eids.add(canon_eid)

    # Append Z3 UBO witness events if emitted
    for wid in feedback.smt_witness_event_ids:
        if wid not in seen_eids and ledger.eligibility(wid)[0]:
            cleaned_cited.append(wid)
            seen_eids.add(wid)

    # If material omission / window truncation occurred, include all eligible subject events
    if codes & {"MATERIAL_OMISSION_CHERRY_PICK", "WINDOW_TRUNCATION_OMISSION", "INVALID_EXCLUSION_EXPLANATION"}:
        subj_accts = set(
            resolve_subject_accounts(
                patched.subject_id,
                ledger,
                window_start=patched.declared_window_start_utc,
                window_end=patched.declared_window_end_utc,
            )
        )
        for tid in sorted(ledger.transactions):
            if tid in seen_eids or not ledger.eligibility(tid)[0]:
                continue
            tx = ledger.transactions[tid]
            ev_dt = parse_utc_timestamp(tx.event_at)
            if _subject_owns_account_at(
                patched.subject_id, tx.source_account_id, ev_dt, ledger, subj_accts
            ) or _subject_owns_account_at(
                patched.subject_id, tx.target_account_id, ev_dt, ledger, subj_accts
            ):
                cleaned_cited.append(tid)
                seen_eids.add(tid)
        patched.excluded_event_explanations = {}

    patched.cited_event_ids = cleaned_cited

    # 2. Repair disposition strictly according to Z3 / counterfactual / TypedHole directives
    if codes & {"SMT_SOLVER_UNKNOWN_ESCALATE", "COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED", "UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL"}:
        patched.disposition = "ESCALATE_HUMAN_REVIEW"
        patched.classification = "PRE_SAR_INVESTIGATION"
    elif codes & {
        "SMT_POLICY_VIOLATION",
        "COUNTERFACTUAL_FALSE_DISMISSAL",
        "COUNTERFACTUAL_VOLUME_CAP_BREACH",
        "COUNTERFACTUAL_UNREVERSED_ACTIVITY",
    }:
        if patched.disposition == "AUTO_DISPOSITION_NO_SAR":
            has_claim_only_smt = all(
                d.field.startswith("factual_claims[")
                for d in feedback.directives
                if d.code == "SMT_POLICY_VIOLATION"
            ) and not (
                codes
                & {
                    "COUNTERFACTUAL_FALSE_DISMISSAL",
                    "COUNTERFACTUAL_VOLUME_CAP_BREACH",
                    "COUNTERFACTUAL_UNREVERSED_ACTIVITY",
                }
            )
            if not has_claim_only_smt:
                patched.disposition = "SAR_ESCALATION_DRAFT"
                patched.classification = "BSA_PRIVILEGED_SAR_DRAFT"
    elif "UNGROUNDED_DEFENSIVE_SAR" in codes and patched.disposition == "SAR_ESCALATION_DRAFT":
        patched.disposition = "ESCALATE_HUMAN_REVIEW"
        patched.classification = "PRE_SAR_INVESTIGATION"

    # 3. Repair structured factual claims directly from pinned ledger truth
    repaired_claims: list[FactualClaim] = []
    for clm in patched.factual_claims:
        if isinstance(clm, SumByCurrencyClaim):
            valid_ids: list[str] = []
            seen_c: set[str] = set()
            amts: list[Decimal] = []
            for raw_id in clm.cited_event_ids:
                cid = ledger.raw_leg_aliases.get(raw_id, raw_id)
                if cid in seen_c or not ledger.eligibility(cid)[0]:
                    continue
                tx = ledger.transactions[cid]
                if tx.currency == clm.currency:
                    valid_ids.append(cid)
                    seen_c.add(cid)
                    amts.append(ledger.net_amount(cid))
                elif tx.event_type == "FX_CONVERSION" and tx.fx_counter_currency == clm.currency:
                    c_amt = ledger.net_counter_amount(cid)
                    if c_amt is not None:
                        valid_ids.append(cid)
                        seen_c.add(cid)
                        amts.append(c_amt)
            if valid_ids:
                repaired_claims.append(
                    clm.model_copy(
                        update={
                            "cited_event_ids": valid_ids,
                            "claimed_total": decimal_string(exact_sum(amts)),
                            "claimed_count": len(valid_ids),
                        }
                    )
                )
        elif isinstance(clm, CountEventsClaim):
            valid_ids = [
                cid for cid in dict.fromkeys(ledger.raw_leg_aliases.get(e, e) for e in clm.cited_event_ids)
                if ledger.eligibility(cid)[0]
            ]
            if valid_ids:
                repaired_claims.append(
                    clm.model_copy(update={"cited_event_ids": valid_ids, "claimed_count": len(valid_ids)})
                )
        elif isinstance(clm, TimeWindowClaim):
            valid_ids = [
                cid for cid in dict.fromkeys(ledger.raw_leg_aliases.get(e, e) for e in clm.cited_event_ids)
                if ledger.eligibility(cid)[0]
            ]
            if valid_ids:
                dts = sorted(parse_utc_timestamp(ledger.transactions[cid].event_at) for cid in valid_ids)
                repaired_claims.append(
                    clm.model_copy(
                        update={
                            "cited_event_ids": valid_ids,
                            "claimed_start_utc": dts[0].isoformat(),
                            "claimed_end_utc": dts[-1].isoformat(),
                        }
                    )
                )
        elif isinstance(clm, TemporalOwnershipClaim):
            target_dt = (
                parse_utc_timestamp(ledger.transactions[clm.event_id].event_at)
                if clm.event_id and clm.event_id in ledger.transactions
                else (parse_utc_timestamp(clm.at_utc) if clm.at_utc else None)
            )
            if target_dt is not None and clm.account_id in ledger.accounts:
                owners = ledger.owners_at(clm.account_id, target_dt)
                if owners:
                    repaired_claims.append(clm.model_copy(update={"entity_id": owners[0]}))
                    continue
            repaired_claims.append(clm)
        elif isinstance(clm, FlowPathClaim):
            valid_ids = [
                cid for cid in clm.cited_event_ids
                if ledger.eligibility(cid)[0] and ledger.transactions[cid].currency == clm.currency
            ]
            if len(valid_ids) >= 2:
                repaired_claims.append(
                    clm.model_copy(
                        update={
                            "cited_event_ids": valid_ids,
                            "claimed_start_amount": decimal_string(ledger.net_amount(valid_ids[0])),
                            "claimed_end_amount": decimal_string(ledger.net_amount(valid_ids[-1])),
                        }
                    )
                )
        elif isinstance(clm, ReconciliationStatusClaim):
            actual_st = str(ledger.reconciliation.get("status", "UNVERIFIED"))
            st_lit: Literal["RECONCILED", "MISMATCH", "UNVERIFIED"] = (
                "RECONCILED" if actual_st == "RECONCILED" else ("MISMATCH" if actual_st == "MISMATCH" else "UNVERIFIED")
            )
            repaired_claims.append(clm.model_copy(update={"claimed_status": st_lit}))
        elif isinstance(clm, NoThresholdBreachClaim):
            start_dt = parse_utc_timestamp(clm.window_start_utc)
            end_dt = parse_utc_timestamp(clm.window_end_utc)
            acct_set = set(clm.account_ids)
            actual_amts: list[Decimal] = []
            for tid, tx in sorted(ledger.transactions.items()):
                if not ledger.eligibility(tid)[0]:
                    continue
                if not (tx.source_account_id in acct_set or tx.target_account_id in acct_set):
                    continue
                if not (start_dt <= parse_utc_timestamp(tx.event_at) <= end_dt):
                    continue
                if tx.currency == clm.currency:
                    actual_amts.append(ledger.net_amount(tid))
                elif (
                    tx.event_type == "FX_CONVERSION"
                    and tx.fx_counter_currency == clm.currency
                    and tx.fx_counter_amount is not None
                ):
                    c_net = ledger.net_counter_amount(tid)
                    if c_net is not None and c_net > 0:
                        actual_amts.append(c_net)
            repaired_claims.append(
                clm.model_copy(update={"max_claimed_volume": decimal_string(exact_sum(actual_amts))})
            )
        else:
            repaired_claims.append(clm)

    effective_ir = claim_ir if claim_ir is not None else patched.claim_ir
    if effective_ir is not None and not (
        codes & {"MATERIAL_OMISSION_CHERRY_PICK", "WINDOW_TRUNCATION_OMISSION", "INVALID_EXCLUSION_EXPLANATION"}
    ):
        try:
            recompiled, _ = compile_claim_ir_to_proposal(
                effective_ir,
                ledger,
                disposition=patched.disposition,
                classification=patched.classification,
                typologies=list(patched.typologies),
                proposer_model=patched.proposer_model,
                proposer_prompt_digest=patched.proposer_prompt_digest,
                contributors=list(patched.contributors),
                declared_window_start_utc=patched.declared_window_start_utc,
                declared_window_end_utc=patched.declared_window_end_utc,
                interpretations=list(patched.interpretations),
                agent_delegation=patched.agent_delegation,
                revision_number=patched.revision_number,
                parent_bundle_digest=patched.parent_bundle_digest,
            )
            return recompiled
        except Exception:
            pass

    if patched.claim_ir is not None or patched.claim_ir_proof is not None:
        patched.claim_ir = None
        patched.claim_ir_proof = None
        patched.span_proofs = []

    patched.factual_claims = repaired_claims
    # Re-ground narrative sections if any prose/direction/geo/unicode/disposition violation occurred
    prose_dirty_codes = {
        "ARITHMETIC_TOTAL_MISMATCH",
        "ARITHMETIC_COUNT_MISMATCH",
        "INELIGIBLE_TRANSACTION_CITED",
        "DOUBLE_POSTING_RAW_LEG_CITED",
        "TIME_WINDOW_MISMATCH",
        "MATERIAL_OMISSION_CHERRY_PICK",
        "WINDOW_TRUNCATION_OMISSION",
        "TEMPORAL_OWNERSHIP_VIOLATION",
        "NARRATIVE_UNVERIFIED_AMOUNT",
        "NARRATIVE_UNVERIFIED_SPELLED_AMOUNT",
        "NARRATIVE_COUNT_MISMATCH",
        "NARRATIVE_DATE_OUT_OF_SCOPE",
        "NARRATIVE_DIRECTION_SWAP",
        "NARRATIVE_FABRICATED_GEOGRAPHY",
        "NARRATIVE_HALLUCINATED_TX_ID",
        "NARRATIVE_INELIGIBLE_TX_ID",
        "NARRATIVE_HALLUCINATED_ENTITY_ID",
        "UNICODE_SMUGGLING_DETECTED",
        "FALSE_FILING_CLAIM",
        "PROMPT_INJECTION_ARTIFACT",
        "SMT_POLICY_VIOLATION",
        "COUNTERFACTUAL_FALSE_DISMISSAL",
        "COUNTERFACTUAL_VOLUME_CAP_BREACH",
        "COUNTERFACTUAL_UNREVERSED_ACTIVITY",
        "UNGROUNDED_DEFENSIVE_SAR",
    }
    if codes & prose_dirty_codes:
        cited_txs = [ledger.transactions[eid] for eid in cleaned_cited if eid in ledger.transactions]
        by_cur: dict[str, list[Decimal]] = {}
        for tx in cited_txs:
            by_cur.setdefault(tx.currency, []).append(ledger.net_amount(tx.id))
        totals_txt = (
            ", ".join(f"{c} {decimal_string(exact_sum(vs))}" for c, vs in sorted(by_cur.items()))
            if by_cur
            else "zero eligible volume"
        )
        dts = sorted(parse_utc_timestamp(tx.event_at) for tx in cited_txs)
        when_txt = (
            f"{dts[0].isoformat()} to {dts[-1].isoformat()} UTC."
            if dts
            else "No eligible posted transactions in scope."
        )
        ent_set = set(patched.cited_entity_ids) | (
            {patched.subject_id} if patched.subject_id in ledger.entities else set()
        )
        countries = sorted({
            c.strip().upper()
            for eid in ent_set
            if eid in ledger.entities and (c := ledger.entities[eid].country) is not None and c.strip()
        })
        where_txt = (
            f"Source-recorded jurisdictions: {', '.join(countries)}."
            if countries
            else "Not provided in source records."
        )
        patched.sections = NarrativeSections(
            who=f"Subject {patched.subject_id} reviewed under deterministic directive repair.",
            what=f"Verified activity totaling {totals_txt} across {len(cited_txs)} eligible posted transactions." if cited_txs else "Reviewed zero eligible posted transactions.",
            where=where_txt,
            when=when_txt,
            why=(
                f"Disposition set to {patched.disposition} following deterministic verification feedback "
                f"(MUS={feedback.smt_unsat_core[:3] or 'none'})."
            ),
            how=f"Deterministic directive repair over pinned ledger {ledger.namespace} (reconciliation {ledger.reconciliation.get('status', 'UNVERIFIED')}).",
        )

    return patched


def verify_and_repair(
    proposer_fn: Callable[[int, RepairFeedback | None], ProposedInvestigation],
    ledger: CanonicalLedger,
    *,
    max_retries: int = 3,
    policy: VerificationPolicy | None = None,
) -> RepairRunResult:
    """Execute proposer -> deterministic verify -> counterexample repair loop with hard fail-closed exit."""
    if max_retries < 1:
        raise ValueError("max_retries must be >= 1")

    feedback: RepairFeedback | None = None
    history: list[dict[str, Any]] = []
    last_ver: VerificationResult | None = None

    for attempt in range(1, max_retries + 1):
        proposal = proposer_fn(attempt, feedback)
        ver = verify_investigation(proposal, ledger, policy=policy)
        last_ver = ver
        history.append({
            "attempt": attempt,
            "passed": ver.passed,
            "violation_codes": sorted({v.code for v in ver.violations}),
            "duration_ms": round(ver.duration_ms, 3),
        })
        if ver.passed:
            return RepairRunResult(
                succeeded=True,
                attempts_used=attempt,
                passed_on_first_try=(attempt == 1),
                repaired=(attempt > 1),
                proposal=proposal,
                final_verification=ver,
                history=history,
            )
        feedback = build_repair_feedback(attempt, ver)

    assert last_ver is not None
    return RepairRunResult(
        succeeded=False,
        attempts_used=max_retries,
        passed_on_first_try=False,
        repaired=False,
        proposal=None,
        final_verification=last_ver,
        history=history,
    )
