"""Verifier-Guided Self-Healing Repair Loop (VeriFin UNSAT-Core Pattern).

Wraps any untrusted AI/LLM proposer function: runs deterministic verification,
synthesizes minimal structured `RepairFeedback` counterexamples from violations,
and retries up to `max_retries` while guaranteeing 0.0% unverified leakage on
fail-closed exit.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .ledger import CanonicalLedger
from .proposer import ProposedInvestigation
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
    elif v.code == "MATERIAL_OMISSION_CHERRY_PICK":
        inst = "Include all omitted eligible in-window subject events or record explicit excluded_event_explanations."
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
    elif v.code == "SMT_SOLVER_UNKNOWN_ESCALATE":
        inst = (
            "Fail-closed: Z3 SMT solver returned unknown/timeout or hit subset cardinality bound; "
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
