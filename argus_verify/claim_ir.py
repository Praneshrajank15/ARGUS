"""ClaimIR (Hallucination-Impossible Narrative IR), Typed Verification Holes, and FinCEN FAQ-4 Clearance.

Separates machine-provable ledger facts (RLVR) from human subjective/off-ledger judgment (RLSF)
by construction. Pure AST types live in `argus_verify.ir_types` and deterministic ClaimIR-to-Proposal
compilation lives in `argus_verify.ir_compiler` (both strictly below `verifier.py`), while this
module re-exports the complete public ClaimIR surface and implements post-verifier FinCEN FAQ-4
zero-token `AUTO_DISPOSITION_NO_SAR` clearance orchestration.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from .canonical import parse_utc_timestamp
from .ir_compiler import (
    build_claim_ir_json_schema as build_claim_ir_json_schema,
)
from .ir_compiler import (
    compile_claim_ir_submission_to_proposal as compile_claim_ir_submission_to_proposal,
)
from .ir_compiler import (
    compile_claim_ir_to_claims as compile_claim_ir_to_claims,
)
from .ir_compiler import (
    compile_claim_ir_to_proposal as compile_claim_ir_to_proposal,
)
from .ir_compiler import (
    compile_claim_ir_to_sections as compile_claim_ir_to_sections,
)
from .ir_compiler import (
    verify_claim_ir_compilation_proof as verify_claim_ir_compilation_proof,
)
from .ir_types import (
    CLAIM_IR_AST_DOMAIN as CLAIM_IR_AST_DOMAIN,
)
from .ir_types import (
    CLAIM_IR_COMPILER_VERSION as CLAIM_IR_COMPILER_VERSION,
)
from .ir_types import (
    CLAIM_IR_PROOF_DOMAIN as CLAIM_IR_PROOF_DOMAIN,
)
from .ir_types import (
    EXCLUSION_REASON_CODES as EXCLUSION_REASON_CODES,
)
from .ir_types import (
    QUALITATIVE_OVERRIDE_HOLE_KINDS as QUALITATIVE_OVERRIDE_HOLE_KINDS,
)
from .ir_types import (
    AggregateMetricBinding as AggregateMetricBinding,
)
from .ir_types import (
    ClaimIR as ClaimIR,
)
from .ir_types import (
    ClaimIRCompilationProof as ClaimIRCompilationProof,
)
from .ir_types import (
    ClaimIRError as ClaimIRError,
)
from .ir_types import (
    EventLegBinding as EventLegBinding,
)
from .ir_types import (
    ExclusionReasonCode as ExclusionReasonCode,
)
from .ir_types import (
    FlowChainBinding as FlowChainBinding,
)
from .ir_types import (
    NarrativeSectionName as NarrativeSectionName,
)
from .ir_types import (
    NoThresholdBreachBinding as NoThresholdBreachBinding,
)
from .ir_types import (
    ReversalClearanceBinding as ReversalClearanceBinding,
)
from .ir_types import (
    StructuredExclusion as StructuredExclusion,
)
from .ir_types import (
    TemporalOwnershipBinding as TemporalOwnershipBinding,
)
from .ir_types import (
    TypedHole as TypedHole,
)
from .ir_types import (
    TypedHoleKind as TypedHoleKind,
)
from .ir_types import (
    compute_claim_ir_compilation_proof as compute_claim_ir_compilation_proof,
)
from .ir_types import (
    detect_unicode_smuggling_reason as detect_unicode_smuggling_reason,
)
from .ir_types import (
    validate_exclusion_explanation as validate_exclusion_explanation,
)
from .ledger import CanonicalLedger
from .smt_policy import SMTConfig as _SMTConfig
from .smt_policy import is_smt_available
from .verifier import VerificationPolicy, VerificationResult, verify_investigation

if TYPE_CHECKING:
    from .policy import BankPolicyPack
    from .proposer import ProposedInvestigation
    from .smt_policy import SMTConfig
    from .trajectory import AgentInvestigationTrace


class ClearanceRefutedError(ClaimIRError):
    """Fail-closed error raised when a deterministic FAQ-4 NO_SAR clearance is mathematically refuted."""

    def __init__(
        self,
        message: str,
        *,
        verification_result: VerificationResult,
        proposal: ProposedInvestigation | None = None,
    ) -> None:
        super().__init__(message)
        self.verification_result = verification_result
        self.proposal = proposal


def compile_faq4_no_sar_clearance(
    case_id: str,
    subject_id: str,
    ledger: CanonicalLedger,
    *,
    policy_pack: BankPolicyPack | None = None,
    smt_config: SMTConfig | None = None,
    allow_exact_policy_fallback: bool = True,
    agent_trace: AgentInvestigationTrace | Mapping[str, Any] | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    require_signed_agent_trace: bool = False,
    knowledge_cutoff_utc: str | None = None,
    methodology_note: str = (
        "Deterministic automated clearance compiled under FinCEN Joint SAR FAQ guidance "
        "(formal ledger and policy proof without prose No-SAR narrative)."
    ),
    contributors: Sequence[str] = (),
) -> tuple[ProposedInvestigation, VerificationResult]:
    """Deterministically compile and verify a zero-token `AUTO_DISPOSITION_NO_SAR` clearance (FinCEN FAQ-4).

    Executes zero LLM calls: resolves subject ownership, exact per-currency volume ceilings,
    and POSTED reversal clearances directly from the pinned `CanonicalLedger`, compiles a
    proof-carrying `ClaimIR` `ProposedInvestigation`, and runs the full `verify_investigation`
    counterfactual + policy + `pi_TRACE` verification gate. Raises `ClearanceRefutedError`
    fail-closed if ANY violation refutes clearance.
    """
    eff_ledger = ledger.as_of(knowledge_cutoff_utc) if knowledge_cutoff_utc is not None else ledger
    if subject_id not in eff_ledger.entities and subject_id not in eff_ledger.accounts:
        raise ClaimIRError(f"FAQ-4 clearance failed: subject_id '{subject_id}' does not exist in pinned ledger")

    subject_accts: set[str] = set()
    if subject_id in eff_ledger.accounts:
        subject_accts.add(subject_id)
    if subject_id in eff_ledger.entities:
        for rel in eff_ledger.relationships:
            if rel.entity_id == subject_id and rel.account_id in eff_ledger.accounts:
                subject_accts.add(rel.account_id)
    if not subject_accts:
        raise ClaimIRError(
            f"FAQ-4 clearance failed: subject '{subject_id}' has no linked accounts in pinned ledger"
        )
    sorted_accts = tuple(sorted(subject_accts))

    touching_txs = [
        tx
        for tx in eff_ledger.transactions.values()
        if tx.source_account_id in subject_accts or tx.target_account_id in subject_accts
    ]
    eligible_ids: list[str] = []
    by_currency: dict[str, list[str]] = {}
    for tx in sorted(touching_txs, key=lambda t: (t.event_at, t.id)):
        if eff_ledger.eligibility(tx.id)[0]:
            eligible_ids.append(tx.id)
            by_currency.setdefault(tx.currency, []).append(tx.id)

    # Identify original transactions fully cleared by POSTED REVERSAL events
    reversed_orig_ids: list[str] = []
    for tx in sorted(touching_txs, key=lambda t: (t.event_at, t.id)):
        if tx.event_type == "REVERSAL" or tx.status != "POSTED":
            continue
        has_posted_rev = any(
            rev.event_type == "REVERSAL"
            and rev.status == "POSTED"
            and rev.related_event_id == tx.id
            for rev in eff_ledger.transactions.values()
        )
        if has_posted_rev and eff_ledger.net_amount(tx.id) == Decimal("0"):
            reversed_orig_ids.append(tx.id)

    all_dts = [parse_utc_timestamp(tx.event_at) for tx in touching_txs]
    if not all_dts:
        all_dts = [parse_utc_timestamp(tx.event_at) for tx in eff_ledger.transactions.values()]
    if all_dts:
        win_start = min(all_dts).isoformat()
        win_end = max(all_dts).isoformat()
    else:
        now_iso = datetime.now(UTC).isoformat()
        win_start = now_iso
        win_end = now_iso

    aggregates: list[AggregateMetricBinding] = []
    for cur in sorted(by_currency):
        eids = tuple(by_currency[cur])
        aggregates.append(
            AggregateMetricBinding(
                binding_id=f"FAQ4-SUM-{cur}",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                event_ids=eids,
                currency=cur,
            )
        )
    if eligible_ids:
        aggregates.append(
            AggregateMetricBinding(
                binding_id="FAQ4-WIN",
                section="WHEN",
                metric="TIME_WINDOW",
                event_ids=tuple(eligible_ids),
            )
        )

    ownerships: list[TemporalOwnershipBinding] = []
    if subject_id in eff_ledger.entities:
        anchor_dt = parse_utc_timestamp(win_start)
        seen_acct_own: set[str] = set()
        for aid in sorted_accts:
            if subject_id in eff_ledger.owners_at(aid, anchor_dt) and aid not in seen_acct_own:
                seen_acct_own.add(aid)
                ownerships.append(
                    TemporalOwnershipBinding(
                        binding_id=f"FAQ4-OWN-{len(ownerships) + 1}",
                        section="WHO",
                        entity_id=subject_id,
                        account_id=aid,
                        at_utc=win_start,
                    )
                )

    breach_currencies = sorted(by_currency) if by_currency else ["USD"]
    no_breaches = tuple(
        NoThresholdBreachBinding(
            binding_id=f"FAQ4-NTB-{cur}",
            section="WHY",
            account_ids=sorted_accts,
            currency=cur,
            window_start_utc=win_start,
            window_end_utc=win_end,
        )
        for cur in breach_currencies
    )
    reversal_bindings = (
        (
            ReversalClearanceBinding(
                binding_id="FAQ4-REV-1",
                section="WHY",
                reversed_event_ids=tuple(sorted(reversed_orig_ids)),
            ),
        )
        if reversed_orig_ids
        else ()
    )

    ir = ClaimIR(
        case_id=case_id,
        subject_id=subject_id,
        aggregates=tuple(aggregates),
        ownerships=tuple(ownerships),
        no_threshold_breaches=no_breaches,
        reversal_clearances=reversal_bindings,
        methodology_note=methodology_note,
    )
    proposal, _ = compile_claim_ir_to_proposal(
        ir,
        eff_ledger,
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        typologies=[],
        proposer_model="argus-faq4-deterministic-compiler-v1",
        contributors=list(contributors),
        declared_window_start_utc=win_start,
        declared_window_end_utc=win_end,
    )

    eff_smt = (
        smt_config
        if smt_config is not None
        else (_SMTConfig() if (policy_pack is not None and is_smt_available()) else None)
    )
    ver_pol = VerificationPolicy(
        require_structural_claim_ir=True,
        bank_policy_pack=policy_pack,
        smt_config=eff_smt,
        allow_exact_policy_fallback=allow_exact_policy_fallback,
        knowledge_cutoff_utc=None,
        agent_trace=agent_trace,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        require_signed_agent_trace=require_signed_agent_trace,
    )
    ver = verify_investigation(proposal, eff_ledger, policy=ver_pol)
    if not ver.passed:
        codes = ", ".join(v.code for v in ver.violations[:5])
        raise ClearanceRefutedError(
            f"FAQ-4 AUTO_DISPOSITION_NO_SAR clearance refuted ({len(ver.violations)} violation(s): {codes})",
            verification_result=ver,
            proposal=proposal,
        )
    return proposal, ver
