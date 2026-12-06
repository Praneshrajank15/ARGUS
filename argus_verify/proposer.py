"""Untrusted AI / LLM / Agent Proposal Schemas (Proposer-Verifier Boundary — v1.0).

Supports BOTH high-value compliance workflows:
  1. `SAR_ESCALATION_DRAFT` — AI/analyst draft escalating suspicious activity.
  2. `AUTO_DISPOSITION_NO_SAR` — Autonomous AI alert dismissal ("False Positive / No SAR"),
     subjected to exhaustive counterfactual refutation against the full pinned ledger.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .canonical import canonical_digest, parse_utc_timestamp
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope
from .ir_types import ClaimIR, ClaimIRCompilationProof, StructuredExclusion, TypedHole

AGENT_DELEGATION_DIGEST_DOMAIN = b"argus.agent.delegation.v1"
AGENT_DELEGATION_SIG_DOMAIN = b"argus.agent.delegation.sig.v1"

FORBIDDEN_AGENT_DELEGATION_SCOPES: frozenset[str] = frozenset({
    "SIGN_FILING",
    "APPROVE_BUNDLE",
    "EXPORT_SALTS",
    "WAIVE_STATUTORY_FLOOR",
    "FILE_FINCEN_SAR",
})


class AgentDelegation(BaseModel):
    """Attenuated SyntheticPrincipal / AI-Agent-ID delegation metadata bound into manifest.json."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    delegator_principal_id: str = Field(min_length=1, max_length=128)
    allowed_scopes: list[str] = Field(min_length=1)
    session_id: str | None = Field(default=None, max_length=128)
    expires_at_utc: str | None = Field(default=None, max_length=64)
    allowed_case_ids: list[str] | None = Field(default=None)
    max_cited_events: int | None = Field(default=None, ge=1)
    delegation_signature: dict[str, str] | None = Field(default=None)

    @model_validator(mode="after")
    def _validate_delegation(self) -> AgentDelegation:
        if self.agent_id.strip() == self.delegator_principal_id.strip():
            raise ValueError("AgentDelegation agent_id cannot equal delegator_principal_id")
        for scope in self.allowed_scopes:
            norm = scope.strip().upper()
            if not norm:
                raise ValueError("AgentDelegation allowed_scopes cannot contain blank entries")
            if norm in FORBIDDEN_AGENT_DELEGATION_SCOPES:
                raise ValueError(f"Forbidden un-attenuated synthetic principal scope: {norm}")
        if self.expires_at_utc is not None:
            parse_utc_timestamp(self.expires_at_utc)
        if self.allowed_case_ids is not None:
            if not self.allowed_case_ids or any(not c.strip() for c in self.allowed_case_ids):
                raise ValueError("AgentDelegation allowed_case_ids must contain non-empty case IDs")
        return self

    def body_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "agent_id": self.agent_id.strip(),
            "delegator_principal_id": self.delegator_principal_id.strip(),
            "allowed_scopes": sorted({s.strip().upper() for s in self.allowed_scopes}),
            "session_id": self.session_id,
            "expires_at_utc": (
                parse_utc_timestamp(self.expires_at_utc).isoformat().replace("+00:00", "Z")
                if self.expires_at_utc is not None
                else None
            ),
        }
        if self.allowed_case_ids is not None:
            out["allowed_case_ids"] = sorted({c.strip() for c in self.allowed_case_ids})
        if self.max_cited_events is not None:
            out["max_cited_events"] = self.max_cited_events
        return out

    def delegation_digest(self) -> str:
        return canonical_digest(self.body_dict(), domain=AGENT_DELEGATION_DIGEST_DOMAIN)


def sign_agent_delegation(delegation: AgentDelegation, delegator_signer: AnySigner) -> AgentDelegation:
    """Cryptographically bind an `AgentDelegation` with an Ed25519 or FIPS 204 Hybrid delegator signature."""
    sig = serialize_signature_envelope(delegator_signer, AGENT_DELEGATION_SIG_DOMAIN, delegation.delegation_digest())
    return delegation.model_copy(update={"delegation_signature": sig})


def verify_agent_delegation_signature(
    delegation: AgentDelegation | Mapping[str, Any],
    delegator_public_key_pem: bytes,
) -> tuple[bool, str | None]:
    """Independently verify a signed `AgentDelegation` against the delegator's public key PEM."""
    try:
        obj = delegation if isinstance(delegation, AgentDelegation) else AgentDelegation.model_validate(delegation)
    except Exception as exc:
        return False, f"Malformed AgentDelegation: {exc}"
    if obj.delegation_signature is None:
        return False, "AgentDelegation missing required cryptographic delegation_signature"
    digest = obj.delegation_digest()
    ok, err = verify_any_signature_envelope(
        delegator_public_key_pem,
        AGENT_DELEGATION_SIG_DOMAIN,
        digest,
        obj.delegation_signature,
    )
    if not ok or obj.delegation_signature.get("signed_digest") != digest:
        return False, err or "AgentDelegation signed_digest mismatch"
    return True, None


class SumByCurrencyClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["SUM_BY_CURRENCY"] = "SUM_BY_CURRENCY"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHAT"
    statement: str = Field(min_length=1, max_length=2000)
    cited_event_ids: list[str] = Field(min_length=1)
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    claimed_total: str = Field(min_length=1, max_length=64)
    claimed_count: int = Field(ge=1)


class CountEventsClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["COUNT_EVENTS"] = "COUNT_EVENTS"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHY"
    statement: str = Field(min_length=1, max_length=2000)
    cited_event_ids: list[str] = Field(min_length=1)
    claimed_count: int = Field(ge=1)


class TimeWindowClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["TIME_WINDOW"] = "TIME_WINDOW"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHEN"
    statement: str = Field(min_length=1, max_length=2000)
    cited_event_ids: list[str] = Field(min_length=1)
    claimed_start_utc: str = Field(min_length=1, max_length=64)
    claimed_end_utc: str = Field(min_length=1, max_length=64)


class TemporalOwnershipClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["TEMPORAL_OWNERSHIP"] = "TEMPORAL_OWNERSHIP"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHO"
    statement: str = Field(min_length=1, max_length=2000)
    account_id: str = Field(min_length=1, max_length=128)
    entity_id: str = Field(min_length=1, max_length=128)
    event_id: str | None = Field(default=None, max_length=128)
    at_utc: str | None = Field(default=None, max_length=64)


class FlowPathClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["FLOW_PATH"] = "FLOW_PATH"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHY"
    statement: str = Field(min_length=1, max_length=2000)
    cited_event_ids: list[str] = Field(min_length=2)
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    claimed_start_amount: str | None = Field(default=None, max_length=64)
    claimed_end_amount: str | None = Field(default=None, max_length=64)


class ReconciliationStatusClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["RECONCILIATION_STATUS"] = "RECONCILIATION_STATUS"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "HOW"
    statement: str = Field(min_length=1, max_length=2000)
    claimed_status: Literal["RECONCILED", "MISMATCH", "UNVERIFIED"]


class NoThresholdBreachClaim(BaseModel):
    """Negative/benign assertion used by autonomous AI alert auto-dispositioning."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["NO_THRESHOLD_BREACH"] = "NO_THRESHOLD_BREACH"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHY"
    statement: str = Field(min_length=1, max_length=2000)
    account_ids: list[str] = Field(min_length=1)
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    window_start_utc: str = Field(min_length=1, max_length=64)
    window_end_utc: str = Field(min_length=1, max_length=64)
    max_claimed_volume: str = Field(min_length=1, max_length=64)


class ReversalClearanceClaim(BaseModel):
    """Assertion that cited transactions were legitimately reversed by POSTED REVERSAL events."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    operation: Literal["REVERSAL_CLEARANCE"] = "REVERSAL_CLEARANCE"
    section: Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"] = "WHY"
    statement: str = Field(min_length=1, max_length=2000)
    reversed_event_ids: list[str] = Field(min_length=1)


FactualClaim = Annotated[
    SumByCurrencyClaim
    | CountEventsClaim
    | TimeWindowClaim
    | TemporalOwnershipClaim
    | FlowPathClaim
    | ReconciliationStatusClaim
    | NoThresholdBreachClaim
    | ReversalClearanceClaim,
    Field(discriminator="operation"),
]


class NarrativeSections(BaseModel):
    model_config = ConfigDict(extra="forbid")

    who: str = Field(min_length=1, max_length=4000)
    what: str = Field(min_length=1, max_length=4000)
    where: str = Field(min_length=1, max_length=4000)
    when: str = Field(min_length=1, max_length=4000)
    why: str = Field(min_length=1, max_length=8000)
    how: str = Field(min_length=1, max_length=4000)


class AnalystInterpretation(BaseModel):
    """Explicitly quarantined human judgment (never machine-verified as ledger fact)."""

    model_config = ConfigDict(extra="forbid")

    interpretation_id: str = Field(min_length=1, max_length=64)
    author_id: str = Field(min_length=1, max_length=128)
    text: str = Field(min_length=1, max_length=4000)


class ProposedInvestigation(BaseModel):
    """Untrusted investigation, SAR draft, or autonomous No-SAR dismissal emitted by an AI agent."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=128)
    disposition: Literal[
        "SAR_ESCALATION_DRAFT",
        "AUTO_DISPOSITION_NO_SAR",
        "ESCALATE_HUMAN_REVIEW",
    ] = "SAR_ESCALATION_DRAFT"
    classification: Literal["PRE_SAR_INVESTIGATION", "BSA_PRIVILEGED_SAR_DRAFT"] = "PRE_SAR_INVESTIGATION"
    typologies: list[str] = Field(default_factory=list)
    proposer_model: str = Field(default="unknown-proposer", min_length=1, max_length=128)
    proposer_prompt_digest: str | None = Field(default=None, max_length=64)
    declared_window_start_utc: str | None = Field(default=None, max_length=64)
    declared_window_end_utc: str | None = Field(default=None, max_length=64)
    cited_event_ids: list[str] = Field(default_factory=list)
    cited_entity_ids: list[str] = Field(default_factory=list)
    cited_account_ids: list[str] = Field(default_factory=list)
    excluded_event_explanations: dict[str, str] = Field(default_factory=dict)
    structured_exclusions: list[StructuredExclusion] = Field(default_factory=list)
    typed_holes: list[TypedHole] = Field(default_factory=list)
    factual_claims: list[FactualClaim] = Field(default_factory=list)
    sections: NarrativeSections
    interpretations: list[AnalystInterpretation] = Field(default_factory=list)
    contributors: list[str] = Field(default_factory=list)
    agent_delegation: AgentDelegation | None = None
    revision_number: int = Field(default=1, ge=1)
    parent_bundle_digest: str | None = Field(default=None, max_length=64)
    claim_ir: ClaimIR | None = None
    claim_ir_proof: ClaimIRCompilationProof | None = None
    span_proofs: list[dict[str, Any]] = Field(default_factory=list)

    @property
    def ingestion_contract(self) -> Literal["STRUCTURAL_CLAIM_IR_V1", "LEGACY_UNTRUSTED_PROSE_V1"]:
        """Return whether this proposal claims structural ClaimIR compilation vs legacy free-form prose."""
        if self.claim_ir is not None and self.claim_ir_proof is not None:
            return "STRUCTURAL_CLAIM_IR_V1"
        return "LEGACY_UNTRUSTED_PROSE_V1"

    @model_validator(mode="after")
    def _validate_unique_holes_and_exclusions(self) -> ProposedInvestigation:
        seen_holes: set[str] = set()
        for hole in self.typed_holes:
            if hole.hole_id in seen_holes:
                raise ValueError(f"Duplicate typed_hole hole_id '{hole.hole_id}' in ProposedInvestigation")
            seen_holes.add(hole.hole_id)
        seen_excl: set[str] = set()
        for ex in self.structured_exclusions:
            if ex.event_id in seen_excl:
                raise ValueError(f"Duplicate structured_exclusions event_id '{ex.event_id}' in ProposedInvestigation")
            seen_excl.add(ex.event_id)
        return self


class ClaimIRSubmission(BaseModel):
    """Primary production ClaimIR ingestion envelope replacing free-form LLM prose generation.

    Untrusted proposers emit ONLY typed ledger bindings (`claim_ir`), disposition metadata,
    optional `TypedHole`s, and quarantined `AnalystInterpretation`s. All arithmetic, event counts,
    dates, transfer directions, and grounded narrative sections are deterministically synthesized
    from the pinned `CanonicalLedger` by `compile_claim_ir_submission_to_proposal`.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    claim_ir: ClaimIR
    disposition: Literal[
        "SAR_ESCALATION_DRAFT",
        "AUTO_DISPOSITION_NO_SAR",
        "ESCALATE_HUMAN_REVIEW",
    ] = "ESCALATE_HUMAN_REVIEW"
    classification: Literal["PRE_SAR_INVESTIGATION", "BSA_PRIVILEGED_SAR_DRAFT"] | None = None
    typologies: tuple[str, ...] = ()
    proposer_model: str = Field(default="claim-ir-proposer", min_length=1, max_length=128)
    proposer_prompt_digest: str | None = Field(default=None, max_length=64)
    declared_window_start_utc: str | None = Field(default=None, max_length=64)
    declared_window_end_utc: str | None = Field(default=None, max_length=64)
    interpretations: tuple[AnalystInterpretation, ...] = ()
    contributors: tuple[str, ...] = ()
    agent_delegation: AgentDelegation | None = None
