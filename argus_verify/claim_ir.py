"""ClaimIR (Hallucination-Impossible Narrative IR) and Cyrus Omar Typed Verification Holes (MLRO).

Separates machine-provable ledger facts (RLVR) from human subjective/off-ledger judgment (RLSF)
by construction:
  1. `TypedHole` represents an explicit, role-scoped MLRO/BSA Officer verification hole.
     Unresolved holes forbid `AUTO_DISPOSITION_NO_SAR`, enable documented qualitative overrides
     under 31 CFR § 1020.320(a)(2) for sub-threshold/off-ledger SARs, and gate final filing
     on independent MLRO approval.
  2. `StructuredExclusion` & `ExclusionReasonCode` replace arbitrary one-character waivers ("x")
     with auditable, typed omission rationales.
  3. `ClaimIR` & `compile_claim_ir_to_sections` render NarrativeSections + character-offset
     `GroundedSpanProof` bindings exclusively from eligible `CanonicalLedger` events using exact
     conserved `net_amount` / `net_counter_amount`.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import canonical_digest, decimal_string, exact_sum, parse_utc_timestamp
from .ledger import CanonicalLedger

if TYPE_CHECKING:
    from .policy import BankPolicyPack
    from .proposer import (
        AgentDelegation,
        AnalystInterpretation,
        ClaimIRSubmission,
        FactualClaim,
        NarrativeSections,
        ProposedInvestigation,
    )
    from .prose_ast import GroundedSpanProof
    from .smt_policy import SMTConfig
    from .trajectory import AgentInvestigationTrace
    from .verifier import VerificationResult

CLAIM_IR_COMPILER_VERSION = "argus-claim-ir-v2.1"
CLAIM_IR_AST_DOMAIN = b"argus.claim_ir.ast.v1"
CLAIM_IR_PROOF_DOMAIN = b"argus.claim_ir.proof.v1"

ExclusionReasonCode = Literal[
    "DUPLICATE_SETTLEMENT_TRACE",
    "VERIFIED_PAYROLL_BATCH",
    "RECONCILED_TREASURY_SWEEP",
    "OUT_OF_SCOPE_PRODUCT",
    "CONSOLIDATED_IN_PRIOR_SAR",
    "NON_PATTERN_BACKGROUND_ACTIVITY",
]

EXCLUSION_REASON_CODES: frozenset[str] = frozenset({
    "DUPLICATE_SETTLEMENT_TRACE",
    "VERIFIED_PAYROLL_BATCH",
    "RECONCILED_TREASURY_SWEEP",
    "OUT_OF_SCOPE_PRODUCT",
    "CONSOLIDATED_IN_PRIOR_SAR",
    "NON_PATTERN_BACKGROUND_ACTIVITY",
})

TypedHoleKind = Literal[
    "OFF_LEDGER_EVIDENCE",
    "QUALITATIVE_SUSPICION_OVERRIDE",
    "AMBIGUOUS_BENEFICIAL_OWNER",
    "EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
]

QUALITATIVE_OVERRIDE_HOLE_KINDS: frozenset[str] = frozenset({
    "OFF_LEDGER_EVIDENCE",
    "QUALITATIVE_SUSPICION_OVERRIDE",
    "EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
})

NarrativeSectionName = Literal["WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"]

_HOLE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_CODE_PREFIX_RE = re.compile(r"^([A-Z][A-Z0-9_]{2,48}):\s*(.*)$", re.DOTALL)
_ALPHA_WORD_RE = re.compile(r"[A-Za-z]{2,}")

# UTS #39 Unicode smuggling detection shared across ClaimIR, TypedHole, and StructuredExclusion boundaries
_CONFUSABLE_SCRIPT_RE = re.compile(
    r"[\u0370-\u03ff\u0400-\u052f\u0530-\u058f\u13a0-\u13ff\uff01-\uff5e\U0001d400-\U0001d7ff]"
)
_VARIATION_SELECTOR_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_INVISIBLE_FILLER_CODEPOINTS: frozenset[int] = frozenset({0x034F, 0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0})

# Recognized compliance/scope domain anchors for backward-compatible unprefixed exclusions
_EXCLUSION_DOMAIN_ANCHORS: tuple[str, ...] = (
    "payroll",
    "settlement",
    "sweep",
    "reconcil",
    "duplicate",
    "scope",
    "background",
    "prior sar",
    "fx",
    "reimbursement",
    "unrelated",
    "treasury",
    "cleared",
    "non-pattern",
    "typology",
    "review",
)


class ClaimIRError(ValueError):
    """Raised when a ClaimIR specification fails eligibility, conservation, or ownership checks."""


def detect_unicode_smuggling_reason(text: str) -> str | None:
    """Return a concise diagnostic if text contains Cf/Tag/BiDi/VS/filler or confusable scripts."""
    for ch in text:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cat == "Cf":
            return f"Invisible/format Unicode control character U+{cp:04X} (category Cf)"
        if _VARIATION_SELECTOR_RE.match(ch):
            return f"Unicode Variation Selector steganography character U+{cp:04X}"
        if cp in _INVISIBLE_FILLER_CODEPOINTS:
            return f"Invisible Unicode filler character U+{cp:04X}"
        if cat in ("Cc", "Cs", "Co") and ch not in ("\n", "\r", "\t"):
            return f"Disallowed Unicode {cat} character U+{cp:04X}"
    for tok_m in re.finditer(r"\S+", text):
        tok = tok_m.group(0)
        if _CONFUSABLE_SCRIPT_RE.search(tok):
            return f"Confusable non-Latin or fullwidth/math token {tok!r}"
    return None


def validate_exclusion_explanation(
    raw_text: str,
    *,
    require_code_prefix: bool = False,
) -> tuple[bool, str | None, str | None]:
    """Validate an excluded_event_explanations entry against structured reason-code rules.

    Returns `(is_valid, parsed_reason_code, error_reason)`.
    Rejects trivial waivers like `"x"`, `"ok"`, `"n/a"`, filler repetitions, or unknown prefixes.
    """
    if not isinstance(raw_text, str):
        return False, None, "Exclusion explanation must be a string"
    stripped = raw_text.strip()
    if not stripped:
        return False, None, "Exclusion explanation cannot be blank"
    uni_err = detect_unicode_smuggling_reason(stripped)
    if uni_err is not None:
        return False, None, f"Unicode smuggling rejected in exclusion explanation: {uni_err}"

    prefix_m = _CODE_PREFIX_RE.match(stripped)
    if prefix_m is not None:
        code = prefix_m.group(1)
        rationale = prefix_m.group(2).strip()
        if code not in EXCLUSION_REASON_CODES:
            return (
                False,
                None,
                f"Unknown ExclusionReasonCode prefix '{code}'; allowed: {sorted(EXCLUSION_REASON_CODES)}",
            )
        if len(rationale) < 12:
            return (
                False,
                code,
                f"Exclusion rationale after '{code}:' must be >= 12 characters (got {len(rationale)})",
            )
        distinct_words = {w.lower() for w in _ALPHA_WORD_RE.findall(rationale)}
        if len(distinct_words) < 3:
            return (
                False,
                code,
                f"Exclusion rationale after '{code}:' must contain >= 3 distinct substantive words",
            )
        return True, code, None

    if require_code_prefix:
        return (
            False,
            None,
            f"Missing mandatory ExclusionReasonCode prefix (one of {sorted(EXCLUSION_REASON_CODES)})",
        )

    # 400-day backward-compatible descriptive exclusion check: still rejects "x", "ok", filler words
    if len(stripped) < 24:
        return (
            False,
            None,
            (
                f"Unprefixed exclusion explanation too short ({len(stripped)} chars); "
                f"supply an ExclusionReasonCode prefix (e.g. 'VERIFIED_PAYROLL_BATCH: ...') "
                f"or a substantive compliance rationale (>= 24 chars)"
            ),
        )
    distinct_words = {w.lower() for w in _ALPHA_WORD_RE.findall(stripped)}
    if len(distinct_words) < 4:
        return (
            False,
            None,
            "Unprefixed exclusion explanation must contain >= 4 distinct substantive words",
        )
    lowered = stripped.lower()
    if not any(anchor in lowered for anchor in _EXCLUSION_DOMAIN_ANCHORS):
        return (
            False,
            None,
            (
                "Unprefixed exclusion explanation lacks a documented compliance/scope basis; "
                f"prefix with one of {sorted(EXCLUSION_REASON_CODES)}"
            ),
        )
    return True, None, None


class TypedHole(BaseModel):
    """Cyrus Omar Typed Verification Hole (MLRO) isolating off-ledger/human judgment."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hole_id: str = Field(min_length=1, max_length=64)
    hole_kind: TypedHoleKind
    section: NarrativeSectionName = "WHY"
    summary: str = Field(min_length=16, max_length=2000)
    required_approver_role: Literal["MLRO", "BSA_OFFICER"] = "MLRO"
    statutory_basis: str | None = Field(default=None, max_length=256)
    resolved_by: str | None = Field(default=None, max_length=128)
    resolution_rationale: str | None = Field(default=None, max_length=2000)

    @field_validator("hole_id")
    @classmethod
    def _clean_hole_id(cls, value: str) -> str:
        if not _HOLE_ID_RE.fullmatch(value):
            raise ValueError(f"Invalid hole_id {value!r}: must match ^[A-Za-z0-9_.-]{{1,64}}$")
        return value

    @field_validator("summary")
    @classmethod
    def _clean_summary(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < 16:
            raise ValueError("TypedHole.summary must be at least 16 non-whitespace characters")
        uni_err = detect_unicode_smuggling_reason(stripped)
        if uni_err is not None:
            raise ValueError(f"TypedHole.summary failed Unicode security check: {uni_err}")
        distinct_words = {w.lower() for w in _ALPHA_WORD_RE.findall(stripped)}
        if len(distinct_words) < 3:
            raise ValueError("TypedHole.summary must contain at least 3 distinct substantive words")
        return stripped

    @field_validator("statutory_basis", mode="before")
    @classmethod
    def _clean_statutory_basis(cls, value: object) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip()
        uni_err = detect_unicode_smuggling_reason(s)
        if uni_err is not None:
            raise ValueError(f"TypedHole.statutory_basis failed Unicode security check: {uni_err}")
        return s

    @field_validator("resolved_by", mode="before")
    @classmethod
    def _clean_resolved_by(cls, value: object) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip()
        if len(s) < 2:
            raise ValueError("TypedHole.resolved_by must be at least 2 characters when provided")
        uni_err = detect_unicode_smuggling_reason(s)
        if uni_err is not None:
            raise ValueError(f"TypedHole.resolved_by failed Unicode security check: {uni_err}")
        return s

    @field_validator("resolution_rationale", mode="before")
    @classmethod
    def _clean_resolution_rationale(cls, value: object) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip()
        uni_err = detect_unicode_smuggling_reason(s)
        if uni_err is not None:
            raise ValueError(f"TypedHole.resolution_rationale failed Unicode security check: {uni_err}")
        return s

    @model_validator(mode="after")
    def _validate_resolution_pair(self) -> TypedHole:
        if self.resolved_by is not None:
            if self.resolution_rationale is None or len(self.resolution_rationale) < 12:
                raise ValueError(
                    "Resolved TypedHole requires resolution_rationale of at least 12 characters"
                )
        elif self.resolution_rationale is not None:
            raise ValueError(
                "Unresolved TypedHole cannot carry resolution_rationale without resolved_by"
            )
        return self

    @property
    def is_resolved(self) -> bool:
        return self.resolved_by is not None

    @property
    def qualifies_for_qualitative_sar_override(self) -> bool:
        return self.hole_kind in QUALITATIVE_OVERRIDE_HOLE_KINDS

    def resolve(self, approver_id: str, rationale: str) -> TypedHole:
        """Return a new immutable TypedHole resolved by an authorized MLRO/BSA Officer."""
        return TypedHole(
            hole_id=self.hole_id,
            hole_kind=self.hole_kind,
            section=self.section,
            summary=self.summary,
            required_approver_role=self.required_approver_role,
            statutory_basis=self.statutory_basis,
            resolved_by=approver_id,
            resolution_rationale=rationale,
        )


class StructuredExclusion(BaseModel):
    """Typed, auditable omission waiver for an eligible in-window subject transaction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    reason_code: ExclusionReasonCode
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def _clean_rationale(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < 12:
            raise ValueError("StructuredExclusion.rationale must be >= 12 non-whitespace characters")
        uni_err = detect_unicode_smuggling_reason(stripped)
        if uni_err is not None:
            raise ValueError(f"StructuredExclusion.rationale failed Unicode security check: {uni_err}")
        distinct_words = {w.lower() for w in _ALPHA_WORD_RE.findall(stripped)}
        if len(distinct_words) < 3:
            raise ValueError("StructuredExclusion.rationale must contain >= 3 distinct substantive words")
        return stripped

    def as_prefixed_text(self) -> str:
        return f"{self.reason_code}: {self.rationale}"


class EventLegBinding(BaseModel):
    """Direct binding to one eligible canonical ledger transaction leg (net conserved amount)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    binding_id: str = Field(min_length=1, max_length=64)
    event_id: str = Field(min_length=1, max_length=128)
    section: NarrativeSectionName = "WHY"
    use_counter_leg: bool = False
    label: str = Field(default="", max_length=256)


class AggregateMetricBinding(BaseModel):
    """Exact ledger-derived sum, count, or time-window aggregate over eligible event IDs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    binding_id: str = Field(min_length=1, max_length=64)
    section: NarrativeSectionName = "WHAT"
    metric: Literal["SUM_BY_CURRENCY", "COUNT_EVENTS", "TIME_WINDOW"]
    event_ids: tuple[str, ...] = Field(min_length=1)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3,5}$")
    claim_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _check_fields(self) -> AggregateMetricBinding:
        if len(self.event_ids) != len(set(self.event_ids)):
            raise ValueError(f"AggregateMetricBinding '{self.binding_id}' contains duplicate event_ids")
        if self.metric == "SUM_BY_CURRENCY" and self.currency is None:
            raise ValueError(f"AggregateMetricBinding '{self.binding_id}' requires currency for SUM_BY_CURRENCY")
        return self


class FlowChainBinding(BaseModel):
    """Directed, connected, timestamp-monotonic multi-hop transfer chain binding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    binding_id: str = Field(min_length=1, max_length=64)
    section: NarrativeSectionName = "WHY"
    event_ids: tuple[str, ...] = Field(min_length=2)
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    claim_id: str | None = Field(default=None, max_length=64)


class TemporalOwnershipBinding(BaseModel):
    """Point-in-time verified entity-to-account ownership binding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    binding_id: str = Field(min_length=1, max_length=64)
    section: NarrativeSectionName = "WHO"
    entity_id: str = Field(min_length=1, max_length=128)
    account_id: str = Field(min_length=1, max_length=128)
    event_id: str | None = Field(default=None, max_length=128)
    at_utc: str | None = Field(default=None, max_length=64)
    claim_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _check_anchor(self) -> TemporalOwnershipBinding:
        if self.event_id is None and self.at_utc is None:
            raise ValueError(
                f"TemporalOwnershipBinding '{self.binding_id}' requires either event_id or at_utc"
            )
        return self


class NoThresholdBreachBinding(BaseModel):
    """Exact ledger-derived volume cap binding for autonomous AUTO_DISPOSITION_NO_SAR proofs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    binding_id: str = Field(min_length=1, max_length=64)
    section: NarrativeSectionName = "WHY"
    account_ids: tuple[str, ...] = Field(min_length=1)
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    window_start_utc: str = Field(min_length=1, max_length=64)
    window_end_utc: str = Field(min_length=1, max_length=64)
    claim_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _check_window_and_accounts(self) -> NoThresholdBreachBinding:
        if len(self.account_ids) != len(set(self.account_ids)):
            raise ValueError(f"NoThresholdBreachBinding '{self.binding_id}' contains duplicate account_ids")
        w_start = parse_utc_timestamp(self.window_start_utc)
        w_end = parse_utc_timestamp(self.window_end_utc)
        if w_end < w_start:
            raise ValueError(
                f"NoThresholdBreachBinding '{self.binding_id}' window_end_utc precedes window_start_utc"
            )
        return self


class ReversalClearanceBinding(BaseModel):
    """Exact binding proving cited original events were cleared by POSTED REVERSAL events."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    binding_id: str = Field(min_length=1, max_length=64)
    section: NarrativeSectionName = "WHY"
    reversed_event_ids: tuple[str, ...] = Field(min_length=1)
    claim_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _check_unique_reversed(self) -> ReversalClearanceBinding:
        if len(self.reversed_event_ids) != len(set(self.reversed_event_ids)):
            raise ValueError(
                f"ReversalClearanceBinding '{self.binding_id}' contains duplicate reversed_event_ids"
            )
        return self


class ClaimIRCompilationProof(BaseModel):
    """Deterministic cryptographic proof binding a compiled ProposedInvestigation to its ClaimIR AST."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    compiler_version: str = Field(default=CLAIM_IR_COMPILER_VERSION, min_length=1, max_length=64)
    claim_ir_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    ledger_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    sections_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    claims_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    span_proofs_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    proof_digest: str = Field(pattern=r"^[a-f0-9]{64}$")


def compute_claim_ir_compilation_proof(
    *,
    claim_ir_digest: str,
    ledger_digest: str,
    sections_digest: str,
    claims_digest: str,
    span_proofs_digest: str,
    compiler_version: str = CLAIM_IR_COMPILER_VERSION,
) -> ClaimIRCompilationProof:
    """Compute a deterministic domain-separated ClaimIRCompilationProof (`argus.claim_ir.proof.v1`)."""
    body = {
        "compiler_version": compiler_version,
        "claim_ir_digest": claim_ir_digest,
        "ledger_digest": ledger_digest,
        "sections_digest": sections_digest,
        "claims_digest": claims_digest,
        "span_proofs_digest": span_proofs_digest,
    }
    proof_digest = canonical_digest(body, domain=CLAIM_IR_PROOF_DOMAIN)
    return ClaimIRCompilationProof(
        compiler_version=compiler_version,
        claim_ir_digest=claim_ir_digest,
        ledger_digest=ledger_digest,
        sections_digest=sections_digest,
        claims_digest=claims_digest,
        span_proofs_digest=span_proofs_digest,
        proof_digest=proof_digest,
    )


class ClaimIR(BaseModel):
    """Hallucination-impossible intermediate representation compiled strictly from CanonicalLedger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str = Field(min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=128)
    event_legs: tuple[EventLegBinding, ...] = ()
    aggregates: tuple[AggregateMetricBinding, ...] = ()
    flow_chains: tuple[FlowChainBinding, ...] = ()
    ownerships: tuple[TemporalOwnershipBinding, ...] = ()
    no_threshold_breaches: tuple[NoThresholdBreachBinding, ...] = ()
    reversal_clearances: tuple[ReversalClearanceBinding, ...] = ()
    exclusions: tuple[StructuredExclusion, ...] = ()
    typed_holes: tuple[TypedHole, ...] = ()
    methodology_note: str = Field(
        default="Compiled deterministically from ClaimIR over pinned canonical ledger.",
        min_length=8,
        max_length=1000,
    )

    @model_validator(mode="after")
    def _check_unique_ids(self) -> ClaimIR:
        binding_ids: set[str] = set()
        for b_id in (
            [b.binding_id for b in self.event_legs]
            + [b.binding_id for b in self.aggregates]
            + [b.binding_id for b in self.flow_chains]
            + [b.binding_id for b in self.ownerships]
            + [b.binding_id for b in self.no_threshold_breaches]
            + [b.binding_id for b in self.reversal_clearances]
        ):
            if b_id in binding_ids:
                raise ValueError(f"Duplicate ClaimIR binding_id {b_id!r}")
            binding_ids.add(b_id)
        hole_ids: set[str] = set()
        for h in self.typed_holes:
            if h.hole_id in hole_ids:
                raise ValueError(f"Duplicate ClaimIR hole_id {h.hole_id!r}")
            hole_ids.add(h.hole_id)
        uni_err = detect_unicode_smuggling_reason(self.methodology_note)
        if uni_err is not None:
            raise ValueError(f"ClaimIR.methodology_note failed Unicode security check: {uni_err}")
        return self

    def claim_ir_digest(self) -> str:
        """Deterministic RFC-8785 domain-separated digest of the typed ClaimIR AST."""
        return canonical_digest(self.model_dump(mode="json"), domain=CLAIM_IR_AST_DOMAIN)

    def binding_counts(self) -> dict[str, int]:
        """Return deterministic counts of all typed structural bindings in this ClaimIR."""
        return {
            "event_legs": len(self.event_legs),
            "aggregates": len(self.aggregates),
            "flow_chains": len(self.flow_chains),
            "ownerships": len(self.ownerships),
            "no_threshold_breaches": len(self.no_threshold_breaches),
            "reversal_clearances": len(self.reversal_clearances),
            "exclusions": len(self.exclusions),
            "typed_holes": len(self.typed_holes),
        }


def _leg_currency_and_net_amount(
    ledger: CanonicalLedger,
    event_id: str,
    *,
    expected_currency: str | None = None,
    use_counter_leg: bool = False,
) -> tuple[str, Decimal]:
    elig, reason = ledger.eligibility(event_id)
    if not elig:
        raise ClaimIRError(f"ClaimIR references ineligible or unknown event '{event_id}' ({reason})")
    tx = ledger.transactions[event_id]
    if use_counter_leg or (
        expected_currency is not None
        and tx.currency != expected_currency
        and tx.event_type == "FX_CONVERSION"
        and tx.fx_counter_currency == expected_currency
    ):
        if tx.event_type != "FX_CONVERSION" or tx.fx_counter_currency is None:
            raise ClaimIRError(f"Event '{event_id}' has no conserved FX counter leg")
        c_amt = ledger.net_counter_amount(event_id)
        if c_amt is None or c_amt <= 0:
            raise ClaimIRError(f"Event '{event_id}' has zero conserved FX counter amount")
        if expected_currency is not None and tx.fx_counter_currency != expected_currency:
            raise ClaimIRError(
                f"Event '{event_id}' counter currency {tx.fx_counter_currency} != expected {expected_currency}"
            )
        return tx.fx_counter_currency, c_amt
    if expected_currency is not None and tx.currency != expected_currency:
        raise ClaimIRError(
            f"Event '{event_id}' currency {tx.currency} != expected {expected_currency}"
        )
    return tx.currency, ledger.net_amount(event_id)


def _compute_no_threshold_breach_volume(
    ledger: CanonicalLedger,
    ntb: NoThresholdBreachBinding,
) -> tuple[Decimal, list[str]]:
    """Compute exact eligible volume across bound accounts in [window_start_utc, window_end_utc]."""
    for aid in ntb.account_ids:
        if aid not in ledger.accounts:
            raise ClaimIRError(
                f"NoThresholdBreachBinding '{ntb.binding_id}' references unknown account '{aid}'"
            )
    acct_set = set(ntb.account_ids)
    w_start = parse_utc_timestamp(ntb.window_start_utc)
    w_end = parse_utc_timestamp(ntb.window_end_utc)
    matched_amts: list[Decimal] = []
    matched_ids: list[str] = []
    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if tx.source_account_id not in acct_set and tx.target_account_id not in acct_set:
            continue
        ev_dt = parse_utc_timestamp(tx.event_at)
        if ev_dt < w_start or ev_dt > w_end:
            continue
        if tx.currency == ntb.currency:
            matched_amts.append(ledger.net_amount(tx_id))
            matched_ids.append(tx.id)
        elif (
            tx.event_type == "FX_CONVERSION"
            and tx.fx_counter_currency == ntb.currency
            and tx.target_account_id in acct_set
        ):
            c_amt = ledger.net_counter_amount(tx_id)
            if c_amt is not None:
                matched_amts.append(c_amt)
                matched_ids.append(tx.id)
    return exact_sum(matched_amts), matched_ids


def _validate_reversal_clearance_binding(
    ledger: CanonicalLedger,
    rc: ReversalClearanceBinding,
) -> list[tuple[str, str]]:
    """Verify every reversed_event_id is cleared by a POSTED REVERSAL and return (orig_id, rev_id) pairs."""
    pairs: list[tuple[str, str]] = []
    for rid in rc.reversed_event_ids:
        elig, reason = ledger.eligibility(rid)
        if reason != "REVERSED_ORIGINAL_EVENT":
            raise ClaimIRError(
                f"ReversalClearanceBinding '{rc.binding_id}' failed: event '{rid}' is not cleared by a "
                f"POSTED REVERSAL (actual status: {'ELIGIBLE_POSTED' if elig else reason})"
            )
        rev_ids = sorted(
            tid
            for tid, tobj in ledger.transactions.items()
            if tobj.event_type == "REVERSAL" and tobj.status == "POSTED" and tobj.related_event_id == rid
        )
        if not rev_ids:
            raise ClaimIRError(
                f"ReversalClearanceBinding '{rc.binding_id}' failed: no POSTED REVERSAL links to '{rid}'"
            )
        pairs.append((rid, rev_ids[0]))
    return pairs


def compile_claim_ir_to_claims(ir: ClaimIR, ledger: CanonicalLedger) -> list[FactualClaim]:
    """Compile verified ClaimIR bindings into exact structured FactualClaim objects."""
    from .proposer import (
        CountEventsClaim,
        FlowPathClaim,
        NoThresholdBreachClaim,
        ReconciliationStatusClaim,
        ReversalClearanceClaim,
        SumByCurrencyClaim,
        TemporalOwnershipClaim,
        TimeWindowClaim,
    )

    claims: list[FactualClaim] = []
    for agg in ir.aggregates:
        cid = agg.claim_id or f"CLM-{agg.binding_id}"
        if agg.metric == "SUM_BY_CURRENCY":
            assert agg.currency is not None
            amts = [
                _leg_currency_and_net_amount(ledger, eid, expected_currency=agg.currency)[1]
                for eid in agg.event_ids
            ]
            tot_str = decimal_string(exact_sum(amts))
            claims.append(
                SumByCurrencyClaim(
                    claim_id=cid,
                    section=agg.section,
                    statement=f"Eligible {agg.currency} activity totals {tot_str} across {len(amts)} event(s).",
                    cited_event_ids=list(agg.event_ids),
                    currency=agg.currency,
                    claimed_total=tot_str,
                    claimed_count=len(amts),
                )
            )
        elif agg.metric == "COUNT_EVENTS":
            for eid in agg.event_ids:
                if not ledger.eligibility(eid)[0]:
                    raise ClaimIRError(f"AggregateMetricBinding '{agg.binding_id}' cites ineligible event '{eid}'")
            claims.append(
                CountEventsClaim(
                    claim_id=cid,
                    section=agg.section,
                    statement=f"Verified {len(agg.event_ids)} eligible posted ledger event(s).",
                    cited_event_ids=list(agg.event_ids),
                    claimed_count=len(agg.event_ids),
                )
            )
        elif agg.metric == "TIME_WINDOW":
            dts: list[datetime] = []
            for eid in agg.event_ids:
                if not ledger.eligibility(eid)[0]:
                    raise ClaimIRError(f"AggregateMetricBinding '{agg.binding_id}' cites ineligible event '{eid}'")
                dts.append(parse_utc_timestamp(ledger.transactions[eid].event_at))
            start_iso = min(dts).isoformat()
            end_iso = max(dts).isoformat()
            claims.append(
                TimeWindowClaim(
                    claim_id=cid,
                    section=agg.section,
                    statement=f"Verified UTC activity timeframe {start_iso} to {end_iso}.",
                    cited_event_ids=list(agg.event_ids),
                    claimed_start_utc=start_iso,
                    claimed_end_utc=end_iso,
                )
            )

    for fc in ir.flow_chains:
        cid = fc.claim_id or f"CLM-{fc.binding_id}"
        txs = []
        for eid in fc.event_ids:
            _leg_currency_and_net_amount(ledger, eid, expected_currency=fc.currency)
            txs.append(ledger.transactions[eid])
        for idx in range(1, len(txs)):
            prev, curr = txs[idx - 1], txs[idx]
            if prev.target_account_id != curr.source_account_id:
                raise ClaimIRError(
                    f"FlowChainBinding '{fc.binding_id}' disconnected between '{prev.id}' and '{curr.id}'"
                )
            if parse_utc_timestamp(curr.event_at) < parse_utc_timestamp(prev.event_at):
                raise ClaimIRError(
                    f"FlowChainBinding '{fc.binding_id}' non-monotonic timestamp between '{prev.id}' and '{curr.id}'"
                )
        claims.append(
            FlowPathClaim(
                claim_id=cid,
                section=fc.section,
                statement=f"Verified {len(txs)}-hop {fc.currency} flow chain.",
                cited_event_ids=list(fc.event_ids),
                currency=fc.currency,
                claimed_start_amount=decimal_string(ledger.net_amount(txs[0].id)),
                claimed_end_amount=decimal_string(ledger.net_amount(txs[-1].id)),
            )
        )

    for own in ir.ownerships:
        cid = own.claim_id or f"CLM-{own.binding_id}"
        if own.entity_id not in ledger.entities:
            raise ClaimIRError(f"TemporalOwnershipBinding '{own.binding_id}' unknown entity '{own.entity_id}'")
        if own.account_id not in ledger.accounts:
            raise ClaimIRError(f"TemporalOwnershipBinding '{own.binding_id}' unknown account '{own.account_id}'")
        if own.event_id is not None:
            if not ledger.eligibility(own.event_id)[0]:
                raise ClaimIRError(f"TemporalOwnershipBinding '{own.binding_id}' cites ineligible event '{own.event_id}'")
            target_dt = parse_utc_timestamp(ledger.transactions[own.event_id].event_at)
        else:
            assert own.at_utc is not None
            target_dt = parse_utc_timestamp(own.at_utc)
        active = ledger.owners_at(own.account_id, target_dt)
        if own.entity_id not in active:
            raise ClaimIRError(
                f"TemporalOwnershipBinding '{own.binding_id}' failed: entity '{own.entity_id}' did not own "
                f"'{own.account_id}' at {target_dt.isoformat()} (active: {active or 'none'})"
            )
        claims.append(
            TemporalOwnershipClaim(
                claim_id=cid,
                section=own.section,
                statement=f"Entity {own.entity_id} held active relationship on {own.account_id} at {target_dt.isoformat()}.",
                account_id=own.account_id,
                entity_id=own.entity_id,
                event_id=own.event_id,
                at_utc=own.at_utc,
            )
        )

    for ntb in ir.no_threshold_breaches:
        cid = ntb.claim_id or f"CLM-{ntb.binding_id}"
        vol_dec, matched_ids = _compute_no_threshold_breach_volume(ledger, ntb)
        vol_str = decimal_string(vol_dec)
        w_start_iso = parse_utc_timestamp(ntb.window_start_utc).isoformat()
        w_end_iso = parse_utc_timestamp(ntb.window_end_utc).isoformat()
        claims.append(
            NoThresholdBreachClaim(
                claim_id=cid,
                section=ntb.section,
                statement=(
                    f"Verified {ntb.currency} window volume {vol_str} across {len(ntb.account_ids)} "
                    f"account(s) ({len(matched_ids)} eligible event(s)) from {w_start_iso} to {w_end_iso}."
                ),
                account_ids=list(ntb.account_ids),
                currency=ntb.currency,
                window_start_utc=w_start_iso,
                window_end_utc=w_end_iso,
                max_claimed_volume=vol_str,
            )
        )

    for rc in ir.reversal_clearances:
        cid = rc.claim_id or f"CLM-{rc.binding_id}"
        pairs = _validate_reversal_clearance_binding(ledger, rc)
        pair_desc = ", ".join(f"{orig}->{rev}" for orig, rev in pairs)
        claims.append(
            ReversalClearanceClaim(
                claim_id=cid,
                section=rc.section,
                statement=f"Verified POSTED reversal clearance for {pair_desc}.",
                reversed_event_ids=list(rc.reversed_event_ids),
            )
        )

    recon_status = str(ledger.reconciliation.get("status", "UNVERIFIED"))
    recon_lit: Literal["RECONCILED", "MISMATCH", "UNVERIFIED"] = (
        "RECONCILED" if recon_status == "RECONCILED" else ("MISMATCH" if recon_status == "MISMATCH" else "UNVERIFIED")
    )
    claims.append(
        ReconciliationStatusClaim(
            claim_id="CLM-IR-RECON",
            section="HOW",
            statement=f"Pinned ledger reconciliation status is {recon_lit}.",
            claimed_status=recon_lit,
        )
    )
    return claims


def compile_claim_ir_to_sections(
    ir: ClaimIR,
    ledger: CanonicalLedger,
) -> tuple[NarrativeSections, list[GroundedSpanProof]]:
    """Compile a strictly typed ClaimIR deterministically into grounded NarrativeSections + span proofs.

    Guarantees by construction that every monetary amount, event count, timeframe, transfer direction,
    ownership link, and jurisdiction derives strictly from eligible `CanonicalLedger` records using
    conserved `net_amount` / `net_counter_amount`, with unresolved human judgment quarantined inside
    explicit `TypedHole` markers.
    """
    from .proposer import NarrativeSections
    from .prose_ast import GroundedSpanProof

    if ir.subject_id not in ledger.entities and ir.subject_id not in ledger.accounts:
        raise ClaimIRError(f"ClaimIR subject_id '{ir.subject_id}' does not exist in pinned ledger")

    # Validate all structured bindings fail-closed first
    compile_claim_ir_to_claims(ir, ledger)

    # Accumulate (prefix, rendered_span, suffix, source_kind, source_id, source_digest) segments per section
    sec_chunks: dict[str, list[tuple[str, str, str, str, str, str]]] = {
        k: [] for k in ("WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW")
    }

    referenced_entities: set[str] = set()
    if ir.subject_id in ledger.entities:
        referenced_entities.add(ir.subject_id)
        subj = ledger.entities[ir.subject_id]
        subj_digest = canonical_digest(subj.model_dump(exclude={"supersedes_hash"}))
        sec_chunks["WHO"].append((
            "Subject ",
            f"{subj.name} ({subj.id})",
            ".",
            "claim_ir_subject",
            subj.id,
            subj_digest,
        ))
    else:
        acct = ledger.accounts[ir.subject_id]
        acct_digest = canonical_digest(acct.model_dump(exclude={"supersedes_hash"}))
        sec_chunks["WHO"].append((
            "Subject account ",
            acct.id,
            ".",
            "claim_ir_subject",
            acct.id,
            acct_digest,
        ))

    for own in ir.ownerships:
        referenced_entities.add(own.entity_id)
        ent = ledger.entities[own.entity_id]
        ts_str = (
            ledger.transactions[own.event_id].event_at
            if own.event_id is not None
            else parse_utc_timestamp(own.at_utc or "").isoformat()
        )
        rendered = f"{ent.name} ({own.entity_id}) controlled {own.account_id} at {ts_str}"
        digest = canonical_digest({
            "binding_id": own.binding_id,
            "entity_id": own.entity_id,
            "account_id": own.account_id,
            "at_utc": ts_str,
        })
        sec_chunks[own.section].append(("", rendered, ".", "claim_ir_ownership", own.binding_id, digest))

    all_bound_eids: set[str] = set()
    for agg in ir.aggregates:
        all_bound_eids.update(agg.event_ids)
        if agg.metric == "SUM_BY_CURRENCY":
            assert agg.currency is not None
            amts = [
                _leg_currency_and_net_amount(ledger, eid, expected_currency=agg.currency)[1]
                for eid in agg.event_ids
            ]
            tot_str = decimal_string(exact_sum(amts))
            rendered = f"{agg.currency} {tot_str}"
            digest = canonical_digest({
                "binding_id": agg.binding_id,
                "currency": agg.currency,
                "events": sorted(agg.event_ids),
                "total": tot_str,
            })
            sec_chunks[agg.section].append((
                "Verified net activity totaling ",
                rendered,
                f" across {len(amts)} eligible posted event(s).",
                "claim_ir_sum",
                agg.binding_id,
                digest,
            ))
        elif agg.metric == "COUNT_EVENTS":
            rendered = str(len(agg.event_ids))
            digest = canonical_digest({"binding_id": agg.binding_id, "count": len(agg.event_ids)})
            sec_chunks[agg.section].append((
                "Observed ",
                rendered,
                " eligible posted transactions.",
                "claim_ir_count",
                agg.binding_id,
                digest,
            ))
        elif agg.metric == "TIME_WINDOW":
            dts = sorted(parse_utc_timestamp(ledger.transactions[eid].event_at) for eid in agg.event_ids)
            rendered = f"{dts[0].isoformat()} to {dts[-1].isoformat()}"
            digest = canonical_digest({
                "binding_id": agg.binding_id,
                "start": dts[0].isoformat(),
                "end": dts[-1].isoformat(),
            })
            sec_chunks[agg.section].append((
                "Verified UTC window ",
                rendered,
                ".",
                "claim_ir_window",
                agg.binding_id,
                digest,
            ))

    for leg in ir.event_legs:
        all_bound_eids.add(leg.event_id)
        cur, net_amt = _leg_currency_and_net_amount(ledger, leg.event_id, use_counter_leg=leg.use_counter_leg)
        tx = ledger.transactions[leg.event_id]
        src_desc = tx.source_account_id or "EXTERNAL_CASH"
        dst_desc = tx.target_account_id or "EXTERNAL_CASH"
        rendered = f"{src_desc} transferred {cur} {decimal_string(net_amt)} to {dst_desc} ({tx.id})"
        digest = canonical_digest({
            "binding_id": leg.binding_id,
            "event_id": tx.id,
            "currency": cur,
            "net_amount": decimal_string(net_amt),
        })
        prefix = f"{leg.label}: " if leg.label else ""
        sec_chunks[leg.section].append((prefix, rendered, ".", "claim_ir_event_leg", leg.binding_id, digest))

    for fc in ir.flow_chains:
        all_bound_eids.update(fc.event_ids)
        txs = [ledger.transactions[eid] for eid in fc.event_ids]
        start_amt = decimal_string(ledger.net_amount(txs[0].id))
        end_amt = decimal_string(ledger.net_amount(txs[-1].id))
        rendered = (
            f"{len(txs)}-hop {fc.currency} chain ({', '.join(fc.event_ids)}) "
            f"from {fc.currency} {start_amt} to {fc.currency} {end_amt}"
        )
        digest = canonical_digest({
            "binding_id": fc.binding_id,
            "event_ids": list(fc.event_ids),
            "start_amount": start_amt,
            "end_amount": end_amt,
        })
        sec_chunks[fc.section].append(("Verified ", rendered, ".", "claim_ir_flow_chain", fc.binding_id, digest))

    for ntb in ir.no_threshold_breaches:
        vol_dec, matched_ids = _compute_no_threshold_breach_volume(ledger, ntb)
        vol_str = decimal_string(vol_dec)
        w_start_iso = parse_utc_timestamp(ntb.window_start_utc).isoformat()
        w_end_iso = parse_utc_timestamp(ntb.window_end_utc).isoformat()
        rendered = (
            f"{ntb.currency} {vol_str} across {', '.join(ntb.account_ids)} "
            f"({w_start_iso} to {w_end_iso})"
        )
        digest = canonical_digest({
            "binding_id": ntb.binding_id,
            "account_ids": list(ntb.account_ids),
            "currency": ntb.currency,
            "window_start_utc": w_start_iso,
            "window_end_utc": w_end_iso,
            "volume": vol_str,
            "matched_event_ids": matched_ids,
        })
        sec_chunks[ntb.section].append((
            "Verified no-breach window volume ",
            rendered,
            ".",
            "claim_ir_no_breach",
            ntb.binding_id,
            digest,
        ))

    for rc in ir.reversal_clearances:
        pairs = _validate_reversal_clearance_binding(ledger, rc)
        rendered = ", ".join(f"{orig} cleared by POSTED reversal {rev}" for orig, rev in pairs)
        digest = canonical_digest({
            "binding_id": rc.binding_id,
            "pairs": [[o, r] for o, r in pairs],
        })
        sec_chunks[rc.section].append((
            "Verified reversal clearance: ",
            rendered,
            ".",
            "claim_ir_reversal_clearance",
            rc.binding_id,
            digest,
        ))

    for hole in ir.typed_holes:
        status_tag = f"RESOLVED:{hole.resolved_by}" if hole.is_resolved else f"UNRESOLVED:{hole.required_approver_role}"
        rendered = f"[TYPED_HOLE:{hole.hole_id}:{hole.hole_kind}:{status_tag}] {hole.summary}"
        digest = canonical_digest(hole.model_dump())
        sec_chunks[hole.section].append(("", rendered, "", "typed_hole", hole.hole_id, digest))

    # Derive WHERE strictly from pinned source countries of referenced entities
    countries = sorted({
        c.strip().upper()
        for eid in referenced_entities
        if eid in ledger.entities and (c := ledger.entities[eid].country) is not None and c.strip()
    })
    if not sec_chunks["WHERE"]:
        where_val = ", ".join(countries) if countries else "Not provided in source records"
        where_digest = canonical_digest({"countries": countries, "entities": sorted(referenced_entities)})
        sec_chunks["WHERE"].append(("Source-recorded jurisdictions: ", where_val, ".", "claim_ir_geography", "WHERE", where_digest))

    # Derive WHEN fallback from all bound eligible event timestamps if no TIME_WINDOW binding was placed in WHEN
    if not sec_chunks["WHEN"]:
        bound_dts = sorted(parse_utc_timestamp(ledger.transactions[eid].event_at) for eid in all_bound_eids)
        if bound_dts:
            when_val = f"{bound_dts[0].isoformat()} to {bound_dts[-1].isoformat()}"
            when_digest = canonical_digest({"start": bound_dts[0].isoformat(), "end": bound_dts[-1].isoformat()})
            sec_chunks["WHEN"].append(("Observed UTC timeframe ", when_val, ".", "claim_ir_window", "WHEN", when_digest))
        else:
            sec_chunks["WHEN"].append(("", "No eligible posted events referenced.", "", "claim_ir_window", "WHEN", canonical_digest({"events": []})))

    if not sec_chunks["WHAT"]:
        sec_chunks["WHAT"].append(("", "Scoped ClaimIR review with zero monetary aggregates bound.", "", "claim_ir_summary", "WHAT", canonical_digest({"case_id": ir.case_id})))
    if not sec_chunks["WHY"]:
        sec_chunks["WHY"].append(("", "Grounded indicator summary derived strictly from verified ClaimIR bindings.", "", "claim_ir_summary", "WHY", canonical_digest({"case_id": ir.case_id})))

    recon_status = str(ledger.reconciliation.get("status", "UNVERIFIED"))
    recon_digest = canonical_digest({"reconciliation_status": recon_status})
    sec_chunks["HOW"].append((
        f"{ir.methodology_note} Reconciliation status: ",
        recon_status,
        ".",
        "reconciliation",
        "status",
        recon_digest,
    ))

    rendered_sections: dict[str, str] = {}
    proofs: list[GroundedSpanProof] = []
    for sec_key in ("WHO", "WHAT", "WHERE", "WHEN", "WHY", "HOW"):
        parts: list[str] = []
        cursor = 0
        for idx, (prefix, span_text, suffix, src_kind, src_id, src_digest) in enumerate(sec_chunks[sec_key]):
            if idx > 0:
                parts.append(" ")
                cursor += 1
            parts.append(prefix)
            cursor += len(prefix)
            span_start = cursor
            parts.append(span_text)
            cursor += len(span_text)
            span_end = cursor
            parts.append(suffix)
            cursor += len(suffix)
            proofs.append(
                GroundedSpanProof(
                    section=sec_key,
                    slot_expression=f"{{{{{src_kind}:{src_id}}}}}",
                    rendered_text=span_text,
                    span_start=span_start,
                    span_end=span_end,
                    source_kind=src_kind,
                    source_id=src_id,
                    source_digest=src_digest,
                )
            )
        rendered_sections[sec_key.lower()] = "".join(parts)

    return NarrativeSections(**rendered_sections), proofs


def compile_claim_ir_to_proposal(
    ir: ClaimIR,
    ledger: CanonicalLedger,
    *,
    disposition: Literal["AUTO_DISPOSITION_NO_SAR", "SAR_ESCALATION_DRAFT", "ESCALATE_HUMAN_REVIEW"] = "ESCALATE_HUMAN_REVIEW",
    classification: Literal["PRE_SAR_INVESTIGATION", "BSA_PRIVILEGED_SAR_DRAFT"] | None = None,
    typologies: list[str] | None = None,
    proposer_model: str = "claim-ir-deterministic-v1",
    contributors: list[str] | None = None,
    declared_window_start_utc: str | None = None,
    declared_window_end_utc: str | None = None,
    interpretations: list[AnalystInterpretation] | None = None,
    agent_delegation: AgentDelegation | None = None,
    proposer_prompt_digest: str | None = None,
    revision_number: int = 1,
    parent_bundle_digest: str | None = None,
) -> tuple[ProposedInvestigation, list[GroundedSpanProof]]:
    """Compile a strictly typed `ClaimIR` directly into a complete `ProposedInvestigation` + span proofs.

    Guarantees by construction that `cited_event_ids`, temporally active `cited_entity_ids`,
    `cited_account_ids`, `factual_claims`, `structured_exclusions`, `typed_holes`, `sections`,
    `span_proofs`, and cryptographic `claim_ir_proof` are mutually consistent with the pinned `CanonicalLedger`.
    """
    from .proposer import ProposedInvestigation

    sections, proofs = compile_claim_ir_to_sections(ir, ledger)
    claims = compile_claim_ir_to_claims(ir, ledger)

    cited_events_set: set[str] = set()
    for leg in ir.event_legs:
        cited_events_set.add(leg.event_id)
    for agg in ir.aggregates:
        cited_events_set.update(agg.event_ids)
    for fc in ir.flow_chains:
        cited_events_set.update(fc.event_ids)
    for own in ir.ownerships:
        if own.event_id is not None:
            cited_events_set.add(own.event_id)

    cited_accounts_set: set[str] = set()
    cited_entities_set: set[str] = set()
    if ir.subject_id in ledger.entities:
        cited_entities_set.add(ir.subject_id)
    elif ir.subject_id in ledger.accounts:
        cited_accounts_set.add(ir.subject_id)

    for own in ir.ownerships:
        cited_entities_set.add(own.entity_id)
        cited_accounts_set.add(own.account_id)

    for ntb in ir.no_threshold_breaches:
        cited_accounts_set.update(ntb.account_ids)

    for eid in sorted(cited_events_set):
        tx = ledger.transactions[eid]
        ev_dt = parse_utc_timestamp(tx.event_at)
        for aid in (tx.source_account_id, tx.target_account_id):
            if aid is not None:
                cited_accounts_set.add(aid)
                cited_entities_set.update(ledger.owners_at(aid, ev_dt))

    resolved_cls: Literal["PRE_SAR_INVESTIGATION", "BSA_PRIVILEGED_SAR_DRAFT"] = (
        classification
        if classification is not None
        else ("BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION")
    )

    span_dicts = [p.to_dict() for p in proofs]
    compilation_proof = compute_claim_ir_compilation_proof(
        claim_ir_digest=ir.claim_ir_digest(),
        ledger_digest=ledger.ledger_digest(),
        sections_digest=canonical_digest(sections.model_dump(mode="json")),
        claims_digest=canonical_digest([c.model_dump(mode="json") for c in claims]),
        span_proofs_digest=canonical_digest(span_dicts),
    )

    proposal = ProposedInvestigation(
        case_id=ir.case_id,
        subject_id=ir.subject_id,
        disposition=disposition,
        classification=resolved_cls,
        typologies=list(typologies) if typologies is not None else [],
        proposer_model=proposer_model,
        proposer_prompt_digest=proposer_prompt_digest,
        contributors=list(contributors) if contributors is not None else [],
        agent_delegation=agent_delegation,
        revision_number=revision_number,
        parent_bundle_digest=parent_bundle_digest,
        cited_event_ids=sorted(cited_events_set),
        cited_entity_ids=sorted(cited_entities_set),
        cited_account_ids=sorted(cited_accounts_set),
        declared_window_start_utc=declared_window_start_utc,
        declared_window_end_utc=declared_window_end_utc,
        structured_exclusions=list(ir.exclusions),
        typed_holes=list(ir.typed_holes),
        factual_claims=claims,
        sections=sections,
        interpretations=list(interpretations) if interpretations is not None else [],
        claim_ir=ir,
        claim_ir_proof=compilation_proof,
        span_proofs=span_dicts,
    )
    return proposal, proofs


def compile_claim_ir_submission_to_proposal(
    submission: ClaimIRSubmission,
    ledger: CanonicalLedger,
    *,
    proposer_model_override: str | None = None,
    proposer_prompt_digest: str | None = None,
) -> tuple[ProposedInvestigation, list[GroundedSpanProof]]:
    """Compile a full `ClaimIRSubmission` envelope into a proof-carrying `ProposedInvestigation`."""
    return compile_claim_ir_to_proposal(
        submission.claim_ir,
        ledger,
        disposition=submission.disposition,
        classification=submission.classification,
        typologies=list(submission.typologies),
        proposer_model=proposer_model_override or submission.proposer_model,
        proposer_prompt_digest=proposer_prompt_digest or submission.proposer_prompt_digest,
        contributors=list(submission.contributors),
        declared_window_start_utc=submission.declared_window_start_utc,
        declared_window_end_utc=submission.declared_window_end_utc,
        interpretations=list(submission.interpretations),
        agent_delegation=submission.agent_delegation,
    )


def verify_claim_ir_compilation_proof(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
) -> tuple[bool, list[str]]:
    """Deterministically re-compile `proposal.claim_ir` against `ledger` and reject any tampering fail-closed."""
    errors: list[str] = []
    if proposal.claim_ir is None and proposal.claim_ir_proof is None:
        return False, ["Proposal does not carry a ClaimIR AST or ClaimIRCompilationProof"]
    if proposal.claim_ir is None:
        return False, ["CLAIM_IR_PROOF_WITHOUT_AST: claim_ir_proof supplied without backing claim_ir AST"]
    if proposal.claim_ir_proof is None:
        return False, ["CLAIM_IR_MISSING_COMPILATION_PROOF: claim_ir supplied without claim_ir_proof"]

    try:
        recompiled, _ = compile_claim_ir_to_proposal(
            proposal.claim_ir,
            ledger,
            disposition=proposal.disposition,
            classification=proposal.classification,
            typologies=list(proposal.typologies),
            proposer_model=proposal.proposer_model,
            proposer_prompt_digest=proposal.proposer_prompt_digest,
            contributors=list(proposal.contributors),
            declared_window_start_utc=proposal.declared_window_start_utc,
            declared_window_end_utc=proposal.declared_window_end_utc,
            interpretations=list(proposal.interpretations),
            agent_delegation=proposal.agent_delegation,
            revision_number=proposal.revision_number,
            parent_bundle_digest=proposal.parent_bundle_digest,
        )
    except (ClaimIRError, ValueError) as exc:
        return False, [f"CLAIM_IR_RECOMPILATION_FAILED: {exc}"]

    if proposal.case_id != recompiled.case_id or proposal.subject_id != recompiled.subject_id:
        errors.append(
            f"ClaimIR target mismatch: proposal=({proposal.case_id}, {proposal.subject_id}) "
            f"!= claim_ir=({recompiled.case_id}, {recompiled.subject_id})"
        )
    if proposal.sections != recompiled.sections:
        errors.append("Post-compilation narrative section tampering detected against ClaimIR output")
    if proposal.factual_claims != recompiled.factual_claims:
        errors.append("Post-compilation factual_claims tampering detected against ClaimIR output")
    if proposal.cited_event_ids != recompiled.cited_event_ids:
        errors.append("Post-compilation cited_event_ids tampering detected against ClaimIR output")
    if proposal.cited_entity_ids != recompiled.cited_entity_ids:
        errors.append("Post-compilation cited_entity_ids tampering detected against ClaimIR output")
    if proposal.cited_account_ids != recompiled.cited_account_ids:
        errors.append("Post-compilation cited_account_ids tampering detected against ClaimIR output")
    if proposal.structured_exclusions != recompiled.structured_exclusions:
        errors.append("Post-compilation structured_exclusions tampering detected against ClaimIR output")
    if proposal.typed_holes != recompiled.typed_holes:
        errors.append("Post-compilation typed_holes tampering detected against ClaimIR output")
    if proposal.excluded_event_explanations:
        errors.append("Uncompiled legacy excluded_event_explanations forbidden on ClaimIR-compiled proposal")
    if proposal.span_proofs != recompiled.span_proofs:
        errors.append("Post-compilation span_proofs tampering detected against ClaimIR output")
    expected_self_proof = compute_claim_ir_compilation_proof(
        claim_ir_digest=proposal.claim_ir.claim_ir_digest(),
        ledger_digest=proposal.claim_ir_proof.ledger_digest,
        sections_digest=canonical_digest(proposal.sections.model_dump(mode="json")),
        claims_digest=canonical_digest([c.model_dump(mode="json") for c in proposal.factual_claims]),
        span_proofs_digest=canonical_digest(proposal.span_proofs),
        compiler_version=CLAIM_IR_COMPILER_VERSION,
    )
    if proposal.claim_ir_proof != expected_self_proof:
        errors.append(
            f"ClaimIRCompilationProof digest mismatch: observed={proposal.claim_ir_proof.proof_digest}, "
            f"expected={expected_self_proof.proof_digest}"
        )
    return len(errors) == 0, errors


def _enforce_strict_json_schema_node(node: Any) -> Any:
    """Recursively enforce `additionalProperties: false` on every JSON Schema object node."""
    if isinstance(node, dict):
        out = {k: _enforce_strict_json_schema_node(v) for k, v in node.items()}
        if out.get("type") == "object" or "properties" in out:
            out["additionalProperties"] = False
        return out
    if isinstance(node, list):
        return [_enforce_strict_json_schema_node(item) for item in node]
    return node


def build_claim_ir_json_schema() -> dict[str, Any]:
    """Return a strict JSON Schema (`additionalProperties: false`) for grammar-constrained ClaimIR decoding."""
    from .proposer import ClaimIRSubmission

    raw_schema = ClaimIRSubmission.model_json_schema()
    strict_schema: dict[str, Any] = _enforce_strict_json_schema_node(raw_schema)
    strict_schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    strict_schema["x-argus-contract"] = "STRUCTURAL_CLAIM_IR_V1"
    strict_schema["x-argus-compiler-version"] = CLAIM_IR_COMPILER_VERSION
    return strict_schema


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
    from .smt_policy import SMTConfig as _SMTConfig
    from .smt_policy import is_smt_available
    from .verifier import VerificationPolicy, verify_investigation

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
