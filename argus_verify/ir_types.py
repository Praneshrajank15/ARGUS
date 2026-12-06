"""Stratum-S2 Pure ClaimIR & Cyrus Omar TypedHole Schema (`argus_verify/ir_types.py`).

Defines hallucination-impossible `ClaimIR` bindings, `TypedHole` (MLRO sign-off boundary),
`StructuredExclusion`, `ClaimIRCompilationProof`, and UTS #39 exclusion validation with zero
dependency on `proposer`, `verifier`, or `smt_policy`, eliminating `proposer <-> claim_ir <-> verifier` cycles.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import canonical_digest, parse_utc_timestamp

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
