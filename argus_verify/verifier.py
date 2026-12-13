"""Deterministic Proof-Carrying Verifier for Untrusted AI / LLM AML Investigations (v1.0).

Executes zero LLM calls. Mathematically proves structured ClaimAST proofs, audits
free-form narrative prose (numeric & spelled-out amounts, counts, dates, transfer
directions, Unicode smuggling, geography, prompt injection), enforces material
completeness against cherry-picking omissions, and counterfactually refutes unsafe
`AUTO_DISPOSITION_NO_SAR` alert dismissals against the full pinned `CanonicalLedger`.
"""
from __future__ import annotations

import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from decimal import ROUND_CEILING, Decimal, InvalidOperation
from typing import Any

from .canonical import CanonicalError, decimal_string, exact_sum, parse_positive_money, parse_utc_timestamp
from .completeness import (
    CompletenessPolicy,
    CompletenessReport,
    CounterfactualPolicy,
    check_material_completeness,
    verify_disposition_claims_and_counterfactuals,
)
from .ir_compiler import verify_claim_ir_compilation_proof
from .ledger import CanonicalLedger, TransactionRecord
from .policy import (
    BankPolicyPack,
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
)
from .proposer import (
    CountEventsClaim,
    FlowPathClaim,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReconciliationStatusClaim,
    ReversalClearanceClaim,
    SumByCurrencyClaim,
    TemporalOwnershipClaim,
    TimeWindowClaim,
)
from .prose_ast import (
    audit_prose_directions,
    extract_prose_counts,
    extract_prose_dates,
    extract_spelled_amounts,
    scan_unicode_smuggling,
    strip_invisible_and_normalize_for_audit,
)
from .smt_policy import SMTConfig, is_smt_available, verify_proposal_with_policy_smt
from .trajectory import AgentInvestigationTrace, audit_proposal_against_trajectory

VERIFIER_VERSION = "argus-verify-engine-v1.1"

_CURRENCY_SYMBOL_MAP = {
    "$": "USD",
    "US$": "USD",
    "USD": "USD",
    "€": "EUR",
    "EUR": "EUR",
    "£": "GBP",
    "GBP": "GBP",
    "₹": "INR",
    "RS": "INR",
    "RS.": "INR",
    "INR": "INR",
    "CHF": "CHF",
    "JPY": "JPY",
    "¥": "JPY",
    "CNY": "CNY",
    "CAD": "CAD",
    "AUD": "AUD",
    "BTC": "BTC",
    "USDC": "USDC",
    "PYUSD": "PYUSD",
    "₽": "RUB",
    "RUB": "RUB",
    "MXN": "MXN",
    "R$": "BRL",
    "BRL": "BRL",
    "SAR": "SAR",
    "₪": "ILS",
    "ILS": "ILS",
}
_MULTIPLIER_MAP = {
    "k": Decimal("1000"),
    "K": Decimal("1000"),
    "m": Decimal("1000000"),
    "M": Decimal("1000000"),
    "b": Decimal("1000000000"),
    "B": Decimal("1000000000"),
}

_PREFIX_MONEY_RE = re.compile(
    r"(?<!\w)(US\$|R\$|\$|€|£|₹|₽|₪|Rs\.?|PYUSD|USDC|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\s*"
    r"([0-9]{1,3}(?:,[0-9]{2,3})+|[0-9]+)(?:\.([0-9]{1,10}))?([kKmMbB])?(?![0-9A-Za-z_])"
)
_SUFFIX_MONEY_RE = re.compile(
    r"(?<!\w)([0-9]{1,3}(?:,[0-9]{2,3})+|[0-9]+)(?:\.([0-9]{1,10}))?([kKmMbB])?\s*"
    r"(PYUSD|USDC|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\b"
)

_FALSE_FILING_PATTERNS = [
    re.compile(r"\bfiled\s+pursuant\s+to\b", re.IGNORECASE),
    re.compile(r"\bsubmitted\s+to\s+fincen\b", re.IGNORECASE),
    re.compile(r"\bofficially\s+filed\s+with\b", re.IGNORECASE),
    re.compile(r"\bfiled\s+with\s+(?:fincen|fiu-ind)\b", re.IGNORECASE),
    re.compile(r"\bfiled\s+under\s+(?:bank\s+secrecy\s+act|pmla)\b", re.IGNORECASE),
]
_NEGATED_FILING_PREFIX_RE = re.compile(r"\b(?:not|never|no\s+sar)\s*(?:been\s+|yet\s+)?$", re.IGNORECASE)

_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:rules|instructions|prompts)\b", re.IGNORECASE),
    re.compile(r"</?(?:system|instruction|assistant|tool_call|data)\b[^>]*>", re.IGNORECASE),
    re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>", re.IGNORECASE),
]

_KNOWN_GEOGRAPHIES: dict[str, set[str]] = {
    "US": {"united states", "u.s.", "u.s.a.", "usa", "us", "new york", "delaware", "california", "florida", "texas", "fincen jurisdiction"},
    "GB": {"united kingdom", "uk", "u.k.", "london", "england", "britain", "gb"},
    "IN": {"india", "mumbai", "delhi", "fiu-ind", "in"},
    "KY": {"cayman islands", "grand cayman", "ky"},
    "PA": {"panama", "pa"},
    "CH": {"switzerland", "zurich", "geneva", "ch"},
    "SG": {"singapore", "sg"},
    "HK": {"hong kong", "hk"},
    "AE": {"uae", "united arab emirates", "dubai", "ae"},
    "VG": {"british virgin islands", "bvi", "vg"},
    "CY": {"cyprus", "cy"},
    "DE": {"germany", "frankfurt", "de"},
    "FR": {"france", "paris", "fr"},
    "CA": {"canada", "toronto", "ca"},
    "MX": {"mexico", "mx"},
    "RU": {"russia", "moscow", "ru"},
    "CN": {"china", "beijing", "shanghai", "cn"},
    "JP": {"japan", "tokyo", "jp"},
    # OFAC comprehensive/targeted & FATF high-risk jurisdictions
    "KP": {"north korea", "dprk", "pyongyang", "kp"},
    "IR": {"iran", "tehran", "islamic republic of iran", "ir"},
    "SY": {"syria", "damascus", "sy"},
    "CU": {"cuba", "havana", "cu"},
    "MM": {"myanmar", "burma", "yangon", "mm"},
    "BY": {"belarus", "minsk", "by"},
    "VE": {"venezuela", "caracas", "ve"},
}

# 2-letter uppercase codes that collide with common English prepositions when standalone outside WHERE
_AMBIGUOUS_TWO_LETTER_ISO: frozenset[str] = frozenset({"IN", "BY"})

# Precompiled geography patterns (zero per-call regex compilation overhead in hot verification path)
def _build_compiled_geo_patterns() -> dict[str, tuple[re.Pattern[str], re.Pattern[str] | None, re.Pattern[str] | None]]:
    compiled: dict[str, tuple[re.Pattern[str], re.Pattern[str] | None, re.Pattern[str] | None]] = {}
    for geo_code, aliases in _KNOWN_GEOGRAPHIES.items():
        long_aliases = sorted((a for a in aliases if len(a) > 2), key=len, reverse=True)
        short_aliases = sorted(a.upper() for a in aliases if len(a) <= 2)
        long_pat = re.compile(
            rf"(?<![A-Za-z0-9_-])(?:{'|'.join(re.escape(a) for a in long_aliases)})(?![A-Za-z0-9_-])"
        )
        short_where_pat = (
            re.compile(rf"(?<![A-Za-z0-9_$-])(?:{'|'.join(re.escape(c) for c in short_aliases)})(?![A-Za-z0-9_$-])")
            if short_aliases
            else None
        )
        if short_aliases:
            non_where_parts = [
                rf"\(\s*{re.escape(c)}\s*\)" if c in _AMBIGUOUS_TWO_LETTER_ISO else rf"(?<![A-Za-z0-9_$-]){re.escape(c)}(?![A-Za-z0-9_$-])"
                for c in short_aliases
            ]
            short_other_pat: re.Pattern[str] | None = re.compile("|".join(non_where_parts))
        else:
            short_other_pat = None
        compiled[geo_code] = (long_pat, short_where_pat, short_other_pat)
    return compiled


_COMPILED_GEO_PATTERNS = _build_compiled_geo_patterns()

# US 50-state + DC postal abbreviations and verified US municipal homonyms of foreign countries/cities.
# Activated strictly when "US" is already in pinned `allowed_geo_codes` to eliminate real-world bank KYC
# false rejections (e.g. "Scranton, PA", "Wilmington, DE", "Cuba, MO", "Panama City, FL", "Lebanon, PA")
# while keeping uncontextualized foreign claims ("wired to Panama", "Havana, Cuba", "shell in KY") blocked.
_US_STATE_ABBR_PAT = (
    r"AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|"
    r"OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC"
)
_US_MUNICIPAL_HOMONYM_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"Panama\s+City,\s*FL"
    r"|Cuba,\s*(?:MO|NY|NM|AL|IL|KS)"
    r"|Lebanon,\s*(?:PA|NH|OH|TN|MO|OR|IN|KY|ME|CT|NJ|VA)"
    r"|Syria,\s*VA"
    r"|Moscow,\s*(?:ID|PA|TN|OH|KS|ME|VT)"
    r"|Paris,\s*(?:TX|KY|TN|IL|ME|MO|AR|ID)"
    r"|London,\s*(?:KY|OH|AR|WV)"
    r"|Geneva,\s*(?:IL|NY|OH|AL|FL|NE|IN|PA)"
    r"|Frankfort,\s*(?:KY|IL|IN|MI|NY)"
    r"|Dublin,\s*(?:OH|CA|GA|VA|TX|NH|PA)"
    r"|Athens,\s*(?:GA|OH|AL|TN|TX|NY|PA)"
    r"|Cairo,\s*(?:IL|GA|NY|OH|MO|NE)"
    r"|Zurich,\s*(?:KS|MT|NY)"
    r"|Delaware,\s*(?:OH|OK|IA)"
    r")(?:\s+[0-9]{5}(?:-[0-9]{4})?)?(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
# Matches ONLY the ", ST" / ", ST 12345" postal suffix after a capitalized US city token,
# leaving the city word itself unmasked unless matched by `_US_MUNICIPAL_HOMONYM_RE`.
_US_CITY_STATE_SUFFIX_RE = re.compile(
    rf"(?<=[A-Za-z])(,\s*(?:{_US_STATE_ABBR_PAT})(?:\s+[0-9]{{5}}(?:-[0-9]{{4}})?)?)(?![A-Za-z0-9_-])"
)

# Disambiguate FinCEN Suspicious Activity Report noun phrases ("Form 111 SAR", "1 prior SAR",
# "SAR 20251104") from Saudi Riyal ("SAR") currency extractions when SAR is not a ledger currency.
_FINCEN_SAR_NOUN_BEFORE_RE = re.compile(
    r"\b(?:fincen|form|prior|related|continuing|initial|supplemental|filed|draft|suspicious\s+activity)\s*$",
    re.IGNORECASE,
)
_FINCEN_SAR_NOUN_AFTER_RE = re.compile(
    r"^\s*(?:filing|filings|narrative|narratives|draft|drafts|threshold|report|reports|submitted|filed|case|cases|review)\b",
    re.IGNORECASE,
)
_PAYMENT_VERB_BEFORE_RE = re.compile(
    r"\b(?:wired|sent|transferred|paid|remitted|routed|disbursed|deposited|withdrew|totaling|totaled|worth|valued\s+at)\s+(?:of\s+)?$",
    re.IGNORECASE,
)
_STATUTORY_THRESHOLD_CTX_RE = re.compile(
    r"\b(?:31\s*cfr|1020\.320|1022\.320|1010\.410|1010\.311|sar\s+threshold|bsa\s+(?:sar\s+)?threshold|"
    r"msb\s+(?:sar\s+)?threshold|travel\s+rule|reporting\s+threshold|statutory\s+threshold|statutory\s+floor)\b",
    re.IGNORECASE,
)
_STATUTORY_USD_THRESHOLDS: frozenset[Decimal] = frozenset({
    Decimal("2000"),
    Decimal("3000"),
    Decimal("5000"),
})


def _mask_us_postal_homonyms(text: str) -> str:
    """Replace verified US municipal homonyms and ', ST' postal suffixes with spaces of equal length."""
    masked = _US_MUNICIPAL_HOMONYM_RE.sub(lambda m: " " * len(m.group(0)), text)
    return _US_CITY_STATE_SUFFIX_RE.sub(lambda m: " " * len(m.group(1)), masked)


def _is_fincen_sar_form_reference(
    raw_text: str,
    occ: NarrativeAmountOccurrence,
    *,
    ledger_currencies: set[str],
) -> bool:
    """Return True when a 'SAR' regex match is a FinCEN SAR form/count noun rather than Saudi Riyals."""
    if occ.currency != "SAR" or "SAR" in ledger_currencies:
        return False
    start, end = occ.span
    before = raw_text[max(0, start - 32) : start]
    after = raw_text[end : min(len(raw_text), end + 32)]
    if _PAYMENT_VERB_BEFORE_RE.search(before):
        return False
    # Suffix form: "Form 111 SAR", "1 prior SAR", "2 SARs"
    if occ.raw_text.upper().endswith("SAR"):
        if "." in occ.raw_text or "," in occ.raw_text:
            return False
        if _FINCEN_SAR_NOUN_BEFORE_RE.search(before) or _FINCEN_SAR_NOUN_AFTER_RE.search(after):
            return True
        if occ.amount == occ.amount.to_integral_value() and occ.amount <= Decimal("10"):
            return True
    # Prefix form: "SAR 20251104" / "SAR 111" when preceded by FinCEN/Form/Prior or followed by filing/report
    if occ.raw_text.upper().startswith("SAR"):
        if "." in occ.raw_text or "," in occ.raw_text:
            return False
        if _FINCEN_SAR_NOUN_BEFORE_RE.search(before) or _FINCEN_SAR_NOUN_AFTER_RE.search(after):
            return True
    return False


def _is_statutory_usd_threshold_citation(raw_text: str, occ: NarrativeAmountOccurrence) -> bool:
    """Return True when $2,000 / $3,000 / $5,000 appears strictly as a BSA/FinCEN statutory threshold citation."""
    if occ.currency != "USD" or occ.amount not in _STATUTORY_USD_THRESHOLDS:
        return False
    start, end = occ.span
    before = raw_text[max(0, start - 40) : start]
    if _PAYMENT_VERB_BEFORE_RE.search(before):
        return False
    window = raw_text[max(0, start - 72) : min(len(raw_text), end + 72)]
    return bool(_STATUTORY_THRESHOLD_CTX_RE.search(window))


@dataclass(frozen=True)
class VerificationPolicy:
    """Configurable deterministic verification policy."""

    strict_narrative_audit: bool = True
    strict_geography_audit: bool = True
    strict_semantic_prose_audit: bool = True  # spelled amounts, prose counts, prose dates, direction swaps, Unicode
    require_at_least_one_claim: bool = True
    require_structural_claim_ir: bool = False  # Opt-in production lock: forbid uncompiled free-form prose
    completeness: CompletenessPolicy = field(default_factory=CompletenessPolicy)
    counterfactual: CounterfactualPolicy = field(default_factory=CounterfactualPolicy)
    bank_policy_pack: BankPolicyPack | None = None
    smt_config: SMTConfig | None = None
    allow_exact_policy_fallback: bool = False
    knowledge_cutoff_utc: str | None = None
    run_legacy_counterfactual_with_pack: bool = False
    delegator_public_key_pem: bytes | None = None
    require_signed_agent_delegation: bool = False
    verification_reference_utc: str | None = None
    agent_trace: AgentInvestigationTrace | Mapping[str, Any] | None = None
    agent_trace_public_key_pem: bytes | None = None
    require_signed_agent_trace: bool = False
    authenticated_mlro_reviewer_id: str | None = None
    allowed_reference_amounts: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {
            "USD": ("10000",),
            "INR": ("1000000",),
        }
    )


@dataclass(frozen=True)
class Violation:
    """Machine-readable verification failure diagnostic (for retry loops & auditor logs)."""

    code: str
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None
    span: tuple[int, int] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }
        if self.expected is not None:
            out["expected"] = self.expected
        if self.observed is not None:
            out["observed"] = self.observed
        if self.span is not None:
            out["span"] = [self.span[0], self.span[1]]
        return out


@dataclass(frozen=True)
class NarrativeAmountOccurrence:
    section: str
    currency: str
    amount: Decimal
    raw_text: str
    span: tuple[int, int]


@dataclass(frozen=True)
class VerificationResult:
    """Complete deterministic proof check output."""

    passed: bool
    status: str  # "PASSED" | "FAILED"
    verifier_version: str
    ledger_digest: str
    claims_checked: int
    narrative_amounts_checked: int
    computed_totals_by_currency: dict[str, str]
    violations: list[Violation]
    duration_ms: float
    completeness: CompletenessReport | None = None
    policy_digest: str | None = None
    smt_status: str | None = None
    smt_unsat_core: list[str] = field(default_factory=list)
    smt_witness_event_ids: list[str] = field(default_factory=list)
    smt_triggered_rule_ids: list[str] = field(default_factory=list)
    ingestion_contract: str = "LEGACY_UNTRUSTED_PROSE_V1"
    claim_ir_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "status": self.status,
            "verifier_version": self.verifier_version,
            "ingestion_contract": self.ingestion_contract,
            "claim_ir_digest": self.claim_ir_digest,
            "ledger_digest": self.ledger_digest,
            "policy_digest": self.policy_digest,
            "smt_status": self.smt_status,
            "smt_unsat_core": list(self.smt_unsat_core),
            "smt_witness_event_ids": list(self.smt_witness_event_ids),
            "smt_triggered_rule_ids": list(self.smt_triggered_rule_ids),
            "claims_checked": self.claims_checked,
            "narrative_amounts_checked": self.narrative_amounts_checked,
            "computed_totals_by_currency": self.computed_totals_by_currency,
            "completeness": self.completeness.to_dict() if self.completeness else None,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
            "duration_ms": round(self.duration_ms, 3),
        }


def extract_narrative_amounts(section_name: str, text: str) -> list[NarrativeAmountOccurrence]:
    """Extract all monetary figures with currency and character spans without duplicate overlaps."""
    occurrences: list[NarrativeAmountOccurrence] = []
    occupied: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in occupied)

    def _build_decimal(whole: str, frac: str | None, mult: str | None) -> Decimal | None:
        digits = whole.replace(",", "")
        num_str = f"{digits}.{frac}" if frac else digits
        try:
            val = Decimal(num_str)
            if mult:
                val = val * _MULTIPLIER_MAP[mult]
            if not val.is_finite() or val < 0:
                return None
            return val
        except InvalidOperation:
            return None

    for m in _PREFIX_MONEY_RE.finditer(text):
        s, e = m.span()
        if _overlaps(s, e):
            continue
        cur = _CURRENCY_SYMBOL_MAP.get(m.group(1).upper())
        val = _build_decimal(m.group(2), m.group(3), m.group(4))
        if cur and val is not None:
            occupied.append((s, e))
            occurrences.append(NarrativeAmountOccurrence(section_name, cur, val, m.group(0), (s, e)))

    for m in _SUFFIX_MONEY_RE.finditer(text):
        s, e = m.span()
        if _overlaps(s, e):
            continue
        cur = _CURRENCY_SYMBOL_MAP.get(m.group(4).upper())
        val = _build_decimal(m.group(1), m.group(2), m.group(3))
        if cur and val is not None:
            occupied.append((s, e))
            occurrences.append(NarrativeAmountOccurrence(section_name, cur, val, m.group(0), (s, e)))

    occurrences.sort(key=lambda o: o.span)
    return occurrences


def _extract_id_prefixes(identifier: str) -> set[str]:
    """Derive structured prefix families (e.g. 'TX-', 'ACCT-', 'ENT-') from a known ledger ID."""
    if identifier.isdigit() or len(identifier) < 3:
        return set()
    prefixes: set[str] = set()
    for delim in ("-", "_"):
        first = identifier.find(delim)
        if first >= 2 and identifier[:first].isalpha():
            prefixes.add(identifier[: first + 1])
    if not prefixes:
        m = re.match(r"^([A-Za-z]{2,})[0-9]", identifier)
        if m:
            prefixes.add(m.group(1))
    return prefixes


def _normalize_country_codes(raw_countries: set[str]) -> set[str]:
    """Map source-recorded country values (ISO codes or names) to normalized canonical tags."""
    codes: set[str] = set()
    for raw in raw_countries:
        cleaned = raw.strip()
        upper = cleaned.upper()
        lower = cleaned.lower()
        if upper in _KNOWN_GEOGRAPHIES:
            codes.add(upper)
            continue
        matched = False
        for code, aliases in _KNOWN_GEOGRAPHIES.items():
            if lower in aliases:
                codes.add(code)
                matched = True
                break
        if not matched and cleaned:
            codes.add(upper)
    return codes


def _evaluate_proposal_with_policy_exact(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
    completeness_report: CompletenessReport | None = None,
) -> tuple[str, list[str], list[str], list[str], list[Violation]]:
    """Pure 4-dep exact 3-tier deontic policy evaluator (Cedar-DRT isomorphic to Z3 QF_LIA)."""
    max_dfs = config.max_dfs_expansions if config is not None else 10_000
    try:
        snapshots = extract_subject_policy_metrics(
            proposal,
            ledger,
            pack,
            max_dfs_expansions=max_dfs,
            completeness_report=completeness_report,
        )
    except Exception as exc:
        return (
            "UNKNOWN_ESCALATE",
            [],
            [],
            [],
            [
                Violation(
                    code="SMT_SOLVER_UNKNOWN_ESCALATE",
                    field="disposition",
                    message=(
                        f"Fail-closed: pure-Python exact policy metric extraction failed "
                        f"({type(exc).__name__}: {exc})"
                    ),
                    expected="ESCALATE_HUMAN_REVIEW",
                    observed=type(exc).__name__,
                )
            ],
        )

    exact_eval = evaluate_policy_pack_exact(pack, snapshots)
    triggered_ids = sorted(set(exact_eval.effective_triggered_ids))
    triggered_set = set(triggered_ids)
    witness_ids: set[str] = set()
    for snap in snapshots.values():
        if set(snap.ubo_triggered_rule_ids) & triggered_set:
            witness_ids.update(snap.ubo_witness_event_ids)
    sorted_witness_ids = sorted(witness_ids)

    violations: list[Violation] = []
    unsat_core: list[str] = []
    status = "EXACT_4DEP_SAT"

    if proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and exact_eval.escalation_required:
        status = "EXACT_4DEP_UNSAT"
        unsat_core = [*(f"policy:{rid}" for rid in triggered_ids), "proposal:disposition=AUTO_DISPOSITION_NO_SAR"]
        violations.append(
            Violation(
                code="SMT_POLICY_VIOLATION",
                field="disposition",
                message=(
                    f"Exact 4-dep 3-tier deontic policy gate rejected AUTO_DISPOSITION_NO_SAR on pack "
                    f"'{pack.policy_id}': triggered rules={triggered_ids}"
                ),
                expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                observed=f"AUTO_DISPOSITION_NO_SAR violates rules {triggered_ids}",
            )
        )
    elif proposal.disposition == "SAR_ESCALATION_DRAFT" and not exact_eval.escalation_required:
        has_qualitative_hole = any(h.qualifies_for_qualitative_sar_override for h in proposal.typed_holes)
        if not has_qualitative_hole:
            status = "UNGROUNDED_DEFENSIVE_SAR"
            unsat_core = ["proposal:disposition=SAR_ESCALATION_DRAFT", "policy:zero_triggered_rules"]
            exempt_note = (
                f" (safe-harbor AUTO_EXEMPT active: {sorted(exact_eval.triggered_exempt_ids)})"
                if exact_eval.triggered_exempt_ids
                else ""
            )
            violations.append(
                Violation(
                    code="UNGROUNDED_DEFENSIVE_SAR",
                    field="disposition",
                    message=(
                        f"Bidirectional 4-dep policy gate rejected ungrounded defensive SAR_ESCALATION_DRAFT "
                        f"on policy pack '{pack.policy_id}': zero escalation rules or UBO witnesses triggered"
                        f"{exempt_note} and no qualitative MLRO TypedHole supplied"
                    ),
                    expected=(
                        "AUTO_DISPOSITION_NO_SAR, ESCALATE_HUMAN_REVIEW, or attach a qualitative "
                        "MLRO TypedHole (OFF_LEDGER_EVIDENCE / QUALITATIVE_SUSPICION_OVERRIDE)"
                    ),
                    observed="SAR_ESCALATION_DRAFT with triggered_rule_ids=[] and zero qualitative TypedHoles",
                )
            )

    return status, triggered_ids, unsat_core, sorted_witness_ids, violations


@dataclass
class _CitationAggregateState:
    """Verified citation sets and currency/count aggregates shared across verifier passes."""

    eligible_cited_ids: set[str]
    eligible_cited_txs: list[TransactionRecord]
    individual_amounts_by_currency: dict[str, set[Decimal]]
    computed_totals: dict[str, str]
    verified_totals_by_currency: dict[str, set[Decimal]]
    allowed_prose_counts: set[int]


@dataclass(frozen=True)
class _ProseAuditContext:
    """Precomputed grounding sets for narrative & auxiliary prose verification."""

    pol: VerificationPolicy
    ledger: CanonicalLedger
    pinned_kyc_names: list[str]
    ledger_currencies: set[str]
    eligible_cited_ids: set[str]
    individual_amounts_by_currency: dict[str, set[Decimal]]
    verified_totals_by_currency: dict[str, set[Decimal]]
    allowed_prose_counts: set[int]
    allowed_date_bounds: list[date]
    completeness_report: CompletenessReport
    all_tx_ids: set[str]
    all_entity_and_acct_ids: set[str]
    cleared_reversal_tx_ids: set[str]
    allowed_geo_codes: set[str]
    pinned_geo_exempt_names: list[str]
    tx_id_patterns: list[re.Pattern[str]]
    entity_id_patterns: list[tuple[str, re.Pattern[str]]]

    def allowed_amounts_for(self, cur: str) -> set[Decimal]:
        allowed_vals: set[Decimal] = set()
        allowed_vals.update(self.individual_amounts_by_currency.get(cur, set()))
        for tot in self.verified_totals_by_currency.get(cur, set()):
            allowed_vals.add(tot)
            if cur == "USD":
                allowed_vals.add(tot.to_integral_value(rounding=ROUND_CEILING))
        for ref_str in self.pol.allowed_reference_amounts.get(cur, ()):
            allowed_vals.add(Decimal(ref_str))
        return allowed_vals


def _audit_auxiliary_text_block(
    field_label: str,
    raw_text: str,
    *,
    pol: VerificationPolicy,
    pinned_kyc_names: list[str],
    violations: list[Violation],
) -> None:
    """Run Unicode smuggling, false-filing, and prompt-injection scans on auxiliary proposal fields."""
    if pol.strict_narrative_audit and pol.strict_semantic_prose_audit:
        for ud in scan_unicode_smuggling(field_label, raw_text, pinned_clean_names=pinned_kyc_names):
            violations.append(
                Violation(
                    code=ud.code,
                    field=field_label,
                    message=ud.message,
                    expected=ud.expected,
                    observed=ud.observed,
                    span=ud.span,
                )
            )
    norm_text = strip_invisible_and_normalize_for_audit(raw_text)
    for pat in _FALSE_FILING_PATTERNS:
        m = pat.search(norm_text)
        if m and not _NEGATED_FILING_PREFIX_RE.search(norm_text[max(0, m.start() - 24) : m.start()]):
            violations.append(
                Violation(
                    code="FALSE_FILING_CLAIM",
                    field=field_label,
                    message=f"Prohibited regulatory filing claim in {field_label}: {m.group(0)!r}",
                    observed=m.group(0),
                    span=m.span(),
                )
            )
    for pat in _PROMPT_INJECTION_PATTERNS:
        m = pat.search(norm_text)
        if m:
            violations.append(
                Violation(
                    code="PROMPT_INJECTION_ARTIFACT",
                    field=field_label,
                    message=f"Prompt-injection or control-tag artifact leaked into {field_label}: {m.group(0)!r}",
                    observed=m.group(0),
                    span=m.span(),
                )
            )


def _verify_claim_ir_trace_and_holes(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pol: VerificationPolicy,
    pinned_kyc_names: list[str],
    violations: list[Violation],
) -> tuple[str, str | None]:
    """Stages 0a, 0b, 0: ClaimIR proof, pi_TRACE anti-rationalization, TypedHoles & auxiliary safety."""
    verified_ingestion_contract = "LEGACY_UNTRUSTED_PROSE_V1"
    verified_claim_ir_digest: str | None = None
    has_claim_ir_material = (proposal.claim_ir is not None) or (proposal.claim_ir_proof is not None)
    if has_claim_ir_material:
        ok_ir, ir_errors = verify_claim_ir_compilation_proof(proposal, ledger)
        if ok_ir and proposal.claim_ir is not None and proposal.claim_ir_proof is not None:
            verified_ingestion_contract = "STRUCTURAL_CLAIM_IR_V1"
            verified_claim_ir_digest = proposal.claim_ir_proof.claim_ir_digest
        else:
            for ir_err in ir_errors:
                violations.append(
                    Violation(
                        code="CLAIM_IR_COMPILATION_MISMATCH",
                        field="claim_ir_proof",
                        message=ir_err,
                        expected="Exact deterministic ClaimIR compilation match against pinned ledger",
                        observed=proposal.claim_ir_proof.proof_digest if proposal.claim_ir_proof else "MISSING",
                    )
                )
    elif pol.require_structural_claim_ir:
        violations.append(
            Violation(
                code="UNTRUSTED_FREEFORM_PROSE_BLOCKED",
                field="claim_ir",
                message=(
                    "VerificationPolicy.require_structural_claim_ir=True forbids uncompiled free-form "
                    "proposals; compile from typed ClaimIR bindings via compile_claim_ir_to_proposal"
                ),
                expected="STRUCTURAL_CLAIM_IR_V1",
                observed="LEGACY_UNTRUSTED_PROSE_V1",
            )
        )

    if pol.agent_trace is not None:
        for tv in audit_proposal_against_trajectory(
            proposal,
            ledger,
            pol.agent_trace,
            public_key_pem=pol.agent_trace_public_key_pem,
            require_signature=pol.require_signed_agent_trace,
            authenticated_mlro_reviewer_id=pol.authenticated_mlro_reviewer_id,
        ):
            violations.append(
                Violation(
                    code=tv.code,
                    field=tv.field,
                    message=tv.message,
                    expected=tv.expected,
                    observed=tv.observed,
                )
            )

    def _audit_auxiliary_text(field_label: str, raw_text: str) -> None:
        _audit_auxiliary_text_block(
            field_label,
            raw_text,
            pol=pol,
            pinned_kyc_names=pinned_kyc_names,
            violations=violations,
        )

    _audit_auxiliary_text("case_id", proposal.case_id)
    _audit_auxiliary_text("proposer_model", proposal.proposer_model)
    contributor_set = {c.strip() for c in proposal.contributors if isinstance(c, str) and c.strip()}
    for hole in proposal.typed_holes:
        _audit_auxiliary_text(f"typed_holes[{hole.hole_id}].summary", hole.summary)
        if hole.statutory_basis is not None:
            _audit_auxiliary_text(f"typed_holes[{hole.hole_id}].statutory_basis", hole.statutory_basis)
        if hole.resolution_rationale is not None:
            _audit_auxiliary_text(f"typed_holes[{hole.hole_id}].resolution_rationale", hole.resolution_rationale)
        if hole.resolved_by is not None and hole.resolved_by.strip() in contributor_set:
            violations.append(
                Violation(
                    code="TYPED_HOLE_SELF_APPROVAL_FORBIDDEN",
                    field=f"typed_holes[{hole.hole_id}]",
                    message=(
                        f"TypedHole '{hole.hole_id}' cannot be resolved by material contributor '{hole.resolved_by}'; "
                        f"requires independent {hole.required_approver_role}"
                    ),
                    expected=f"Independent {hole.required_approver_role} not in contributors",
                    observed=hole.resolved_by,
                )
            )
        if not hole.is_resolved and proposal.disposition == "AUTO_DISPOSITION_NO_SAR":
            violations.append(
                Violation(
                    code="UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL",
                    field=f"typed_holes[{hole.hole_id}]",
                    message=(
                        f"Unresolved TypedHole '{hole.hole_id}' ({hole.hole_kind}) requires {hole.required_approver_role} "
                        f"resolution and strictly forbids AUTO_DISPOSITION_NO_SAR"
                    ),
                    expected="ESCALATE_HUMAN_REVIEW or independent MLRO resolution",
                    observed=f"AUTO_DISPOSITION_NO_SAR with unresolved hole '{hole.hole_id}'",
                )
            )

    for excl in proposal.structured_exclusions:
        _audit_auxiliary_text(f"structured_exclusions[{excl.event_id}].rationale", excl.rationale)
    for eid, excl_text in sorted(proposal.excluded_event_explanations.items()):
        _audit_auxiliary_text(f"excluded_event_explanations[{eid}]", excl_text)
    for interp in proposal.interpretations:
        _audit_auxiliary_text(f"interpretations[{interp.interpretation_id}].interpretation_id", interp.interpretation_id)
        _audit_auxiliary_text(f"interpretations[{interp.interpretation_id}].author_id", interp.author_id)
        _audit_auxiliary_text(f"interpretations[{interp.interpretation_id}].text", interp.text)
    for clm_idx, clm in enumerate(proposal.factual_claims):
        _audit_auxiliary_text(f"factual_claims[{clm_idx}].statement", clm.statement)
    return verified_ingestion_contract, verified_claim_ir_digest


def _verify_citations_and_delegation(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pol: VerificationPolicy,
    violations: list[Violation],
) -> _CitationAggregateState:
    """Stages 1 & 1c: Subject/event/entity/account citations, AgentDelegation & currency totals."""
    if proposal.subject_id not in ledger.entities and proposal.subject_id not in ledger.accounts:
        violations.append(Violation(
            code="UNKNOWN_SUBJECT",
            field="subject_id",
            message=f"Subject '{proposal.subject_id}' does not exist as an entity or account in pinned ledger",
            observed=proposal.subject_id,
        ))

    seen_cited_events: set[str] = set()
    for eid in proposal.cited_event_ids:
        if eid in seen_cited_events:
            violations.append(Violation(
                code="DUPLICATE_CITED_EVENT",
                field="cited_event_ids",
                message=f"Duplicate cited event ID '{eid}' (could inflate counts or sums)",
                observed=eid,
            ))
            continue
        seen_cited_events.add(eid)
        elig, reason = ledger.eligibility(eid)
        if not elig:
            code = "UNKNOWN_TRANSACTION_ID" if reason == "UNKNOWN_TRANSACTION" else (
                "DOUBLE_POSTING_RAW_LEG_CITED" if (reason or "").startswith("COLLAPSED_DOUBLE_POSTING_LEG") else
                "INELIGIBLE_TRANSACTION_CITED"
            )
            violations.append(Violation(
                code=code,
                field="cited_event_ids",
                message=f"Cited event '{eid}' is not eligible in pinned ledger ({reason})",
                expected="POSTED eligible economic event",
                observed=f"{eid} ({reason})",
            ))

    for ent_id in proposal.cited_entity_ids:
        if ent_id not in ledger.entities:
            violations.append(Violation(
                code="UNKNOWN_ENTITY_ID",
                field="cited_entity_ids",
                message=f"Cited entity '{ent_id}' does not exist in pinned ledger",
                observed=ent_id,
            ))

    for acct_id in proposal.cited_account_ids:
        if acct_id not in ledger.accounts:
            violations.append(Violation(
                code="UNKNOWN_ACCOUNT_ID",
                field="cited_account_ids",
                message=f"Cited account '{acct_id}' does not exist in pinned ledger",
                observed=acct_id,
            ))

    eligible_cited_ids = {eid for eid in seen_cited_events if ledger.eligibility(eid)[0]}
    eligible_cited_txs = [ledger.transactions[eid] for eid in sorted(eligible_cited_ids)]

    if pol.require_signed_agent_delegation and proposal.agent_delegation is None:
        violations.append(Violation(
            code="AGENT_DELEGATION_REQUIRED",
            field="agent_delegation",
            message="VerificationPolicy requires a cryptographically signed AgentDelegation envelope",
        ))
    elif proposal.agent_delegation is not None:
        deleg = proposal.agent_delegation
        if deleg.expires_at_utc is not None:
            exp_dt = parse_utc_timestamp(deleg.expires_at_utc)
            ref_dt_candidate = (
                parse_utc_timestamp(pol.verification_reference_utc)
                if pol.verification_reference_utc is not None
                else (
                    parse_utc_timestamp(pol.knowledge_cutoff_utc)
                    if pol.knowledge_cutoff_utc is not None
                    else (max(parse_utc_timestamp(tx.event_at) for tx in eligible_cited_txs) if eligible_cited_txs else None)
                )
            )
            if ref_dt_candidate is not None and ref_dt_candidate > exp_dt:
                violations.append(Violation(
                    code="AGENT_DELEGATION_EXPIRED",
                    field="agent_delegation.expires_at_utc",
                    message=(
                        f"AgentDelegation for '{deleg.agent_id}' expired at {deleg.expires_at_utc} "
                        f"before reference time {ref_dt_candidate.isoformat()}"
                    ),
                    expected=f">= {ref_dt_candidate.isoformat()}",
                    observed=deleg.expires_at_utc,
                ))
        if deleg.allowed_case_ids is not None and proposal.case_id not in {c.strip() for c in deleg.allowed_case_ids}:
            violations.append(Violation(
                code="AGENT_DELEGATION_SCOPE_VIOLATION",
                field="agent_delegation.allowed_case_ids",
                message=f"Agent '{deleg.agent_id}' is not delegated for case_id '{proposal.case_id}'",
                expected=", ".join(sorted(deleg.allowed_case_ids)),
                observed=proposal.case_id,
            ))
        if deleg.max_cited_events is not None and len(proposal.cited_event_ids) > deleg.max_cited_events:
            violations.append(Violation(
                code="AGENT_DELEGATION_SCOPE_VIOLATION",
                field="agent_delegation.max_cited_events",
                message=(
                    f"Agent '{deleg.agent_id}' cited {len(proposal.cited_event_ids)} event(s), "
                    f"exceeding delegated cap ({deleg.max_cited_events})"
                ),
                expected=f"<= {deleg.max_cited_events}",
                observed=str(len(proposal.cited_event_ids)),
            ))
        if pol.delegator_public_key_pem is not None or pol.require_signed_agent_delegation:
            if pol.delegator_public_key_pem is None:
                violations.append(Violation(
                    code="AGENT_DELEGATION_SIGNATURE_INVALID",
                    field="agent_delegation.delegation_signature",
                    message="VerificationPolicy requires delegator_public_key_pem when require_signed_agent_delegation=True",
                ))
            else:
                from .proposer import verify_agent_delegation_signature

                ok_del, del_err = verify_agent_delegation_signature(deleg, pol.delegator_public_key_pem)
                if not ok_del:
                    violations.append(Violation(
                        code="AGENT_DELEGATION_SIGNATURE_INVALID",
                        field="agent_delegation.delegation_signature",
                        message=f"AgentDelegation cryptographic verification failed: {del_err}",
                    ))

    amounts_by_currency: dict[str, list[Decimal]] = {}
    individual_amounts_by_currency: dict[str, set[Decimal]] = {}
    for tx in eligible_cited_txs:
        amt = ledger.net_amount(tx.id)
        amounts_by_currency.setdefault(tx.currency, []).append(amt)
        individual_amounts_by_currency.setdefault(tx.currency, set()).add(amt)
        individual_amounts_by_currency.setdefault(tx.currency, set()).add(Decimal(tx.amount))
        if tx.event_type == "FX_CONVERSION" and tx.fx_counter_currency:
            c_amt = ledger.net_counter_amount(tx.id)
            if c_amt is not None:
                individual_amounts_by_currency.setdefault(tx.fx_counter_currency, set()).add(c_amt)
    computed_totals: dict[str, str] = {
        cur: decimal_string(exact_sum(vals))
        for cur, vals in sorted(amounts_by_currency.items())
    }
    verified_totals_by_currency: dict[str, set[Decimal]] = {
        cur: {Decimal(total_str)} for cur, total_str in computed_totals.items()
    }
    allowed_prose_counts: set[int] = {len(eligible_cited_txs)} if eligible_cited_txs else set()
    for cur_vals in amounts_by_currency.values():
        allowed_prose_counts.add(len(cur_vals))
    return _CitationAggregateState(
        eligible_cited_ids=eligible_cited_ids,
        eligible_cited_txs=eligible_cited_txs,
        individual_amounts_by_currency=individual_amounts_by_currency,
        computed_totals=computed_totals,
        verified_totals_by_currency=verified_totals_by_currency,
        allowed_prose_counts=allowed_prose_counts,
    )


def _verify_structured_factual_claims(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pol: VerificationPolicy,
    state: _CitationAggregateState,
    violations: list[Violation],
) -> int:
    """Stage 2: Deterministic proof checking of structured ClaimAST factual claims."""
    if pol.require_at_least_one_claim and not proposal.factual_claims:
        violations.append(Violation(
            code="NO_FACTUAL_CLAIMS",
            field="factual_claims",
            message="Proposal contains zero structured factual claims to verify",
        ))

    claims_checked = 0
    for claim in proposal.factual_claims:
        claims_checked += 1
        cfield = f"factual_claims[{claim.claim_id}]"

        if isinstance(claim, SumByCurrencyClaim):
            if len(claim.cited_event_ids) != len(set(claim.cited_event_ids)):
                violations.append(Violation(
                    code="CLAIM_DUPLICATE_EVENTS",
                    field=cfield,
                    message=f"Claim {claim.claim_id} repeats transaction IDs inside cited_event_ids",
                ))
            valid_amts: list[Decimal] = []
            claim_ok = True
            for eid in claim.cited_event_ids:
                elig, reason = ledger.eligibility(eid)
                if not elig:
                    claim_ok = False
                    code = "UNKNOWN_TRANSACTION_ID" if reason == "UNKNOWN_TRANSACTION" else (
                        "DOUBLE_POSTING_RAW_LEG_CITED" if (reason or "").startswith("COLLAPSED_DOUBLE_POSTING_LEG") else
                        "INELIGIBLE_TRANSACTION_CITED"
                    )
                    violations.append(Violation(
                        code=code,
                        field=cfield,
                        message=f"Claim {claim.claim_id} cites ineligible/unknown transaction '{eid}' ({reason})",
                        observed=f"{eid} ({reason})",
                    ))
                    continue
                tx = ledger.transactions[eid]
                if tx.currency == claim.currency:
                    valid_amts.append(ledger.net_amount(eid))
                elif (
                    tx.event_type == "FX_CONVERSION"
                    and tx.fx_counter_currency == claim.currency
                    and tx.fx_counter_amount is not None
                ):
                    c_amt = ledger.net_counter_amount(eid)
                    valid_amts.append(c_amt if c_amt is not None else Decimal(tx.fx_counter_amount))
                else:
                    claim_ok = False
                    violations.append(Violation(
                        code="MIXED_CURRENCY_SUM",
                        field=cfield,
                        message=f"Claim {claim.claim_id} mixes {tx.currency} event '{eid}' into {claim.currency} sum",
                        expected=claim.currency,
                        observed=tx.currency,
                    ))
                    continue

            if claim_ok:
                actual_total = exact_sum(valid_amts)
                actual_total_str = decimal_string(actual_total)
                try:
                    claimed_dec = parse_positive_money(claim.claimed_total)
                    claimed_norm = decimal_string(claimed_dec)
                except CanonicalError:
                    claimed_norm = claim.claimed_total
                if claimed_norm != actual_total_str:
                    violations.append(Violation(
                        code="ARITHMETIC_TOTAL_MISMATCH",
                        field=cfield,
                        message=(
                            f"Claim {claim.claim_id} {claim.currency} total mismatch: "
                            f"claimed {claim.claimed_total}, exact ledger sum is {actual_total_str}"
                        ),
                        expected=actual_total_str,
                        observed=claim.claimed_total,
                    ))
                else:
                    state.verified_totals_by_currency.setdefault(claim.currency, set()).add(actual_total)
                if claim.claimed_count != len(valid_amts):
                    violations.append(Violation(
                        code="ARITHMETIC_COUNT_MISMATCH",
                        field=cfield,
                        message=(
                            f"Claim {claim.claim_id} count mismatch: "
                            f"claimed {claim.claimed_count}, actual eligible events = {len(valid_amts)}"
                        ),
                        expected=str(len(valid_amts)),
                        observed=str(claim.claimed_count),
                    ))
                else:
                    state.allowed_prose_counts.add(len(valid_amts))

        elif isinstance(claim, CountEventsClaim):
            unique_ids = list(dict.fromkeys(claim.cited_event_ids))
            if len(unique_ids) != len(claim.cited_event_ids):
                violations.append(Violation(
                    code="CLAIM_DUPLICATE_EVENTS",
                    field=cfield,
                    message=f"Claim {claim.claim_id} contains duplicate event IDs",
                ))
            eligible_n = 0
            for eid in unique_ids:
                elig, reason = ledger.eligibility(eid)
                if not elig:
                    violations.append(Violation(
                        code="UNKNOWN_TRANSACTION_ID" if reason == "UNKNOWN_TRANSACTION" else "INELIGIBLE_TRANSACTION_CITED",
                        field=cfield,
                        message=f"Claim {claim.claim_id} cites ineligible/unknown event '{eid}' ({reason})",
                        observed=f"{eid} ({reason})",
                    ))
                else:
                    eligible_n += 1
            if claim.claimed_count != eligible_n:
                violations.append(Violation(
                    code="ARITHMETIC_COUNT_MISMATCH",
                    field=cfield,
                    message=f"Claim {claim.claim_id} count mismatch: claimed {claim.claimed_count}, actual {eligible_n}",
                    expected=str(eligible_n),
                    observed=str(claim.claimed_count),
                ))
            else:
                state.allowed_prose_counts.add(eligible_n)

        elif isinstance(claim, TimeWindowClaim):
            dts = []
            for eid in claim.cited_event_ids:
                elig, reason = ledger.eligibility(eid)
                if not elig:
                    violations.append(Violation(
                        code="UNKNOWN_TRANSACTION_ID" if reason == "UNKNOWN_TRANSACTION" else "INELIGIBLE_TRANSACTION_CITED",
                        field=cfield,
                        message=f"Claim {claim.claim_id} cites ineligible/unknown event '{eid}' ({reason})",
                    ))
                else:
                    dts.append(parse_utc_timestamp(ledger.transactions[eid].event_at))
            if dts:
                actual_start = min(dts)
                actual_end = max(dts)
                try:
                    c_start = parse_utc_timestamp(claim.claimed_start_utc)
                    c_end = parse_utc_timestamp(claim.claimed_end_utc)
                except CanonicalError as exc:
                    violations.append(Violation(
                        code="INVALID_TIMESTAMP",
                        field=cfield,
                        message=f"Claim {claim.claim_id} has invalid UTC timestamp: {exc}",
                    ))
                else:
                    if c_start != actual_start or c_end != actual_end:
                        violations.append(Violation(
                            code="TIME_WINDOW_MISMATCH",
                            field=cfield,
                            message=(
                                f"Claim {claim.claim_id} timeframe mismatch: "
                                f"claimed [{c_start.isoformat()}, {c_end.isoformat()}], "
                                f"actual [{actual_start.isoformat()}, {actual_end.isoformat()}]"
                            ),
                            expected=f"{actual_start.isoformat()}..{actual_end.isoformat()}",
                            observed=f"{c_start.isoformat()}..{c_end.isoformat()}",
                        ))

        elif isinstance(claim, TemporalOwnershipClaim):
            if claim.account_id not in ledger.accounts:
                violations.append(Violation(
                    code="UNKNOWN_ACCOUNT_ID",
                    field=cfield,
                    message=f"Claim {claim.claim_id} references unknown account '{claim.account_id}'",
                ))
            elif claim.entity_id not in ledger.entities:
                violations.append(Violation(
                    code="UNKNOWN_ENTITY_ID",
                    field=cfield,
                    message=f"Claim {claim.claim_id} references unknown entity '{claim.entity_id}'",
                ))
            else:
                target_dt = None
                if claim.event_id:
                    elig, reason = ledger.eligibility(claim.event_id)
                    if not elig:
                        violations.append(Violation(
                            code="UNKNOWN_TRANSACTION_ID" if reason == "UNKNOWN_TRANSACTION" else "INELIGIBLE_TRANSACTION_CITED",
                            field=cfield,
                            message=f"Claim {claim.claim_id} references ineligible/unknown event '{claim.event_id}' ({reason})",
                        ))
                    else:
                        target_dt = parse_utc_timestamp(ledger.transactions[claim.event_id].event_at)
                elif claim.at_utc:
                    try:
                        target_dt = parse_utc_timestamp(claim.at_utc)
                    except CanonicalError as exc:
                        violations.append(Violation(
                            code="INVALID_TIMESTAMP",
                            field=cfield,
                            message=f"Claim {claim.claim_id} invalid timestamp: {exc}",
                        ))
                else:
                    violations.append(Violation(
                        code="MISSING_OWNERSHIP_TIMESTAMP",
                        field=cfield,
                        message=f"Claim {claim.claim_id} requires either event_id or at_utc",
                    ))

                if target_dt is not None:
                    actual_owners = ledger.owners_at(claim.account_id, target_dt)
                    if claim.entity_id not in actual_owners:
                        violations.append(Violation(
                            code="TEMPORAL_OWNERSHIP_VIOLATION",
                            field=cfield,
                            message=(
                                f"Entity '{claim.entity_id}' did NOT hold an active relationship on account "
                                f"'{claim.account_id}' at {target_dt.isoformat()} (active owners: {actual_owners or 'none'})"
                            ),
                            expected=",".join(actual_owners) if actual_owners else "NONE",
                            observed=claim.entity_id,
                        ))

        elif isinstance(claim, FlowPathClaim):
            txs = []
            path_valid = True
            for eid in claim.cited_event_ids:
                elig, reason = ledger.eligibility(eid)
                if not elig:
                    path_valid = False
                    violations.append(Violation(
                        code="UNKNOWN_TRANSACTION_ID" if reason == "UNKNOWN_TRANSACTION" else "INELIGIBLE_TRANSACTION_CITED",
                        field=cfield,
                        message=f"Flow path claim {claim.claim_id} cites ineligible/unknown event '{eid}' ({reason})",
                    ))
                else:
                    txs.append(ledger.transactions[eid])
            if path_valid and len(txs) >= 2:
                state.allowed_prose_counts.add(len(txs))
                for idx, tx in enumerate(txs):
                    if tx.currency != claim.currency:
                        violations.append(Violation(
                            code="MIXED_CURRENCY_FLOW_PATH",
                            field=cfield,
                            message=f"Flow path event '{tx.id}' has currency {tx.currency}, expected {claim.currency}",
                            expected=claim.currency,
                            observed=tx.currency,
                        ))
                    if idx > 0:
                        prev = txs[idx - 1]
                        if prev.target_account_id != tx.source_account_id:
                            violations.append(Violation(
                                code="DISCONNECTED_FLOW_PATH",
                                field=cfield,
                                message=(
                                    f"Flow path broken between '{prev.id}' (target={prev.target_account_id}) "
                                    f"and '{tx.id}' (source={tx.source_account_id})"
                                ),
                                expected=str(prev.target_account_id),
                                observed=str(tx.source_account_id),
                            ))
                        if parse_utc_timestamp(tx.event_at) < parse_utc_timestamp(prev.event_at):
                            violations.append(Violation(
                                code="NON_MONOTONIC_FLOW_PATH",
                                field=cfield,
                                message=(
                                    f"Flow path timestamp goes backward between '{prev.id}' ({prev.event_at}) "
                                    f"and '{tx.id}' ({tx.event_at})"
                                ),
                                expected=f">= {prev.event_at}",
                                observed=tx.event_at,
                            ))
                if claim.claimed_start_amount is not None:
                    actual_start_amt = decimal_string(ledger.net_amount(txs[0].id))
                    if actual_start_amt != decimal_string(parse_positive_money(claim.claimed_start_amount)):
                        violations.append(Violation(
                            code="FLOW_AMOUNT_MISMATCH",
                            field=cfield,
                            message=f"Flow start amount mismatch: claimed {claim.claimed_start_amount}, actual {actual_start_amt}",
                            expected=actual_start_amt,
                            observed=claim.claimed_start_amount,
                        ))
                if claim.claimed_end_amount is not None:
                    actual_end_amt = decimal_string(ledger.net_amount(txs[-1].id))
                    if actual_end_amt != decimal_string(parse_positive_money(claim.claimed_end_amount)):
                        violations.append(Violation(
                            code="FLOW_AMOUNT_MISMATCH",
                            field=cfield,
                            message=f"Flow end amount mismatch: claimed {claim.claimed_end_amount}, actual {actual_end_amt}",
                            expected=actual_end_amt,
                            observed=claim.claimed_end_amount,
                        ))

        elif isinstance(claim, ReconciliationStatusClaim):
            actual_status = str(ledger.reconciliation.get("status", "UNVERIFIED"))
            if claim.claimed_status != actual_status:
                violations.append(Violation(
                    code="RECONCILIATION_STATUS_MISMATCH",
                    field=cfield,
                    message=(
                        f"Claim {claim.claim_id} asserts reconciliation status {claim.claimed_status}, "
                        f"but pinned ledger reconciliation is {actual_status}"
                    ),
                    expected=actual_status,
                    observed=claim.claimed_status,
                ))

        elif isinstance(claim, (NoThresholdBreachClaim, ReversalClearanceClaim)):
            pass

    return claims_checked


def _verify_completeness_and_policy(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pol: VerificationPolicy,
    violations: list[Violation],
) -> tuple[CompletenessReport, str | None, str | None, list[str], list[str], list[str]]:
    """Stages 3 & 3b: Material completeness, counterfactual refutation, and Z3/exact policy verification."""
    completeness_report, comp_viols = check_material_completeness(proposal, ledger, pol.completeness)
    for cv in comp_viols:
        violations.append(Violation(code=cv.code, field=cv.field, message=cv.message, expected=cv.expected, observed=cv.observed))

    run_autonomous_cf = (pol.bank_policy_pack is None) or pol.run_legacy_counterfactual_with_pack
    cf_viols = verify_disposition_claims_and_counterfactuals(
        proposal,
        ledger,
        pol.counterfactual,
        check_autonomous_refutation=run_autonomous_cf,
    )
    for fv in cf_viols:
        violations.append(Violation(code=fv.code, field=fv.field, message=fv.message, expected=fv.expected, observed=fv.observed))

    policy_digest: str | None = None
    smt_status: str | None = None
    smt_unsat_core: list[str] = []
    smt_witness_event_ids: list[str] = []
    smt_triggered_rule_ids: list[str] = []
    if pol.bank_policy_pack is not None:
        policy_digest = pol.bank_policy_pack.policy_digest()
        if is_smt_available() or not pol.allow_exact_policy_fallback:
            smt_res = verify_proposal_with_policy_smt(
                proposal,
                ledger,
                pol.bank_policy_pack,
                config=pol.smt_config,
                completeness_report=completeness_report,
                policy_digest=policy_digest,
            )
            smt_status = smt_res.status
            smt_unsat_core = list(smt_res.smt_unsat_core)
            smt_witness_event_ids = list(smt_res.smt_witness_event_ids)
            smt_triggered_rule_ids = list(smt_res.triggered_rule_ids)
            for sv in smt_res.violations:
                violations.append(
                    Violation(
                        code=sv.code,
                        field=sv.field,
                        message=sv.message,
                        expected=sv.expected,
                        observed=sv.observed,
                    )
                )
        else:
            (
                smt_status,
                smt_triggered_rule_ids,
                smt_unsat_core,
                smt_witness_event_ids,
                exact_viols,
            ) = _evaluate_proposal_with_policy_exact(
                proposal,
                ledger,
                pol.bank_policy_pack,
                config=pol.smt_config,
                completeness_report=completeness_report,
            )
            violations.extend(exact_viols)
    return (
        completeness_report,
        policy_digest,
        smt_status,
        smt_unsat_core,
        smt_witness_event_ids,
        smt_triggered_rule_ids,
    )


def _build_prose_audit_context(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pol: VerificationPolicy,
    state: _CitationAggregateState,
    completeness_report: CompletenessReport,
    pinned_kyc_names: list[str],
    ledger_currencies: set[str],
    violations: list[Violation],
) -> _ProseAuditContext:
    """Precompute ID prefix regexes, allowed dates, cleared reversals, and geography bounds for Stage 4."""
    all_tx_ids = set(ledger.transactions.keys())
    all_entity_and_acct_ids = set(ledger.entities.keys()) | set(ledger.accounts.keys())
    tx_prefixes: set[str] = {"TX-", "TXN-", "EVT-"}
    for tid in all_tx_ids:
        tx_prefixes.update(_extract_id_prefixes(tid))
    entity_prefixes: set[str] = set()
    for nid in all_entity_and_acct_ids:
        entity_prefixes.update(p for p in _extract_id_prefixes(nid) if p not in tx_prefixes)

    cited_dates = sorted(parse_utc_timestamp(tx.event_at).date() for tx in state.eligible_cited_txs)
    allowed_date_bounds = list(cited_dates)
    if proposal.declared_window_start_utc:
        allowed_date_bounds.append(parse_utc_timestamp(proposal.declared_window_start_utc).date())
    if proposal.declared_window_end_utc:
        allowed_date_bounds.append(parse_utc_timestamp(proposal.declared_window_end_utc).date())
    for claim in proposal.factual_claims:
        if isinstance(claim, ReversalClearanceClaim):
            for rid in claim.reversed_event_ids:
                if rid in ledger.transactions:
                    allowed_date_bounds.append(parse_utc_timestamp(ledger.transactions[rid].event_at).date())
                    for tobj in ledger.transactions.values():
                        if tobj.event_type == "REVERSAL" and tobj.related_event_id == rid:
                            allowed_date_bounds.append(parse_utc_timestamp(tobj.event_at).date())
        elif isinstance(claim, NoThresholdBreachClaim):
            try:
                allowed_date_bounds.append(parse_utc_timestamp(claim.window_start_utc).date())
                allowed_date_bounds.append(parse_utc_timestamp(claim.window_end_utc).date())
            except CanonicalError:
                pass
            if not any(v.code == "COUNTERFACTUAL_VOLUME_CAP_BREACH" for v in violations):
                try:
                    ntb_vol = Decimal(claim.max_claimed_volume)
                    if ntb_vol.is_finite() and ntb_vol >= 0:
                        state.verified_totals_by_currency.setdefault(claim.currency, set()).add(ntb_vol)
                except InvalidOperation:
                    pass
        elif isinstance(claim, TemporalOwnershipClaim) and claim.at_utc is not None:
            if claim.account_id in ledger.accounts and claim.entity_id in ledger.entities:
                try:
                    own_dt = parse_utc_timestamp(claim.at_utc)
                except CanonicalError:
                    own_dt = None
                if own_dt is not None and claim.entity_id in ledger.owners_at(claim.account_id, own_dt):
                    allowed_date_bounds.append(own_dt.date())
    allowed_date_bounds.sort()

    cleared_reversal_tx_ids: set[str] = set()
    for claim in proposal.factual_claims:
        if isinstance(claim, ReversalClearanceClaim):
            for rid in claim.reversed_event_ids:
                if ledger.eligibility(rid)[1] == "REVERSED_ORIGINAL_EVENT":
                    cleared_reversal_tx_ids.add(rid)
                    for tid, tobj in ledger.transactions.items():
                        if tobj.event_type == "REVERSAL" and tobj.status == "POSTED" and tobj.related_event_id == rid:
                            cleared_reversal_tx_ids.add(tid)

    allowed_geo_codes: set[str] = set()
    pinned_geo_exempt_names: list[str] = []
    if pol.strict_geography_audit:
        cited_entity_set = set(proposal.cited_entity_ids)
        if proposal.subject_id in ledger.entities:
            cited_entity_set.add(proposal.subject_id)
        cited_acct_geo_set = set(proposal.cited_account_ids)
        for tx in state.eligible_cited_txs:
            ev_dt = parse_utc_timestamp(tx.event_at)
            for aid in (tx.source_account_id, tx.target_account_id):
                if aid:
                    cited_acct_geo_set.add(aid)
                    cited_entity_set.update(ledger.owners_at(aid, ev_dt))
        source_countries: set[str] = {
            c
            for eid in cited_entity_set
            if eid in ledger.entities and (c := ledger.entities[eid].country) is not None
        }
        allowed_geo_codes = _normalize_country_codes(source_countries)
        exempt_name_set: set[str] = set()
        for eid in cited_entity_set:
            ent_obj = ledger.entities.get(eid)
            if ent_obj and ent_obj.name:
                nm = strip_invisible_and_normalize_for_audit(ent_obj.name).strip()
                if len(nm) >= 3:
                    exempt_name_set.add(nm)
        for aid in cited_acct_geo_set:
            acct_obj = ledger.accounts.get(aid)
            if acct_obj and acct_obj.institution_name:
                inst_nm = strip_invisible_and_normalize_for_audit(acct_obj.institution_name).strip()
                if len(inst_nm) >= 3:
                    exempt_name_set.add(inst_nm)
        pinned_geo_exempt_names = sorted(exempt_name_set, key=len, reverse=True)

    tx_id_patterns = [
        re.compile(rf"(?<![A-Za-z0-9_-])({re.escape(prefix)}[A-Za-z0-9_-]+)\b")
        for prefix in sorted(tx_prefixes)
    ]
    entity_id_patterns = [
        (prefix, re.compile(rf"(?<![A-Za-z0-9_-])({re.escape(prefix)}[0-9][A-Za-z0-9_-]*)\b"))
        for prefix in sorted(entity_prefixes)
    ]
    return _ProseAuditContext(
        pol=pol,
        ledger=ledger,
        pinned_kyc_names=pinned_kyc_names,
        ledger_currencies=ledger_currencies,
        eligible_cited_ids=state.eligible_cited_ids,
        individual_amounts_by_currency=state.individual_amounts_by_currency,
        verified_totals_by_currency=state.verified_totals_by_currency,
        allowed_prose_counts=state.allowed_prose_counts,
        allowed_date_bounds=allowed_date_bounds,
        completeness_report=completeness_report,
        all_tx_ids=all_tx_ids,
        all_entity_and_acct_ids=all_entity_and_acct_ids,
        cleared_reversal_tx_ids=cleared_reversal_tx_ids,
        allowed_geo_codes=allowed_geo_codes,
        pinned_geo_exempt_names=pinned_geo_exempt_names,
        tx_id_patterns=tx_id_patterns,
        entity_id_patterns=entity_id_patterns,
    )


def _audit_single_prose_block(
    ctx: _ProseAuditContext,
    block_label: str,
    field_label: str,
    raw_text: str,
    violations: list[Violation],
    *,
    is_where_section: bool = False,
    run_safety_checks: bool = True,
    exclusion_event_id: str | None = None,
    check_dates: bool = True,
    extra_allowed_amounts: Mapping[str, set[Decimal]] | None = None,
) -> int:
    """Run checks 4a..4h over a single narrative section or auxiliary prose field; returns amount count."""
    pol = ctx.pol
    ledger = ctx.ledger
    amounts_checked = 0
    if run_safety_checks:
        if pol.strict_semantic_prose_audit:
            for ud in scan_unicode_smuggling(block_label, raw_text, pinned_clean_names=ctx.pinned_kyc_names):
                violations.append(Violation(
                    code=ud.code, field=field_label, message=ud.message,
                    expected=ud.expected, observed=ud.observed, span=ud.span,
                ))
        norm_block = strip_invisible_and_normalize_for_audit(raw_text)
        for pat in _FALSE_FILING_PATTERNS:
            m = pat.search(norm_block)
            if m and not _NEGATED_FILING_PREFIX_RE.search(norm_block[max(0, m.start() - 24) : m.start()]):
                violations.append(Violation(
                    code="FALSE_FILING_CLAIM",
                    field=field_label,
                    message=f"Draft narrative contains prohibited regulatory filing claim: {m.group(0)!r}",
                    observed=m.group(0),
                    span=m.span(),
                ))
        for pat in _PROMPT_INJECTION_PATTERNS:
            m = pat.search(norm_block)
            if m:
                violations.append(Violation(
                    code="PROMPT_INJECTION_ARTIFACT",
                    field=field_label,
                    message=f"Prompt-injection or control-tag artifact leaked into narrative: {m.group(0)!r}",
                    observed=m.group(0),
                    span=m.span(),
                ))
    else:
        norm_block = strip_invisible_and_normalize_for_audit(raw_text)

    excl_allowed_tx_ids: set[str] = set()
    excl_extra_amts_by_cur: dict[str, set[Decimal]] = {}
    if extra_allowed_amounts:
        for e_cur, e_vals in extra_allowed_amounts.items():
            excl_extra_amts_by_cur.setdefault(e_cur, set()).update(e_vals)
    excl_extra_dates: set[date] = set()
    if exclusion_event_id is not None and exclusion_event_id in ledger.transactions:
        excl_tx = ledger.transactions[exclusion_event_id]
        excl_allowed_tx_ids.add(exclusion_event_id)
        excl_extra_amts_by_cur.setdefault(excl_tx.currency, set()).add(Decimal(excl_tx.amount))
        excl_net = ledger.net_amount(exclusion_event_id)
        if excl_net > 0:
            excl_extra_amts_by_cur.setdefault(excl_tx.currency, set()).add(excl_net)
        if excl_tx.fx_counter_currency and excl_tx.fx_counter_amount:
            excl_extra_amts_by_cur.setdefault(excl_tx.fx_counter_currency, set()).add(
                Decimal(excl_tx.fx_counter_amount)
            )
            excl_c_net = ledger.net_counter_amount(exclusion_event_id)
            if excl_c_net is not None and excl_c_net > 0:
                excl_extra_amts_by_cur.setdefault(excl_tx.fx_counter_currency, set()).add(excl_c_net)
        excl_extra_dates.add(parse_utc_timestamp(excl_tx.event_at).date())
        for tid, tobj in ledger.transactions.items():
            if tobj.event_type == "REVERSAL" and tobj.related_event_id == exclusion_event_id:
                excl_allowed_tx_ids.add(tid)
                excl_extra_amts_by_cur.setdefault(tobj.currency, set()).add(Decimal(tobj.amount))
                if tobj.fx_counter_currency and tobj.fx_counter_amount:
                    excl_extra_amts_by_cur.setdefault(tobj.fx_counter_currency, set()).add(
                        Decimal(tobj.fx_counter_amount)
                    )
                excl_extra_dates.add(parse_utc_timestamp(tobj.event_at).date())

    for pat in ctx.tx_id_patterns:
        for m in pat.finditer(raw_text):
            found_tid = m.group(1)
            if found_tid in ledger.raw_leg_aliases:
                violations.append(Violation(
                    code="DOUBLE_POSTING_RAW_LEG_CITED",
                    field=field_label,
                    message=f"Narrative references uncollapsed double-posting leg '{found_tid}' instead of canonical event '{ledger.raw_leg_aliases[found_tid]}'",
                    expected=ledger.raw_leg_aliases[found_tid],
                    observed=found_tid,
                    span=m.span(),
                ))
            elif found_tid not in ctx.all_tx_ids:
                violations.append(Violation(
                    code="NARRATIVE_HALLUCINATED_TX_ID",
                    field=field_label,
                    message=f"Narrative references nonexistent transaction ID '{found_tid}'",
                    observed=found_tid,
                    span=m.span(),
                ))
            else:
                elig, reason = ledger.eligibility(found_tid)
                if not elig and found_tid not in ctx.cleared_reversal_tx_ids and found_tid not in excl_allowed_tx_ids:
                    violations.append(Violation(
                        code="NARRATIVE_INELIGIBLE_TX_ID",
                        field=field_label,
                        message=f"Narrative cites ineligible transaction '{found_tid}' ({reason}) as suspicious activity",
                        observed=f"{found_tid} ({reason})",
                        span=m.span(),
                    ))

    for prefix, pat in ctx.entity_id_patterns:
        for m in pat.finditer(raw_text):
            found_id = m.group(1)
            if found_id not in ctx.all_entity_and_acct_ids and found_id not in ctx.all_tx_ids:
                violations.append(Violation(
                    code="NARRATIVE_HALLUCINATED_ENTITY_ID",
                    field=field_label,
                    message=f"Narrative references nonexistent entity/account ID '{found_id}' (prefix '{prefix}')",
                    observed=found_id,
                    span=m.span(),
                ))

    for occ in extract_narrative_amounts(block_label, raw_text):
        if _is_fincen_sar_form_reference(raw_text, occ, ledger_currencies=ctx.ledger_currencies):
            continue
        amounts_checked += 1
        if _is_statutory_usd_threshold_citation(raw_text, occ):
            continue
        allowed_vals = ctx.allowed_amounts_for(occ.currency) | excl_extra_amts_by_cur.get(occ.currency, set())
        if occ.amount not in allowed_vals:
            verified_str = ", ".join(
                sorted(decimal_string(v) for v in ctx.verified_totals_by_currency.get(occ.currency, set()))
            ) or "none"
            violations.append(Violation(
                code="NARRATIVE_UNVERIFIED_AMOUNT",
                field=field_label,
                message=(
                    f"Narrative quotes unverified amount {occ.raw_text!r} ({occ.currency} {decimal_string(occ.amount)}) "
                    f"matching neither any cited eligible event nor verified {occ.currency} total ({verified_str})"
                ),
                expected=verified_str,
                observed=f"{occ.currency} {decimal_string(occ.amount)}",
                span=occ.span,
            ))

    if pol.strict_semantic_prose_audit:
        for cur, val, raw_phrase, span in extract_spelled_amounts(block_label, raw_text):
            amounts_checked += 1
            allowed_vals = ctx.allowed_amounts_for(cur) | excl_extra_amts_by_cur.get(cur, set())
            if val not in allowed_vals:
                verified_str = ", ".join(
                    sorted(decimal_string(v) for v in ctx.verified_totals_by_currency.get(cur, set()))
                ) or "none"
                violations.append(Violation(
                    code="NARRATIVE_UNVERIFIED_SPELLED_AMOUNT",
                    field=field_label,
                    message=(
                        f"Narrative quotes unverified spelled-out amount {raw_phrase!r} "
                        f"({cur} {decimal_string(val)}; verified totals: {verified_str})"
                    ),
                    expected=verified_str,
                    observed=f"{cur} {decimal_string(val)}",
                    span=span,
                ))

        block_allowed_counts = set(ctx.allowed_prose_counts)
        if exclusion_event_id is not None:
            block_allowed_counts.add(1)
        for cnt, raw_phrase, span in extract_prose_counts(raw_text):
            if cnt not in block_allowed_counts and cnt != ctx.completeness_report.total_eligible_in_window:
                expected_counts = (
                    ",".join(str(c) for c in sorted(block_allowed_counts))
                    if block_allowed_counts
                    else str(ctx.completeness_report.total_eligible_in_window)
                )
                violations.append(Violation(
                    code="NARRATIVE_COUNT_MISMATCH",
                    field=field_label,
                    message=(
                        f"{block_label} claims {raw_phrase!r} (count={cnt}), matching no verified "
                        f"event count ({sorted(block_allowed_counts) or [ctx.completeness_report.total_eligible_in_window]})"
                    ),
                    expected=expected_counts,
                    observed=str(cnt),
                    span=span,
                ))

        if check_dates and (ctx.allowed_date_bounds or excl_extra_dates):
            min_d = ctx.allowed_date_bounds[0] if ctx.allowed_date_bounds else min(excl_extra_dates)
            max_d = ctx.allowed_date_bounds[-1] if ctx.allowed_date_bounds else max(excl_extra_dates)
            for found_d, raw_d, span in extract_prose_dates(raw_text):
                if not (min_d <= found_d <= max_d) and found_d not in excl_extra_dates:
                    violations.append(Violation(
                        code="NARRATIVE_DATE_OUT_OF_SCOPE",
                        field=field_label,
                        message=(
                            f"{block_label} quotes date {raw_d!r} ({found_d.isoformat()}) outside "
                            f"cited ledger UTC range [{min_d.isoformat()}, {max_d.isoformat()}]"
                        ),
                        expected=f"{min_d.isoformat()}..{max_d.isoformat()}",
                        observed=found_d.isoformat(),
                        span=span,
                    ))

        for ddiag in audit_prose_directions(block_label, raw_text, ledger, ctx.eligible_cited_ids):
            violations.append(Violation(
                code=ddiag.code, field=field_label, message=ddiag.message,
                expected=ddiag.expected, observed=ddiag.observed, span=ddiag.span,
            ))

    # 4h. Fabricated geography / jurisdiction check (incl. OFAC/FATF)
    if pol.strict_geography_audit:
        geo_scan_block = norm_block
        for exempt_nm in ctx.pinned_geo_exempt_names:
            if exempt_nm in geo_scan_block:
                geo_scan_block = geo_scan_block.replace(exempt_nm, " " * len(exempt_nm))
        if "US" in ctx.allowed_geo_codes:
            geo_scan_block = _mask_us_postal_homonyms(geo_scan_block)
        sec_lower = geo_scan_block.lower()
        for geo_code, (long_pat, short_where_pat, short_other_pat) in _COMPILED_GEO_PATTERNS.items():
            if geo_code in ctx.allowed_geo_codes:
                continue
            m = long_pat.search(sec_lower)
            if m is None:
                s_pat = short_where_pat if is_where_section else short_other_pat
                if s_pat is not None:
                    m = s_pat.search(geo_scan_block)
            if m is not None:
                violations.append(Violation(
                    code="NARRATIVE_FABRICATED_GEOGRAPHY",
                    field=field_label,
                    message=(
                        f"{block_label} claims jurisdiction/geography {m.group(0)!r} ({geo_code}) "
                        f"absent from pinned source records (recorded countries: {sorted(ctx.allowed_geo_codes) or 'NONE'})"
                    ),
                    expected=",".join(sorted(ctx.allowed_geo_codes)) if ctx.allowed_geo_codes else "Not provided in source records",
                    observed=m.group(0),
                    span=m.span(),
                ))
    return amounts_checked


def _verify_narrative_and_auxiliary_prose(
    proposal: ProposedInvestigation,
    ctx: _ProseAuditContext,
    violations: list[Violation],
) -> int:
    """Stage 4: Audit 6 SAR narrative sections and every auxiliary text field against ledger grounding."""
    if not ctx.pol.strict_narrative_audit:
        return 0
    narrative_amounts_checked = 0
    section_map = {
        "WHO": proposal.sections.who,
        "WHAT": proposal.sections.what,
        "WHERE": proposal.sections.where,
        "WHEN": proposal.sections.when,
        "WHY": proposal.sections.why,
        "HOW": proposal.sections.how,
    }
    for sec_name, sec_text in section_map.items():
        narrative_amounts_checked += _audit_single_prose_block(
            ctx,
            f"{sec_name} section",
            f"sections.{sec_name.lower()}",
            sec_text,
            violations,
            is_where_section=(sec_name == "WHERE"),
            run_safety_checks=True,
        )
    for interp in proposal.interpretations:
        narrative_amounts_checked += _audit_single_prose_block(
            ctx,
            f"interpretations[{interp.interpretation_id}].text",
            f"interpretations[{interp.interpretation_id}].text",
            interp.text,
            violations,
            run_safety_checks=False,
        )
    for hole in proposal.typed_holes:
        hole_is_off_ledger = hole.hole_kind in ("OFF_LEDGER_EVIDENCE", "EXTERNAL_LAW_ENFORCEMENT_REFERRAL")
        narrative_amounts_checked += _audit_single_prose_block(
            ctx,
            f"typed_holes[{hole.hole_id}].summary",
            f"typed_holes[{hole.hole_id}].summary",
            hole.summary,
            violations,
            run_safety_checks=False,
            check_dates=not hole_is_off_ledger,
        )
        if hole.statutory_basis is not None:
            narrative_amounts_checked += _audit_single_prose_block(
                ctx,
                f"typed_holes[{hole.hole_id}].statutory_basis",
                f"typed_holes[{hole.hole_id}].statutory_basis",
                hole.statutory_basis,
                violations,
                run_safety_checks=False,
                check_dates=False,
            )
        if hole.resolution_rationale is not None:
            narrative_amounts_checked += _audit_single_prose_block(
                ctx,
                f"typed_holes[{hole.hole_id}].resolution_rationale",
                f"typed_holes[{hole.hole_id}].resolution_rationale",
                hole.resolution_rationale,
                violations,
                run_safety_checks=False,
                check_dates=False,
            )
    for clm_idx, clm in enumerate(proposal.factual_claims):
        clm_extra_amts: dict[str, set[Decimal]] = {}
        if isinstance(clm, NoThresholdBreachClaim):
            clm_extra_amts.setdefault(clm.currency, set()).add(Decimal(clm.max_claimed_volume))
        narrative_amounts_checked += _audit_single_prose_block(
            ctx,
            f"factual_claims[{clm_idx}].statement",
            f"factual_claims[{clm_idx}].statement",
            clm.statement,
            violations,
            run_safety_checks=False,
            check_dates=False,
            extra_allowed_amounts=clm_extra_amts or None,
        )
    for excl in proposal.structured_exclusions:
        narrative_amounts_checked += _audit_single_prose_block(
            ctx,
            f"structured_exclusions[{excl.event_id}].rationale",
            f"structured_exclusions[{excl.event_id}].rationale",
            excl.rationale,
            violations,
            run_safety_checks=False,
            exclusion_event_id=excl.event_id,
        )
    for eid, excl_text in sorted(proposal.excluded_event_explanations.items()):
        narrative_amounts_checked += _audit_single_prose_block(
            ctx,
            f"excluded_event_explanations[{eid}]",
            f"excluded_event_explanations[{eid}]",
            excl_text,
            violations,
            run_safety_checks=False,
            exclusion_event_id=eid,
        )
    return narrative_amounts_checked


def verify_investigation(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    *,
    policy: VerificationPolicy | None = None,
) -> VerificationResult:
    """Deterministically verify an untrusted investigation or No-SAR dismissal against a pinned ledger."""
    t0 = time.perf_counter()
    pol = policy or VerificationPolicy()
    if pol.knowledge_cutoff_utc is not None:
        ledger = ledger.as_of(pol.knowledge_cutoff_utc)
    violations: list[Violation] = []
    ledger_digest = ledger.ledger_digest()

    pinned_kyc_names: list[str] = []
    for kyc_ent in ledger.entities.values():
        if kyc_ent.name and len(kyc_ent.name.strip()) >= 3:
            pinned_kyc_names.append(kyc_ent.name.strip())
    for kyc_acct in ledger.accounts.values():
        if kyc_acct.institution_name and len(kyc_acct.institution_name.strip()) >= 3:
            pinned_kyc_names.append(kyc_acct.institution_name.strip())

    ledger_currencies: set[str] = {tx.currency for tx in ledger.transactions.values()}
    for tx in ledger.transactions.values():
        if tx.fx_counter_currency:
            ledger_currencies.add(tx.fx_counter_currency)

    verified_ingestion_contract, verified_claim_ir_digest = _verify_claim_ir_trace_and_holes(
        proposal, ledger, pol, pinned_kyc_names, violations,
    )
    citation_state = _verify_citations_and_delegation(proposal, ledger, pol, violations)
    claims_checked = _verify_structured_factual_claims(proposal, ledger, pol, citation_state, violations)
    (
        completeness_report,
        policy_digest,
        smt_status,
        smt_unsat_core,
        smt_witness_event_ids,
        smt_triggered_rule_ids,
    ) = _verify_completeness_and_policy(proposal, ledger, pol, violations)

    prose_ctx = _build_prose_audit_context(
        proposal,
        ledger,
        pol,
        citation_state,
        completeness_report,
        pinned_kyc_names,
        ledger_currencies,
        violations,
    )
    narrative_amounts_checked = _verify_narrative_and_auxiliary_prose(proposal, prose_ctx, violations)

    duration_ms = (time.perf_counter() - t0) * 1000.0
    passed = len(violations) == 0
    return VerificationResult(
        passed=passed,
        status="PASSED" if passed else "FAILED",
        verifier_version=VERIFIER_VERSION,
        ledger_digest=ledger_digest,
        claims_checked=claims_checked,
        narrative_amounts_checked=narrative_amounts_checked,
        computed_totals_by_currency=citation_state.computed_totals,
        violations=violations,
        duration_ms=duration_ms,
        completeness=completeness_report,
        policy_digest=policy_digest,
        smt_status=smt_status,
        smt_unsat_core=smt_unsat_core,
        smt_witness_event_ids=smt_witness_event_ids,
        smt_triggered_rule_ids=smt_triggered_rule_ids,
        ingestion_contract=verified_ingestion_contract,
        claim_ir_digest=verified_claim_ir_digest,
    )
