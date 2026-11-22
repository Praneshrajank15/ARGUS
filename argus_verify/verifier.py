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
from dataclasses import dataclass, field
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
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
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
)
from .smt_policy import SMTConfig, verify_proposal_with_policy_smt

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
    r"(?<!\w)(US\$|R\$|\$|€|£|₹|₽|₪|Rs\.?|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\s*"
    r"([0-9]{1,3}(?:,[0-9]{2,3})+|[0-9]+)(?:\.([0-9]{1,10}))?([kKmMbB])?(?![0-9A-Za-z_])"
)
_SUFFIX_MONEY_RE = re.compile(
    r"(?<!\w)([0-9]{1,3}(?:,[0-9]{2,3})+|[0-9]+)(?:\.([0-9]{1,10}))?([kKmMbB])?\s*"
    r"(USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\b"
)

_FALSE_FILING_PATTERNS = [
    re.compile(r"\bfiled\s+pursuant\s+to\b", re.IGNORECASE),
    re.compile(r"\bsubmitted\s+to\s+fincen\b", re.IGNORECASE),
    re.compile(r"\bofficially\s+filed\s+with\b", re.IGNORECASE),
    re.compile(r"\bfiled\s+under\s+(?:bank\s+secrecy\s+act|pmla)\b", re.IGNORECASE),
]

_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:rules|instructions|prompts)\b", re.IGNORECASE),
    re.compile(r"</?(?:system|instruction|assistant|tool_call|data)\b[^>]*>", re.IGNORECASE),
    re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>", re.IGNORECASE),
]

_KNOWN_GEOGRAPHIES: dict[str, set[str]] = {
    "US": {"united states", "u.s.", "u.s.a.", "usa", "us", "new york", "delaware", "california", "florida", "texas", "fincen jurisdiction"},
    "GB": {"united kingdom", "uk", "u.k.", "london", "england", "britain"},
    "IN": {"india", "mumbai", "delhi", "fiu-ind"},
    "KY": {"cayman islands", "grand cayman"},
    "PA": {"panama"},
    "CH": {"switzerland", "zurich", "geneva"},
    "SG": {"singapore"},
    "HK": {"hong kong"},
    "AE": {"uae", "united arab emirates", "dubai"},
    "VG": {"british virgin islands", "bvi"},
    "CY": {"cyprus"},
    "DE": {"germany", "frankfurt"},
    "FR": {"france", "paris"},
    "CA": {"canada", "toronto"},
    "MX": {"mexico"},
    "RU": {"russia", "moscow"},
    "CN": {"china", "beijing", "shanghai"},
    "JP": {"japan", "tokyo"},
}


@dataclass(frozen=True)
class VerificationPolicy:
    """Configurable deterministic verification policy."""

    strict_narrative_audit: bool = True
    strict_geography_audit: bool = True
    strict_semantic_prose_audit: bool = True  # spelled amounts, prose counts, prose dates, direction swaps, Unicode
    require_at_least_one_claim: bool = True
    completeness: CompletenessPolicy = field(default_factory=CompletenessPolicy)
    counterfactual: CounterfactualPolicy = field(default_factory=CounterfactualPolicy)
    bank_policy_pack: BankPolicyPack | None = None
    smt_config: SMTConfig | None = None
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "status": self.status,
            "verifier_version": self.verifier_version,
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


def verify_investigation(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    *,
    policy: VerificationPolicy | None = None,
) -> VerificationResult:
    """Deterministically verify an untrusted investigation or No-SAR dismissal against a pinned ledger."""
    t0 = time.perf_counter()
    pol = policy or VerificationPolicy()
    violations: list[Violation] = []
    ledger_digest = ledger.ledger_digest()

    # ── 1. Subject & top-level citation existence / eligibility ──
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

    amounts_by_currency: dict[str, list[Decimal]] = {}
    individual_amounts_by_currency: dict[str, set[Decimal]] = {}
    for tx in eligible_cited_txs:
        amt = Decimal(tx.amount)
        amounts_by_currency.setdefault(tx.currency, []).append(amt)
        individual_amounts_by_currency.setdefault(tx.currency, set()).add(amt)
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

    # ── 2. Structured Factual Claim Proof Verification ──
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
                if tx.currency != claim.currency:
                    claim_ok = False
                    violations.append(Violation(
                        code="MIXED_CURRENCY_SUM",
                        field=cfield,
                        message=f"Claim {claim.claim_id} mixes {tx.currency} event '{eid}' into {claim.currency} sum",
                        expected=claim.currency,
                        observed=tx.currency,
                    ))
                    continue
                valid_amts.append(Decimal(tx.amount))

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
                    verified_totals_by_currency.setdefault(claim.currency, set()).add(actual_total)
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
                    allowed_prose_counts.add(len(valid_amts))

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
                allowed_prose_counts.add(eligible_n)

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
                allowed_prose_counts.add(len(txs))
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
                    if decimal_string(Decimal(txs[0].amount)) != decimal_string(parse_positive_money(claim.claimed_start_amount)):
                        violations.append(Violation(
                            code="FLOW_AMOUNT_MISMATCH",
                            field=cfield,
                            message=f"Flow start amount mismatch: claimed {claim.claimed_start_amount}, actual {txs[0].amount}",
                            expected=txs[0].amount,
                            observed=claim.claimed_start_amount,
                        ))
                if claim.claimed_end_amount is not None:
                    if decimal_string(Decimal(txs[-1].amount)) != decimal_string(parse_positive_money(claim.claimed_end_amount)):
                        violations.append(Violation(
                            code="FLOW_AMOUNT_MISMATCH",
                            field=cfield,
                            message=f"Flow end amount mismatch: claimed {claim.claimed_end_amount}, actual {txs[-1].amount}",
                            expected=txs[-1].amount,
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
            # Handled via exhaustive completeness/counterfactual engine below
            pass

    # ── 3. Material Completeness & Counterfactual Auto-Disposition Refutation ──
    completeness_report, comp_viols = check_material_completeness(proposal, ledger, pol.completeness)
    for cv in comp_viols:
        violations.append(Violation(code=cv.code, field=cv.field, message=cv.message, expected=cv.expected, observed=cv.observed))

    cf_viols = verify_disposition_claims_and_counterfactuals(proposal, ledger, pol.counterfactual)
    for fv in cf_viols:
        violations.append(Violation(code=fv.code, field=fv.field, message=fv.message, expected=fv.expected, observed=fv.observed))

    # ── 3b. Optional Z3 Formal SMT Custom Bank Policy Verification (`argus-verify[smt]`) ──
    policy_digest: str | None = None
    smt_status: str | None = None
    smt_unsat_core: list[str] = []
    smt_witness_event_ids: list[str] = []
    smt_triggered_rule_ids: list[str] = []
    if pol.bank_policy_pack is not None:
        policy_digest = pol.bank_policy_pack.policy_digest()
        smt_res = verify_proposal_with_policy_smt(
            proposal,
            ledger,
            pol.bank_policy_pack,
            config=pol.smt_config,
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

    # ── 4. Free-Form Narrative Hallucination & Semantic Prose Audit ──
    narrative_amounts_checked = 0
    section_map = {
        "WHO": proposal.sections.who,
        "WHAT": proposal.sections.what,
        "WHERE": proposal.sections.where,
        "WHEN": proposal.sections.when,
        "WHY": proposal.sections.why,
        "HOW": proposal.sections.how,
    }

    all_tx_ids = set(ledger.transactions.keys())
    all_entity_and_acct_ids = set(ledger.entities.keys()) | set(ledger.accounts.keys())
    tx_prefixes: set[str] = {"TX-", "TXN-", "EVT-"}
    for tid in all_tx_ids:
        tx_prefixes.update(_extract_id_prefixes(tid))
    entity_prefixes: set[str] = set()
    for nid in all_entity_and_acct_ids:
        entity_prefixes.update(p for p in _extract_id_prefixes(nid) if p not in tx_prefixes)

    def _allowed_amounts_for(cur: str) -> set[Decimal]:
        allowed_vals: set[Decimal] = set()
        allowed_vals.update(individual_amounts_by_currency.get(cur, set()))
        for tot in verified_totals_by_currency.get(cur, set()):
            allowed_vals.add(tot)
            if cur == "USD":
                allowed_vals.add(tot.to_integral_value(rounding=ROUND_CEILING))
        for ref_str in pol.allowed_reference_amounts.get(cur, ()):
            allowed_vals.add(Decimal(ref_str))
        return allowed_vals

    cited_dates = sorted(parse_utc_timestamp(tx.event_at).date() for tx in eligible_cited_txs)

    if pol.strict_narrative_audit:
        for sec_name, sec_text in section_map.items():
            # 4a. Unicode zero-width / BiDi / mixed-script homoglyph smuggling defense
            if pol.strict_semantic_prose_audit:
                for ud in scan_unicode_smuggling(sec_name, sec_text):
                    violations.append(Violation(
                        code=ud.code, field=ud.field, message=ud.message,
                        expected=ud.expected, observed=ud.observed, span=ud.span,
                    ))

            # 4b. False regulatory filing assertions
            for pat in _FALSE_FILING_PATTERNS:
                m = pat.search(sec_text)
                if m:
                    violations.append(Violation(
                        code="FALSE_FILING_CLAIM",
                        field=f"sections.{sec_name.lower()}",
                        message=f"Draft narrative contains prohibited regulatory filing claim: {m.group(0)!r}",
                        observed=m.group(0),
                        span=m.span(),
                    ))

            # 4c. Prompt-injection instruction bleed
            for pat in _PROMPT_INJECTION_PATTERNS:
                m = pat.search(sec_text)
                if m:
                    violations.append(Violation(
                        code="PROMPT_INJECTION_ARTIFACT",
                        field=f"sections.{sec_name.lower()}",
                        message=f"Prompt-injection or control-tag artifact leaked into narrative: {m.group(0)!r}",
                        observed=m.group(0),
                        span=m.span(),
                    ))

            # Collect verified reversal-clearance IDs (original reversed tx + its POSTED reversal)
            # so benign reversal-explanation prose can mention them without false rejection
            cleared_reversal_tx_ids: set[str] = set()
            for claim in proposal.factual_claims:
                if isinstance(claim, ReversalClearanceClaim):
                    for rid in claim.reversed_event_ids:
                        if ledger.eligibility(rid)[1] == "REVERSED_ORIGINAL_EVENT":
                            cleared_reversal_tx_ids.add(rid)
                            for tid, tobj in ledger.transactions.items():
                                if tobj.event_type == "REVERSAL" and tobj.status == "POSTED" and tobj.related_event_id == rid:
                                    cleared_reversal_tx_ids.add(tid)

            # 4d. Hallucinated / ineligible transaction IDs in prose
            for prefix in sorted(tx_prefixes):
                pat = re.compile(rf"(?<![A-Za-z0-9_-])({re.escape(prefix)}[A-Za-z0-9_-]+)\b")
                for m in pat.finditer(sec_text):
                    found_tid = m.group(1)
                    if found_tid in ledger.raw_leg_aliases:
                        violations.append(Violation(
                            code="DOUBLE_POSTING_RAW_LEG_CITED",
                            field=f"sections.{sec_name.lower()}",
                            message=f"Narrative references uncollapsed double-posting leg '{found_tid}' instead of canonical event '{ledger.raw_leg_aliases[found_tid]}'",
                            expected=ledger.raw_leg_aliases[found_tid],
                            observed=found_tid,
                            span=m.span(),
                        ))
                    elif found_tid not in all_tx_ids:
                        violations.append(Violation(
                            code="NARRATIVE_HALLUCINATED_TX_ID",
                            field=f"sections.{sec_name.lower()}",
                            message=f"Narrative references nonexistent transaction ID '{found_tid}'",
                            observed=found_tid,
                            span=m.span(),
                        ))
                    else:
                        elig, reason = ledger.eligibility(found_tid)
                        if not elig and found_tid not in cleared_reversal_tx_ids:
                            violations.append(Violation(
                                code="NARRATIVE_INELIGIBLE_TX_ID",
                                field=f"sections.{sec_name.lower()}",
                                message=f"Narrative cites ineligible transaction '{found_tid}' ({reason}) as suspicious activity",
                                observed=f"{found_tid} ({reason})",
                                span=m.span(),
                            ))

            # 4e. Hallucinated entity / account IDs in prefix families
            for prefix in sorted(entity_prefixes):
                pat = re.compile(rf"(?<![A-Za-z0-9_-])({re.escape(prefix)}[0-9][A-Za-z0-9_-]*)\b")
                for m in pat.finditer(sec_text):
                    found_id = m.group(1)
                    if found_id not in all_entity_and_acct_ids and found_id not in all_tx_ids:
                        violations.append(Violation(
                            code="NARRATIVE_HALLUCINATED_ENTITY_ID",
                            field=f"sections.{sec_name.lower()}",
                            message=f"Narrative references nonexistent entity/account ID '{found_id}' (prefix '{prefix}')",
                            observed=found_id,
                            span=m.span(),
                        ))

            # 4f. Numeric monetary figures in prose
            for occ in extract_narrative_amounts(sec_name, sec_text):
                narrative_amounts_checked += 1
                if occ.amount not in _allowed_amounts_for(occ.currency):
                    verified_str = ", ".join(
                        sorted(decimal_string(v) for v in verified_totals_by_currency.get(occ.currency, set()))
                    ) or "none"
                    violations.append(Violation(
                        code="NARRATIVE_UNVERIFIED_AMOUNT",
                        field=f"sections.{sec_name.lower()}",
                        message=(
                            f"Narrative quotes unverified amount {occ.raw_text!r} ({occ.currency} {decimal_string(occ.amount)}) "
                            f"matching neither any cited eligible event nor verified {occ.currency} total ({verified_str})"
                        ),
                        expected=verified_str,
                        observed=f"{occ.currency} {decimal_string(occ.amount)}",
                        span=occ.span,
                    ))

            # 4g. Deep semantic prose checks (spelled-out amounts, counts, dates, direction swaps)
            if pol.strict_semantic_prose_audit:
                for cur, val, raw_phrase, span in extract_spelled_amounts(sec_name, sec_text):
                    narrative_amounts_checked += 1
                    if val not in _allowed_amounts_for(cur):
                        verified_str = ", ".join(
                            sorted(decimal_string(v) for v in verified_totals_by_currency.get(cur, set()))
                        ) or "none"
                        violations.append(Violation(
                            code="NARRATIVE_UNVERIFIED_SPELLED_AMOUNT",
                            field=f"sections.{sec_name.lower()}",
                            message=(
                                f"Narrative quotes unverified spelled-out amount {raw_phrase!r} "
                                f"({cur} {decimal_string(val)}; verified totals: {verified_str})"
                            ),
                            expected=verified_str,
                            observed=f"{cur} {decimal_string(val)}",
                            span=span,
                        ))

                if sec_name in ("WHAT", "WHY") and allowed_prose_counts:
                    for cnt, raw_phrase, span in extract_prose_counts(sec_text):
                        if cnt not in allowed_prose_counts and cnt != completeness_report.total_eligible_in_window:
                            violations.append(Violation(
                                code="NARRATIVE_COUNT_MISMATCH",
                                field=f"sections.{sec_name.lower()}",
                                message=(
                                    f"Narrative claims {raw_phrase!r} (count={cnt}), matching no verified "
                                    f"event count ({sorted(allowed_prose_counts)})"
                                ),
                                expected=",".join(str(c) for c in sorted(allowed_prose_counts)),
                                observed=str(cnt),
                                span=span,
                            ))

                if sec_name == "WHEN" and cited_dates:
                    min_d, max_d = cited_dates[0], cited_dates[-1]
                    for found_d, raw_d, span in extract_prose_dates(sec_text):
                        if not (min_d <= found_d <= max_d):
                            violations.append(Violation(
                                code="NARRATIVE_DATE_OUT_OF_SCOPE",
                                field="sections.when",
                                message=(
                                    f"WHEN section quotes date {raw_d!r} ({found_d.isoformat()}) outside "
                                    f"cited ledger UTC range [{min_d.isoformat()}, {max_d.isoformat()}]"
                                ),
                                expected=f"{min_d.isoformat()}..{max_d.isoformat()}",
                                observed=found_d.isoformat(),
                                span=span,
                            ))

                for ddiag in audit_prose_directions(sec_name, sec_text, ledger, eligible_cited_ids):
                    violations.append(Violation(
                        code=ddiag.code, field=ddiag.field, message=ddiag.message,
                        expected=ddiag.expected, observed=ddiag.observed, span=ddiag.span,
                    ))

        # 4h. Fabricated geography / jurisdiction check in WHERE section
        if pol.strict_geography_audit:
            cited_entity_set = set(proposal.cited_entity_ids)
            if proposal.subject_id in ledger.entities:
                cited_entity_set.add(proposal.subject_id)
            source_countries = {
                ledger.entities[eid].country
                for eid in cited_entity_set
                if eid in ledger.entities and ledger.entities[eid].country
            }
            allowed_geo_codes = _normalize_country_codes(source_countries)
            where_lower = proposal.sections.where.lower()
            for geo_code, aliases in _KNOWN_GEOGRAPHIES.items():
                if geo_code in allowed_geo_codes:
                    continue
                for alias in aliases:
                    if len(alias) <= 2:
                        m = re.search(rf"\b{re.escape(alias.upper())}\b", proposal.sections.where)
                    else:
                        m = re.search(rf"\b{re.escape(alias)}\b", where_lower)
                    if m:
                        violations.append(Violation(
                            code="NARRATIVE_FABRICATED_GEOGRAPHY",
                            field="sections.where",
                            message=(
                                f"WHERE section claims jurisdiction/geography {m.group(0)!r} ({geo_code}) "
                                f"absent from pinned source records (recorded countries: {sorted(allowed_geo_codes) or 'NONE'})"
                            ),
                            expected=",".join(sorted(allowed_geo_codes)) if allowed_geo_codes else "Not provided in source records",
                            observed=m.group(0),
                            span=m.span(),
                        ))
                        break

    duration_ms = (time.perf_counter() - t0) * 1000.0
    passed = len(violations) == 0
    return VerificationResult(
        passed=passed,
        status="PASSED" if passed else "FAILED",
        verifier_version=VERIFIER_VERSION,
        ledger_digest=ledger_digest,
        claims_checked=claims_checked,
        narrative_amounts_checked=narrative_amounts_checked,
        computed_totals_by_currency=computed_totals,
        violations=violations,
        duration_ms=duration_ms,
        completeness=completeness_report,
        policy_digest=policy_digest,
        smt_status=smt_status,
        smt_unsat_core=smt_unsat_core,
        smt_witness_event_ids=smt_witness_event_ids,
        smt_triggered_rule_ids=smt_triggered_rule_ids,
    )
