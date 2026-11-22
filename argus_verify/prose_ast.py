"""Deep Semantic Prose Auditor, Unicode Smuggling Defense, and Proof-Carrying Prose AST.

Eliminates regex evasion blindspots without calling any LLM:
  1. Unicode Security: catches zero-width characters, BiDi overrides, and Cyrillic/Greek homoglyphs.
  2. Spelled-Out English Amounts & Counts: catches "ninety-five thousand dollars" & "fifteen wires".
  3. Prose Date Bounds: verifies ISO & English calendar dates in WHEN against cited ledger timestamps.
  4. Directional Attribution: catches "<SRC> wired <AMT> to <DST>" reversals against real ledger edges.
  5. Proof-Carrying Prose Compiler (`compile_grounded_prose`): resolves typed inline slots
     (`{{sum:CLM-001}}`, `{{tx:TX-001.amount}}`, `{{entity:ENT-1.name}}`, `{{window:CLM-003}}`)
     directly from the pinned ledger with exact character-offset `GroundedSpanProof` records.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from .canonical import canonical_digest, decimal_string, exact_sum, parse_utc_timestamp
from .ledger import CanonicalLedger
from .proposer import (
    CountEventsClaim,
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
    TimeWindowClaim,
)

# Zero-width, invisible formatting, and BiDi override codepoints used in text smuggling attacks
_DANGEROUS_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CYRILLIC_OR_GREEK_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_LATIN_OR_DIGIT_RE = re.compile(r"[A-Za-z0-9]")

# English number words -> integer value
_ONES: dict[str, int] = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
}
_TENS: dict[str, int] = {
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}
_SCALES: dict[str, int] = {
    "hundred": 100,
    "thousand": 1_000,
    "million": 1_000_000,
    "billion": 1_000_000_000,
}
_ALL_NUM_WORDS = set(_ONES) | set(_TENS) | set(_SCALES) | {"and"}

_CURRENCY_WORD_MAP: dict[str, str] = {
    "dollar": "USD", "dollars": "USD", "usd": "USD",
    "euro": "EUR", "euros": "EUR", "eur": "EUR",
    "pound": "GBP", "pounds": "GBP", "gbp": "GBP",
    "rupee": "INR", "rupees": "INR", "inr": "INR",
}

_NUM_WORD_ALT = "|".join(sorted(set(_ONES) | set(_TENS) | set(_SCALES), key=len, reverse=True))
_SPELLED_MONEY_RE = re.compile(
    rf"\b((?:(?:{_NUM_WORD_ALT})(?:[\s-]+(?:and[\s-]+)?(?:{_NUM_WORD_ALT}))*))\s+"
    r"(dollars?|USD|euros?|EUR|pounds?|GBP|rupees?|INR)\b",
    re.IGNORECASE,
)

_COUNT_NOUNS = r"(?:wire\s+transfers?|transfers?|transactions?|deposits?|withdrawals?|payments?|wires?|hops?|events?)"
_SPELLED_COUNT_RE = re.compile(
    rf"\b((?:(?:{_NUM_WORD_ALT})(?:[\s-]+(?:and[\s-]+)?(?:{_NUM_WORD_ALT}))*))\s+(?:eligible\s+|posted\s+|suspicious\s+|structured\s+)?{_COUNT_NOUNS}\b",
    re.IGNORECASE,
)
_DIGIT_COUNT_RE = re.compile(
    rf"\b([0-9]+)\s+(?:eligible\s+|posted\s+|suspicious\s+|structured\s+)?{_COUNT_NOUNS}\b",
    re.IGNORECASE,
)

_MONTHS: dict[str, int] = {
    "january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3,
    "april": 4, "apr": 4, "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7,
    "august": 8, "aug": 8, "september": 9, "sep": 9, "sept": 9,
    "october": 10, "oct": 10, "november": 11, "nov": 11, "december": 12, "dec": 12,
}
_MONTH_ALT = "|".join(sorted(_MONTHS, key=len, reverse=True))
_ISO_DATE_RE = re.compile(r"\b(20[0-9]{2})-([01][0-9])-([0-3][0-9])\b")
_CAL_DATE_MDY_RE = re.compile(rf"\b({_MONTH_ALT})\.?\s+([0-3]?[0-9])(?:st|nd|rd|th)?,?\s+(20[0-9]{{2}})\b", re.IGNORECASE)
_CAL_DATE_DMY_RE = re.compile(rf"\b([0-3]?[0-9])(?:st|nd|rd|th)?\s+({_MONTH_ALT})\.?,?\s+(20[0-9]{{2}})\b", re.IGNORECASE)

_DIR_CURRENCY_MAP: dict[str, str] = {
    "$": "USD",
    "US$": "USD",
    "USD": "USD",
    "€": "EUR",
    "EUR": "EUR",
    "£": "GBP",
    "GBP": "GBP",
    "₹": "INR",
    "INR": "INR",
    "₽": "RUB",
    "RUB": "RUB",
    "R$": "BRL",
    "BRL": "BRL",
    "₪": "ILS",
    "ILS": "ILS",
    "CHF": "CHF",
    "JPY": "JPY",
    "CNY": "CNY",
    "CAD": "CAD",
    "AUD": "AUD",
    "BTC": "BTC",
    "MXN": "MXN",
    "SAR": "SAR",
}

_DIRECTION_VERB_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_-]{2,64})\s+"
    r"(?:wired|sent|transferred|paid|remitted)\s+"
    r"(?:(US\$|\$|€|£|₹|₽|R\$|₪|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\s*([0-9,]+(?:\.[0-9]+)?)\s+)?"
    r"to\s+([A-Za-z][A-Za-z0-9_-]{2,64})\b",
    re.IGNORECASE,
)

_TEMPLATE_SLOT_RE = re.compile(r"\{\{\s*([a-z_]+):([A-Za-z0-9_-]+)(?:\.([a-z_]+))?\s*\}\}")


@dataclass(frozen=True)
class ProseDiagnostic:
    code: str
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None
    span: tuple[int, int] | None = None


@dataclass(frozen=True)
class GroundedSpanProof:
    """Cryptographic binding between a rendered prose substring and a verified ledger derivation."""

    section: str
    slot_expression: str
    rendered_text: str
    span_start: int
    span_end: int
    source_kind: str
    source_id: str
    source_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "section": self.section,
            "slot_expression": self.slot_expression,
            "rendered_text": self.rendered_text,
            "span": [self.span_start, self.span_end],
            "source_kind": self.source_kind,
            "source_id": self.source_id,
            "source_digest": self.source_digest,
        }


def parse_english_number(phrase: str) -> int | None:
    """Deterministically convert an English cardinal number phrase into an exact integer."""
    tokens = [t.lower() for t in re.split(r"[\s-]+", phrase.strip()) if t]
    if not tokens:
        return None
    total = 0
    current = 0
    saw_number = False
    for tok in tokens:
        if tok == "and":
            continue
        if tok in _ONES:
            current += _ONES[tok]
            saw_number = True
        elif tok in _TENS:
            current += _TENS[tok]
            saw_number = True
        elif tok == "hundred":
            current = (current or 1) * 100
            saw_number = True
        elif tok in ("thousand", "million", "billion"):
            scale = _SCALES[tok]
            total += (current or 1) * scale
            current = 0
            saw_number = True
        else:
            return None
    return total + current if saw_number else None


def scan_unicode_smuggling(section_name: str, text: str) -> list[ProseDiagnostic]:
    """Detect zero-width chars, BiDi overrides, and mixed-script Cyrillic/Greek homoglyph smuggling."""
    diags: list[ProseDiagnostic] = []
    field_name = f"sections.{section_name.lower()}"

    for m in _DANGEROUS_UNICODE_RE.finditer(text):
        cp = f"U+{ord(m.group(0)):04X}"
        diags.append(
            ProseDiagnostic(
                code="UNICODE_SMUGGLING_DETECTED",
                field=field_name,
                message=f"Invisible or BiDi control character {cp} detected in narrative",
                expected="Clean printable UTF-8 prose",
                observed=cp,
                span=m.span(),
            )
        )

    for m in re.finditer(r"\S+", text):
        token = m.group(0)
        if _CYRILLIC_OR_GREEK_RE.search(token) and _LATIN_OR_DIGIT_RE.search(token):
            diags.append(
                ProseDiagnostic(
                    code="UNICODE_SMUGGLING_DETECTED",
                    field=field_name,
                    message=f"Mixed-script homoglyph token {token!r} mixes Latin/digits with Cyrillic or Greek characters",
                    expected="Single-script ASCII/Latin identifier or prose token",
                    observed=token,
                    span=m.span(),
                )
            )
    return diags


def extract_spelled_amounts(section_name: str, text: str) -> list[tuple[str, Decimal, str, tuple[int, int]]]:
    """Extract spelled-out English monetary quantities like 'ninety-five thousand dollars'."""
    out: list[tuple[str, Decimal, str, tuple[int, int]]] = []
    for m in _SPELLED_MONEY_RE.finditer(text):
        val = parse_english_number(m.group(1))
        cur = _CURRENCY_WORD_MAP.get(m.group(2).lower())
        if val is not None and val > 0 and cur is not None:
            out.append((cur, Decimal(val), m.group(0), m.span()))
    return out


def extract_prose_counts(text: str) -> list[tuple[int, str, tuple[int, int]]]:
    """Extract event/transaction counts written either as digits ('15 transfers') or English words ('fifteen wires')."""
    counts: list[tuple[int, str, tuple[int, int]]] = []
    for m in _DIGIT_COUNT_RE.finditer(text):
        val = int(m.group(1))
        if val > 0:
            counts.append((val, m.group(0), m.span()))
    for m in _SPELLED_COUNT_RE.finditer(text):
        val = parse_english_number(m.group(1))
        if val is not None and val > 0:
            counts.append((val, m.group(0), m.span()))
    return counts


def extract_prose_dates(text: str) -> list[tuple[date, str, tuple[int, int]]]:
    """Extract ISO-8601 dates and English calendar dates from prose."""
    found: list[tuple[date, str, tuple[int, int]]] = []
    for m in _ISO_DATE_RE.finditer(text):
        try:
            d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            found.append((d, m.group(0), m.span()))
        except ValueError:
            pass
    for m in _CAL_DATE_MDY_RE.finditer(text):
        try:
            d = date(int(m.group(3)), _MONTHS[m.group(1).lower()], int(m.group(2)))
            found.append((d, m.group(0), m.span()))
        except ValueError:
            pass
    for m in _CAL_DATE_DMY_RE.finditer(text):
        try:
            d = date(int(m.group(3)), _MONTHS[m.group(2).lower()], int(m.group(1)))
            found.append((d, m.group(0), m.span()))
        except ValueError:
            pass
    return found


def audit_prose_directions(
    section_name: str,
    text: str,
    ledger: CanonicalLedger,
    eligible_cited_ids: set[str],
) -> list[ProseDiagnostic]:
    """Verify directional prose assertions ('<SRC> wired/sent/transferred ... to <DST>') against real ledger edges."""
    diags: list[ProseDiagnostic] = []
    known_ids = set(ledger.accounts.keys()) | set(ledger.entities.keys())
    if not known_ids:
        return diags

    def _to_accounts(identifier: str) -> set[str]:
        if identifier in ledger.accounts:
            return {identifier}
        return {rel.account_id for rel in ledger.relationships if rel.entity_id == identifier}

    cited_edges: set[tuple[str, str]] = set()
    edge_amts_by_pair_cur: dict[tuple[str, str, str], list[Decimal]] = {}
    for tid in eligible_cited_ids:
        tx = ledger.transactions[tid]
        if tx.source_account_id and tx.target_account_id:
            cited_edges.add((tx.source_account_id, tx.target_account_id))
            edge_amts_by_pair_cur.setdefault(
                (tx.source_account_id, tx.target_account_id, tx.currency), []
            ).append(Decimal(tx.amount))

    def _allowed_pair_amounts(src_set: set[str], dst_set: set[str], cur: str) -> set[Decimal]:
        allowed: set[Decimal] = set()
        combined: list[Decimal] = []
        for s in src_set:
            for d in dst_set:
                vals = edge_amts_by_pair_cur.get((s, d, cur))
                if vals:
                    allowed.update(vals)
                    combined.extend(vals)
        if combined:
            allowed.add(exact_sum(combined))
        return allowed

    for m in _DIRECTION_VERB_RE.finditer(text):
        src_tok, cur_tok, amt_tok, dst_tok = m.group(1), m.group(2), m.group(3), m.group(4)
        if src_tok not in known_ids or dst_tok not in known_ids:
            continue
        src_accts = _to_accounts(src_tok)
        dst_accts = _to_accounts(dst_tok)
        forward_exists = any((s, d) in cited_edges for s in src_accts for d in dst_accts)

        # If prose specifies a currency + amount, verify exact amount attribution on that direction too
        # (catches direction swaps on bidirectional accounts where both A->B and B->A exist with different amounts)
        if cur_tok and amt_tok:
            norm_cur = _DIR_CURRENCY_MAP.get(cur_tok.upper())
            try:
                claimed_amt = Decimal(amt_tok.replace(",", ""))
            except Exception:
                claimed_amt = None
            if norm_cur and claimed_amt is not None:
                fwd_amts = _allowed_pair_amounts(src_accts, dst_accts, norm_cur)
                if claimed_amt not in fwd_amts:
                    rev_amts = _allowed_pair_amounts(dst_accts, src_accts, norm_cur)
                    rev_has_amt = claimed_amt in rev_amts
                    msg = (
                        f"Direction swap in prose: claims {src_tok} -> {dst_tok} for {norm_cur} {decimal_string(claimed_amt)}, "
                        f"but cited transfer of that amount flows in reverse ({dst_tok} -> {src_tok})"
                        if rev_has_amt
                        else (
                            f"Unverified directed transfer amount in prose: no cited eligible transfer "
                            f"{src_tok} -> {dst_tok} matches {norm_cur} {decimal_string(claimed_amt)}"
                        )
                    )
                    diags.append(
                        ProseDiagnostic(
                            code="NARRATIVE_DIRECTION_SWAP",
                            field=f"sections.{section_name.lower()}",
                            message=msg,
                            expected=f"{dst_tok} -> {src_tok}" if rev_has_amt else "Verified cited transfer direction & amount",
                            observed=f"{src_tok} -> {dst_tok} ({norm_cur} {decimal_string(claimed_amt)})",
                            span=m.span(),
                        )
                    )
                continue

        if not forward_exists:
            reverse_exists = any((d, s) in cited_edges for s in src_accts for d in dst_accts)
            msg = (
                f"Direction swap in prose: claims {src_tok} -> {dst_tok}, but cited ledger transfers "
                f"flow strictly in reverse ({dst_tok} -> {src_tok})"
                if reverse_exists
                else f"Unverified transfer direction in prose: no cited eligible transfer flows {src_tok} -> {dst_tok}"
            )
            diags.append(
                ProseDiagnostic(
                    code="NARRATIVE_DIRECTION_SWAP",
                    field=f"sections.{section_name.lower()}",
                    message=msg,
                    expected=f"{dst_tok} -> {src_tok}" if reverse_exists else "Verified cited transfer direction",
                    observed=f"{src_tok} -> {dst_tok}",
                    span=m.span(),
                )
            )
    return diags


def compile_grounded_prose(
    template_sections: dict[str, str],
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
) -> tuple[NarrativeSections, list[GroundedSpanProof]]:
    """Compile Proof-Carrying Prose templates with typed inline ledger bindings into exact verified sections.

    Supported inline slot grammar:
      - `{{sum:<claim_id>}}`      -> `<CUR> <exact_sum>` computed strictly from pinned ledger
      - `{{count:<claim_id>}}`    -> `<exact_count>` computed strictly from pinned ledger
      - `{{window:<claim_id>}}`   -> `<start_utc> to <end_utc>` computed strictly from pinned ledger
      - `{{tx:<tx_id>.amount}}`   -> `<CUR> <exact_amount>` from pinned ledger transaction
      - `{{tx:<tx_id>.event_at}}` -> `<event_at>` from pinned ledger transaction
      - `{{entity:<ent_id>.name}}`-> `<name>` from pinned ledger entity
      - `{{reconciliation:status}}` -> exact pinned ledger reconciliation status
    """
    claims_by_id = {c.claim_id: c for c in proposal.factual_claims}
    rendered: dict[str, str] = {}
    span_proofs: list[GroundedSpanProof] = []

    for sec_key in ("who", "what", "where", "when", "why", "how"):
        tmpl = template_sections[sec_key]
        out_parts: list[str] = []
        cursor = 0
        out_len = 0

        for m in _TEMPLATE_SLOT_RE.finditer(tmpl):
            prefix = tmpl[cursor : m.start()]
            out_parts.append(prefix)
            out_len += len(prefix)
            cursor = m.end()

            kind, target, attr = m.group(1), m.group(2), m.group(3)
            if kind == "sum":
                claim = claims_by_id.get(target)
                if not isinstance(claim, SumByCurrencyClaim):
                    raise ValueError(f"Slot {m.group(0)} does not reference a SumByCurrencyClaim")
                amts = [Decimal(ledger.transactions[eid].amount) for eid in claim.cited_event_ids]
                val_str = f"{claim.currency} {decimal_string(exact_sum(amts))}"
                src_digest = canonical_digest({"claim_id": target, "events": sorted(claim.cited_event_ids), "total": val_str})
                src_kind = "claim_sum"
            elif kind == "count":
                claim = claims_by_id.get(target)
                if not isinstance(claim, (SumByCurrencyClaim, CountEventsClaim)):
                    raise ValueError(f"Slot {m.group(0)} does not reference a countable claim")
                val_str = str(len(set(claim.cited_event_ids)))
                src_digest = canonical_digest({"claim_id": target, "count": val_str})
                src_kind = "claim_count"
            elif kind == "window":
                claim = claims_by_id.get(target)
                if not isinstance(claim, TimeWindowClaim):
                    raise ValueError(f"Slot {m.group(0)} does not reference a TimeWindowClaim")
                dts: list[datetime] = sorted(parse_utc_timestamp(ledger.transactions[eid].event_at) for eid in claim.cited_event_ids)
                val_str = f"{dts[0].isoformat()} to {dts[-1].isoformat()}"
                src_digest = canonical_digest({"claim_id": target, "start": dts[0].isoformat(), "end": dts[-1].isoformat()})
                src_kind = "claim_window"
            elif kind == "tx":
                tx = ledger.transactions[target]
                if attr == "amount":
                    val_str = f"{tx.currency} {tx.amount}"
                elif attr == "event_at":
                    val_str = tx.event_at
                else:
                    raise ValueError(f"Unsupported tx slot attribute: {attr!r}")
                prov = ledger.provenance.get(("transactions", target))
                src_digest = prov.record_digest if prov else canonical_digest(tx.model_dump(exclude={"supersedes_hash"}))
                src_kind = "transaction"
            elif kind == "entity":
                ent = ledger.entities[target]
                if attr == "name":
                    val_str = ent.name
                elif attr == "country":
                    val_str = ent.country or "Not provided in source records"
                else:
                    raise ValueError(f"Unsupported entity slot attribute: {attr!r}")
                prov = ledger.provenance.get(("entities", target))
                src_digest = prov.record_digest if prov else canonical_digest(ent.model_dump(exclude={"supersedes_hash"}))
                src_kind = "entity"
            elif kind == "reconciliation" and target == "status":
                val_str = str(ledger.reconciliation.get("status", "UNVERIFIED"))
                src_digest = canonical_digest({"reconciliation_status": val_str, "ledger_digest": ledger.ledger_digest()})
                src_kind = "reconciliation"
            else:
                raise ValueError(f"Unsupported proof-carrying prose slot: {m.group(0)}")

            span_start = out_len
            span_end = out_len + len(val_str)
            out_parts.append(val_str)
            out_len = span_end
            span_proofs.append(
                GroundedSpanProof(
                    section=sec_key.upper(),
                    slot_expression=m.group(0),
                    rendered_text=val_str,
                    span_start=span_start,
                    span_end=span_end,
                    source_kind=src_kind,
                    source_id=target,
                    source_digest=src_digest,
                )
            )

        out_parts.append(tmpl[cursor:])
        rendered[sec_key] = "".join(out_parts)

    return NarrativeSections(**rendered), span_proofs
