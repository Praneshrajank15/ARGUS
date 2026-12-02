"""Deep Semantic Prose Auditor, Unicode Smuggling Defense, and Proof-Carrying Prose AST.

Eliminates regex evasion blindspots without calling any LLM:
  1. Unicode Security: catches zero-width characters, BiDi overrides, Cyrillic/Greek homoglyphs,
     and fullwidth / mathematical alphanumeric confusables across all 6 sections.
  2. Spelled-Out English Amounts & Counts: catches "ninety-five thousand dollars" & "fifteen wires".
  3. Prose Date Bounds: verifies ISO & English calendar dates across all 6 sections.
  4. Directional Attribution: catches "<SRC> wired <AMT> to <DST>" reversals across BOTH account/entity
     IDs AND multi-word `EntityRecord.name` values using exact conserved `net_amount` / FX counter legs.
  5. Proof-Carrying Prose Compiler (`compile_grounded_prose`): enforces strict `ledger.eligibility`
     and renders conserved `ledger.net_amount` with exact character-offset `GroundedSpanProof` records.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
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

# UTS #39 / Unicode smuggling defense: format/BiDi/Tag controls, variation selectors,
# invisible fillers, whole-token & mixed-script confusables (Cyrillic, Greek, Armenian,
# Cherokee, Fullwidth, Mathematical Alphanumerics).
_DANGEROUS_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CYRILLIC_OR_GREEK_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_EXTENDED_CONFUSABLE_SCRIPT_RE = re.compile(r"[\u0500-\u052f\u0530-\u058f\u13a0-\u13ff]")
_FULLWIDTH_OR_MATH_RE = re.compile(r"[\uff01-\uff5e\U0001d400-\U0001d7ff]")
_VARIATION_SELECTOR_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_INVISIBLE_FILLER_CODEPOINTS: frozenset[int] = frozenset({0x034F, 0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0})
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
    "usdc": "USDC", "pyusd": "PYUSD",
}

_NUM_WORD_ALT = "|".join(sorted(set(_ONES) | set(_TENS) | set(_SCALES), key=len, reverse=True))
_SPELLED_MONEY_RE = re.compile(
    rf"\b((?:(?:{_NUM_WORD_ALT})(?:[\s-]+(?:and[\s-]+)?(?:{_NUM_WORD_ALT}))*))\s+"
    r"(dollars?|USD|euros?|EUR|pounds?|GBP|rupees?|INR|USDC|PYUSD)\b",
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
    "USDC": "USDC",
    "PYUSD": "PYUSD",
    "MXN": "MXN",
    "SAR": "SAR",
}

_DIR_CURRENCIES_PAT = (
    r"US\$|R\$|\$|€|£|₹|₽|₪|PYUSD|USDC|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS"
)
_DIR_VERBS_PAT = r"(?:wired|sent|transferred|paid|remitted|routed|disbursed)"
_INBOUND_VERBS_PAT = r"(?:received|collected|accepted)"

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


def strip_invisible_and_normalize_for_audit(text: str) -> str:
    """Strip Unicode `Cf` format chars, variation selectors, and invisible fillers, then NFKC-normalize.

    Used as defense-in-depth before geography, false-filing, and prompt-injection pattern matching so
    invisible characters (e.g. U+00AD Soft Hyphen or U+E0000 Tag block) cannot split regex tokens.
    """
    cleaned: list[str] = []
    for ch in text:
        cp = ord(ch)
        if unicodedata.category(ch) == "Cf":
            continue
        if _VARIATION_SELECTOR_RE.match(ch) or cp in _INVISIBLE_FILLER_CODEPOINTS:
            continue
        cleaned.append(ch)
    return unicodedata.normalize("NFKC", "".join(cleaned))


def _is_clean_pinned_kyc_name(name: str) -> bool:
    """Return True if a ledger-pinned KYC legal name has zero invisible/control smuggling and zero mixed-script spoofing."""
    stripped = name.strip()
    if len(stripped) < 3:
        return False
    for ch in stripped:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cat == "Cf" or _VARIATION_SELECTOR_RE.match(ch) or cp in _INVISIBLE_FILLER_CODEPOINTS:
            return False
        if cat in ("Cc", "Cs", "Co") and ch not in ("\n", "\r", "\t"):
            return False
    # Never allow a single word mixing Latin/digits with Cyrillic/Greek/Armenian/Cherokee (e.g. "РayPal")
    for m in re.finditer(r"\S+", stripped):
        tok = m.group(0)
        has_confusable = bool(_CYRILLIC_OR_GREEK_RE.search(tok) or _EXTENDED_CONFUSABLE_SCRIPT_RE.search(tok))
        if has_confusable and _LATIN_OR_DIGIT_RE.search(tok):
            return False
    return True


def find_unicode_smuggling_issues(
    text: str,
    *,
    pinned_clean_names: Sequence[str] = (),
) -> list[tuple[str, str, tuple[int, int]]]:
    """UTS #39 Unicode smuggling scanner returning `(observed, message, (start, end))` tuples.

    Blocks:
      - ALL Unicode `Cf` format/control characters (U+00AD Soft Hyphen, BiDi overrides, zero-width,
        BOM, AND the entire U+E0000–U+E007F Unicode Tag Block used for invisible prompt injection).
      - Variation Selectors (U+FE00–U+FE0F, U+E0100–U+E01EF) and invisible fillers (U+034F, U+115F,
        U+1160, U+2800, U+3164, U+FFA0).
      - Disallowed `Cc`/`Cs`/`Co` control/surrogate/private-use chars (excluding `\\n`, `\\r`, `\\t`).
      - BOTH mixed-script AND whole-token Cyrillic, Greek, Armenian, Cherokee, Fullwidth, and
        Mathematical Alphanumeric confusables (blocks whole-token Cyrillic "КР" impersonating "KP"),
        while permitting exact clean multi-script KYC legal names verbatim-pinned in `CanonicalLedger`.
    """
    issues: list[tuple[str, str, tuple[int, int]]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cat == "Cf":
            label = f"U+{cp:04X}"
            issues.append(
                (label, f"Invisible/format Unicode control character {label} (category Cf) detected", (idx, idx + 1))
            )
        elif _VARIATION_SELECTOR_RE.match(ch):
            label = f"U+{cp:04X}"
            issues.append(
                (label, f"Unicode Variation Selector steganography character {label} detected", (idx, idx + 1))
            )
        elif cp in _INVISIBLE_FILLER_CODEPOINTS:
            label = f"U+{cp:04X}"
            issues.append(
                (label, f"Invisible Unicode filler character {label} detected", (idx, idx + 1))
            )
        elif cat in ("Cc", "Cs", "Co") and ch not in ("\n", "\r", "\t"):
            label = f"U+{cp:04X}"
            issues.append(
                (label, f"Disallowed Unicode control/private character {label} (category {cat}) detected", (idx, idx + 1))
            )

    script_scan_text = text
    if pinned_clean_names:
        clean_pinned = sorted(
            {nm.strip() for nm in pinned_clean_names if _is_clean_pinned_kyc_name(nm)},
            key=len,
            reverse=True,
        )
        for nm in clean_pinned:
            if nm in script_scan_text:
                script_scan_text = script_scan_text.replace(nm, " " * len(nm))

    for m in re.finditer(r"\S+", script_scan_text):
        token = m.group(0)
        has_confusable_script = bool(_CYRILLIC_OR_GREEK_RE.search(token) or _EXTENDED_CONFUSABLE_SCRIPT_RE.search(token))
        if has_confusable_script:
            kind_desc = "Mixed-script homoglyph" if _LATIN_OR_DIGIT_RE.search(token) else "Whole-script confusable"
            issues.append(
                (
                    token,
                    f"{kind_desc} token {token!r} uses non-Latin confusable script (Cyrillic/Greek/Armenian/Cherokee)",
                    m.span(),
                )
            )
        elif _FULLWIDTH_OR_MATH_RE.search(token):
            issues.append(
                (
                    token,
                    f"Fullwidth or mathematical alphanumeric confusable token {token!r} detected in narrative",
                    m.span(),
                )
            )
    return issues


def scan_unicode_smuggling(
    section_name: str,
    text: str,
    *,
    pinned_clean_names: Sequence[str] = (),
) -> list[ProseDiagnostic]:
    """Detect Unicode `Cf`/Tag/BiDi/Variation-Selector smuggling and whole/mixed-script confusables."""
    diags: list[ProseDiagnostic] = []
    field_name = f"sections.{section_name.lower()}"
    for observed, msg, span in find_unicode_smuggling_issues(text, pinned_clean_names=pinned_clean_names):
        diags.append(
            ProseDiagnostic(
                code="UNICODE_SMUGGLING_DETECTED",
                field=field_name,
                message=msg,
                expected="Clean printable ASCII/Latin UTF-8 prose",
                observed=observed,
                span=span,
            )
        )
    return diags


_COUNT_NOUN_FOLLOW_RE = re.compile(rf"^\s+{_COUNT_NOUNS}\b", re.IGNORECASE)
_ISO_CURRENCY_TOKENS: frozenset[str] = frozenset({"usd", "eur", "gbp", "inr", "usdc", "pyusd"})


def extract_spelled_amounts(section_name: str, text: str) -> list[tuple[str, Decimal, str, tuple[int, int]]]:
    """Extract spelled-out English monetary quantities like 'ninety-five thousand dollars'."""
    out: list[tuple[str, Decimal, str, tuple[int, int]]] = []
    for m in _SPELLED_MONEY_RE.finditer(text):
        raw_cur_tok = m.group(2).lower()
        # Distinguish "Two USD transfers" (event count of USD-denominated transfers) from "two thousand USD"
        if raw_cur_tok in _ISO_CURRENCY_TOKENS and _COUNT_NOUN_FOLLOW_RE.match(text[m.end() :]):
            continue
        val = parse_english_number(m.group(1))
        cur = _CURRENCY_WORD_MAP.get(raw_cur_tok)
        if val is not None and val > 0 and cur is not None:
            out.append((cur, Decimal(val), m.group(0), m.span()))
    return out


_COUNT_EXCLUDE_SPAN_RE = re.compile(
    r"(?:US\$|R\$|[$€£₹₽₪]|(?:\b(?:PYUSD|USDC|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\s+))"
    r"[0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]+)?"
    r"|(?:US\$|R\$|[$€£₹₽₪]|(?:\b(?:PYUSD|USDC|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|BTC|RUB|MXN|BRL|SAR|ILS)\s+))"
    r"[0-9]+(?:\.[0-9]+)?"
    r"|\b(?:ISO|RFC|CFR|USC|U\.S\.C\.|FIPS|NIST|Section|Sec\.|Part|Rule|Form|FinCEN|FFIEC|BSA|SR|FIL|OCC|FDIC)\s+[0-9]+(?:\.[0-9]+)?\b"
    r"|\b[0-9]+\.[0-9]+\b"
    r"|\b[A-Za-z][A-Za-z0-9_]*-[0-9]+\b",
    re.IGNORECASE,
)


def extract_prose_counts(text: str) -> list[tuple[int, str, tuple[int, int]]]:
    """Extract event/transaction counts written either as digits ('15 transfers') or English words ('fifteen wires')."""
    excluded_spans = [m.span() for m in _COUNT_EXCLUDE_SPAN_RE.finditer(text)]
    counts: list[tuple[int, str, tuple[int, int]]] = []
    for m in _DIGIT_COUNT_RE.finditer(text):
        num_start, num_end = m.span(1)
        if num_start > 0 and text[num_start - 1] in "$,.-_€£₹₽₪/":
            continue
        if any(num_start < ex_end and ex_start < num_end for ex_start, ex_end in excluded_spans):
            continue
        val = int(m.group(1))
        if val > 0:
            counts.append((val, m.group(0), m.span()))
    for m in _SPELLED_COUNT_RE.finditer(text):
        parsed_val = parse_english_number(m.group(1))
        if parsed_val is not None and parsed_val > 0:
            counts.append((parsed_val, m.group(0), m.span()))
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
    """Verify directional prose assertions across BOTH account/entity IDs and multi-word EntityRecord.names."""
    diags: list[ProseDiagnostic] = []
    if not ledger.accounts and not ledger.entities:
        return diags

    cited_dts = [
        parse_utc_timestamp(ledger.transactions[tid].event_at)
        for tid in eligible_cited_ids
        if tid in ledger.transactions
    ]
    active_rels = (
        ledger.active_relationships_in_window(min(cited_dts), max(cited_dts), inclusive_end=True)
        if cited_dts
        else list(ledger.relationships)
    )
    accts_by_entity: dict[str, set[str]] = {}
    for rel in active_rels:
        accts_by_entity.setdefault(rel.entity_id, set()).add(rel.account_id)

    # Map normalized lowercase actor surface -> (display_label, account_set)
    surface_map: dict[str, tuple[str, set[str]]] = {}
    for aid in sorted(ledger.accounts):
        surface_map[aid.lower()] = (aid, {aid})
    for eid in sorted(ledger.entities):
        ent = ledger.entities[eid]
        e_accts = set(accts_by_entity.get(eid, set()))
        surface_map[eid.lower()] = (eid, e_accts)
        ename = ent.name.strip()
        if len(ename) >= 3:
            key = ename.lower()
            if key in surface_map:
                surface_map[key] = (surface_map[key][0], surface_map[key][1] | e_accts)
            else:
                surface_map[key] = (ename, set(e_accts))

    if not surface_map:
        return diags

    # Longest-match-first alternation safely resolves multi-word names like "Apex Trading 00 LLC"
    actor_alt = "|".join(re.escape(s) for s in sorted(surface_map, key=len, reverse=True))
    outbound_re = re.compile(
        rf"(?<![A-Za-z0-9_-])(?P<src>{actor_alt})(?![A-Za-z0-9_-])\s+"
        rf"{_DIR_VERBS_PAT}\s+"
        rf"(?:(?:of|totaling)\s+)?(?:(?P<cur>{_DIR_CURRENCIES_PAT})\s*(?P<amt>[0-9,]+(?:\.[0-9]+)?)\s+)?"
        rf"to\s+(?P<dst>{actor_alt})(?![A-Za-z0-9_-])",
        re.IGNORECASE,
    )
    inbound_re = re.compile(
        rf"(?<![A-Za-z0-9_-])(?P<dst>{actor_alt})(?![A-Za-z0-9_-])\s+"
        rf"{_INBOUND_VERBS_PAT}\s+"
        rf"(?:(?:of|totaling)\s+)?(?:(?P<cur>{_DIR_CURRENCIES_PAT})\s*(?P<amt>[0-9,]+(?:\.[0-9]+)?)\s+)?"
        rf"from\s+(?P<src>{actor_alt})(?![A-Za-z0-9_-])",
        re.IGNORECASE,
    )
    passive_re = re.compile(
        rf"(?P<cur>{_DIR_CURRENCIES_PAT})\s*(?P<amt>[0-9,]+(?:\.[0-9]+)?)\s+"
        rf"(?:(?:was|were)\s+)?{_DIR_VERBS_PAT}\s+"
        rf"from\s+(?P<src>{actor_alt})(?![A-Za-z0-9_-])\s+"
        rf"to\s+(?P<dst>{actor_alt})(?![A-Za-z0-9_-])",
        re.IGNORECASE,
    )

    cited_edges: set[tuple[str, str]] = set()
    edge_amts_by_pair_cur: dict[tuple[str, str, str], list[Decimal]] = {}
    edge_gross_by_pair_cur: dict[tuple[str, str, str], set[Decimal]] = {}
    for tid in sorted(eligible_cited_ids):
        tx = ledger.transactions[tid]
        if tx.source_account_id and tx.target_account_id:
            cited_edges.add((tx.source_account_id, tx.target_account_id))
            net_amt = ledger.net_amount(tid)
            edge_amts_by_pair_cur.setdefault(
                (tx.source_account_id, tx.target_account_id, tx.currency), []
            ).append(net_amt)
            edge_gross_by_pair_cur.setdefault(
                (tx.source_account_id, tx.target_account_id, tx.currency), set()
            ).add(Decimal(tx.amount))
            if tx.event_type == "FX_CONVERSION" and tx.fx_counter_currency:
                c_amt = ledger.net_counter_amount(tid)
                if c_amt is not None:
                    edge_amts_by_pair_cur.setdefault(
                        (tx.source_account_id, tx.target_account_id, tx.fx_counter_currency), []
                    ).append(c_amt)

    def _allowed_pair_amounts(src_set: set[str], dst_set: set[str], cur: str) -> set[Decimal]:
        allowed: set[Decimal] = set()
        combined: list[Decimal] = []
        for s in src_set:
            for d in dst_set:
                vals = edge_amts_by_pair_cur.get((s, d, cur))
                if vals:
                    allowed.update(vals)
                    combined.extend(vals)
                gross_vals = edge_gross_by_pair_cur.get((s, d, cur))
                if gross_vals:
                    allowed.update(gross_vals)
        if combined:
            allowed.add(exact_sum(combined))
        return allowed

    dir_matches: list[tuple[tuple[int, int], str, str, str | None, str | None]] = []
    for m in outbound_re.finditer(text):
        dir_matches.append((m.span(), m.group("src"), m.group("dst"), m.group("cur"), m.group("amt")))
    for m in inbound_re.finditer(text):
        dir_matches.append((m.span(), m.group("src"), m.group("dst"), m.group("cur"), m.group("amt")))
    for m in passive_re.finditer(text):
        dir_matches.append((m.span(), m.group("src"), m.group("dst"), m.group("cur"), m.group("amt")))
    dir_matches.sort(key=lambda item: item[0])

    seen_spans: list[tuple[int, int]] = []
    for span, src_raw, dst_raw, cur_tok, amt_tok in dir_matches:
        if any(not (span[1] <= s or span[0] >= e) for s, e in seen_spans):
            continue
        seen_spans.append(span)
        src_entry = surface_map.get(src_raw.lower())
        dst_entry = surface_map.get(dst_raw.lower())
        if src_entry is None or dst_entry is None:
            continue
        src_label, src_accts = src_entry
        dst_label, dst_accts = dst_entry
        forward_exists = any((s, d) in cited_edges for s in src_accts for d in dst_accts)

        if cur_tok and amt_tok:
            norm_cur = _DIR_CURRENCY_MAP.get(cur_tok.upper())
            try:
                claimed_amt: Decimal | None = Decimal(amt_tok.replace(",", ""))
            except Exception:
                claimed_amt = None
            if norm_cur and claimed_amt is not None:
                fwd_amts = _allowed_pair_amounts(src_accts, dst_accts, norm_cur)
                if claimed_amt not in fwd_amts:
                    rev_amts = _allowed_pair_amounts(dst_accts, src_accts, norm_cur)
                    rev_has_amt = claimed_amt in rev_amts
                    msg = (
                        f"Direction swap in prose: claims {src_label} -> {dst_label} for {norm_cur} {decimal_string(claimed_amt)}, "
                        f"but cited transfer of that amount flows in reverse ({dst_label} -> {src_label})"
                        if rev_has_amt
                        else (
                            f"Unverified directed transfer amount in prose: no cited eligible transfer "
                            f"{src_label} -> {dst_label} matches {norm_cur} {decimal_string(claimed_amt)}"
                        )
                    )
                    diags.append(
                        ProseDiagnostic(
                            code="NARRATIVE_DIRECTION_SWAP",
                            field=f"sections.{section_name.lower()}",
                            message=msg,
                            expected=f"{dst_label} -> {src_label}" if rev_has_amt else "Verified cited transfer direction & amount",
                            observed=f"{src_label} -> {dst_label} ({norm_cur} {decimal_string(claimed_amt)})",
                            span=span,
                        )
                    )
                continue

        if not forward_exists:
            reverse_exists = any((d, s) in cited_edges for s in src_accts for d in dst_accts)
            msg = (
                f"Direction swap in prose: claims {src_label} -> {dst_label}, but cited ledger transfers "
                f"flow strictly in reverse ({dst_label} -> {src_label})"
                if reverse_exists
                else f"Unverified transfer direction in prose: no cited eligible transfer flows {src_label} -> {dst_label}"
            )
            diags.append(
                ProseDiagnostic(
                    code="NARRATIVE_DIRECTION_SWAP",
                    field=f"sections.{section_name.lower()}",
                    message=msg,
                    expected=f"{dst_label} -> {src_label}" if reverse_exists else "Verified cited transfer direction",
                    observed=f"{src_label} -> {dst_label}",
                    span=span,
                )
            )
    return diags


def compile_grounded_prose(
    template_sections: dict[str, str],
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
) -> tuple[NarrativeSections, list[GroundedSpanProof]]:
    """Compile Proof-Carrying Prose templates strictly from eligible ledger events using conserved net_amount.

    Supported inline slot grammar:
      - `{{sum:<claim_id>}}`      -> `<CUR> <exact_net_sum>` computed strictly from eligible pinned ledger events
      - `{{count:<claim_id>}}`    -> `<exact_eligible_count>` computed strictly from pinned ledger
      - `{{window:<claim_id>}}`   -> `<start_utc> to <end_utc>` computed strictly from eligible pinned ledger events
      - `{{tx:<tx_id>.amount}}`   -> `<CUR> <exact_net_amount>` from eligible pinned ledger transaction
      - `{{tx:<tx_id>.event_at}}` -> `<event_at>` from eligible pinned ledger transaction
      - `{{entity:<ent_id>.name}}`-> `<name>` from pinned ledger entity
      - `{{reconciliation:status}}` -> exact pinned ledger reconciliation status
    """
    claims_by_id = {c.claim_id: c for c in proposal.factual_claims}
    rendered: dict[str, str] = {}
    span_proofs: list[GroundedSpanProof] = []

    def _require_eligible(eid: str) -> None:
        elig, reason = ledger.eligibility(eid)
        if not elig:
            raise ValueError(f"Proof-carrying prose slot references ineligible/unknown event '{eid}' ({reason})")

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
                amts: list[Decimal] = []
                for eid in claim.cited_event_ids:
                    _require_eligible(eid)
                    tx = ledger.transactions[eid]
                    if tx.currency == claim.currency:
                        amts.append(ledger.net_amount(eid))
                    elif (
                        tx.event_type == "FX_CONVERSION"
                        and tx.fx_counter_currency == claim.currency
                    ):
                        c_amt = ledger.net_counter_amount(eid)
                        if c_amt is None:
                            raise ValueError(f"Event '{eid}' has no conserved FX counter amount for {claim.currency}")
                        amts.append(c_amt)
                    else:
                        raise ValueError(f"Event '{eid}' currency {tx.currency} mismatches claim currency {claim.currency}")
                val_str = f"{claim.currency} {decimal_string(exact_sum(amts))}"
                src_digest = canonical_digest({"claim_id": target, "events": sorted(claim.cited_event_ids), "total": val_str})
                src_kind = "claim_sum"
            elif kind == "count":
                claim = claims_by_id.get(target)
                if not isinstance(claim, (SumByCurrencyClaim, CountEventsClaim)):
                    raise ValueError(f"Slot {m.group(0)} does not reference a countable claim")
                for eid in claim.cited_event_ids:
                    _require_eligible(eid)
                val_str = str(len(set(claim.cited_event_ids)))
                src_digest = canonical_digest({"claim_id": target, "count": val_str})
                src_kind = "claim_count"
            elif kind == "window":
                claim = claims_by_id.get(target)
                if not isinstance(claim, TimeWindowClaim):
                    raise ValueError(f"Slot {m.group(0)} does not reference a TimeWindowClaim")
                for eid in claim.cited_event_ids:
                    _require_eligible(eid)
                dts: list[datetime] = sorted(parse_utc_timestamp(ledger.transactions[eid].event_at) for eid in claim.cited_event_ids)
                val_str = f"{dts[0].isoformat()} to {dts[-1].isoformat()}"
                src_digest = canonical_digest({"claim_id": target, "start": dts[0].isoformat(), "end": dts[-1].isoformat()})
                src_kind = "claim_window"
            elif kind == "tx":
                _require_eligible(target)
                tx = ledger.transactions[target]
                if attr == "amount":
                    val_str = f"{tx.currency} {decimal_string(ledger.net_amount(target))}"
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
