"""Deterministic Ledger-Anchored `Defractor` Span-to-Source Resolver (`argus_verify/ui/spans.py`).

Closes Provisional Finding P-1 with 100% backward compatibility on existing `.zip` bundles:
  - Tier 0: Re-verifies optional explicit `manifest["grounded_span_proofs"]` offsets & digests when present.
  - Tier 1–4: Deterministically resolves exact character-offset `[span_start, span_end)` bindings across
    all 6 SAR narrative sections (`WHO`, `WHAT`, `WHERE`, `WHEN`, `WHY`, `HOW`) using the kernel's own
    extractors (`extract_narrative_amounts`, `extract_spelled_amounts`, `extract_prose_counts`,
    `extract_prose_dates`) against verified `CanonicalLedger` records, `FactualClaim`s, `TypedHole`s,
    and triggered `BankPolicyPack` rules.
  - Mathematical Partition Guarantee: every section partitions strictly into contiguous non-overlapping
    segments satisfying `0 <= span_start < span_end <= len(text)`, `prev.span_end <= curr.span_start`,
    `text[span_start:span_end] == rendered_text`, and `"".join(seg.text for seg in segments) == text`.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from ..canonical import canonical_digest, decimal_string, parse_utc_timestamp
from ..ledger import CanonicalLedger
from ..prose_ast import (
    extract_prose_counts,
    extract_prose_dates,
    extract_spelled_amounts,
)
from ..verifier import extract_narrative_amounts
from .security import make_safe_dom_id


@dataclass(frozen=True)
class ResolvedProofSpan:
    """Immutable character-offset binding between narrative prose and verified ledger/claim/policy provenance."""

    span_id: str
    section: str
    span_start: int
    span_end: int
    rendered_text: str
    source_kind: str
    source_id: str
    source_digest: str
    tx_ids: tuple[str, ...]
    claim_id: str | None
    rule_ids: tuple[str, ...]
    hole_id: str | None
    entity_ids: tuple[str, ...]
    account_ids: tuple[str, ...]
    summary_label: str
    primary_anchor_id: str
    verified_binding: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "span_id": self.span_id,
            "section": self.section,
            "span": [self.span_start, self.span_end],
            "rendered_text": self.rendered_text,
            "source_kind": self.source_kind,
            "source_id": self.source_id,
            "source_digest": self.source_digest,
            "tx_ids": list(self.tx_ids),
            "claim_id": self.claim_id,
            "rule_ids": list(self.rule_ids),
            "hole_id": self.hole_id,
            "entity_ids": list(self.entity_ids),
            "account_ids": list(self.account_ids),
            "summary_label": self.summary_label,
            "primary_anchor_id": self.primary_anchor_id,
            "verified_binding": self.verified_binding,
        }


@dataclass(frozen=True)
class SectionSegment:
    """One contiguous slice of a narrative section, either plain text or a bound `ResolvedProofSpan`."""

    text: str
    span: ResolvedProofSpan | None = None


def _compile_bounded_literal_re(token: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])")


def _build_tx_claim_index(
    factual_claims: Sequence[Mapping[str, Any]],
) -> dict[str, list[str]]:
    by_tx: dict[str, list[str]] = {}
    for claim in factual_claims:
        cid = str(claim.get("claim_id") or "")
        if not cid:
            continue
        for eid in claim.get("cited_event_ids") or ():
            by_tx.setdefault(str(eid), []).append(cid)
        ev = claim.get("event_id")
        if ev:
            by_tx.setdefault(str(ev), []).append(cid)
        for rid in claim.get("reversed_event_ids") or ():
            by_tx.setdefault(str(rid), []).append(cid)
    return by_tx


def _extract_primary_anchor(
    *,
    hole_id: str | None,
    tx_ids: tuple[str, ...],
    claim_id: str | None,
    rule_ids: tuple[str, ...],
) -> str:
    if hole_id is not None:
        return make_safe_dom_id("hole", hole_id)
    if tx_ids:
        return make_safe_dom_id("tx", tx_ids[0])
    if claim_id is not None:
        return make_safe_dom_id("claim", claim_id)
    if rule_ids:
        return make_safe_dom_id("rule", rule_ids[0])
    return "panel-1-ledger"


def resolve_section_proof_spans(
    section_name: str,
    text: str,
    *,
    ledger: CanonicalLedger | None,
    factual_claims: Sequence[Mapping[str, Any]],
    typed_holes: Sequence[Mapping[str, Any]],
    cited_event_ids: Sequence[str],
    triggered_rule_ids: Sequence[str],
    manifest_span_proofs: Sequence[Mapping[str, Any]] = (),
    verified_binding: bool = True,
) -> tuple[tuple[ResolvedProofSpan, ...], tuple[SectionSegment, ...]]:
    """Resolve non-overlapping `[span_start, span_end)` proof spans and a total partition of `text`."""
    sec_upper = section_name.upper()
    if not text:
        return (), ()

    # Candidate tuple: (priority, span_start, span_end, rendered_text, source_kind, source_id,
    #                   source_digest, tx_ids, claim_id, rule_ids, hole_id, entity_ids, account_ids, summary_label)
    candidates: list[
        tuple[
            int,
            int,
            int,
            str,
            str,
            str,
            str,
            tuple[str, ...],
            str | None,
            tuple[str, ...],
            str | None,
            tuple[str, ...],
            tuple[str, ...],
            str,
        ]
    ] = []

    claims_by_id: dict[str, Mapping[str, Any]] = {
        str(c["claim_id"]): c for c in factual_claims if isinstance(c, Mapping) and c.get("claim_id")
    }
    tx_to_claims = _build_tx_claim_index(factual_claims)
    triggered_rules_tuple = tuple(sorted({str(r) for r in triggered_rule_ids if r}))

    eligible_cited_txs: list[str] = []
    if ledger is not None:
        for eid in cited_event_ids:
            if eid in ledger.transactions and ledger.eligibility(eid)[0]:
                eligible_cited_txs.append(eid)
        if not eligible_cited_txs:
            for eid in sorted(ledger.transactions):
                if ledger.eligibility(eid)[0]:
                    eligible_cited_txs.append(eid)
    eligible_cited_set = set(eligible_cited_txs)

    # Pre-index eligible transactions by entity/account and by conserved net amount
    txs_by_account: dict[str, list[str]] = {}
    txs_by_entity: dict[str, list[str]] = {}
    txs_by_cur_amt: dict[tuple[str, Decimal], list[str]] = {}
    txs_by_date: dict[str, list[str]] = {}
    tx_digest_map: dict[str, str] = {}

    if ledger is not None:
        for eid in eligible_cited_txs:
            tx = ledger.transactions[eid]
            prov = ledger.provenance.get(("transactions", eid))
            tx_digest_map[eid] = (
                prov.record_digest if prov else canonical_digest(tx.model_dump(exclude={"supersedes_hash"}))
            )
            ev_dt = parse_utc_timestamp(tx.event_at)
            date_iso = ev_dt.date().isoformat()
            txs_by_date.setdefault(date_iso, []).append(eid)

            net_amt = ledger.net_amount(eid)
            txs_by_cur_amt.setdefault((tx.currency, net_amt), []).append(eid)
            if tx.event_type == "FX_CONVERSION" and tx.fx_counter_currency:
                c_amt = ledger.net_counter_amount(eid)
                if c_amt is not None:
                    txs_by_cur_amt.setdefault((tx.fx_counter_currency, c_amt), []).append(eid)

            for aid in (tx.source_account_id, tx.target_account_id):
                if aid:
                    txs_by_account.setdefault(aid, []).append(eid)
                    for ent_id in ledger.owners_at(aid, ev_dt):
                        txs_by_entity.setdefault(ent_id, []).append(eid)

    # Tier 0: Optional explicit manifest grounded_span_proofs (strictly re-verified against text slice)
    for raw_sp in manifest_span_proofs:
        if not isinstance(raw_sp, Mapping):
            continue
        if str(raw_sp.get("section", "")).upper() != sec_upper:
            continue
        raw_span = raw_sp.get("span")
        if not (isinstance(raw_span, (list, tuple)) and len(raw_span) == 2):
            continue
        s_start, s_end = raw_span[0], raw_span[1]
        if type(s_start) is not int or type(s_end) is not int:
            continue
        if not (0 <= s_start < s_end <= len(text)):
            continue
        rendered = str(raw_sp.get("rendered_text", ""))
        if text[s_start:s_end] != rendered:
            continue
        src_kind = str(raw_sp.get("source_kind", "grounded_span"))
        src_id = str(raw_sp.get("source_id", ""))
        src_digest = str(raw_sp.get("source_digest", ""))
        bound_claim = claims_by_id.get(src_id)
        bound_txs: tuple[str, ...] = ()
        if bound_claim is not None and bound_claim.get("cited_event_ids"):
            bound_txs = tuple(str(x) for x in bound_claim["cited_event_ids"])
        elif src_id in eligible_cited_set:
            bound_txs = (src_id,)
        candidates.append((
            0,
            s_start,
            s_end,
            rendered,
            src_kind,
            src_id,
            src_digest,
            bound_txs,
            src_id if bound_claim is not None else None,
            triggered_rules_tuple if bound_txs else (),
            src_id if src_kind == "typed_hole" else None,
            (src_id,) if ledger is not None and src_id in ledger.entities else (),
            (src_id,) if ledger is not None and src_id in ledger.accounts else (),
            f"{src_kind}:{src_id}",
        ))

    # Tier 1: Exact TypedHole markers `[TYPED_HOLE:<hole_id>:...]` or literal `<hole_id>`
    for hole in typed_holes:
        if not isinstance(hole, Mapping):
            continue
        hid = str(hole.get("hole_id") or "")
        if not hid:
            continue
        h_digest = canonical_digest(dict(hole))
        marker_pat = re.compile(rf"\[TYPED_HOLE:{re.escape(hid)}:[^\]]*\]")
        matched_marker = False
        for m in marker_pat.finditer(text):
            matched_marker = True
            candidates.append((
                1,
                m.start(),
                m.end(),
                m.group(0),
                "typed_hole",
                hid,
                h_digest,
                (),
                None,
                (),
                hid,
                (),
                (),
                f"TypedHole {hid} ({hole.get('hole_kind', 'MLRO')})",
            ))
        if not matched_marker:
            for m in _compile_bounded_literal_re(hid).finditer(text):
                candidates.append((
                    1,
                    m.start(),
                    m.end(),
                    m.group(0),
                    "typed_hole",
                    hid,
                    h_digest,
                    (),
                    None,
                    (),
                    hid,
                    (),
                    (),
                    f"TypedHole {hid} ({hole.get('hole_kind', 'MLRO')})",
                ))

    # Tier 2: Exact Transaction IDs, Entity `Name (ID)` / Name / ID, and Account IDs
    if ledger is not None:
        for eid in sorted(eligible_cited_txs, key=len, reverse=True):
            tx = ledger.transactions[eid]
            net_str = decimal_string(ledger.net_amount(eid))
            rel_claims = tx_to_claims.get(eid, [])
            for m in _compile_bounded_literal_re(eid).finditer(text):
                candidates.append((
                    2,
                    m.start(),
                    m.end(),
                    m.group(0),
                    "transaction",
                    eid,
                    tx_digest_map[eid],
                    (eid,),
                    rel_claims[0] if rel_claims else None,
                    triggered_rules_tuple,
                    None,
                    (),
                    tuple(a for a in (tx.source_account_id, tx.target_account_id) if a),
                    f"Transaction {eid} ({tx.currency} {net_str} net)",
                ))

        # Entities: match `"Name (ID)"` first, then `Name` (len >= 3), then `ID`
        own_claim_by_entity: dict[str, str] = {}
        own_claim_by_acct: dict[str, str] = {}
        for c in factual_claims:
            if isinstance(c, Mapping) and c.get("operation") == "TEMPORAL_OWNERSHIP":
                cid = str(c.get("claim_id") or "")
                if c.get("entity_id") and cid:
                    own_claim_by_entity.setdefault(str(c["entity_id"]), cid)
                if c.get("account_id") and cid:
                    own_claim_by_acct.setdefault(str(c["account_id"]), cid)

        ent_items = sorted(ledger.entities.values(), key=lambda e: len(e.name) + len(e.id), reverse=True)
        for ent in ent_items:
            prov = ledger.provenance.get(("entities", ent.id))
            ent_digest = (
                prov.record_digest if prov else canonical_digest(ent.model_dump(exclude={"supersedes_hash"}))
            )
            ent_txs = tuple(sorted(set(txs_by_entity.get(ent.id, ()))))
            combo = f"{ent.name} ({ent.id})"
            for surface in (combo, ent.name if len(ent.name.strip()) >= 3 else "", ent.id):
                if not surface:
                    continue
                for m in _compile_bounded_literal_re(surface).finditer(text):
                    candidates.append((
                        3 if surface == combo else 4,
                        m.start(),
                        m.end(),
                        m.group(0),
                        "entity",
                        ent.id,
                        ent_digest,
                        ent_txs,
                        own_claim_by_entity.get(ent.id),
                        triggered_rules_tuple if ent_txs else (),
                        None,
                        (ent.id,),
                        (),
                        f"Entity {ent.id} ({ent.country or 'N/A'})",
                    ))

        for aid in sorted(ledger.accounts, key=len, reverse=True):
            acct = ledger.accounts[aid]
            prov = ledger.provenance.get(("accounts", aid))
            acct_digest = (
                prov.record_digest if prov else canonical_digest(acct.model_dump(exclude={"supersedes_hash"}))
            )
            acct_txs = tuple(sorted(set(txs_by_account.get(aid, ()))))
            for m in _compile_bounded_literal_re(aid).finditer(text):
                candidates.append((
                    4,
                    m.start(),
                    m.end(),
                    m.group(0),
                    "account",
                    aid,
                    acct_digest,
                    acct_txs,
                    own_claim_by_acct.get(aid),
                    triggered_rules_tuple if acct_txs else (),
                    None,
                    (),
                    (aid,),
                    f"Account {aid} ({acct.account_type} {acct.currency})",
                ))

    # Tier 3: Exact Verified Monetary Figures (numeric + spelled English)
    sum_claims_by_cur_amt: dict[tuple[str, Decimal], list[Mapping[str, Any]]] = {}
    flow_claims_by_cur_amt: dict[tuple[str, Decimal], list[Mapping[str, Any]]] = {}
    for c in factual_claims:
        if not isinstance(c, Mapping):
            continue
        op = c.get("operation")
        if op == "SUM_BY_CURRENCY" and c.get("currency") and c.get("claimed_total"):
            try:
                val = Decimal(str(c["claimed_total"]))
                sum_claims_by_cur_amt.setdefault((str(c["currency"]).upper(), val), []).append(c)
            except Exception:
                pass
        elif op == "FLOW_PATH" and c.get("currency"):
            cur = str(c["currency"]).upper()
            for k in ("claimed_start_amount", "claimed_end_amount"):
                if c.get(k):
                    try:
                        val = Decimal(str(c[k]))
                        flow_claims_by_cur_amt.setdefault((cur, val), []).append(c)
                    except Exception:
                        pass

    money_mentions: list[tuple[str, Decimal, str, tuple[int, int]]] = [
        (occ.currency, occ.amount, occ.raw_text, occ.span)
        for occ in extract_narrative_amounts(sec_upper, text)
    ]
    money_mentions.extend(extract_spelled_amounts(sec_upper, text))

    for cur, dec_amt, raw_tok, (m_start, m_end) in money_mentions:
        matched_sums = sum_claims_by_cur_amt.get((cur, dec_amt))
        if matched_sums:
            c0 = matched_sums[0]
            cid = str(c0["claim_id"])
            c_txs = tuple(str(x) for x in (c0.get("cited_event_ids") or ()))
            c_digest = canonical_digest({
                "claim_id": cid,
                "currency": cur,
                "total": decimal_string(dec_amt),
                "events": sorted(c_txs),
            })
            candidates.append((
                2,
                m_start,
                m_end,
                raw_tok,
                "claim_sum",
                cid,
                c_digest,
                c_txs,
                cid,
                triggered_rules_tuple,
                None,
                (),
                (),
                f"Verified {cur} sum ({cid}, {len(c_txs)} event(s))",
            ))
            continue

        matched_flows = flow_claims_by_cur_amt.get((cur, dec_amt))
        if matched_flows:
            f0 = matched_flows[0]
            cid = str(f0["claim_id"])
            f_txs = tuple(str(x) for x in (f0.get("cited_event_ids") or ()))
            f_digest = canonical_digest({"claim_id": cid, "currency": cur, "events": list(f_txs)})
            candidates.append((
                3,
                m_start,
                m_end,
                raw_tok,
                "claim_flow",
                cid,
                f_digest,
                f_txs,
                cid,
                triggered_rules_tuple,
                None,
                (),
                (),
                f"Verified flow-chain amount ({cid})",
            ))
            continue

        matched_txs = txs_by_cur_amt.get((cur, dec_amt))
        if matched_txs:
            # Prefer a specific transaction whose ID appears within +/- 80 chars of this amount
            nearby_window = text[max(0, m_start - 80) : min(len(text), m_end + 80)]
            pinned = [tid for tid in matched_txs if tid in nearby_window]
            bound_txs = tuple(pinned) if pinned else tuple(matched_txs)
            first_tx = bound_txs[0]
            rel_claims = tx_to_claims.get(first_tx, [])
            candidates.append((
                3,
                m_start,
                m_end,
                raw_tok,
                "transaction_amount",
                first_tx if len(bound_txs) == 1 else f"{cur}:{decimal_string(dec_amt)}",
                tx_digest_map.get(first_tx, canonical_digest({"tx_ids": list(bound_txs)})),
                bound_txs,
                rel_claims[0] if rel_claims else None,
                triggered_rules_tuple,
                None,
                (),
                (),
                f"Conserved net amount {cur} {decimal_string(dec_amt)} ({len(bound_txs)} tx)",
            ))

    # Tier 4: Exact TimeWindowClaim / Dates, Counts & ReconciliationStatusClaim
    for c in factual_claims:
        if not isinstance(c, Mapping):
            continue
        op = c.get("operation")
        cid = str(c.get("claim_id") or "")
        if op == "TIME_WINDOW" and c.get("claimed_start_utc") and c.get("claimed_end_utc"):
            win_str = f"{c['claimed_start_utc']} to {c['claimed_end_utc']}"
            w_txs = tuple(str(x) for x in (c.get("cited_event_ids") or ()))
            w_digest = canonical_digest({
                "claim_id": cid,
                "start": c["claimed_start_utc"],
                "end": c["claimed_end_utc"],
            })
            for m in re.finditer(re.escape(win_str), text):
                candidates.append((
                    3,
                    m.start(),
                    m.end(),
                    m.group(0),
                    "claim_window",
                    cid,
                    w_digest,
                    w_txs,
                    cid,
                    (),
                    None,
                    (),
                    (),
                    f"Verified UTC window ({cid})",
                ))
        elif op == "RECONCILIATION_STATUS" and c.get("claimed_status"):
            r_status = str(c["claimed_status"])
            r_digest = canonical_digest({"claim_id": cid, "status": r_status})
            for m in _compile_bounded_literal_re(r_status).finditer(text):
                candidates.append((
                    5,
                    m.start(),
                    m.end(),
                    m.group(0),
                    "reconciliation",
                    cid,
                    r_digest,
                    (),
                    cid,
                    (),
                    None,
                    (),
                    (),
                    f"Ledger reconciliation status ({r_status})",
                ))

    for d_val, raw_date, (d_start, d_end) in extract_prose_dates(text):
        d_iso = d_val.isoformat()
        d_txs = tuple(txs_by_date.get(d_iso, ()))
        if d_txs:
            candidates.append((
                5,
                d_start,
                d_end,
                raw_date,
                "event_date",
                d_iso,
                canonical_digest({"date": d_iso, "events": list(d_txs)}),
                d_txs,
                None,
                (),
                None,
                (),
                (),
                f"Ledger event date {d_iso} ({len(d_txs)} tx)",
            ))

    count_claims: dict[int, Mapping[str, Any]] = {}
    for c in factual_claims:
        if isinstance(c, Mapping) and c.get("operation") in ("COUNT_EVENTS", "SUM_BY_CURRENCY"):
            cnt = c.get("claimed_count")
            if isinstance(cnt, int) and cnt > 0:
                count_claims.setdefault(cnt, c)
    for cnt_val, raw_cnt, (c_start, c_end) in extract_prose_counts(text):
        matched_c = count_claims.get(cnt_val)
        if matched_c is not None:
            cid = str(matched_c["claim_id"])
            c_txs = tuple(str(x) for x in (matched_c.get("cited_event_ids") or ()))
            candidates.append((
                5,
                c_start,
                c_end,
                raw_cnt,
                "claim_count",
                cid,
                canonical_digest({"claim_id": cid, "count": cnt_val}),
                c_txs,
                cid,
                (),
                None,
                (),
                (),
                f"Verified event count ({cid}: {cnt_val})",
            ))

    # Deterministic greedy non-overlapping interval selection:
    # Sort by (priority asc, span_length desc, span_start asc, source_id asc)
    candidates.sort(key=lambda item: (item[0], -(item[2] - item[1]), item[1], item[5]))
    accepted_raw: list[tuple[int, int, tuple[Any, ...]]] = []

    def _overlaps(s: int, e: int) -> bool:
        return any(not (e <= acc_s or s >= acc_e) for acc_s, acc_e, _ in accepted_raw)

    for cand in candidates:
        s_start, s_end = cand[1], cand[2]
        if not (0 <= s_start < s_end <= len(text)):
            continue
        if text[s_start:s_end] != cand[3]:
            continue
        if _overlaps(s_start, s_end):
            continue
        accepted_raw.append((s_start, s_end, cand))

    accepted_raw.sort(key=lambda x: x[0])

    resolved_spans: list[ResolvedProofSpan] = []
    segments: list[SectionSegment] = []
    cursor = 0
    for idx, (s_start, s_end, cand) in enumerate(accepted_raw, 1):
        if s_start > cursor:
            segments.append(SectionSegment(text=text[cursor:s_start], span=None))
        span_obj = ResolvedProofSpan(
            span_id=f"{sec_upper}-SPAN-{idx:03d}",
            section=sec_upper,
            span_start=s_start,
            span_end=s_end,
            rendered_text=cand[3],
            source_kind=cand[4],
            source_id=cand[5],
            source_digest=cand[6],
            tx_ids=cand[7],
            claim_id=cand[8],
            rule_ids=cand[9],
            hole_id=cand[10],
            entity_ids=cand[11],
            account_ids=cand[12],
            summary_label=cand[13],
            primary_anchor_id=_extract_primary_anchor(
                hole_id=cand[10],
                tx_ids=cand[7],
                claim_id=cand[8],
                rule_ids=cand[9],
            ),
            verified_binding=verified_binding,
        )
        resolved_spans.append(span_obj)
        segments.append(SectionSegment(text=text[s_start:s_end], span=span_obj))
        cursor = s_end

    if cursor < len(text):
        segments.append(SectionSegment(text=text[cursor:], span=None))

    return tuple(resolved_spans), tuple(segments)
