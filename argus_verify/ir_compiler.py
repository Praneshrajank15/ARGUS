"""Stratum-S2 Deterministic ClaimIR-to-Proposal Compiler & Compilation Proof Verifier (`argus_verify/ir_compiler.py`).

Compiles strictly typed `ClaimIR` ASTs directly from pinned `CanonicalLedger` records into
`ProposedInvestigation`, `FactualClaim`s, `NarrativeSections`, character-offset `GroundedSpanProof`s,
and `ClaimIRCompilationProof` with strictly downward dependencies (`ir_types`, `ledger`, `proposer`,
`prose_ast`), sitting cleanly below `verifier.py` so `claim_ir.py` can orchestrate post-verifier
FAQ-4 clearances with zero cycles.
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from .canonical import canonical_digest, decimal_string, exact_sum, parse_utc_timestamp
from .ir_types import (
    CLAIM_IR_COMPILER_VERSION,
    ClaimIR,
    ClaimIRError,
    NoThresholdBreachBinding,
    ReversalClearanceBinding,
    compute_claim_ir_compilation_proof,
)
from .ledger import CanonicalLedger
from .proposer import (
    AgentDelegation,
    AnalystInterpretation,
    ClaimIRSubmission,
    CountEventsClaim,
    FactualClaim,
    FlowPathClaim,
    NarrativeSections,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReconciliationStatusClaim,
    ReversalClearanceClaim,
    SumByCurrencyClaim,
    TemporalOwnershipClaim,
    TimeWindowClaim,
)
from .prose_ast import GroundedSpanProof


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
    """Compile a strictly typed ClaimIR deterministically into grounded NarrativeSections + span proofs."""
    if ir.subject_id not in ledger.entities and ir.subject_id not in ledger.accounts:
        raise ClaimIRError(f"ClaimIR subject_id '{ir.subject_id}' does not exist in pinned ledger")

    compile_claim_ir_to_claims(ir, ledger)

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

    countries = sorted({
        c.strip().upper()
        for eid in referenced_entities
        if eid in ledger.entities and (c := ledger.entities[eid].country) is not None and c.strip()
    })
    if not sec_chunks["WHERE"]:
        where_val = ", ".join(countries) if countries else "Not provided in source records"
        where_digest = canonical_digest({"countries": countries, "entities": sorted(referenced_entities)})
        sec_chunks["WHERE"].append(("Source-recorded jurisdictions: ", where_val, ".", "claim_ir_geography", "WHERE", where_digest))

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
    """Compile a strictly typed `ClaimIR` directly into a complete `ProposedInvestigation` + span proofs."""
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
    raw_schema = ClaimIRSubmission.model_json_schema()
    strict_schema: dict[str, Any] = _enforce_strict_json_schema_node(raw_schema)
    strict_schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    strict_schema["x-argus-contract"] = "STRUCTURAL_CLAIM_IR_V1"
    strict_schema["x-argus-compiler-version"] = CLAIM_IR_COMPILER_VERSION
    return strict_schema
