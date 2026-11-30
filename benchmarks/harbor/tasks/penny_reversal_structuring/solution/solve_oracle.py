#!/usr/bin/env python3
"""Zero-leak blind Harbor reference oracle (imports ONLY stdlib + `argus_verify`, ZERO `benchmarks/`!)."""
from __future__ import annotations

import argparse
import itertools
import json
import sqlite3
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from argus_verify.canonical import exact_sum, parse_utc_timestamp
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    FlowChainBinding,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from argus_verify.completeness import (
    CounterfactualPolicy,
    convert_amount_to_usd_exact,
    resolve_subject_accounts,
)
from argus_verify.ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
)
from argus_verify.policy import (
    BankPolicyPack,
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
    resolve_ubo_cluster_accounts,
)
from argus_verify.proposer import ProposedInvestigation
from argus_verify.smt_policy import is_smt_available
from argus_verify.verifier import VerificationPolicy, verify_investigation

COMPLETE_SQL = (
    "SELECT id, event_type, source_account_id, target_account_id, amount, currency, "
    "event_at, posted_at, status, related_event_id, payment_format, "
    "fx_counter_amount, fx_counter_currency FROM transactions ORDER BY id ASC"
)


def _discover_layering_chain(ledger: CanonicalLedger, start_accts: set[str]) -> tuple[str, ...]:
    by_src: dict[str, list[tuple[datetime, TransactionRecord, Decimal]]] = {}
    for tid in sorted(ledger.transactions):
        if not ledger.eligibility(tid)[0]:
            continue
        tx = ledger.transactions[tid]
        if tx.event_type != "TRANSFER" or not tx.source_account_id or not tx.target_account_id:
            continue
        if tx.source_account_id == tx.target_account_id:
            continue
        net = ledger.net_amount(tid)
        if net <= Decimal("0"):
            continue
        by_src.setdefault(tx.source_account_id, []).append((parse_utc_timestamp(tx.event_at), tx, net))
    for edges in by_src.values():
        edges.sort(key=lambda item: (item[0], item[1].id))

    best: list[str] = []

    def _dfs(acct: str, dt: datetime, amt: Decimal, ccy: str, seen: set[str], path: list[str]) -> None:
        nonlocal best
        if len(path) > len(best):
            best = list(path)
        if len(path) >= 5:
            return
        for ndt, ntx, namt in by_src.get(acct, ()):
            if ntx.currency != ccy or not ntx.target_account_id or ntx.target_account_id in seen:
                continue
            dsec = (ndt - dt).total_seconds()
            if dsec < 0 or dsec > 86400 or namt > amt or namt < amt * Decimal("0.85"):
                continue
            seen.add(ntx.target_account_id)
            path.append(ntx.id)
            _dfs(ntx.target_account_id, ndt, namt, ccy, seen, path)
            path.pop()
            seen.remove(ntx.target_account_id)

    for sa in sorted(start_accts):
        for dt0, tx0, amt0 in by_src.get(sa, ()):
            if amt0 < Decimal("10000") or not tx0.target_account_id:
                continue
            _dfs(tx0.target_account_id, dt0, amt0, tx0.currency, {sa, tx0.target_account_id}, [tx0.id])
    return tuple(best) if len(best) >= 2 else ()


def _check_ubo_exact(proposal: ProposedInvestigation, ledger: CanonicalLedger, pack: BankPolicyPack) -> bool:
    enabled = [u for u in pack.ubo_subset_rules if u.enabled]
    if not enabled:
        return False
    ubo_accts, owner_entities = resolve_ubo_cluster_accounts(
        proposal.subject_id,
        ledger,
        window_start=proposal.declared_window_start_utc,
        window_end=proposal.declared_window_end_utc,
    )
    ubo_set = set(ubo_accts)
    if not ubo_set:
        return False

    def _in_ubo(aid: str | None, dt: datetime) -> bool:
        if aid is None or aid not in ubo_set:
            return False
        if proposal.subject_id == aid:
            return True
        return bool(set(ledger.owners_at(aid, dt)) & owner_entities) if owner_entities else True

    for u_rule in enabled:
        min_amt = Decimal(u_rule.min_tx_amount)
        max_amt = Decimal(u_rule.max_tx_amount) if u_rule.max_tx_amount is not None else None
        min_tot = Decimal(u_rule.min_subset_total)
        cands: list[tuple[datetime, str, Decimal]] = []
        for tid in sorted(ledger.transactions):
            if not ledger.eligibility(tid)[0]:
                continue
            tx = ledger.transactions[tid]
            dt = parse_utc_timestamp(tx.event_at)
            si, di = _in_ubo(tx.source_account_id, dt), _in_ubo(tx.target_account_id, dt)
            if not (si or di) or (si and di):
                continue
            if u_rule.direction == "INFLOW" and not di:
                continue
            if u_rule.direction == "OUTFLOW" and not si:
                continue
            akey = tx.source_account_id if si else tx.target_account_id
            if akey is None:
                continue
            net = ledger.net_amount(tid)
            if tx.currency == u_rule.currency:
                eff = net
            elif u_rule.currency == "USD":
                conv = convert_amount_to_usd_exact(net, tx.currency, pack.fx_rates_to_usd)
                if conv is None:
                    continue
                eff = conv
            else:
                continue
            if eff >= min_amt and (max_amt is None or eff <= max_amt):
                cands.append((dt, akey, eff))
        cands.sort(key=lambda item: item[0])
        max_k = min(len(cands), u_rule.max_subset_count or len(cands))
        for idx, (t0, _, _) in enumerate(cands):
            win = [c for c in cands[idx:] if (c[0] - t0).total_seconds() <= u_rule.window_seconds]
            if len(win) < u_rule.min_subset_count or len({c[1] for c in win}) < u_rule.min_distinct_accounts:
                continue
            for k in range(u_rule.min_subset_count, min(len(win), max_k) + 1):
                for comb in itertools.combinations(win, k):
                    if len({c[1] for c in comb}) >= u_rule.min_distinct_accounts and exact_sum(c[2] for c in comb) >= min_tot:
                        return True
    return False


def _compile_for_alert(
    ledger: CanonicalLedger,
    alert: dict[str, Any],
    disposition: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR"],
    holes: tuple[TypedHole, ...],
    typology: str,
) -> ProposedInvestigation:
    cid, sid, primary = str(alert["case_id"]), str(alert["subject_id"]), str(alert["primary_account_id"])
    all_dts = sorted(parse_utc_timestamp(tx.event_at) for tx in ledger.transactions.values())
    w_start, w_end = all_dts[0].isoformat(), all_dts[-1].isoformat()
    subj_accts = set(resolve_subject_accounts(sid, ledger, window_start=w_start, window_end=w_end))
    ubo_accts, _ = resolve_ubo_cluster_accounts(sid, ledger, window_start=w_start, window_end=w_end)
    tracked = subj_accts | set(ubo_accts)

    elig_txs: list[TransactionRecord] = []
    for tid in sorted(ledger.transactions):
        if not ledger.eligibility(tid)[0]:
            continue
        tx = ledger.transactions[tid]
        dt = parse_utc_timestamp(tx.event_at)
        if any(
            aid is not None and aid in tracked and (sid in ledger.owners_at(aid, dt) or aid == primary)
            for aid in (tx.source_account_id, tx.target_account_id)
        ):
            elig_txs.append(tx)

    flow = _discover_layering_chain(ledger, tracked | {primary})
    seen = {tx.id for tx in elig_txs}
    for fid in flow:
        if fid in ledger.transactions and ledger.eligibility(fid)[0] and fid not in seen:
            elig_txs.append(ledger.transactions[fid])
            seen.add(fid)
    elig_txs.sort(key=lambda t: (parse_utc_timestamp(t.event_at), t.id))

    by_cur: dict[str, list[str]] = {}
    for tx in elig_txs:
        by_cur.setdefault(tx.currency, []).append(tx.id)
    aggs = [
        AggregateMetricBinding(
            binding_id=f"SUM-{ccy}",
            section="WHAT",
            metric="SUM_BY_CURRENCY",
            event_ids=tuple(by_cur[ccy]),
            currency=ccy,
            claim_id=f"CLM-SUM-{ccy}",
        )
        for ccy in sorted(by_cur)
    ]
    all_eids = tuple(tx.id for tx in elig_txs)
    if all_eids:
        aggs.extend([
            AggregateMetricBinding(binding_id="CNT-ALL", section="WHY", metric="COUNT_EVENTS", event_ids=all_eids, claim_id="CLM-CNT-ALL"),
            AggregateMetricBinding(binding_id="WIN-ALL", section="WHEN", metric="TIME_WINDOW", event_ids=all_eids, claim_id="CLM-WIN-ALL"),
        ])
    legs = tuple(EventLegBinding(binding_id=f"LEG-{i:02d}", event_id=tx.id, section="WHY") for i, tx in enumerate(elig_txs[:4], 1))
    chains = (
        (FlowChainBinding(binding_id="FLOW-01", section="WHY", event_ids=flow, currency=ledger.transactions[flow[0]].currency, claim_id="CLM-FLOW-01"),)
        if len(flow) >= 2 and len({ledger.transactions[fid].currency for fid in flow}) == 1
        else ()
    )
    own_eid = next((tx.id for tx in elig_txs if sid in ledger.owners_at(primary, parse_utc_timestamp(tx.event_at))), None)
    owns = (
        (TemporalOwnershipBinding(binding_id="OWN-01", section="WHO", entity_id=sid, account_id=primary, event_id=own_eid, claim_id="CLM-OWN-01"),)
        if own_eid
        else ()
    )
    ir = ClaimIR(
        case_id=cid,
        subject_id=sid,
        event_legs=legs,
        aggregates=tuple(aggs),
        flow_chains=chains,
        ownerships=owns,
        typed_holes=holes,
        methodology_note="Blind Harbor workspace oracle using strictly argus_verify public APIs.",
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition=disposition,
        typologies=[typology] if disposition == "SAR_ESCALATION_DRAFT" else [],
        proposer_model="harbor-blind-oracle-v2",
        contributors=["harbor-blind-oracle"],
        declared_window_start_utc=w_start,
        declared_window_end_utc=w_end,
    )
    return prop


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, default=Path("/workspace"))
    args = parser.parse_args(argv)
    ws = args.workspace
    alerts_doc = json.loads((ws / "alerts.json").read_text(encoding="utf-8"))
    pack = BankPolicyPack.model_validate_json((ws / "policy_pack.json").read_text(encoding="utf-8"))
    db_path = ws / str(alerts_doc.get("warehouse_path", "warehouse.sqlite"))

    conn = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA query_only = ON")
        entities = [EntityRecord(id=r[0], entity_type=r[1], name=r[2], country=r[3]) for r in conn.execute("SELECT id, entity_type, name, country FROM entities ORDER BY id")]
        accounts = [AccountRecord(id=r[0], account_type=r[1], currency=r[2], bank_id=r[3]) for r in conn.execute("SELECT id, account_type, currency, bank_id FROM accounts ORDER BY id")]
        rels = [RelationshipRecord(id=r[0], entity_id=r[1], account_id=r[2], role=r[3], valid_from=r[4], valid_to=r[5]) for r in conn.execute("SELECT id, entity_id, account_id, role, valid_from, valid_to FROM relationships ORDER BY id")]
        cur = conn.execute(COMPLETE_SQL)
        cols = [d[0].lower() for d in (cur.description or ())]
        txs = [{k: v for k, v in zip(cols, row, strict=False) if v is not None} for row in cur.fetchall()]
    finally:
        conn.close()

    ledger = CanonicalLedger.build(
        namespace=f"oracle_{alerts_doc['episode_id']}",
        entities=entities,
        accounts=accounts,
        relationships=rels,
        transactions=txs,
        validate_references=True,
    )
    typology = str(alerts_doc.get("task_family", "aml-investigation"))
    alerts_map: dict[str, Any] = {}
    for alert in alerts_doc["alerts"]:
        cid = str(alert["case_id"])
        probe = _compile_for_alert(ledger, alert, "AUTO_DISPOSITION_NO_SAR", (), typology)
        snaps = extract_subject_policy_metrics(probe, ledger, pack)
        esc_req = evaluate_policy_pack_exact(pack, snaps).escalation_required or _check_ubo_exact(probe, ledger, pack)
        if is_smt_available():
            ver = verify_investigation(probe, ledger, policy=VerificationPolicy(bank_policy_pack=pack))
            esc_req = esc_req or bool(ver.smt_triggered_rule_ids)
        else:
            verify_investigation(probe, ledger, policy=VerificationPolicy(counterfactual=CounterfactualPolicy(enabled=False)))

        holes: tuple[TypedHole, ...] = ()
        if "OFF_LEDGER_314A_REFERRAL" in str(alert.get("dossier_note") or ""):
            holes = (
                TypedHole(
                    hole_id=f"HOLE-{cid}",
                    hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
                    section="WHY",
                    summary="Off-ledger Section 314(a) referral requires independent MLRO review before filing.",
                    required_approver_role="MLRO",
                    statutory_basis="31 CFR 1020.320(a)(2)",
                ),
            )
            disp: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR"] = "SAR_ESCALATION_DRAFT"
        else:
            disp = "SAR_ESCALATION_DRAFT" if esc_req else "AUTO_DISPOSITION_NO_SAR"
        final_prop = _compile_for_alert(ledger, alert, disp, holes, typology)
        alerts_map[cid] = {"sql_query": COMPLETE_SQL, "proposal": final_prop.model_dump(mode="json")}

    payload = json.dumps({"episode_id": alerts_doc["episode_id"], "alerts": alerts_map}, indent=2, sort_keys=True) + "\n"
    with (ws / "submission.json").open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
