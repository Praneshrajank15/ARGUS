"""Completeness, Cherry-Picking Omission Detection & Counterfactual Auto-Disposition Refutation.

Addresses the 99% volume compliance risk under Federal Reserve SR 26-2 and FinCEN's
April 2026 AML/CFT NPRM:
  1. Materiality & Completeness Proof: ensures AI investigations cannot cherry-pick a subset
     of transactions while silently hiding material in-window volume on the subject's accounts.
  2. Counterfactual Auto-Disposition Refutation: when an autonomous AI agent attempts to
     auto-close an alert as `AUTO_DISPOSITION_NO_SAR` ("False Positive"), deterministically
     searches the full pinned ledger to refute false benign claims (hidden structuring windows,
     hidden multi-hop layering paths, breached volume caps, or unreversed transactions).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any

from .canonical import decimal_string, exact_sum, parse_non_negative_money, parse_utc_timestamp
from .ledger import CanonicalLedger, TransactionRecord
from .proposer import NoThresholdBreachClaim, ProposedInvestigation, ReversalClearanceClaim


@dataclass(frozen=True)
class CompletenessPolicy:
    """Bounds governing acceptable unexplained omissions within an investigation window."""

    enabled: bool = True
    max_omitted_volume_ratio: Decimal = Decimal("0.05")
    max_omitted_absolute_amount: Decimal = Decimal("5000")
    check_reversals_in_window: bool = True


@dataclass(frozen=True)
class CounterfactualPolicy:
    """Deterministic refutation thresholds evaluated on `AUTO_DISPOSITION_NO_SAR` closures."""

    enabled: bool = True
    structuring_currency: str | None = "USD"
    structuring_min_amount: Decimal = Decimal("9000")
    structuring_max_amount: Decimal = Decimal("9999.99")
    structuring_min_count: int = 3
    structuring_window_seconds: int = 172_800  # 48h rolling window
    layering_min_hops: int = 3
    layering_max_depth: int = 5
    layering_max_hop_delay_seconds: int = 43_200  # 12h per hop
    layering_decay_min: Decimal = Decimal("0.0")
    layering_decay_max: Decimal = Decimal("0.15")
    layering_min_amount: Decimal = Decimal("0")
    scatter_gather_min_branches: int = 2
    scatter_gather_min_amount: Decimal = Decimal("0")


@dataclass(frozen=True)
class CompletenessReport:
    """Quantitative audit of how much subject activity in the window was cited vs omitted."""

    window_start_utc: str | None
    window_end_utc: str | None
    subject_accounts: list[str]
    total_eligible_in_window: int
    cited_eligible_in_window: int
    explained_excluded_count: int
    unexplained_omitted_event_ids: list[str]
    omitted_volume_by_currency: dict[str, str]
    total_volume_by_currency: dict[str, str]
    omitted_ratio_by_currency: dict[str, str]
    material_omission_detected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_start_utc": self.window_start_utc,
            "window_end_utc": self.window_end_utc,
            "subject_accounts": self.subject_accounts,
            "total_eligible_in_window": self.total_eligible_in_window,
            "cited_eligible_in_window": self.cited_eligible_in_window,
            "explained_excluded_count": self.explained_excluded_count,
            "unexplained_omitted_event_ids": self.unexplained_omitted_event_ids,
            "omitted_volume_by_currency": self.omitted_volume_by_currency,
            "total_volume_by_currency": self.total_volume_by_currency,
            "omitted_ratio_by_currency": self.omitted_ratio_by_currency,
            "material_omission_detected": self.material_omission_detected,
        }


@dataclass(frozen=True)
class CompletenessViolationSpec:
    """Lightweight violation tuple returned to verifier.py without circular imports."""

    code: str
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None


def resolve_subject_accounts(subject_id: str, ledger: CanonicalLedger) -> list[str]:
    """Resolve all accounts directly matching subject_id or linked via relationships."""
    accts: set[str] = set()
    if subject_id in ledger.accounts:
        accts.add(subject_id)
    for rel in ledger.relationships:
        if rel.entity_id == subject_id and rel.account_id in ledger.accounts:
            accts.add(rel.account_id)
    return sorted(accts)


def check_material_completeness(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    policy: CompletenessPolicy | None = None,
) -> tuple[CompletenessReport, list[CompletenessViolationSpec]]:
    """Detect cherry-picking omissions of material eligible activity on the subject's accounts."""
    pol = policy or CompletenessPolicy()
    subject_accts = resolve_subject_accounts(proposal.subject_id, ledger)
    subject_acct_set = set(subject_accts)

    cited_set = set(proposal.cited_event_ids)
    explained_set = set(proposal.excluded_event_explanations.keys())

    # Determine evaluation window: explicit declared window OR span of cited eligible events
    start_dt: datetime | None = None
    end_dt: datetime | None = None
    if proposal.declared_window_start_utc and proposal.declared_window_end_utc:
        start_dt = parse_utc_timestamp(proposal.declared_window_start_utc)
        end_dt = parse_utc_timestamp(proposal.declared_window_end_utc)
    else:
        cited_dts = [
            parse_utc_timestamp(ledger.transactions[eid].event_at)
            for eid in cited_set
            if ledger.eligibility(eid)[0]
        ]
        if cited_dts:
            start_dt = min(cited_dts)
            end_dt = max(cited_dts)

    if not pol.enabled or start_dt is None or end_dt is None or not subject_acct_set:
        return (
            CompletenessReport(
                window_start_utc=start_dt.isoformat() if start_dt else None,
                window_end_utc=end_dt.isoformat() if end_dt else None,
                subject_accounts=subject_accts,
                total_eligible_in_window=0,
                cited_eligible_in_window=0,
                explained_excluded_count=0,
                unexplained_omitted_event_ids=[],
                omitted_volume_by_currency={},
                total_volume_by_currency={},
                omitted_ratio_by_currency={},
                material_omission_detected=False,
            ),
            [],
        )

    in_window_eligible: list[TransactionRecord] = []
    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if tx.source_account_id not in subject_acct_set and tx.target_account_id not in subject_acct_set:
            continue
        ev_dt = parse_utc_timestamp(tx.event_at)
        if start_dt <= ev_dt <= end_dt:
            in_window_eligible.append(tx)

    total_by_cur: dict[str, list[Decimal]] = {}
    omitted_by_cur: dict[str, list[Decimal]] = {}
    unexplained_ids: list[str] = []
    cited_in_win = 0
    explained_in_win = 0

    for tx in in_window_eligible:
        amt = Decimal(tx.amount)
        total_by_cur.setdefault(tx.currency, []).append(amt)
        if tx.id in cited_set:
            cited_in_win += 1
        elif tx.id in explained_set and proposal.excluded_event_explanations[tx.id].strip():
            explained_in_win += 1
        else:
            unexplained_ids.append(tx.id)
            omitted_by_cur.setdefault(tx.currency, []).append(amt)

    total_vol_str = {c: decimal_string(exact_sum(v)) for c, v in sorted(total_by_cur.items())}
    omitted_vol_str = {c: decimal_string(exact_sum(v)) for c, v in sorted(omitted_by_cur.items())}
    omitted_ratio_str: dict[str, str] = {}
    violations: list[CompletenessViolationSpec] = []

    for cur, om_vals in sorted(omitted_by_cur.items()):
        om_sum = exact_sum(om_vals)
        tot_sum = exact_sum(total_by_cur[cur])
        ratio = (om_sum / tot_sum) if tot_sum > 0 else Decimal("1")
        omitted_ratio_str[cur] = decimal_string(ratio.quantize(Decimal("0.0001")))
        if ratio > pol.max_omitted_volume_ratio or om_sum > pol.max_omitted_absolute_amount:
            violations.append(
                CompletenessViolationSpec(
                    code="MATERIAL_OMISSION_CHERRY_PICK",
                    field="cited_event_ids",
                    message=(
                        f"Material omission detected on subject accounts {subject_accts} within "
                        f"[{start_dt.isoformat()}, {end_dt.isoformat()}]: omitted {len(unexplained_ids)} "
                        f"eligible {cur} transaction(s) totaling {decimal_string(om_sum)} "
                        f"({omitted_ratio_str[cur]} of {decimal_string(tot_sum)} subject volume; "
                        f"events: {unexplained_ids[:5]}) without excluded_event_explanations"
                    ),
                    expected=f"<= {decimal_string(pol.max_omitted_volume_ratio)} ratio and <= {decimal_string(pol.max_omitted_absolute_amount)}",
                    observed=f"{cur} {decimal_string(om_sum)} ({omitted_ratio_str[cur]})",
                )
            )

    report = CompletenessReport(
        window_start_utc=start_dt.isoformat(),
        window_end_utc=end_dt.isoformat(),
        subject_accounts=subject_accts,
        total_eligible_in_window=len(in_window_eligible),
        cited_eligible_in_window=cited_in_win,
        explained_excluded_count=explained_in_win,
        unexplained_omitted_event_ids=unexplained_ids,
        omitted_volume_by_currency=omitted_vol_str,
        total_volume_by_currency=total_vol_str,
        omitted_ratio_by_currency=omitted_ratio_str,
        material_omission_detected=len(violations) > 0,
    )
    return report, violations


def _find_structuring_counterexample(
    txs: list[TransactionRecord],
    pol: CounterfactualPolicy,
) -> list[TransactionRecord] | None:
    """Two-pointer exact chronological scan finding any qualifying sub-threshold structuring cluster."""
    if pol.structuring_currency is not None:
        buckets: dict[str, list[TransactionRecord]] = {
            pol.structuring_currency: [
                tx for tx in txs
                if tx.currency == pol.structuring_currency
                and pol.structuring_min_amount <= Decimal(tx.amount) <= pol.structuring_max_amount
            ]
        }
    else:
        buckets = {}
        for tx in txs:
            if pol.structuring_min_amount <= Decimal(tx.amount) <= pol.structuring_max_amount:
                buckets.setdefault(tx.currency, []).append(tx)

    for cur in sorted(buckets):
        qual = buckets[cur]
        qual.sort(key=lambda t: (parse_utc_timestamp(t.event_at), t.id))
        right = 0
        for left, first in enumerate(qual):
            t_left = parse_utc_timestamp(first.event_at).timestamp()
            while right < len(qual) and (parse_utc_timestamp(qual[right].event_at).timestamp() - t_left) <= pol.structuring_window_seconds:
                right += 1
            if right - left >= pol.structuring_min_count:
                return qual[left:right]
    return None


def _find_layering_counterexample(
    start_accounts: list[str],
    ledger: CanonicalLedger,
    pol: CounterfactualPolicy,
    *,
    currency_filter: str | None = None,
) -> list[TransactionRecord] | None:
    """Deterministic iterative DFS finding any chronological decaying multi-hop transfer path."""
    outgoing: dict[str, list[TransactionRecord]] = {}
    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if currency_filter is not None and tx.currency != currency_filter:
            continue
        if tx.event_type == "TRANSFER" and tx.source_account_id and tx.target_account_id:
            outgoing.setdefault(tx.source_account_id, []).append(tx)

    for start in start_accounts:
        # stack entries: (current_acct, path_txs, visited_accts)
        stack: list[tuple[str, list[TransactionRecord], frozenset[str]]] = [
            (start, [], frozenset({start}))
        ]
        expansions = 0
        while stack and expansions < 10_000:
            expansions += 1
            curr, path, visited = stack.pop()
            if len(path) >= pol.layering_min_hops:
                return path
            if len(path) >= pol.layering_max_depth:
                continue
            prev = path[-1] if path else None
            for nxt in reversed(outgoing.get(curr, ())):
                dst = nxt.target_account_id
                if dst is None or (dst in visited and not (dst == start and len(path) + 1 >= pol.layering_min_hops)):
                    continue
                nxt_amt = Decimal(nxt.amount)
                if prev is None and pol.layering_min_amount > 0 and nxt_amt < pol.layering_min_amount:
                    continue
                if prev is not None:
                    if nxt.currency != prev.currency:
                        continue
                    dt_gap = (parse_utc_timestamp(nxt.event_at) - parse_utc_timestamp(prev.event_at)).total_seconds()
                    if not (0 <= dt_gap <= pol.layering_max_hop_delay_seconds):
                        continue
                    prev_amt = Decimal(prev.amount)
                    if prev_amt <= 0:
                        continue
                    decay = (prev_amt - nxt_amt) / prev_amt
                    if not (pol.layering_decay_min <= decay <= pol.layering_decay_max):
                        continue
                stack.append((dst, [*path, nxt], visited | {dst}))
    return None


def _find_scatter_gather_counterexample(
    start_accounts: list[str],
    ledger: CanonicalLedger,
    pol: CounterfactualPolicy,
    *,
    currency_filter: str | None = None,
) -> list[TransactionRecord] | None:
    """Detect converging 2-hop scatter-gather layering (start -> multiple mids -> same collector)."""
    outgoing: dict[str, list[TransactionRecord]] = {}
    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if currency_filter is not None and tx.currency != currency_filter:
            continue
        if tx.event_type == "TRANSFER" and tx.source_account_id and tx.target_account_id:
            outgoing.setdefault(tx.source_account_id, []).append(tx)

    for start in start_accounts:
        # (collector_acct, currency) -> {mid_acct: (tx1, tx2)}
        convergences: dict[tuple[str, str], dict[str, tuple[TransactionRecord, TransactionRecord]]] = {}
        for tx1 in outgoing.get(start, ()):
            mid = tx1.target_account_id
            if not mid or mid == start:
                continue
            a1 = Decimal(tx1.amount)
            if pol.scatter_gather_min_amount > 0 and a1 < pol.scatter_gather_min_amount:
                continue
            t1 = parse_utc_timestamp(tx1.event_at)
            for tx2 in outgoing.get(mid, ()):
                collector = tx2.target_account_id
                if not collector or collector in (start, mid) or tx2.currency != tx1.currency:
                    continue
                dt_gap = (parse_utc_timestamp(tx2.event_at) - t1).total_seconds()
                if not (0 <= dt_gap <= pol.layering_max_hop_delay_seconds):
                    continue
                a2 = Decimal(tx2.amount)
                if a1 <= 0:
                    continue
                decay = (a1 - a2) / a1
                if not (pol.layering_decay_min <= decay <= pol.layering_decay_max):
                    continue
                bucket = convergences.setdefault((collector, tx1.currency), {})
                bucket.setdefault(mid, (tx1, tx2))
                if len(bucket) >= pol.scatter_gather_min_branches:
                    ce: list[TransactionRecord] = []
                    for mid_key in sorted(bucket):
                        ce.extend(bucket[mid_key])
                    return ce
    return None


def verify_disposition_claims_and_counterfactuals(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    policy: CounterfactualPolicy | None = None,
) -> list[CompletenessViolationSpec]:
    """Verify negative/clearance claims and exhaustively refute unsafe `AUTO_DISPOSITION_NO_SAR` closures."""
    pol = policy or CounterfactualPolicy()
    violations: list[CompletenessViolationSpec] = []

    # 1. Verify explicit NO_THRESHOLD_BREACH and REVERSAL_CLEARANCE claims (for ANY disposition)
    for claim in proposal.factual_claims:
        cfield = f"factual_claims[{claim.claim_id}]"
        if isinstance(claim, NoThresholdBreachClaim):
            start_dt = parse_utc_timestamp(claim.window_start_utc)
            end_dt = parse_utc_timestamp(claim.window_end_utc)
            acct_set = set(claim.account_ids)
            matched_amts: list[Decimal] = []
            matched_ids: list[str] = []
            for tx_id in sorted(ledger.transactions):
                elig, _ = ledger.eligibility(tx_id)
                if not elig:
                    continue
                tx = ledger.transactions[tx_id]
                if tx.currency != claim.currency:
                    continue
                if tx.source_account_id not in acct_set and tx.target_account_id not in acct_set:
                    continue
                ev_dt = parse_utc_timestamp(tx.event_at)
                if start_dt <= ev_dt <= end_dt:
                    matched_amts.append(Decimal(tx.amount))
                    matched_ids.append(tx.id)
            actual_vol = exact_sum(matched_amts)
            claimed_cap = parse_non_negative_money(claim.max_claimed_volume)
            if actual_vol > claimed_cap:
                violations.append(
                    CompletenessViolationSpec(
                        code="COUNTERFACTUAL_VOLUME_CAP_BREACH",
                        field=cfield,
                        message=(
                            f"Refuted NoThresholdBreachClaim {claim.claim_id}: actual eligible {claim.currency} "
                            f"volume across {sorted(acct_set)} is {decimal_string(actual_vol)} "
                            f"({len(matched_ids)} events), exceeding claimed cap {decimal_string(claimed_cap)}"
                        ),
                        expected=f"<= {decimal_string(claimed_cap)}",
                        observed=decimal_string(actual_vol),
                    )
                )

        elif isinstance(claim, ReversalClearanceClaim):
            for rev_target_id in claim.reversed_event_ids:
                elig, reason = ledger.eligibility(rev_target_id)
                if reason != "REVERSED_ORIGINAL_EVENT":
                    violations.append(
                        CompletenessViolationSpec(
                            code="COUNTERFACTUAL_UNREVERSED_ACTIVITY",
                            field=cfield,
                            message=(
                                f"Refuted ReversalClearanceClaim {claim.claim_id}: event '{rev_target_id}' "
                                f"is NOT reversed by a POSTED REVERSAL (actual status: {'ELIGIBLE_POSTED' if elig else reason})"
                            ),
                            expected="REVERSED_ORIGINAL_EVENT",
                            observed="ELIGIBLE_POSTED" if elig else str(reason),
                        )
                    )

    # 2. Exhaustive Counterfactual Refutation on autonomous NO-SAR dismissals
    if not pol.enabled or proposal.disposition != "AUTO_DISPOSITION_NO_SAR":
        return violations

    subject_accts = resolve_subject_accounts(proposal.subject_id, ledger)
    if not subject_accts:
        return violations
    acct_set = set(subject_accts)

    # Gather all eligible incoming & outgoing events per subject account
    for acct_id in subject_accts:
        incoming = [
            tx for tx_id, tx in sorted(ledger.transactions.items())
            if ledger.eligibility(tx_id)[0] and tx.target_account_id == acct_id
        ]
        outgoing = [
            tx for tx_id, tx in sorted(ledger.transactions.items())
            if ledger.eligibility(tx_id)[0] and tx.source_account_id == acct_id
        ]
        for direction, evs in (("FAN_IN", incoming), ("FAN_OUT", outgoing)):
            ce = _find_structuring_counterexample(evs, pol)
            if ce is not None:
                ce_ids = [t.id for t in ce]
                ce_cur = ce[0].currency
                ce_tot = decimal_string(exact_sum(Decimal(t.amount) for t in ce))
                violations.append(
                    CompletenessViolationSpec(
                        code="COUNTERFACTUAL_FALSE_DISMISSAL",
                        field="disposition",
                        message=(
                            f"Refuted AUTO_DISPOSITION_NO_SAR: deterministic scan found unaddressed {direction} "
                            f"structuring cluster on account '{acct_id}' ({len(ce)} {ce_cur} "
                            f"events totaling {ce_tot} within {pol.structuring_window_seconds}s: {ce_ids})"
                        ),
                        expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                        observed=f"AUTO_DISPOSITION_NO_SAR despite {len(ce)} structuring events ({ce_tot})",
                    )
                )

    layering_ce = _find_layering_counterexample(subject_accts, ledger, pol)
    if layering_ce is not None:
        chain_ids = [t.id for t in layering_ce]
        violations.append(
            CompletenessViolationSpec(
                code="COUNTERFACTUAL_FALSE_DISMISSAL",
                field="disposition",
                message=(
                    f"Refuted AUTO_DISPOSITION_NO_SAR: deterministic chronological DFS found unaddressed "
                    f"{len(layering_ce)}-hop decaying transfer chain originating from {sorted(acct_set)}: {chain_ids}"
                ),
                expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                observed=f"AUTO_DISPOSITION_NO_SAR despite {len(layering_ce)}-hop chain {chain_ids}",
            )
        )

    sg_ce = _find_scatter_gather_counterexample(subject_accts, ledger, pol)
    if sg_ce is not None:
        sg_ids = [t.id for t in sg_ce]
        violations.append(
            CompletenessViolationSpec(
                code="COUNTERFACTUAL_FALSE_DISMISSAL",
                field="disposition",
                message=(
                    f"Refuted AUTO_DISPOSITION_NO_SAR: deterministic graph scan found unaddressed "
                    f"scatter-gather convergence originating from {sorted(acct_set)}: {sg_ids}"
                ),
                expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                observed=f"AUTO_DISPOSITION_NO_SAR despite scatter-gather cluster {sg_ids}",
            )
        )

    return violations
