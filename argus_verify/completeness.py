"""Completeness, Cherry-Picking Omission Detection & Counterfactual Auto-Disposition Refutation.

Addresses both false dismissals (31 U.S.C. § 5318(h)) and ungrounded defensive SAR over-filing
(FinCEN April 10, 2026 NPRM 91 FR 18704 / Wolfsberg 2025-2026 Principles):
  1. Materiality & Completeness Proof: prevents window-shrinking omissions (`declared_window_*`
     omitted -> full active subject-account span; truncated declared windows ->
     `WINDOW_TRUNCATION_OMISSION`) and rejects trivial waivers (`"x"`) via typed
     `ExclusionReasonCode` / `StructuredExclusion` validation.
  2. Temporal Ownership Hygiene: resolves subject accounts strictly via
     `ledger.active_relationships_in_window(...)` so expired/future owners never contaminate
     completeness or counterfactual attribution.
  3. Multi-Currency Fail-Closed Counterfactual Refutation: evaluates both USD-equivalent
     (`fx_rates_to_usd`) and high-unit native (`fx >= 1.0`) patterns, failing closed via
     `COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED` if the layering DFS cap is reached.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from decimal import ROUND_HALF_EVEN, Decimal, localcontext
from typing import Any

from .canonical import decimal_string, exact_sum, parse_non_negative_money, parse_utc_timestamp
from .ir_types import validate_exclusion_explanation
from .ledger import CanonicalLedger, TransactionRecord
from .proposer import NoThresholdBreachClaim, ProposedInvestigation, ReversalClearanceClaim

# Deterministic institutional USD reference rates across all 17 supported fiat/crypto/stablecoin tickers.
# Value = USD per 1 unit of currency, represented strictly as exact plain decimal strings.
DEFAULT_FX_RATES_TO_USD: dict[str, str] = {
    "AUD": "0.66",
    "BRL": "0.20",
    "BTC": "90000",
    "CAD": "0.73",
    "CHF": "1.13",
    "CNY": "0.14",
    "EUR": "1.08",
    "GBP": "1.27",
    "ILS": "0.27",
    "INR": "0.012",
    "JPY": "0.0067",
    "MXN": "0.058",
    "PYUSD": "1",
    "RUB": "0.011",
    "SAR": "0.2666",
    "USD": "1",
    "USDC": "1",
}

_USD_QUANT = Decimal("0.0000000001")


def convert_amount_to_usd_exact(
    amount: Decimal,
    currency: str,
    fx_rates_to_usd: Mapping[str, str] | None = None,
) -> Decimal | None:
    """Convert an exact Decimal amount to 10^-10-quantized USD equivalent using pinned FX reference rates."""
    cur = currency.strip().upper()
    if cur == "USD":
        return amount
    rates = fx_rates_to_usd if fx_rates_to_usd is not None else DEFAULT_FX_RATES_TO_USD
    rate_str = rates.get(cur)
    if rate_str is None:
        return None
    try:
        rate = Decimal(str(rate_str).strip())
    except Exception:
        return None
    if not rate.is_finite() or rate <= 0:
        return None
    with localcontext() as ctx:
        ctx.prec = 64
        scaled = (amount * rate).quantize(_USD_QUANT, rounding=ROUND_HALF_EVEN)
    return Decimal(decimal_string(scaled))


@dataclass(frozen=True)
class CompletenessPolicy:
    """Bounds governing acceptable unexplained omissions within an investigation window."""

    enabled: bool = True
    max_omitted_volume_ratio: Decimal = Decimal("0.05")
    max_omitted_absolute_amount: Decimal = Decimal("5000")
    check_reversals_in_window: bool = True
    require_exclusion_code_prefix: bool = False
    sar_outside_window_ratio_cap: Decimal = Decimal("0.20")


@dataclass(frozen=True)
class CounterfactualPolicy:
    """Deterministic refutation & anti-defensive-SAR bounds evaluated in pure-Python 4-dep mode."""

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
    max_dfs_expansions: int = 10_000
    fx_rates_to_usd: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_FX_RATES_TO_USD))
    min_untriggered_sar_usd: Decimal = Decimal("500")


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


@dataclass(frozen=True)
class LayeringSearchResult:
    """Result of bounded iterative DFS layering search (explicitly tracking budget exhaustion)."""

    path: list[TransactionRecord] | None
    budget_exceeded: bool = False
    expansions: int = 0


def _infer_ledger_activity_window(ledger: CanonicalLedger) -> tuple[datetime, datetime] | None:
    """Infer [min(event_at), max(event_at)] across eligible transactions (falling back to all txs)."""
    elig_dts = [
        parse_utc_timestamp(tx.event_at)
        for tid, tx in ledger.transactions.items()
        if ledger.eligibility(tid)[0]
    ]
    if elig_dts:
        return min(elig_dts), max(elig_dts)
    all_dts = [parse_utc_timestamp(tx.event_at) for tx in ledger.transactions.values()]
    if all_dts:
        return min(all_dts), max(all_dts)
    return None


def resolve_subject_accounts(
    subject_id: str,
    ledger: CanonicalLedger,
    *,
    window_start: datetime | str | None = None,
    window_end: datetime | str | None = None,
) -> list[str]:
    """Resolve subject accounts strictly within temporally active ownership intervals."""
    accts: set[str] = set()
    if subject_id in ledger.accounts:
        accts.add(subject_id)

    w_start: datetime | None = (
        parse_utc_timestamp(window_start) if isinstance(window_start, str) else window_start
    )
    w_end: datetime | None = (
        parse_utc_timestamp(window_end) if isinstance(window_end, str) else window_end
    )
    if w_start is not None and w_end is None:
        w_end = w_start
    elif w_end is not None and w_start is None:
        w_start = w_end

    if w_start is None or w_end is None:
        inferred = _infer_ledger_activity_window(ledger)
        if inferred is not None:
            w_start, w_end = inferred

    if w_start is not None and w_end is not None and w_start <= w_end:
        active_rels = ledger.active_relationships_in_window(w_start, w_end, entity_id=subject_id, inclusive_end=True)
        for rel in active_rels:
            if rel.account_id in ledger.accounts:
                accts.add(rel.account_id)
    else:
        for rel in ledger.relationships:
            if rel.entity_id == subject_id and rel.account_id in ledger.accounts:
                accts.add(rel.account_id)
    return sorted(accts)


def _subject_owns_account_at(
    subject_id: str,
    account_id: str | None,
    event_dt: datetime,
    ledger: CanonicalLedger,
    subject_acct_set: set[str],
) -> bool:
    if account_id is None or account_id not in subject_acct_set:
        return False
    if subject_id == account_id:
        return True
    if subject_id in ledger.entities:
        return subject_id in ledger.owners_at(account_id, event_dt)
    return True


def _effective_tx_cur_and_amount(
    tx: TransactionRecord,
    ledger: CanonicalLedger,
    subject_acct_set: set[str],
) -> tuple[str, Decimal]:
    if (
        tx.event_type == "FX_CONVERSION"
        and tx.fx_counter_currency
        and tx.fx_counter_amount
        and tx.target_account_id in subject_acct_set
        and tx.source_account_id not in subject_acct_set
    ):
        return tx.fx_counter_currency, ledger.net_counter_amount(tx.id) or Decimal("0")
    return tx.currency, ledger.net_amount(tx.id)


def check_material_completeness(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    policy: CompletenessPolicy | None = None,
) -> tuple[CompletenessReport, list[CompletenessViolationSpec]]:
    """Detect cherry-picking omissions, window truncation, and invalid `"x"` exclusion waivers."""
    pol = policy or CompletenessPolicy()
    violations: list[CompletenessViolationSpec] = []

    cited_set = set(proposal.cited_event_ids)
    structured_excl_by_id = {ex.event_id: ex for ex in proposal.structured_exclusions}

    # Validate every entry in excluded_event_explanations up-front so trivial "x" waivers always fail
    valid_explained_ids: set[str] = set(structured_excl_by_id.keys())
    for ex_tid, ex_text in sorted(proposal.excluded_event_explanations.items()):
        ok_ex, _, err_ex = validate_exclusion_explanation(
            ex_text,
            require_code_prefix=pol.require_exclusion_code_prefix,
        )
        if ok_ex:
            valid_explained_ids.add(ex_tid)
        else:
            violations.append(
                CompletenessViolationSpec(
                    code="INVALID_EXCLUSION_EXPLANATION",
                    field=f"excluded_event_explanations[{ex_tid}]",
                    message=(
                        f"Invalid exclusion waiver for event '{ex_tid}': {err_ex}"
                    ),
                    expected="Valid ExclusionReasonCode prefix + substantive rationale (>= 12 chars)",
                    observed=repr(ex_text[:80]),
                )
            )

    # Determine evaluation window:
    # - Explicit declared window when BOTH start & end are supplied
    # - Otherwise FULL active subject-account transaction span in ledger (NEVER [min(cited), max(cited)]!)
    window_declared = bool(proposal.declared_window_start_utc and proposal.declared_window_end_utc)
    start_dt: datetime | None = None
    end_dt: datetime | None = None
    all_ever_subject_accts = resolve_subject_accounts(proposal.subject_id, ledger)
    all_ever_subject_set = set(all_ever_subject_accts)

    if window_declared:
        assert proposal.declared_window_start_utc is not None
        assert proposal.declared_window_end_utc is not None
        start_dt = parse_utc_timestamp(proposal.declared_window_start_utc)
        end_dt = parse_utc_timestamp(proposal.declared_window_end_utc)
        if start_dt > end_dt:
            violations.append(
                CompletenessViolationSpec(
                    code="INVALID_DECLARED_WINDOW",
                    field="declared_window_start_utc",
                    message=(
                        f"Declared window start ({start_dt.isoformat()}) exceeds "
                        f"declared window end ({end_dt.isoformat()})"
                    ),
                    expected="declared_window_start_utc <= declared_window_end_utc",
                    observed=f"{start_dt.isoformat()} > {end_dt.isoformat()}",
                )
            )
            return (
                CompletenessReport(
                    window_start_utc=start_dt.isoformat(),
                    window_end_utc=end_dt.isoformat(),
                    subject_accounts=all_ever_subject_accts,
                    total_eligible_in_window=0,
                    cited_eligible_in_window=0,
                    explained_excluded_count=0,
                    unexplained_omitted_event_ids=[],
                    omitted_volume_by_currency={},
                    total_volume_by_currency={},
                    omitted_ratio_by_currency={},
                    material_omission_detected=True,
                ),
                violations,
            )
        subject_accts = resolve_subject_accounts(
            proposal.subject_id, ledger, window_start=start_dt, window_end=end_dt
        )
    else:
        subject_accts = all_ever_subject_accts

    subject_acct_set = set(subject_accts)

    # Gather ALL eligible transactions touching the subject's temporally owned accounts across full history
    # (`_subject_owns_account_at` strictly enforces exact `owners_at(aid, ev_dt)` per transaction).
    all_subject_eligible: list[tuple[TransactionRecord, datetime]] = []
    if all_ever_subject_set:
        for tx_id in sorted(ledger.transactions):
            elig, _ = ledger.eligibility(tx_id)
            if not elig:
                continue
            tx = ledger.transactions[tx_id]
            ev_dt = parse_utc_timestamp(tx.event_at)
            touches_src = _subject_owns_account_at(
                proposal.subject_id, tx.source_account_id, ev_dt, ledger, all_ever_subject_set
            )
            touches_dst = _subject_owns_account_at(
                proposal.subject_id, tx.target_account_id, ev_dt, ledger, all_ever_subject_set
            )
            if touches_src or touches_dst:
                all_subject_eligible.append((tx, ev_dt))

    if not window_declared:
        if all_subject_eligible:
            all_dts = [ev_dt for _, ev_dt in all_subject_eligible]
            start_dt = min(all_dts)
            end_dt = max(all_dts)
        else:
            cited_dts = [
                parse_utc_timestamp(ledger.transactions[eid].event_at)
                for eid in cited_set
                if ledger.eligibility(eid)[0]
            ]
            if cited_dts:
                start_dt = min(cited_dts)
                end_dt = max(cited_dts)

    if not pol.enabled or start_dt is None or end_dt is None or not all_ever_subject_set:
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
                material_omission_detected=len(violations) > 0,
            ),
            violations,
        )

    in_window_eligible: list[TransactionRecord] = []
    outside_window_eligible: list[TransactionRecord] = []
    for tx, ev_dt in all_subject_eligible:
        if start_dt <= ev_dt <= end_dt:
            in_window_eligible.append(tx)
        else:
            outside_window_eligible.append(tx)

    total_by_cur: dict[str, list[Decimal]] = {}
    omitted_by_cur: dict[str, list[Decimal]] = {}
    unexplained_ids: list[str] = []
    cited_in_win = 0
    explained_in_win = 0

    for tx in in_window_eligible:
        eff_cur, amt = _effective_tx_cur_and_amount(tx, ledger, subject_acct_set)
        total_by_cur.setdefault(eff_cur, []).append(amt)
        if tx.id in cited_set:
            cited_in_win += 1
        elif tx.id in valid_explained_ids:
            explained_in_win += 1
        else:
            unexplained_ids.append(tx.id)
            omitted_by_cur.setdefault(eff_cur, []).append(amt)

    total_vol_str = {c: decimal_string(exact_sum(v)) for c, v in sorted(total_by_cur.items())}
    omitted_vol_str = {c: decimal_string(exact_sum(v)) for c, v in sorted(omitted_by_cur.items())}
    omitted_ratio_str: dict[str, str] = {}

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
                        f"events: {unexplained_ids[:5]}) without valid structured exclusions"
                    ),
                    expected=f"<= {decimal_string(pol.max_omitted_volume_ratio)} ratio and <= {decimal_string(pol.max_omitted_absolute_amount)}",
                    observed=f"{cur} {decimal_string(om_sum)} ({omitted_ratio_str[cur]})",
                )
            )

    # Anti-window-truncation check when declared_window_* excludes material subject activity
    if window_declared and outside_window_eligible:
        cited_currencies: set[str] = set()
        for eid in cited_set:
            if ledger.eligibility(eid)[0]:
                tx_c = ledger.transactions[eid]
                c_eff, _ = _effective_tx_cur_and_amount(tx_c, ledger, all_ever_subject_set)
                cited_currencies.add(c_eff)

        full_by_cur: dict[str, list[Decimal]] = {}
        for tx, _ in all_subject_eligible:
            c_eff, amt = _effective_tx_cur_and_amount(tx, ledger, all_ever_subject_set)
            full_by_cur.setdefault(c_eff, []).append(amt)

        out_omitted_by_cur: dict[str, list[Decimal]] = {}
        out_unexplained_ids: list[str] = []
        for tx in outside_window_eligible:
            if tx.id in cited_set or tx.id in valid_explained_ids:
                continue
            c_eff, amt = _effective_tx_cur_and_amount(tx, ledger, all_ever_subject_set)
            out_omitted_by_cur.setdefault(c_eff, []).append(amt)
            out_unexplained_ids.append(tx.id)

        for cur, om_vals in sorted(out_omitted_by_cur.items()):
            om_sum = exact_sum(om_vals)
            full_tot = exact_sum(full_by_cur.get(cur, [om_sum]))
            ratio = (om_sum / full_tot) if full_tot > 0 else Decimal("1")
            if proposal.disposition == "AUTO_DISPOSITION_NO_SAR":
                exceeds = ratio > pol.max_omitted_volume_ratio or om_sum > pol.max_omitted_absolute_amount
            else:
                exceeds = (
                    cur in cited_currencies
                    and om_sum > pol.max_omitted_absolute_amount
                    and ratio > pol.sar_outside_window_ratio_cap
                )
            if exceeds:
                violations.append(
                    CompletenessViolationSpec(
                        code="WINDOW_TRUNCATION_OMISSION",
                        field="declared_window_start_utc",
                        message=(
                            f"Declared window [{start_dt.isoformat()}, {end_dt.isoformat()}] truncates "
                            f"material outside-window subject {cur} activity totaling {decimal_string(om_sum)} "
                            f"({decimal_string(ratio.quantize(Decimal('0.0001')))} of {decimal_string(full_tot)}; "
                            f"events: {out_unexplained_ids[:5]}) without structured exclusions"
                        ),
                        expected="Cover full material subject activity span or document structured exclusions",
                        observed=f"{cur} {decimal_string(om_sum)} outside declared window",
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
    ledger: CanonicalLedger | None = None,
) -> list[TransactionRecord] | None:
    """Two-pointer exact chronological scan finding sub-threshold structuring in native or USD-equiv space."""
    def _amt(t: TransactionRecord) -> Decimal:
        return ledger.net_amount(t.id) if ledger is not None else Decimal(t.amount)

    buckets: dict[str, list[TransactionRecord]] = {}
    if pol.structuring_currency is not None and pol.structuring_currency != "USD":
        for tx in txs:
            if tx.currency == pol.structuring_currency and pol.structuring_min_amount <= _amt(tx) <= pol.structuring_max_amount:
                buckets.setdefault(tx.currency, []).append(tx)
    else:
        # Check USD-equivalent scaling across all currencies AND native [min, max] for currencies with fx_rate >= 1.0
        for tx in txs:
            native_amt = _amt(tx)
            rate_str = pol.fx_rates_to_usd.get(tx.currency)
            rate = Decimal(rate_str) if rate_str is not None else None
            if tx.currency == "USD":
                if pol.structuring_min_amount <= native_amt <= pol.structuring_max_amount:
                    buckets.setdefault("USD", []).append(tx)
                    buckets.setdefault("USD_EQUIV", []).append(tx)
            else:
                if rate is not None and rate >= Decimal("1"):
                    if pol.structuring_min_amount <= native_amt <= pol.structuring_max_amount:
                        buckets.setdefault(tx.currency, []).append(tx)
                usd_amt = convert_amount_to_usd_exact(native_amt, tx.currency, pol.fx_rates_to_usd)
                if usd_amt is not None and pol.structuring_min_amount <= usd_amt <= pol.structuring_max_amount:
                    buckets.setdefault("USD_EQUIV", []).append(tx)

    for cur in sorted(buckets):
        qual = buckets[cur]
        qual.sort(key=lambda t: (parse_utc_timestamp(t.event_at), t.id))
        right = 0
        for left, first in enumerate(qual):
            t_left = parse_utc_timestamp(first.event_at).timestamp()
            while (
                right < len(qual)
                and (parse_utc_timestamp(qual[right].event_at).timestamp() - t_left) <= pol.structuring_window_seconds
            ):
                right += 1
            if right - left >= pol.structuring_min_count:
                return qual[left:right]
    return None


def _find_layering_counterexample_with_status(
    start_accounts: list[str],
    ledger: CanonicalLedger,
    pol: CounterfactualPolicy,
    *,
    currency_filter: str | None = None,
    use_usd_equiv: bool = False,
    subject_id: str | None = None,
) -> LayeringSearchResult:
    """Deterministic iterative DFS with explicit fail-closed search-budget tracking."""
    outgoing: dict[str, list[TransactionRecord]] = {}
    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if tx.event_type in ("TRANSFER", "FX_CONVERSION") and tx.source_account_id and tx.target_account_id:
            outgoing.setdefault(tx.source_account_id, []).append(tx)

    def _edge_in_amt(tx: TransactionRecord) -> Decimal | None:
        raw = ledger.net_amount(tx.id)
        if not use_usd_equiv:
            return raw
        return convert_amount_to_usd_exact(raw, tx.currency, pol.fx_rates_to_usd)

    def _edge_out_cur_and_amt(tx: TransactionRecord) -> tuple[str, Decimal | None]:
        if tx.event_type == "FX_CONVERSION" and tx.fx_counter_currency and tx.fx_counter_amount:
            c_amt = ledger.net_counter_amount(tx.id)
            if c_amt is not None and c_amt > 0:
                if not use_usd_equiv:
                    return tx.fx_counter_currency, c_amt
                c_usd = convert_amount_to_usd_exact(c_amt, tx.fx_counter_currency, pol.fx_rates_to_usd)
                if c_usd is not None:
                    return "USD_EQUIV", c_usd
        raw = ledger.net_amount(tx.id)
        if not use_usd_equiv:
            return tx.currency, raw
        return "USD_EQUIV", convert_amount_to_usd_exact(raw, tx.currency, pol.fx_rates_to_usd)

    start_acct_set = set(start_accounts)
    total_expansions = 0
    for start in start_accounts:
        stack: list[tuple[str, list[TransactionRecord], frozenset[str]]] = [
            (start, [], frozenset({start}))
        ]
        expansions = 0
        while stack and expansions < pol.max_dfs_expansions:
            expansions += 1
            total_expansions += 1
            curr, path, visited = stack.pop()
            if len(path) >= pol.layering_min_hops:
                return LayeringSearchResult(path=path, budget_exceeded=False, expansions=total_expansions)
            if len(path) >= pol.layering_max_depth:
                continue
            prev = path[-1] if path else None
            prev_out_cur, prev_out_amt = _edge_out_cur_and_amt(prev) if prev is not None else (None, None)
            for nxt in reversed(outgoing.get(curr, ())):
                dst = nxt.target_account_id
                if dst is None or (dst in visited and not (dst == start and len(path) + 1 >= pol.layering_min_hops)):
                    continue
                if prev is None and currency_filter is not None and nxt.currency != currency_filter:
                    continue
                if prev is None and subject_id is not None:
                    if not _subject_owns_account_at(
                        subject_id, curr, parse_utc_timestamp(nxt.event_at), ledger, start_acct_set
                    ):
                        continue
                nxt_amt = _edge_in_amt(nxt)
                if nxt_amt is None or nxt_amt <= 0:
                    continue
                if prev is None and pol.layering_min_amount > 0 and nxt_amt < pol.layering_min_amount:
                    continue
                if prev is not None:
                    if not use_usd_equiv and nxt.currency != prev_out_cur:
                        continue
                    dt_gap = (parse_utc_timestamp(nxt.event_at) - parse_utc_timestamp(prev.event_at)).total_seconds()
                    if not (0 <= dt_gap <= pol.layering_max_hop_delay_seconds):
                        continue
                    if prev_out_amt is None or prev_out_amt <= 0:
                        continue
                    decay = (prev_out_amt - nxt_amt) / prev_out_amt
                    if not (pol.layering_decay_min <= decay <= pol.layering_decay_max):
                        continue
                stack.append((dst, [*path, nxt], visited | {dst}))
        if stack:
            return LayeringSearchResult(path=None, budget_exceeded=True, expansions=total_expansions)
    return LayeringSearchResult(path=None, budget_exceeded=False, expansions=total_expansions)


def _find_layering_counterexample(
    start_accounts: list[str],
    ledger: CanonicalLedger,
    pol: CounterfactualPolicy,
    *,
    currency_filter: str | None = None,
    use_usd_equiv: bool = False,
    subject_id: str | None = None,
) -> list[TransactionRecord] | None:
    """Deterministic iterative DFS finding any chronological decaying multi-hop transfer path."""
    return _find_layering_counterexample_with_status(
        start_accounts,
        ledger,
        pol,
        currency_filter=currency_filter,
        use_usd_equiv=use_usd_equiv,
        subject_id=subject_id,
    ).path


def _find_scatter_gather_counterexample(
    start_accounts: list[str],
    ledger: CanonicalLedger,
    pol: CounterfactualPolicy,
    *,
    currency_filter: str | None = None,
    use_usd_equiv: bool = False,
    subject_id: str | None = None,
) -> list[TransactionRecord] | None:
    """Detect converging 2-hop scatter-gather layering (start -> multiple mids -> same collector)."""
    outgoing: dict[str, list[TransactionRecord]] = {}
    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if tx.event_type in ("TRANSFER", "FX_CONVERSION") and tx.source_account_id and tx.target_account_id:
            outgoing.setdefault(tx.source_account_id, []).append(tx)

    def _edge_in_amt(tx: TransactionRecord) -> Decimal | None:
        raw = ledger.net_amount(tx.id)
        if not use_usd_equiv:
            return raw
        return convert_amount_to_usd_exact(raw, tx.currency, pol.fx_rates_to_usd)

    def _edge_out_cur_and_amt(tx: TransactionRecord) -> tuple[str, Decimal | None]:
        if tx.event_type == "FX_CONVERSION" and tx.fx_counter_currency and tx.fx_counter_amount:
            c_amt = ledger.net_counter_amount(tx.id)
            if c_amt is not None and c_amt > 0:
                if not use_usd_equiv:
                    return tx.fx_counter_currency, c_amt
                c_usd = convert_amount_to_usd_exact(c_amt, tx.fx_counter_currency, pol.fx_rates_to_usd)
                if c_usd is not None:
                    return "USD_EQUIV", c_usd
        raw = ledger.net_amount(tx.id)
        if not use_usd_equiv:
            return tx.currency, raw
        return "USD_EQUIV", convert_amount_to_usd_exact(raw, tx.currency, pol.fx_rates_to_usd)

    start_acct_set = set(start_accounts)
    for start in start_accounts:
        convergences: dict[tuple[str, str], dict[str, tuple[TransactionRecord, TransactionRecord]]] = {}
        for tx1 in outgoing.get(start, ()):
            if currency_filter is not None and tx1.currency != currency_filter:
                continue
            mid = tx1.target_account_id
            if not mid or mid == start:
                continue
            t1 = parse_utc_timestamp(tx1.event_at)
            if subject_id is not None and not _subject_owns_account_at(
                subject_id, start, t1, ledger, start_acct_set
            ):
                continue
            a1_in = _edge_in_amt(tx1)
            if a1_in is None or a1_in <= 0:
                continue
            if pol.scatter_gather_min_amount > 0 and a1_in < pol.scatter_gather_min_amount:
                continue
            out1_cur, a1_out = _edge_out_cur_and_amt(tx1)
            if a1_out is None or a1_out <= 0:
                continue
            for tx2 in outgoing.get(mid, ()):
                collector = tx2.target_account_id
                if not collector or collector in (start, mid):
                    continue
                if not use_usd_equiv and tx2.currency != out1_cur:
                    continue
                dt_gap = (parse_utc_timestamp(tx2.event_at) - t1).total_seconds()
                if not (0 <= dt_gap <= pol.layering_max_hop_delay_seconds):
                    continue
                a2 = _edge_in_amt(tx2)
                if a2 is None or a2 <= 0:
                    continue
                decay = (a1_out - a2) / a1_out
                if not (pol.layering_decay_min <= decay <= pol.layering_decay_max):
                    continue
                cur_key = "USD_EQUIV" if use_usd_equiv else out1_cur
                bucket = convergences.setdefault((collector, cur_key), {})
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
    *,
    check_autonomous_refutation: bool = True,
) -> list[CompletenessViolationSpec]:
    """Verify negative/clearance claims, refute unsafe NO_SAR dismissals, and guard pure-Python defensive SARs."""
    pol = policy or CounterfactualPolicy()
    violations: list[CompletenessViolationSpec] = []

    # 1. Always verify explicit NO_THRESHOLD_BREACH and REVERSAL_CLEARANCE claims (for ANY disposition)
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
                if tx.source_account_id not in acct_set and tx.target_account_id not in acct_set:
                    continue
                ev_dt = parse_utc_timestamp(tx.event_at)
                if not (start_dt <= ev_dt <= end_dt):
                    continue
                if tx.currency == claim.currency:
                    matched_amts.append(ledger.net_amount(tx_id))
                    matched_ids.append(tx.id)
                elif (
                    tx.event_type == "FX_CONVERSION"
                    and tx.fx_counter_currency == claim.currency
                    and tx.target_account_id in acct_set
                ):
                    c_amt = ledger.net_counter_amount(tx_id)
                    if c_amt is not None:
                        matched_amts.append(c_amt)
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

    if not pol.enabled or not check_autonomous_refutation:
        return violations

    subject_accts = resolve_subject_accounts(
        proposal.subject_id,
        ledger,
        window_start=proposal.declared_window_start_utc,
        window_end=proposal.declared_window_end_utc,
    )

    # 2. Pure-Python anti-defensive-SAR materiality check on SAR_ESCALATION_DRAFT (when no BankPolicyPack is active)
    if proposal.disposition == "SAR_ESCALATION_DRAFT" and pol.min_untriggered_sar_usd > 0:
        has_qualitative_hole = any(h.qualifies_for_qualitative_sar_override for h in proposal.typed_holes)
        if not has_qualitative_hole:
            cited_usd_amts: list[Decimal] = []
            for eid in sorted(set(proposal.cited_event_ids)):
                if not ledger.eligibility(eid)[0]:
                    continue
                tx = ledger.transactions[eid]
                usd_val = convert_amount_to_usd_exact(ledger.net_amount(eid), tx.currency, pol.fx_rates_to_usd)
                if usd_val is not None:
                    cited_usd_amts.append(usd_val)
            cited_usd_total = exact_sum(cited_usd_amts)
            if cited_usd_total < pol.min_untriggered_sar_usd:
                has_pattern = False
                if subject_accts:
                    subj_acct_set = set(subject_accts)
                    for acct_id in subject_accts:
                        incoming = [
                            tx for tx_id, tx in sorted(ledger.transactions.items())
                            if ledger.eligibility(tx_id)[0]
                            and tx.target_account_id == acct_id
                            and _subject_owns_account_at(
                                proposal.subject_id, acct_id, parse_utc_timestamp(tx.event_at), ledger, subj_acct_set
                            )
                        ]
                        outgoing = [
                            tx for tx_id, tx in sorted(ledger.transactions.items())
                            if ledger.eligibility(tx_id)[0]
                            and tx.source_account_id == acct_id
                            and _subject_owns_account_at(
                                proposal.subject_id, acct_id, parse_utc_timestamp(tx.event_at), ledger, subj_acct_set
                            )
                        ]
                        if (
                            _find_structuring_counterexample(incoming, pol, ledger) is not None
                            or _find_structuring_counterexample(outgoing, pol, ledger) is not None
                        ):
                            has_pattern = True
                            break
                    if not has_pattern:
                        lr = _find_layering_counterexample_with_status(
                            subject_accts, ledger, pol, subject_id=proposal.subject_id
                        )
                        if lr.path is None and not lr.budget_exceeded:
                            lr = _find_layering_counterexample_with_status(
                                subject_accts, ledger, pol, use_usd_equiv=True, subject_id=proposal.subject_id
                            )
                        sg = _find_scatter_gather_counterexample(
                            subject_accts, ledger, pol, subject_id=proposal.subject_id
                        )
                        if sg is None:
                            sg = _find_scatter_gather_counterexample(
                                subject_accts, ledger, pol, use_usd_equiv=True, subject_id=proposal.subject_id
                            )
                        has_pattern = lr.path is not None or sg is not None
                if not has_pattern:
                    violations.append(
                        CompletenessViolationSpec(
                            code="UNGROUNDED_DEFENSIVE_SAR",
                            field="disposition",
                            message=(
                                f"Rejected ungrounded defensive SAR_ESCALATION_DRAFT: cited USD-equivalent "
                                f"volume ({decimal_string(cited_usd_total)}) is below materiality floor "
                                f"{decimal_string(pol.min_untriggered_sar_usd)} with zero detected AML pattern "
                                f"and no qualitative MLRO TypedHole (31 CFR 1020.320(a)(2) / 91 FR 18704)"
                            ),
                            expected="Trigger policy/typology threshold or attach qualitative MLRO TypedHole",
                            observed=f"SAR_ESCALATION_DRAFT with USD_EQUIV {decimal_string(cited_usd_total)}",
                        )
                    )
        return violations

    # 3. Exhaustive Counterfactual Refutation on autonomous NO-SAR dismissals
    if proposal.disposition != "AUTO_DISPOSITION_NO_SAR":
        return violations
    if not subject_accts:
        return violations
    acct_set = set(subject_accts)

    for acct_id in subject_accts:
        incoming = [
            tx for tx_id, tx in sorted(ledger.transactions.items())
            if ledger.eligibility(tx_id)[0]
            and tx.target_account_id == acct_id
            and _subject_owns_account_at(
                proposal.subject_id, acct_id, parse_utc_timestamp(tx.event_at), ledger, acct_set
            )
        ]
        outgoing = [
            tx for tx_id, tx in sorted(ledger.transactions.items())
            if ledger.eligibility(tx_id)[0]
            and tx.source_account_id == acct_id
            and _subject_owns_account_at(
                proposal.subject_id, acct_id, parse_utc_timestamp(tx.event_at), ledger, acct_set
            )
        ]
        for direction, evs in (("FAN_IN", incoming), ("FAN_OUT", outgoing)):
            ce = _find_structuring_counterexample(evs, pol, ledger)
            if ce is not None:
                ce_ids = [t.id for t in ce]
                ce_cur = ce[0].currency
                ce_tot = decimal_string(exact_sum(ledger.net_amount(t.id) for t in ce))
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

    layering_res = _find_layering_counterexample_with_status(
        subject_accts, ledger, pol, subject_id=proposal.subject_id
    )
    if layering_res.path is not None:
        chain_ids = [t.id for t in layering_res.path]
        violations.append(
            CompletenessViolationSpec(
                code="COUNTERFACTUAL_FALSE_DISMISSAL",
                field="disposition",
                message=(
                    f"Refuted AUTO_DISPOSITION_NO_SAR: deterministic chronological DFS found unaddressed "
                    f"{len(layering_res.path)}-hop decaying transfer chain originating from {sorted(acct_set)}: {chain_ids}"
                ),
                expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                observed=f"AUTO_DISPOSITION_NO_SAR despite {len(layering_res.path)}-hop chain {chain_ids}",
            )
        )
    elif layering_res.budget_exceeded:
        violations.append(
            CompletenessViolationSpec(
                code="COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED",
                field="disposition",
                message=(
                    f"Fail-closed: chronological layering DFS hit expansion cap ({pol.max_dfs_expansions}) "
                    f"without exhausting graph from {sorted(acct_set)}; cannot certify AUTO_DISPOSITION_NO_SAR"
                ),
                expected="ESCALATE_HUMAN_REVIEW",
                observed=f"DFS budget exhausted at {layering_res.expansions} expansions",
            )
        )
    else:
        # Also evaluate USD-equivalent layering when native check found no path (catches cross-currency/BTC chains)
        layering_usd = _find_layering_counterexample_with_status(
            subject_accts, ledger, pol, use_usd_equiv=True, subject_id=proposal.subject_id
        )
        if layering_usd.path is not None:
            chain_ids = [t.id for t in layering_usd.path]
            violations.append(
                CompletenessViolationSpec(
                    code="COUNTERFACTUAL_FALSE_DISMISSAL",
                    field="disposition",
                    message=(
                        f"Refuted AUTO_DISPOSITION_NO_SAR: USD-equivalent chronological DFS found unaddressed "
                        f"{len(layering_usd.path)}-hop decaying transfer chain from {sorted(acct_set)}: {chain_ids}"
                    ),
                    expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                    observed=f"AUTO_DISPOSITION_NO_SAR despite {len(layering_usd.path)}-hop chain {chain_ids}",
                )
            )
        elif layering_usd.budget_exceeded:
            violations.append(
                CompletenessViolationSpec(
                    code="COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED",
                    field="disposition",
                    message=(
                        f"Fail-closed: USD-equivalent layering DFS hit expansion cap ({pol.max_dfs_expansions}) "
                        f"without exhausting graph from {sorted(acct_set)}; cannot certify AUTO_DISPOSITION_NO_SAR"
                    ),
                    expected="ESCALATE_HUMAN_REVIEW",
                    observed=f"DFS budget exhausted at {layering_usd.expansions} expansions",
                )
            )

    sg_ce = _find_scatter_gather_counterexample(
        subject_accts, ledger, pol, subject_id=proposal.subject_id
    )
    if sg_ce is None:
        sg_ce = _find_scatter_gather_counterexample(
            subject_accts, ledger, pol, use_usd_equiv=True, subject_id=proposal.subject_id
        )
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
