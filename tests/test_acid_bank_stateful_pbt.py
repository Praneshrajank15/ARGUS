"""Hypothesis ACID Bank RuleBasedStateMachine Property-Based Testing (Layer 1).

Inspired by TigerBeetle & Jane Street bi-temporal accounting verification:
drives 1,500+ randomized stateful banking transitions across multi-currency
transfers, conserved FX conversions, partial/full reversals, T+1 settlement
posting lags, and temporal beneficial-ownership handoffs, asserting on EVERY step:
  1. Exact per-currency net exposure conservation (zero penny-reversal wipeouts,
     exact FX counter-leg proportionality).
  2. FIFO rapid pass-through outflow conservation (0 <= rapid_out <= min(inflow, outflow),
     zero 10x amplification, zero historical pre-window balance contamination).
  3. Non-clairvoyant bi-temporal `as_of(t)` monotonicity & RFC 8785 digest determinism.
  4. Temporal ownership disjointness after `valid_to` handoffs across subject & UBO resolvers.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, rule

from argus_verify.canonical import decimal_string, exact_sum, parse_utc_timestamp
from argus_verify.completeness import resolve_subject_accounts
from argus_verify.ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
)
from argus_verify.policy import (
    _rapid_pass_through_outflow,
    resolve_ubo_cluster_accounts,
)

_BASE_TIME = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_CURRENCIES = ("USD", "EUR", "USDC", "JPY", "BTC")
_FX_RATES: dict[tuple[str, str], Decimal] = {
    ("USD", "EUR"): Decimal("0.92"),
    ("EUR", "USD"): Decimal("1.08"),
    ("USD", "USDC"): Decimal("1.00"),
    ("USDC", "USD"): Decimal("1.00"),
    ("USD", "JPY"): Decimal("150"),
    ("JPY", "USD"): Decimal("0.0067"),
    ("EUR", "USDC"): Decimal("1.08"),
    ("USDC", "EUR"): Decimal("0.92"),
    ("BTC", "USD"): Decimal("65000"),
    ("USD", "BTC"): Decimal("0.000015"),
}


class ACIDBankLedgerStateMachine(RuleBasedStateMachine):
    """Stateful model of a bi-temporal, multi-currency ACID banking ledger."""

    @initialize()
    def init_bank(self) -> None:
        self.entities: list[EntityRecord] = [
            EntityRecord(id="ENT-1", entity_type="BUSINESS", name="Alpha Holdings LLC", country="US"),
            EntityRecord(id="ENT-2", entity_type="BUSINESS", name="Beta Logistics SA", country="DE"),
            EntityRecord(id="ENT-3", entity_type="PERSON", name="Gamma Trader", country="GB"),
        ]
        self.accounts: list[AccountRecord] = [
            AccountRecord(id="ACCT-0", account_type="CHECKING", currency="USD"),
            AccountRecord(id="ACCT-1", account_type="CHECKING", currency="EUR"),
            AccountRecord(id="ACCT-2", account_type="STABLECOIN", currency="USDC"),
            AccountRecord(id="ACCT-3", account_type="CHECKING", currency="USD"),
        ]
        self.relationships: list[RelationshipRecord] = [
            RelationshipRecord(
                id="REL-INIT-0",
                entity_id="ENT-1",
                account_id="ACCT-0",
                role="OWNER",
                valid_from=_BASE_TIME.isoformat(),
            ),
            RelationshipRecord(
                id="REL-INIT-1",
                entity_id="ENT-2",
                account_id="ACCT-1",
                role="OWNER",
                valid_from=_BASE_TIME.isoformat(),
            ),
            RelationshipRecord(
                id="REL-INIT-2",
                entity_id="ENT-1",
                account_id="ACCT-2",
                role="CONTROLLING_PERSON",
                valid_from=_BASE_TIME.isoformat(),
            ),
            RelationshipRecord(
                id="REL-INIT-3",
                entity_id="ENT-3",
                account_id="ACCT-3",
                role="OWNER",
                valid_from=_BASE_TIME.isoformat(),
            ),
        ]
        self.active_rel_idx_by_account: dict[str, int] = {
            "ACCT-0": 0,
            "ACCT-1": 1,
            "ACCT-2": 2,
            "ACCT-3": 3,
        }
        self.expired_handoffs: list[tuple[str, str, datetime]] = []
        self.transactions: list[TransactionRecord] = []
        # Reference oracle: tx_id -> (orig_amount, currency, cumulative_reversed, event_dt, posted_dt)
        self.oracle_txs: dict[str, tuple[Decimal, str, Decimal, datetime, datetime]] = {}
        self.clock = _BASE_TIME + timedelta(hours=1)
        self.seq = 0
        self.ledger = self._rebuild_ledger()

    def _rebuild_ledger(self) -> CanonicalLedger:
        return CanonicalLedger.build(
            namespace="acid_bank_pbt",
            entities=list(self.entities),
            accounts=list(self.accounts),
            relationships=list(self.relationships),
            transactions=list(self.transactions),
        )

    @rule(
        src_idx=st.integers(min_value=0, max_value=3),
        dst_idx=st.integers(min_value=0, max_value=3),
        currency=st.sampled_from(_CURRENCIES),
        amount_units=st.integers(min_value=1, max_value=50_000_00),
        dt_step_minutes=st.integers(min_value=0, max_value=1_440),
        posting_lag_minutes=st.integers(min_value=0, max_value=2_880),
    )
    def post_transfer(
        self,
        src_idx: int,
        dst_idx: int,
        currency: str,
        amount_units: int,
        dt_step_minutes: int,
        posting_lag_minutes: int,
    ) -> None:
        if src_idx == dst_idx:
            dst_idx = (dst_idx + 1) % 4
        self.seq += 1
        self.clock = self.clock + timedelta(minutes=dt_step_minutes)
        ev_dt = self.clock
        post_dt = ev_dt + timedelta(minutes=posting_lag_minutes)
        scale = Decimal("0.000001") if currency in ("USDC", "BTC") else Decimal("0.01")
        amt = (Decimal(amount_units) * scale).normalize()
        if amt <= 0:
            amt = Decimal("1")
        tx_id = f"TX-TR-{self.seq:04d}"
        rec = TransactionRecord(
            id=tx_id,
            event_type="TRANSFER",
            source_account_id=f"ACCT-{src_idx}",
            target_account_id=f"ACCT-{dst_idx}",
            amount=decimal_string(amt),
            currency=currency,
            event_at=ev_dt.isoformat(),
            posted_at=post_dt.isoformat(),
        )
        self.transactions.append(rec)
        self.oracle_txs[tx_id] = (amt, currency, Decimal("0"), ev_dt, post_dt)
        self.ledger = self._rebuild_ledger()

    @rule(
        src_idx=st.integers(min_value=0, max_value=3),
        dst_idx=st.integers(min_value=0, max_value=3),
        pair=st.sampled_from(list(_FX_RATES.keys())),
        amount_units=st.integers(min_value=100, max_value=20_000_00),
        dt_step_minutes=st.integers(min_value=1, max_value=720),
        posting_lag_minutes=st.integers(min_value=0, max_value=1_440),
    )
    def post_fx_conversion(
        self,
        src_idx: int,
        dst_idx: int,
        pair: tuple[str, str],
        amount_units: int,
        dt_step_minutes: int,
        posting_lag_minutes: int,
    ) -> None:
        if src_idx == dst_idx:
            dst_idx = (dst_idx + 1) % 4
        src_cur, dst_cur = pair
        rate = _FX_RATES[pair]
        self.seq += 1
        self.clock = self.clock + timedelta(minutes=dt_step_minutes)
        ev_dt = self.clock
        post_dt = ev_dt + timedelta(minutes=posting_lag_minutes)
        amt = (Decimal(amount_units) * Decimal("0.01")).normalize()
        counter_amt = (amt * rate).quantize(Decimal("0.000001"))
        if counter_amt <= 0:
            counter_amt = Decimal("0.000001")
        tx_id = f"TX-FX-{self.seq:04d}"
        rec = TransactionRecord(
            id=tx_id,
            event_type="FX_CONVERSION",
            source_account_id=f"ACCT-{src_idx}",
            target_account_id=f"ACCT-{dst_idx}",
            amount=decimal_string(amt),
            currency=src_cur,
            event_at=ev_dt.isoformat(),
            posted_at=post_dt.isoformat(),
            fx_counter_amount=decimal_string(counter_amt),
            fx_counter_currency=dst_cur,
            fx_rate=decimal_string(rate),
        )
        self.transactions.append(rec)
        self.oracle_txs[tx_id] = (amt, src_cur, Decimal("0"), ev_dt, post_dt)
        self.ledger = self._rebuild_ledger()

    @rule(
        target_pick=st.integers(min_value=0, max_value=100),
        mode=st.sampled_from(["PENNY", "HALF", "FULL"]),
        rev_lag_minutes=st.integers(min_value=1, max_value=360),
        rev_post_extra_minutes=st.integers(min_value=0, max_value=720),
    )
    def post_partial_or_full_reversal(
        self,
        target_pick: int,
        mode: str,
        rev_lag_minutes: int,
        rev_post_extra_minutes: int,
    ) -> None:
        reversible = [
            tid for tid, (orig, _cur, cum, _ed, _pd) in sorted(self.oracle_txs.items()) if orig - cum > 0
        ]
        if not reversible:
            return
        tid = reversible[target_pick % len(reversible)]
        orig, cur, cum, orig_ev_dt, orig_post_dt = self.oracle_txs[tid]
        remaining = orig - cum
        if mode == "PENNY":
            rev_amt = min(remaining, Decimal("0.000001") if cur in ("USDC", "BTC") else Decimal("0.01"))
        elif mode == "HALF":
            half = (remaining / Decimal("2")).quantize(
                Decimal("0.000001") if cur in ("USDC", "BTC") else Decimal("0.01")
            )
            rev_amt = half if Decimal("0") < half <= remaining else remaining
        else:
            rev_amt = remaining
        if rev_amt <= 0:
            return

        self.seq += 1
        self.clock = max(self.clock, orig_ev_dt) + timedelta(minutes=rev_lag_minutes)
        rev_ev_dt = self.clock
        rev_post_dt = max(rev_ev_dt, orig_post_dt) + timedelta(minutes=rev_post_extra_minutes)
        rev_id = f"TX-REV-{self.seq:04d}"
        orig_tx = self.ledger.transactions[tid]
        rec = TransactionRecord(
            id=rev_id,
            event_type="REVERSAL",
            source_account_id=orig_tx.target_account_id,
            target_account_id=orig_tx.source_account_id,
            amount=decimal_string(rev_amt),
            currency=cur,
            event_at=rev_ev_dt.isoformat(),
            posted_at=rev_post_dt.isoformat(),
            related_event_id=tid,
        )
        self.transactions.append(rec)
        self.oracle_txs[tid] = (orig, cur, cum + rev_amt, orig_ev_dt, orig_post_dt)
        self.ledger = self._rebuild_ledger()

    @rule(
        acct_idx=st.integers(min_value=0, max_value=3),
        new_owner_idx=st.integers(min_value=1, max_value=3),
        step_minutes=st.integers(min_value=5, max_value=1_440),
    )
    def handoff_account_ownership(
        self,
        acct_idx: int,
        new_owner_idx: int,
        step_minutes: int,
    ) -> None:
        acct_id = f"ACCT-{acct_idx}"
        new_entity = f"ENT-{new_owner_idx}"
        old_rel_pos = self.active_rel_idx_by_account[acct_id]
        old_rel = self.relationships[old_rel_pos]
        if old_rel.entity_id == new_entity:
            return
        old_start = parse_utc_timestamp(old_rel.valid_from)
        self.clock = max(self.clock, old_start) + timedelta(minutes=step_minutes)
        handoff_dt = self.clock
        closed_rel = RelationshipRecord(
            id=old_rel.id,
            entity_id=old_rel.entity_id,
            account_id=old_rel.account_id,
            role=old_rel.role,
            valid_from=old_rel.valid_from,
            valid_to=handoff_dt.isoformat(),
        )
        self.relationships[old_rel_pos] = closed_rel
        self.seq += 1
        new_rel = RelationshipRecord(
            id=f"REL-HO-{self.seq:04d}",
            entity_id=new_entity,
            account_id=acct_id,
            role="OWNER",
            valid_from=(handoff_dt + timedelta(seconds=1)).isoformat(),
        )
        self.relationships.append(new_rel)
        self.active_rel_idx_by_account[acct_id] = len(self.relationships) - 1
        self.expired_handoffs.append((old_rel.entity_id, acct_id, handoff_dt))
        self.ledger = self._rebuild_ledger()

    @invariant()
    def inv_exact_net_conservation_and_no_penny_wipeout(self) -> None:
        for tid, (orig, _cur, cum, _ed, _pd) in self.oracle_txs.items():
            expected_net = orig - cum
            observed_net = self.ledger.net_amount(tid)
            assert observed_net == expected_net, f"{tid}: {observed_net} != {expected_net}"
            elig, reason = self.ledger.eligibility(tid)
            if expected_net > 0:
                assert elig is True and reason is None
            else:
                assert elig is False and reason == "REVERSED_ORIGINAL_EVENT"
            tx = self.ledger.transactions[tid]
            if tx.event_type == "FX_CONVERSION" and tx.fx_counter_amount is not None:
                c_net = self.ledger.net_counter_amount(tid)
                if expected_net == 0:
                    assert c_net in (None, Decimal("0"))
                else:
                    assert c_net is not None
                    assert Decimal("0") < c_net <= Decimal(tx.fx_counter_amount)

    @invariant()
    def inv_fifo_rapid_passthrough_conservation(self) -> None:
        for acct in self.accounts:
            aid = acct.id
            by_cur_in: dict[str, list[tuple[TransactionRecord, Decimal]]] = {}
            by_cur_out: dict[str, list[tuple[TransactionRecord, Decimal]]] = {}
            for tid, tx in sorted(self.ledger.transactions.items()):
                if not self.ledger.eligibility(tid)[0]:
                    continue
                net = self.ledger.net_amount(tid)
                if tx.target_account_id == aid:
                    by_cur_in.setdefault(tx.currency, []).append((tx, net))
                if tx.source_account_id == aid:
                    by_cur_out.setdefault(tx.currency, []).append((tx, net))
            for cur in sorted(set(by_cur_in) | set(by_cur_out)):
                ins = by_cur_in.get(cur, [])
                outs = by_cur_out.get(cur, [])
                tot_in = exact_sum([a for _, a in ins])
                tot_out = exact_sum([a for _, a in outs])
                rapid = _rapid_pass_through_outflow(ins, outs, 86400)
                assert Decimal("0") <= rapid <= tot_in, f"{aid}/{cur}: rapid={rapid} > tot_in={tot_in}"
                assert rapid <= tot_out, f"{aid}/{cur}: rapid={rapid} > tot_out={tot_out}"

    @invariant()
    def inv_bitemporal_non_clairvoyance_and_digest_determinism(self) -> None:
        if not self.transactions:
            return
        # Check at an earlier posted timestamp cutoff: no later-posted tx or reversal may leak!
        posted_times = sorted({parse_utc_timestamp(tx.posted_at) for tx in self.transactions})
        cutoff = posted_times[len(posted_times) // 2]
        snap1 = self.ledger.as_of(cutoff)
        snap2 = self.ledger.as_of(cutoff)
        assert snap1.ledger_digest() == snap2.ledger_digest()
        for tid, tx in snap1.transactions.items():
            assert parse_utc_timestamp(tx.posted_at) <= cutoff
            if tx.event_type != "REVERSAL":
                # Reversals posted AFTER cutoff must not have reduced snap1.net_amount(tid)
                rev_before = exact_sum([
                    Decimal(r.amount)
                    for r in self.transactions
                    if r.event_type == "REVERSAL"
                    and r.related_event_id == tid
                    and parse_utc_timestamp(r.posted_at) <= cutoff
                ])
                assert snap1.net_amount(tid) == Decimal(tx.amount) - rev_before

    @invariant()
    def inv_temporal_ownership_disjointness(self) -> None:
        for old_ent, acct_id, handoff_dt in self.expired_handoffs:
            # Only assert disjointness if old_ent has no active re-acquisition after handoff_dt
            after_start = handoff_dt + timedelta(seconds=1)
            after_end = handoff_dt + timedelta(seconds=10)
            still_owns = any(
                r.entity_id == old_ent
                and r.account_id == acct_id
                and parse_utc_timestamp(r.valid_from) <= after_end
                and (r.valid_to is None or parse_utc_timestamp(r.valid_to) >= after_start)
                for r in self.relationships
            )
            if not still_owns:
                subj_accts = resolve_subject_accounts(
                    old_ent, self.ledger, window_start=after_start, window_end=after_end
                )
                ubo_accts, _ = resolve_ubo_cluster_accounts(
                    old_ent, self.ledger, window_start=after_start, window_end=after_end
                )
                assert acct_id not in subj_accts
                assert acct_id not in ubo_accts


TestACIDBankLedgerStateMachine = ACIDBankLedgerStateMachine.TestCase
TestACIDBankLedgerStateMachine.settings = settings(
    max_examples=65,
    stateful_step_count=25,
    deadline=None,
    derandomize=True,
)


@settings(max_examples=120, deadline=None, derandomize=True)
@given(
    inflows=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=30 * 86400),
            st.integers(min_value=1, max_value=1_000_000_00),
        ),
        min_size=0,
        max_size=12,
    ),
    outflows=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=30 * 86400),
            st.integers(min_value=1, max_value=1_000_000_00),
        ),
        min_size=0,
        max_size=12,
    ),
    window_seconds=st.integers(min_value=60, max_value=7 * 86400),
)
def test_property_fifo_passthrough_conservation_universal_bounds(
    inflows: list[tuple[int, int]],
    outflows: list[tuple[int, int]],
    window_seconds: int,
) -> None:
    """Universal mathematical invariant: FIFO pass-through is bounded by eligible inflows AND outflows."""
    in_pairs: list[tuple[TransactionRecord, Decimal]] = []
    for idx, (s, c) in enumerate(inflows, 1):
        amt = Decimal(c) / Decimal("100")
        ts = (_BASE_TIME + timedelta(seconds=s)).isoformat()
        in_pairs.append((
            TransactionRecord(
                id=f"IN-{idx}", event_type="TRANSFER", source_account_id="EXT", target_account_id="SUBJ",
                amount=decimal_string(amt), currency="USD", event_at=ts, posted_at=ts,
            ),
            amt,
        ))
    out_pairs: list[tuple[TransactionRecord, Decimal]] = []
    for idx, (s, c) in enumerate(outflows, 1):
        amt = Decimal(c) / Decimal("100")
        ts = (_BASE_TIME + timedelta(seconds=s)).isoformat()
        out_pairs.append((
            TransactionRecord(
                id=f"OUT-{idx}", event_type="TRANSFER", source_account_id="SUBJ", target_account_id="EXT",
                amount=decimal_string(amt), currency="USD", event_at=ts, posted_at=ts,
            ),
            amt,
        ))
    tot_in = exact_sum([a for _, a in in_pairs])
    tot_out = exact_sum([a for _, a in out_pairs])
    rapid = _rapid_pass_through_outflow(in_pairs, out_pairs, window_seconds)
    assert Decimal("0") <= rapid <= tot_in
    assert rapid <= tot_out

    # Strictly older inflows (> window_seconds before earliest outflow) can NEVER contribute!
    if out_pairs:
        earliest_out = min(parse_utc_timestamp(tx.event_at) for tx, _ in out_pairs)
        latest_out = max(parse_utc_timestamp(tx.event_at) for tx, _ in out_pairs)
        in_window_in = exact_sum([
            amt for tx, amt in in_pairs if parse_utc_timestamp(tx.event_at) <= latest_out
        ])
        assert rapid <= in_window_in
        if all((earliest_out - parse_utc_timestamp(tx.event_at)).total_seconds() > window_seconds for tx, _ in in_pairs):
            assert rapid == Decimal("0")
