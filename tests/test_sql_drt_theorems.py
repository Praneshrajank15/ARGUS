"""Differential Randomized Testing (`SQL-DRT`) & Universal Layer-2 Soundness Theorems.

Inspired by AWS Cedar-DRT (Session 6 Layer-1), tests `audit_sql_query` and
`CanonicalLedger.build(..., sql_certificate=...)` against the completely independent
pure-Python set/bag relational algebra oracle `evaluate_relational_spec_exact` across
hundreds of Hypothesis-generated multi-currency warehouses, bipartite account-UBO graphs,
Kleene 3VL NULL patterns, CTE/direct joins, and bidirectional truncation bounds.

Zero mocks, zero cloud keys, strictly core 4 dependencies + stdlib `sqlite3`.
"""
from __future__ import annotations

import sqlite3
from decimal import Decimal
from typing import Any, Literal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from argus_verify.canonical import decimal_string, exact_sum
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.sql_proof import (
    RelationalAuditSpec,
    SQLAuditConfig,
    audit_sql_query,
    evaluate_relational_spec_exact,
)

# ── Hypothesis Generators for Multi-Currency Warehouses & Bipartite Graphs ───

_CURRENCIES = st.sampled_from(["USD", "EUR", "GBP", "USDC"])
_STATUSES = st.sampled_from(["POSTED", "REVERSED", "CANCELLED", None])
_ACCOUNTS = st.sampled_from(["A1", "A2", "A3", "A4", "A5"])


@st.composite
def _money_str(draw: st.DrawFn) -> str:
    cents = draw(st.integers(min_value=1, max_value=9_999_999))
    return decimal_string(Decimal(cents) / Decimal(100))


@st.composite
def _warehouse_transactions(
    draw: st.DrawFn,
    *,
    min_size: int = 1,
    max_size: int = 12,
    allow_null_status: bool = True,
) -> list[dict[str, Any]]:
    n = draw(st.integers(min_value=min_size, max_value=max_size))
    rows: list[dict[str, Any]] = []
    for idx in range(n):
        tx_id = f"TX-{idx:03d}"
        amt = draw(_money_str())
        ccy = draw(_CURRENCIES)
        src = draw(_ACCOUNTS)
        tgt = draw(_ACCOUNTS)
        status = draw(_STATUSES) if allow_null_status else draw(st.sampled_from(["POSTED", "REVERSED"]))
        rows.append({
            "id": tx_id,
            "event_type": "TRANSFER",
            "source_account_id": src,
            "target_account_id": tgt,
            "amount": amt,
            "currency": ccy,
            "event_at": f"2026-05-01T10:{idx:02d}:00Z",
            "posted_at": f"2026-05-01T10:{idx:02d}:00Z",
            "status": status,
        })
    return rows


def _materialize_sqlite(
    txs: list[dict[str, Any]],
    accounts: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE accounts (id TEXT PRIMARY KEY, country TEXT);
        CREATE TABLE relationships (id TEXT PRIMARY KEY, entity_id TEXT, account_id TEXT, role TEXT);
        CREATE TABLE transactions (
            id TEXT PRIMARY KEY,
            event_type TEXT,
            source_account_id TEXT,
            target_account_id TEXT,
            amount TEXT,
            currency TEXT,
            event_at TEXT,
            posted_at TEXT,
            status TEXT
        );
        """
    )
    conn.executemany(
        "INSERT INTO accounts VALUES (?, ?)",
        [(a["id"], a["country"]) for a in accounts],
    )
    conn.executemany(
        "INSERT INTO relationships VALUES (?, ?, ?, ?)",
        [(r["id"], r["entity_id"], r["account_id"], r["role"]) for r in relationships],
    )
    conn.executemany(
        "INSERT INTO transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                t["id"],
                t["event_type"],
                t["source_account_id"],
                t["target_account_id"],
                t["amount"],
                t["currency"],
                t["event_at"],
                t["posted_at"],
                t["status"],
            )
            for t in txs
        ],
    )
    return conn


# ── Theorem 1: Universal Zero-False-Positive Soundness on Clean Queries ──────


@settings(max_examples=50, deadline=None)
@given(
    txs=_warehouse_transactions(min_size=1, max_size=10, allow_null_status=True),
    extra_limit_headroom=st.integers(min_value=0, max_value=10),
    use_cte=st.booleans(),
)
def test_theorem_1_sql_drt_zero_false_positive_soundness(
    txs: list[dict[str, Any]],
    extra_limit_headroom: int,
    use_cte: bool,
) -> None:
    """Clean 1:1 LEFT JOIN + NULL-safe filter + non-truncating LIMIT >= N ALWAYS verifies."""
    accounts = [{"id": a, "country": "US"} for a in ("A1", "A2", "A3", "A4", "A5")]
    conn = _materialize_sqlite(txs, accounts, [])
    try:
        spec = RelationalAuditSpec(
            transactions=tuple(txs),
            accounts=tuple(accounts),
            join_mode="LEFT_ACCOUNTS",
            exclude_status_value="REVERSED",
            null_safe_status_filter=True,
            limit=len(txs) + extra_limit_headroom,
        )
        oracle = evaluate_relational_spec_exact(spec)
        if oracle.returned_row_count == 0:
            # Skip vacuous 0-row datasets where Clean-Too-Good intentionally fires
            return

        lim_val = len(txs) + extra_limit_headroom
        if use_cte:
            sql = (
                "WITH clean_tx AS ("
                "  SELECT t.id, t.source_account_id, t.target_account_id, t.amount, t.currency, t.status "
                "  FROM transactions t "
                "  WHERE COALESCE(t.status, '') != 'REVERSED'"
                ") "
                "SELECT c.id, c.amount, c.currency, a.country "
                "FROM clean_tx c LEFT JOIN accounts a ON a.id = c.target_account_id "
                f"ORDER BY c.id LIMIT {lim_val}"
            )
        else:
            sql = (
                "SELECT t.id, t.amount, t.currency, a.country "
                "FROM transactions t LEFT JOIN accounts a ON a.id = t.target_account_id "
                "WHERE (t.status != 'REVERSED' OR t.status IS NULL) "
                f"ORDER BY t.id LIMIT {lim_val}"
            )
        cert = audit_sql_query(sql, conn)
        assert cert.passed is True, cert.violations
        assert cert.returned_row_count == oracle.returned_row_count
        assert cert.omitted_row_count == 0
        assert cert.dropped_pk_count == 0
        assert cert.fanout_extra_rows == 0
        assert cert.null_dropped_row_count == 0
        assert cert.returned_amount_by_currency == oracle.returned_amount_by_currency
    finally:
        conn.close()


# ── Theorem 2: Exact Decimal Conservation Under Arbitrary Truncation ─────────


@settings(max_examples=50, deadline=None)
@given(
    txs=_warehouse_transactions(min_size=2, max_size=12, allow_null_status=False),
    limit_k=st.integers(min_value=1, max_value=12),
    offset_m=st.integers(min_value=0, max_value=4),
    mode=st.sampled_from(["LIMIT_OFFSET", "FETCH_FIRST", "CTE_LIMIT", "FLIPPED_WINDOW_RANK"]),
)
def test_theorem_2_sql_drt_exact_decimal_truncation_conservation(
    txs: list[dict[str, Any]],
    limit_k: int,
    offset_m: int,
    mode: str,
) -> None:
    """returned_amount + omitted_amount == untruncated_amount exactly across all truncation dialects."""
    conn = _materialize_sqlite(txs, [], [])
    try:
        eff_offset = offset_m if mode in ("LIMIT_OFFSET", "FETCH_FIRST") else 0
        if eff_offset >= len(txs):
            eff_offset = 0
        spec = RelationalAuditSpec(
            transactions=tuple(txs),
            join_mode="NONE",
            limit=limit_k,
            offset=eff_offset,
        )
        oracle = evaluate_relational_spec_exact(spec)

        if mode == "LIMIT_OFFSET":
            sql = f"SELECT id, amount, currency FROM transactions ORDER BY id LIMIT {limit_k} OFFSET {eff_offset}"
        elif mode == "FETCH_FIRST":
            sql = (
                f"SELECT id, amount, currency FROM transactions ORDER BY id "
                f"OFFSET {eff_offset} ROWS FETCH NEXT {limit_k} ROWS ONLY"
            )
        elif mode == "CTE_LIMIT":
            sql = (
                f"WITH clipped AS (SELECT id, amount, currency FROM transactions ORDER BY id LIMIT {limit_k}) "
                "SELECT id, amount, currency FROM clipped ORDER BY id"
            )
        else:
            sql = (
                "WITH r AS (SELECT id, amount, currency, ROW_NUMBER() OVER (ORDER BY id) AS rn FROM transactions) "
                f"SELECT id, amount, currency FROM r WHERE {limit_k} >= rn ORDER BY id"
            )

        cert = audit_sql_query(sql, conn)
        assert cert.returned_row_count == oracle.returned_row_count
        assert cert.untruncated_row_count == oracle.untruncated_row_count
        assert cert.omitted_row_count == oracle.omitted_row_count
        assert cert.returned_amount_by_currency == oracle.returned_amount_by_currency
        assert cert.untruncated_amount_by_currency == oracle.untruncated_amount_by_currency
        assert cert.omitted_amount_by_currency == oracle.omitted_amount_by_currency

        # Exact algebraic conservation per currency: returned + omitted == untruncated
        all_ccys = (
            set(cert.returned_amount_by_currency)
            | set(cert.omitted_amount_by_currency)
            | set(cert.untruncated_amount_by_currency)
        )
        for ccy in all_ccys:
            r_val = Decimal(cert.returned_amount_by_currency.get(ccy, "0"))
            o_val = Decimal(cert.omitted_amount_by_currency.get(ccy, "0"))
            u_val = Decimal(cert.untruncated_amount_by_currency.get(ccy, "0"))
            assert r_val + o_val == u_val

        if oracle.omitted_row_count > 0:
            assert cert.passed is False
            assert "SQL_LIMIT_TRUNCATION" in {v.code for v in cert.violations}
        else:
            assert cert.passed is True, cert.violations
    finally:
        conn.close()


# ── Theorem 3: Malloy/LookML Bipartite Chasm & Fan-Out Decomposition ─────────


@settings(max_examples=50, deadline=None)
@given(
    txs=_warehouse_transactions(min_size=1, max_size=10, allow_null_status=False),
    present_accts=st.sets(_ACCOUNTS, min_size=1, max_size=5),
    ubo_counts=st.dictionaries(_ACCOUNTS, st.integers(min_value=0, max_value=3), min_size=1, max_size=5),
    via_cte=st.booleans(),
    check_fanout=st.booleans(),
)
def test_theorem_3_sql_drt_malloy_bipartite_chasm_and_fanout_decomposition(
    txs: list[dict[str, Any]],
    present_accts: set[str],
    ubo_counts: dict[str, int],
    via_cte: bool,
    check_fanout: bool,
) -> None:
    """Exact bipartite PK chasm drop and 1:N fan-out inflation match oracle for direct & CTE joins."""
    accounts = [{"id": a, "country": "US"} for a in sorted(present_accts)]
    relationships: list[dict[str, Any]] = []
    rel_idx = 0
    for acct, cnt in sorted(ubo_counts.items()):
        for k in range(cnt):
            rel_idx += 1
            relationships.append({
                "id": f"REL-{rel_idx:03d}",
                "entity_id": f"UBO-{k}",
                "account_id": acct,
                "role": "OWNER",
            })

    conn = _materialize_sqlite(txs, accounts, relationships)
    try:
        join_mode: Literal["LEFT_RELATIONSHIPS", "INNER_ACCOUNTS"] = (
            "LEFT_RELATIONSHIPS" if check_fanout else "INNER_ACCOUNTS"
        )
        spec = RelationalAuditSpec(
            transactions=tuple(txs),
            accounts=tuple(accounts),
            relationships=tuple(relationships),
            join_mode=join_mode,
        )
        oracle = evaluate_relational_spec_exact(spec)

        if check_fanout:
            if via_cte:
                sql = (
                    "WITH stg AS (SELECT id, source_account_id, target_account_id, amount, currency FROM transactions) "
                    "SELECT stg.id, stg.amount, stg.currency, r.entity_id "
                    "FROM stg LEFT JOIN relationships r ON r.account_id = stg.source_account_id ORDER BY stg.id"
                )
            else:
                sql = (
                    "SELECT t.id, t.amount, t.currency, r.entity_id "
                    "FROM transactions t LEFT JOIN relationships r ON r.account_id = t.source_account_id ORDER BY t.id"
                )
        else:
            if via_cte:
                sql = (
                    "WITH stg AS (SELECT id, source_account_id, target_account_id, amount, currency FROM transactions) "
                    "SELECT stg.id, stg.amount, stg.currency, a.country "
                    "FROM stg INNER JOIN accounts a ON a.id = stg.target_account_id ORDER BY stg.id"
                )
            else:
                sql = (
                    "SELECT t.id, t.amount, t.currency, a.country "
                    "FROM transactions t INNER JOIN accounts a ON a.id = t.target_account_id ORDER BY t.id"
                )

        cert = audit_sql_query(sql, conn, config=SQLAuditConfig(check_clean_too_good_zero_rows=False))
        assert cert.distinct_base_pk_count == oracle.distinct_base_pk_count
        assert cert.dropped_pk_count == oracle.dropped_pk_count
        assert cert.fanout_extra_rows == oracle.fanout_extra_rows
        assert cert.dropped_amount_by_currency == oracle.dropped_amount_by_currency
        assert cert.inflated_amount_delta_by_currency == oracle.inflated_amount_delta_by_currency
        # Fundamental Malloy PK conservation: surviving_distinct_pks + dropped_pks == total_base_pks
        assert cert.distinct_base_pk_count + cert.dropped_pk_count == len(txs)

        codes = {v.code for v in cert.violations}
        if oracle.dropped_pk_count > 0:
            assert "SQL_JOIN_CHASM_DROP" in codes
        if oracle.fanout_extra_rows > 0:
            assert "SQL_JOIN_FANOUT_INFLATION" in codes
        if oracle.dropped_pk_count == 0 and oracle.fanout_extra_rows == 0:
            assert cert.passed is True, cert.violations
    finally:
        conn.close()


# ── Theorem 4: Kleene 3VL & De Morgan NULL Completeness ──────────────────────


@settings(max_examples=50, deadline=None)
@given(
    txs=_warehouse_transactions(min_size=1, max_size=12, allow_null_status=True),
    neg_form=st.sampled_from(["NEQ", "REVERSED_NEQ", "DEMORGAN_NOT_EQ", "NOT_IN_LIST"]),
)
def test_theorem_4_sql_drt_kleene_3vl_and_demorgan_completeness(
    txs: list[dict[str, Any]],
    neg_form: str,
) -> None:
    """Every Kleene 3VL negation syntax matches exact pure-Python NULL-drop counts and Decimal totals."""
    conn = _materialize_sqlite(txs, [], [])
    try:
        spec = RelationalAuditSpec(
            transactions=tuple(txs),
            join_mode="NONE",
            exclude_status_value="REVERSED",
            null_safe_status_filter=False,
        )
        oracle = evaluate_relational_spec_exact(spec)

        if neg_form == "NEQ":
            pred = "status != 'REVERSED'"
        elif neg_form == "REVERSED_NEQ":
            pred = "'REVERSED' <> status"
        elif neg_form == "DEMORGAN_NOT_EQ":
            pred = "NOT (status = 'REVERSED')"
        else:
            pred = "status NOT IN ('REVERSED')"

        sql = f"SELECT id, amount, currency FROM transactions WHERE {pred} ORDER BY id"
        cert = audit_sql_query(sql, conn, config=SQLAuditConfig(check_clean_too_good_zero_rows=False))
        assert cert.null_dropped_row_count == oracle.null_dropped_row_count
        assert cert.null_dropped_amount_by_currency == oracle.null_dropped_amount_by_currency
        if oracle.null_dropped_row_count > 0:
            assert cert.passed is False
            assert "SQL_NULL_PREDICATE_DROP" in {v.code for v in cert.violations}
        else:
            assert cert.passed is True, cert.violations
    finally:
        conn.close()


# ── Theorem 5: Bijective pi_SQL -> CanonicalLedger Anti-Bait-and-Switch ──────


@settings(max_examples=50, deadline=None)
@given(
    txs=_warehouse_transactions(min_size=2, max_size=8, allow_null_status=False),
    tamper_kind=st.sampled_from(["DROP_ROW", "MUTATE_CENT", "SWAP_TX_ID"]),
)
def test_theorem_5_sql_drt_bijective_ledger_parity_blocks_bait_and_switch(
    txs: list[dict[str, Any]],
    tamper_kind: str,
) -> None:
    """CanonicalLedger.build accepts exact SQL multiset and rejects ANY 1-row/1-cent/ID bait-and-switch."""
    # Ensure distinct non-self-loop endpoints for valid TRANSFER records
    clean_txs: list[dict[str, Any]] = []
    for idx, tx in enumerate(txs):
        clean_txs.append({
            **tx,
            "id": f"TX-{idx:03d}",
            "source_account_id": "A1",
            "target_account_id": "A2",
            "status": "POSTED",
        })
    accts = [
        {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
        {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
    ]
    conn = _materialize_sqlite(clean_txs, [{"id": "A1", "country": "US"}, {"id": "A2", "country": "US"}], [])
    try:
        signer = Ed25519Signer.generate()
        cert = audit_sql_query("SELECT * FROM transactions ORDER BY id", conn, signer=signer)
        assert cert.passed is True
        assert cert.result_set_mode == "ROW_MULTISET_V1"

        # 1. Exact matching multiset succeeds and binds certificate_digest into ledger_digest
        ledger = CanonicalLedger.build(
            namespace="sql_drt_ns",
            entities=[],
            accounts=accts,
            relationships=[],
            transactions=clean_txs,
            sql_certificate=cert,
            sql_public_key_pem=signer.public_key_pem(),
        )
        assert ledger.reconciliation["sql_proof"]["result_set_digest"] == cert.result_set_digest
        assert exact_sum(Decimal(t.amount) for t in ledger.transactions.values()) == exact_sum(
            Decimal(t["amount"]) for t in clean_txs
        )

        # 2. Any 1-row drop, 1-cent mutation, or ID swap raises LedgerIntegrityError fail-closed
        tampered = [dict(t) for t in clean_txs]
        if tamper_kind == "DROP_ROW":
            tampered = tampered[:-1]
        elif tamper_kind == "MUTATE_CENT":
            tampered[0]["amount"] = decimal_string(Decimal(tampered[0]["amount"]) + Decimal("0.01"))
        else:
            tampered[0]["id"] = "TX-FORGED-REPLAY"

        with pytest.raises(LedgerIntegrityError, match="bait-and-switch"):
            CanonicalLedger.build(
                namespace="sql_drt_ns",
                entities=[],
                accounts=accts,
                relationships=[],
                transactions=tampered,
                sql_certificate=cert,
                sql_public_key_pem=signer.public_key_pem(),
            )
    finally:
        conn.close()
