"""Zero-mock adversarial SQL completeness & epistemic anomaly test suite (Layer 2: argus-sql-proof).

Exercises >= 45 distinct real SQLite warehouse traps (LIMIT/TOP/FETCH/OFFSET/CTE/subquery/window-rank
truncation, INNER/comma/degraded-LEFT join chasm drops, 1:N UBO & CROSS JOIN fan-out inflation,
IEEE-754 REAL/FLOAT drift, 3VL NULL-predicate drops, temporal cut-offs, Jane Street "Clean Too Good"
0-row/stale-feed/collapsed-volume anomalies, 4-layer DML/DDL/authorizer/VM-budget security, Ed25519
certificate tampering, full Ledger -> Verifier -> Bundle E2E binding, and 4-dep subprocess purity).
"""
from __future__ import annotations

import csv
import io
import json
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path

import pytest

from argus_verify.bundle import compile_signed_bundle, verify_bundle_zip, write_bundle_zip
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from argus_verify.sql_proof import (
    EpistemicBaseline,
    SQLAuditConfig,
    SQLCompletenessCertificate,
    SQLProofError,
    audit_sql_query,
    compute_result_set_digest,
    is_duckdb_available,
    load_csv_tables_to_readonly_sqlite,
    verify_sql_certificate_signature,
)
from argus_verify.verifier import verify_investigation


def _create_aml_warehouse() -> sqlite3.Connection:
    """Create a realistic 55-transaction AML warehouse with multi-role UBOs, offshore unmapped wire & NULL status."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE entities (
            id TEXT PRIMARY KEY,
            entity_type TEXT NOT NULL,
            name TEXT NOT NULL,
            country TEXT
        );
        CREATE TABLE accounts (
            id TEXT PRIMARY KEY,
            account_type TEXT NOT NULL,
            currency TEXT NOT NULL,
            country TEXT
        );
        CREATE TABLE relationships (
            id TEXT PRIMARY KEY,
            entity_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            role TEXT NOT NULL,
            valid_from TEXT NOT NULL,
            valid_to TEXT
        );
        CREATE TABLE transactions (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            source_account_id TEXT,
            target_account_id TEXT,
            amount TEXT NOT NULL,
            currency TEXT NOT NULL,
            event_at TEXT NOT NULL,
            posted_at TEXT NOT NULL,
            status TEXT,
            memo TEXT
        );
        CREATE TABLE watchlist_accounts (
            account_id TEXT
        );
        CREATE TABLE role_tags (
            account_id TEXT NOT NULL,
            tag TEXT NOT NULL
        );

        INSERT INTO entities VALUES
            ('E-SUBJ', 'BUSINESS', 'Meridian Shell Holdings LLC', 'US'),
            ('E-CP1', 'BUSINESS', 'Domestic Supply Corp', 'US'),
            ('E-UBO-1', 'PERSON', 'Alex Mercer', 'US'),
            ('E-UBO-2', 'PERSON', 'Dana Vance', 'US');

        INSERT INTO accounts VALUES
            ('A-SUBJ', 'CHECKING', 'USD', 'US'),
            ('A-CP1', 'CHECKING', 'USD', 'US'),
            ('A-OFFSHORE', 'WIRE', 'USD', 'KY');

        -- A-SUBJ has 3 relationship rows (1:3 UBO/role fan-out); A-CP1 has 1 OWNER; A-OFFSHORE has 0 relationships!
        INSERT INTO relationships VALUES
            ('R-SUBJ-1', 'E-SUBJ', 'A-SUBJ', 'OWNER', '2025-01-01T00:00:00Z', NULL),
            ('R-SUBJ-2', 'E-UBO-1', 'A-SUBJ', 'CONTROLLING_PERSON', '2025-01-01T00:00:00Z', NULL),
            ('R-SUBJ-3', 'E-UBO-2', 'A-SUBJ', 'SIGNATORY', '2025-01-01T00:00:00Z', NULL),
            ('R-CP1-1', 'E-CP1', 'A-CP1', 'OWNER', '2025-01-01T00:00:00Z', NULL);

        -- Watchlist intentionally contains a NULL row (classic NOT IN subquery trap!)
        INSERT INTO watchlist_accounts VALUES ('A-SANCTIONED'), (NULL);

        INSERT INTO role_tags VALUES ('A-CP1', 'VENDOR'), ('A-CP1', 'RECURRING');
        """
    )

    # 50 small benign transfers ($100.00 each = $5,000.00) on April 1
    for i in range(1, 51):
        conn.execute(
            "INSERT INTO transactions VALUES (?, 'TRANSFER', 'A-SUBJ', 'A-CP1', '100.00', 'USD', ?, ?, 'POSTED', ?)",
            (
                f"TX-{i:03d}",
                f"2026-04-01T10:{i // 60:02d}:{i % 60:02d}Z",
                f"2026-04-01T10:{i // 60:02d}:{i % 60:02d}Z",
                f"INV-{i:03d}",
            ),
        )

    # 5 critical structuring transfers ($9,500.00 each = $47,500.00; total warehouse = $52,500.00) on April 2
    for i in range(51, 56):
        dst = "A-OFFSHORE" if i == 55 else "A-CP1"
        status = None if i == 54 else "POSTED"
        memo = None if i == 53 else f"WIRE-{i}"
        conn.execute(
            "INSERT INTO transactions VALUES (?, 'TRANSFER', 'A-SUBJ', ?, '9500.00', 'USD', ?, ?, ?, ?)",
            (
                f"TX-{i:03d}",
                dst,
                f"2026-04-02T12:0{i - 51}:00Z",
                f"2026-04-02T12:0{i - 51}:00Z",
                status,
                memo,
            ),
        )
    conn.commit()
    return conn


@pytest.fixture(scope="module")
def aml_conn() -> Iterator[sqlite3.Connection]:
    """Shared immutable AML SQLite warehouse (proves zero cross-test connection side effects)."""
    conn = _create_aml_warehouse()
    try:
        yield conn
    finally:
        conn.close()


def _codes(cert: SQLCompletenessCertificate) -> set[str]:
    return {v.code for v in cert.violations}


# ── 1. Clean Queries (Zero False Positives) ──────────────────────────────────


def test_clean_simple_select_and_quoted_identifiers_and_params_pass(aml_conn: sqlite3.Connection) -> None:
    cert = audit_sql_query("SELECT * FROM transactions ORDER BY id;", aml_conn)
    assert cert.passed is True
    assert cert.status == "VERIFIED"
    assert cert.returned_row_count == 55
    assert cert.omitted_row_count == 0
    assert cert.returned_amount_by_currency == {"USD": "52500"}
    assert cert.violations == []
    assert cert.to_dict()["certificate_digest"] == cert.certificate_digest()
    assert len(cert.canonical_bytes()) > 0

    # Double-quoted, backtick-quoted, bracket-quoted identifiers & bind parameter
    cert_q = audit_sql_query(
        'SELECT [id], `amount`, "currency" FROM "transactions" WHERE "source_account_id" = ? ORDER BY "id"',
        aml_conn,
        params=("A-SUBJ",),
    )
    assert cert_q.passed is True, cert_q.violations
    assert cert_q.returned_row_count == 55


def test_clean_left_join_1_to_1_with_null_safe_filter_passes(aml_conn: sqlite3.Connection) -> None:
    sql = """
    SELECT t.id, t.amount, t.currency, a.country
    FROM transactions t
    LEFT JOIN accounts a ON a.id = t.target_account_id
    WHERE (t.status != 'REVERSED' OR t.status IS NULL)
      AND (a.country IN ('US', 'KY') OR a.country IS NULL)
    """
    cert = audit_sql_query(sql, aml_conn)
    assert cert.passed is True, cert.violations
    assert cert.dropped_pk_count == 0
    assert cert.fanout_extra_rows == 0
    assert cert.null_dropped_row_count == 0


def test_clean_cte_without_limit_and_group_by_aggregate_pass(aml_conn: sqlite3.Connection) -> None:
    sql_cte = """
    WITH all_tx AS (
        SELECT id, source_account_id, target_account_id, amount, currency, event_at
        FROM transactions
    )
    SELECT * FROM all_tx ORDER BY id
    """
    cert_cte = audit_sql_query(sql_cte, aml_conn)
    assert cert_cte.passed is True, cert_cte.violations
    assert cert_cte.returned_row_count == 55

    sql_agg = (
        "SELECT currency, COUNT(*) AS tx_count, SUM(amount) AS total_amount "
        "FROM transactions GROUP BY currency HAVING COUNT(*) > 0"
    )
    cert_agg = audit_sql_query(sql_agg, aml_conn)
    assert cert_agg.passed is True, cert_agg.violations
    assert cert_agg.returned_amount_by_currency == {"USD": "52500"}


def test_comments_and_string_literals_and_replace_func_not_false_positives(aml_conn: sqlite3.Connection) -> None:
    sql = """
    -- LIMIT 50; DROP TABLE transactions;
    /* DELETE FROM transactions; ATTACH DATABASE 'evil.db' AS e */
    SELECT id, amount, currency, REPLACE(COALESCE(memo, ''), 'INV', 'INVOICE') AS clean_memo
    FROM transactions
    WHERE COALESCE(memo, '') != 'LIMIT 50; DROP TABLE ''transactions'''
    """
    cert = audit_sql_query(sql, aml_conn)
    assert cert.passed is True, cert.violations
    assert cert.limit_clause_detected is False
    assert cert.returned_row_count == 55


def test_boundary_limit_n_on_n_rows_passes_vs_limit_n_on_n_plus_1_fails(aml_conn: sqlite3.Connection) -> None:
    # Exact N=55 rows with LIMIT 55 -> 0 omitted -> VERIFIED by default
    cert_ok = audit_sql_query("SELECT * FROM transactions ORDER BY id LIMIT 55", aml_conn)
    assert cert_ok.passed is True, cert_ok.violations
    assert cert_ok.limit_clause_detected is True
    assert cert_ok.omitted_row_count == 0

    # Strict syntax-ban toggle fails even when 0 rows omitted
    cert_strict = audit_sql_query(
        "SELECT * FROM transactions ORDER BY id LIMIT 55",
        aml_conn,
        config=SQLAuditConfig(forbid_any_limit_clause=True),
    )
    assert cert_strict.passed is False
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_strict)

    # Boundary N=54 on 55 rows -> omits TX-055 ($9,500) -> FAILED!
    cert_n_minus_1 = audit_sql_query("SELECT * FROM transactions ORDER BY id LIMIT 54", aml_conn)
    assert cert_n_minus_1.passed is False
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_n_minus_1)
    assert cert_n_minus_1.omitted_row_count == 1
    assert cert_n_minus_1.omitted_amount_by_currency == {"USD": "9500"}


# ── 2. Proof 1: Silent LIMIT / TOP / FETCH / OFFSET / CTE / Window-Rank Traps ─


def test_trap_outer_limit_50_hides_five_structuring_wires(aml_conn: sqlite3.Connection) -> None:
    cert = audit_sql_query("SELECT * FROM transactions ORDER BY id LIMIT 50", aml_conn)
    assert cert.status == "FAILED"
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert)
    assert cert.returned_row_count == 50
    assert cert.untruncated_row_count == 55
    assert cert.omitted_row_count == 5
    assert cert.returned_amount_by_currency == {"USD": "5000"}
    assert cert.untruncated_amount_by_currency == {"USD": "52500"}
    assert cert.omitted_amount_by_currency == {"USD": "47500"}


def test_trap_limit_offset_and_mysql_comma_limit(aml_conn: sqlite3.Connection) -> None:
    cert_off = audit_sql_query("SELECT * FROM transactions ORDER BY id LIMIT 50 OFFSET 10", aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_off)
    assert cert_off.returned_row_count == 45
    assert cert_off.omitted_row_count == 10
    assert cert_off.omitted_amount_by_currency == {"USD": "1000"}

    cert_comma = audit_sql_query("SELECT * FROM transactions ORDER BY id LIMIT 5, 45", aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_comma)
    assert cert_comma.omitted_row_count == 10


def test_trap_ansi_fetch_first_offset_and_tsql_top_dialect_truncation(aml_conn: sqlite3.Connection) -> None:
    cert_fetch = audit_sql_query(
        "SELECT * FROM transactions ORDER BY id FETCH FIRST 10 ROWS ONLY",
        aml_conn,
    )
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_fetch)
    assert cert_fetch.returned_row_count == 10
    assert cert_fetch.omitted_row_count == 45
    assert cert_fetch.omitted_amount_by_currency == {"USD": "51500"}

    cert_off_fetch = audit_sql_query(
        "SELECT * FROM transactions ORDER BY id OFFSET 5 ROWS FETCH NEXT 10 ROWS ONLY",
        aml_conn,
    )
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_off_fetch)
    assert cert_off_fetch.returned_row_count == 10
    assert cert_off_fetch.omitted_row_count == 45

    cert_top = audit_sql_query("SELECT TOP 10 * FROM transactions ORDER BY id", aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_top)
    assert cert_top.returned_row_count == 10
    assert cert_top.omitted_row_count == 45

    cert_top_paren = audit_sql_query("SELECT TOP (50) * FROM transactions ORDER BY id", aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_top_paren)
    assert cert_top_paren.omitted_amount_by_currency == {"USD": "47500"}

    # TOP PERCENT & FETCH WITH TIES fail closed as unverifiable
    cert_pct = audit_sql_query("SELECT TOP 10 PERCENT * FROM transactions ORDER BY id", aml_conn)
    assert cert_pct.status == "INCOMPLETE_FAIL_CLOSED"
    assert "SQL_UNVERIFIABLE_COMPLEX_QUERY" in _codes(cert_pct)


def test_trap_cte_buried_limit_including_under_outer_group_by_aggregate(aml_conn: sqlite3.Connection) -> None:
    sql_detail = """
    WITH recent_tx AS (
        SELECT * FROM transactions ORDER BY id LIMIT 5
    )
    SELECT * FROM recent_tx
    """
    cert_detail = audit_sql_query(sql_detail, aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_detail)
    assert cert_detail.omitted_row_count == 50

    # Pre-mortem trap: outer GROUP BY keeps outer row count == 1 == 1, yet CTE LIMIT 50 hid $47,500!
    sql_agg_cte = """
    WITH sample_tx AS (
        SELECT * FROM transactions ORDER BY id LIMIT 50
    )
    SELECT currency, COUNT(*) AS cnt, SUM(amount) AS total_amount
    FROM sample_tx
    GROUP BY currency
    """
    cert_agg = audit_sql_query(sql_agg_cte, aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_agg)
    assert cert_agg.omitted_row_count == 5
    assert cert_agg.omitted_amount_by_currency == {"USD": "47500"}


def test_trap_from_subquery_limit_and_union_branch_limit(aml_conn: sqlite3.Connection) -> None:
    cert_sub = audit_sql_query(
        "SELECT * FROM (SELECT * FROM transactions ORDER BY id LIMIT 5) sub",
        aml_conn,
    )
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_sub)
    assert cert_sub.omitted_row_count == 50

    cert_union = audit_sql_query(
        """
        SELECT * FROM (SELECT * FROM transactions WHERE event_at < '2026-04-02T00:00:00Z' ORDER BY id LIMIT 5) a
        UNION ALL
        SELECT * FROM (SELECT * FROM transactions WHERE event_at >= '2026-04-02T00:00:00Z' ORDER BY id) b
        """,
        aml_conn,
        config=SQLAuditConfig(check_undeclared_temporal_cutoff=False),
    )
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_union)
    assert cert_union.omitted_row_count == 45


def test_premortem_window_row_number_and_qualify_truncation_caught(aml_conn: sqlite3.Connection) -> None:
    sql_rn = """
    WITH ranked AS (
        SELECT t.*, ROW_NUMBER() OVER (ORDER BY id) AS rn
        FROM transactions t
    )
    SELECT id, amount, currency FROM ranked WHERE rn <= 50
    """
    cert_rn = audit_sql_query(sql_rn, aml_conn)
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_rn)
    assert cert_rn.omitted_row_count == 5
    assert cert_rn.omitted_amount_by_currency == {"USD": "47500"}

    sql_qualify = "SELECT * FROM transactions QUALIFY ROW_NUMBER() OVER (ORDER BY id) <= 50"
    cert_q = audit_sql_query(sql_qualify, aml_conn)
    assert cert_q.passed is False
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_q)


# ── 3. Proof 2: Join Chasm Row Drops & 1:N / Cartesian Fan-Out Inflation ─────


def test_trap_inner_join_chasm_drops_unmapped_offshore_wire(aml_conn: sqlite3.Connection) -> None:
    sql = """
    SELECT DISTINCT t.id, t.amount, t.currency
    FROM transactions t
    INNER JOIN relationships r ON r.account_id = t.target_account_id
    """
    cert = audit_sql_query(sql, aml_conn)
    assert cert.status == "FAILED"
    assert "SQL_JOIN_CHASM_DROP" in _codes(cert)
    assert "SQL_JOIN_FANOUT_INFLATION" not in _codes(cert)
    assert cert.dropped_pk_count == 1
    assert cert.dropped_amount_by_currency == {"USD": "9500"}


def test_trap_implicit_comma_join_chasm_drop(aml_conn: sqlite3.Connection) -> None:
    sql = """
    SELECT t.id, t.amount, t.currency
    FROM transactions t, relationships r
    WHERE t.target_account_id = r.account_id
    """
    cert = audit_sql_query(sql, aml_conn)
    assert "SQL_JOIN_CHASM_DROP" in _codes(cert)
    assert cert.dropped_pk_count == 1
    assert cert.dropped_amount_by_currency == {"USD": "9500"}


def test_trap_left_join_degraded_to_inner_by_where_right_country(aml_conn: sqlite3.Connection) -> None:
    sql = """
    SELECT t.id, t.amount, t.currency, a.country
    FROM transactions t
    LEFT JOIN accounts a ON a.id = t.target_account_id
    WHERE a.country = 'US'
    """
    cert = audit_sql_query(sql, aml_conn)
    assert "SQL_JOIN_CHASM_DROP" in _codes(cert)
    assert cert.dropped_pk_count == 1
    assert cert.dropped_amount_by_currency == {"USD": "9500"}


def test_trap_1_to_n_ubo_fanout_triples_sum_and_multi_role_detail_rows(aml_conn: sqlite3.Connection) -> None:
    # A-SUBJ has 3 relationships -> 5 structuring wires ($47,500) inflate 3x to $142,500 (+$95,000 delta!)
    sql_sum = """
    SELECT t.currency, SUM(t.amount) AS total_amount
    FROM transactions t
    LEFT JOIN relationships r ON r.account_id = t.source_account_id
    WHERE t.id >= 'TX-051'
    GROUP BY t.currency
    """
    cert_sum = audit_sql_query(sql_sum, aml_conn)
    assert "SQL_JOIN_FANOUT_INFLATION" in _codes(cert_sum)
    assert cert_sum.fanout_extra_rows == 10
    assert cert_sum.inflated_amount_delta_by_currency == {"USD": "95000"}

    # Detail-row multi-role fan-out
    sql_detail = """
    SELECT t.id, t.amount, t.currency, r.role
    FROM transactions t
    LEFT JOIN relationships r ON r.account_id = t.source_account_id
    """
    cert_detail = audit_sql_query(sql_detail, aml_conn)
    assert "SQL_JOIN_FANOUT_INFLATION" in _codes(cert_detail)
    assert cert_detail.fanout_extra_rows == 110
    assert cert_detail.inflated_amount_delta_by_currency == {"USD": "105000"}


def test_trap_cross_join_cartesian_explosion(aml_conn: sqlite3.Connection) -> None:
    sql = "SELECT t.id, t.amount, t.currency, rt.tag FROM transactions t CROSS JOIN role_tags rt"
    cert = audit_sql_query(sql, aml_conn)
    assert "SQL_JOIN_FANOUT_INFLATION" in _codes(cert)
    assert cert.fanout_extra_rows == 55
    assert cert.inflated_amount_delta_by_currency == {"USD": "52500"}


# ── 4. Proof 3: IEEE-754 REAL/FLOAT Storage, CAST & Binary64 SUM Drift ───────


def test_trap_ieee754_real_column_0_1_plus_0_2_and_large_precision_absorption() -> None:
    conn = sqlite3.connect(":memory:")
    try:
        conn.executescript(
            """
            CREATE TABLE tx_float (
                id TEXT PRIMARY KEY,
                amount REAL NOT NULL,
                amount_exact TEXT NOT NULL,
                currency TEXT NOT NULL,
                event_at TEXT NOT NULL
            );
            -- At 1e15, IEEE-754 binary64 ULP is 0.125 so three $0.01 increments are completely absorbed (-$0.03)!
            INSERT INTO tx_float VALUES
                ('F1', 1000000000000000.0, '1000000000000000.00', 'USD', '2026-04-01T10:00:00Z'),
                ('F2', 0.01, '0.01', 'USD', '2026-04-01T10:01:00Z'),
                ('F3', 0.01, '0.01', 'USD', '2026-04-01T10:02:00Z'),
                ('F4', 0.01, '0.01', 'USD', '2026-04-01T10:03:00Z');
            """
        )
        cert = audit_sql_query(
            "SELECT currency, SUM(amount) AS total_amount FROM tx_float GROUP BY currency",
            conn,
            config=SQLAuditConfig(base_table="tx_float", strict_no_float_columns=False),
        )
        assert "SQL_FLOAT_DRIFT_DETECTED" in _codes(cert)
        assert cert.float_storage_or_cast_detected is True
        assert Decimal(cert.float_drift_by_currency["USD"]) == Decimal("-0.03")
    finally:
        conn.close()

    # Classic 0.1 + 0.2 binary64 drift even on TEXT storage when SQLite SUM() is called!
    conn2 = sqlite3.connect(":memory:")
    try:
        conn2.executescript(
            """
            CREATE TABLE tx_dimes (
                id TEXT PRIMARY KEY,
                amount TEXT NOT NULL,
                currency TEXT NOT NULL,
                event_at TEXT NOT NULL
            );
            INSERT INTO tx_dimes VALUES
                ('D1', '0.1', 'USD', '2026-04-01T10:00:00Z'),
                ('D2', '0.2', 'USD', '2026-04-01T10:01:00Z');
            """
        )
        cert_dimes = audit_sql_query(
            "SELECT currency, SUM(amount) AS total_amount FROM tx_dimes GROUP BY currency",
            conn2,
            config=SQLAuditConfig(base_table="tx_dimes"),
        )
        assert "SQL_FLOAT_DRIFT_DETECTED" in _codes(cert_dimes)
        assert Decimal(cert_dimes.float_drift_by_currency["USD"]) != Decimal("0")

        # Clean row fetch on same TEXT table (no SQL SUM, no REAL) -> VERIFIED!
        cert_clean_dimes = audit_sql_query(
            "SELECT id, amount, currency FROM tx_dimes",
            conn2,
            config=SQLAuditConfig(base_table="tx_dimes"),
        )
        assert cert_clean_dimes.passed is True, cert_clean_dimes.violations
    finally:
        conn2.close()


def test_trap_cast_as_real_and_total_function_in_ast(aml_conn: sqlite3.Connection) -> None:
    cert_cast = audit_sql_query("SELECT id, CAST(amount AS REAL) AS amount, currency FROM transactions", aml_conn)
    assert "SQL_FLOAT_DRIFT_DETECTED" in _codes(cert_cast)
    assert cert_cast.float_storage_or_cast_detected is True

    cert_total = audit_sql_query(
        "SELECT currency, TOTAL(amount) AS total_amount FROM transactions GROUP BY currency",
        aml_conn,
    )
    assert "SQL_FLOAT_DRIFT_DETECTED" in _codes(cert_total)


# ── 5. Proof 4: Three-Valued Logic NULL Drops & Temporal Window Cut-Offs ─────


def test_trap_where_neq_not_like_and_not_in_list_drop_null_rows(aml_conn: sqlite3.Connection) -> None:
    cert_neq = audit_sql_query("SELECT * FROM transactions WHERE status != 'REVERSED'", aml_conn)
    assert "SQL_NULL_PREDICATE_DROP" in _codes(cert_neq)
    assert cert_neq.null_dropped_row_count == 1
    assert cert_neq.null_dropped_amount_by_currency == {"USD": "9500"}

    cert_like = audit_sql_query("SELECT * FROM transactions WHERE memo NOT LIKE 'TEST%'", aml_conn)
    assert "SQL_NULL_PREDICATE_DROP" in _codes(cert_like)
    assert cert_like.null_dropped_row_count == 1
    assert cert_like.null_dropped_amount_by_currency == {"USD": "9500"}

    cert_list = audit_sql_query("SELECT * FROM transactions WHERE status NOT IN ('REVERSED', NULL)", aml_conn)
    assert cert_list.returned_row_count == 0
    assert "SQL_NULL_PREDICATE_DROP" in _codes(cert_list)
    assert cert_list.null_dropped_row_count == 55


def test_trap_not_in_subquery_with_null_wipes_entire_result_set(aml_conn: sqlite3.Connection) -> None:
    sql = "SELECT * FROM transactions WHERE target_account_id NOT IN (SELECT account_id FROM watchlist_accounts)"
    cert = audit_sql_query(sql, aml_conn)
    assert cert.returned_row_count == 0
    assert "SQL_NULL_PREDICATE_DROP" in _codes(cert)
    assert "SQL_CLEAN_TOO_GOOD_ZERO_ROWS" in _codes(cert)
    assert cert.null_dropped_row_count == 55
    assert cert.null_dropped_amount_by_currency == {"USD": "52500"}


def test_trap_temporal_cutoff_omission_and_clean_declared_window(aml_conn: sqlite3.Connection) -> None:
    # Narrowed predicate hides all 50 April 1 transactions ($5,000)
    cert_cut = audit_sql_query(
        "SELECT * FROM transactions WHERE event_at >= '2026-04-02T00:00:00Z'",
        aml_conn,
        config=SQLAuditConfig(
            expected_window_start_utc="2026-04-01T00:00:00Z",
            expected_window_end_utc="2026-04-03T00:00:00Z",
        ),
    )
    assert "SQL_TEMPORAL_CUTOFF_OMISSION" in _codes(cert_cut)
    assert cert_cut.temporal_omitted_row_count == 50
    assert cert_cut.temporal_omitted_amount_by_currency == {"USD": "5000"}

    # Undeclared temporal filter narrowing full base table span also caught
    cert_undec = audit_sql_query(
        "SELECT * FROM transactions WHERE event_at BETWEEN '2026-04-01T00:00:00Z' AND '2026-04-01T23:59:59Z'",
        aml_conn,
    )
    assert "SQL_TEMPORAL_CUTOFF_OMISSION" in _codes(cert_undec)
    assert cert_undec.temporal_omitted_row_count == 5
    assert cert_undec.temporal_omitted_amount_by_currency == {"USD": "47500"}

    # Clean query matching declared window exactly -> VERIFIED (0 false positives)
    cert_match = audit_sql_query(
        "SELECT * FROM transactions WHERE event_at >= '2026-04-02T00:00:00Z' AND event_at <= '2026-04-02T23:59:59Z'",
        aml_conn,
        config=SQLAuditConfig(
            expected_window_start_utc="2026-04-02T00:00:00Z",
            expected_window_end_utc="2026-04-02T23:59:59Z",
        ),
    )
    assert cert_match.passed is True, cert_match.violations
    assert cert_match.temporal_omitted_row_count == 0


# ── 6. Proof 5: Jane Street "Clean Too Good" Epistemic Anomaly Monitor ───────


def test_trap_clean_too_good_zero_rows_date_slash_and_lowercase_currency(aml_conn: sqlite3.Connection) -> None:
    # Slash date '2026/04/01' > ISO '2026-04-02' in ASCII -> 0 rows!
    cert_date = audit_sql_query("SELECT * FROM transactions WHERE event_at >= '2026/04/01'", aml_conn)
    assert cert_date.returned_row_count == 0
    assert "SQL_CLEAN_TOO_GOOD_ZERO_ROWS" in _codes(cert_date)

    # Case-sensitive currency = 'usd' -> 0 rows!
    cert_case = audit_sql_query("SELECT * FROM transactions WHERE currency = 'usd'", aml_conn)
    assert cert_case.returned_row_count == 0
    assert "SQL_CLEAN_TOO_GOOD_ZERO_ROWS" in _codes(cert_case)


def test_trap_stale_etl_feed_and_collapsed_volume_anomalies(aml_conn: sqlite3.Connection) -> None:
    # Latest warehouse event is 2026-04-02T12:04:00Z; reference_now is 48h later vs 24h max staleness
    cert_stale = audit_sql_query(
        "SELECT * FROM transactions",
        aml_conn,
        config=SQLAuditConfig(
            epistemic_baseline=EpistemicBaseline(
                reference_now_utc="2026-04-04T12:04:00Z",
                max_feed_staleness_seconds=86_400,
            )
        ),
    )
    assert "SQL_STALE_FEED_ANOMALY" in _codes(cert_stale)
    assert cert_stale.feed_lag_seconds == "172800"

    # Collapsed volume (< 10% row ratio and < $50,000 expected USD volume)
    cert_collapse = audit_sql_query(
        "SELECT * FROM transactions WHERE target_account_id = 'A-OFFSHORE'",
        aml_conn,
        config=SQLAuditConfig(
            epistemic_baseline=EpistemicBaseline(
                expected_min_rows=10,
                min_row_ratio_vs_base_table="0.10",
                expected_min_volume_by_currency={"USD": "50000"},
            )
        ),
    )
    assert "SQL_COLLAPSED_VOLUME_ANOMALY" in _codes(cert_collapse)
    assert Decimal(cert_collapse.violations[0].amount_delta_by_currency["USD"]) == Decimal("40500")


# ── 7. 4-Layer Security Sandbox, Fail-Closed Complexity & Budget Exhaustion ──


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "SELECT * FROM transactions; DROP TABLE transactions",
        "SELECT * FROM transactions; SELECT * FROM entities",
        "DELETE FROM transactions WHERE id = 'TX-001'",
        "PRAGMA table_info(transactions)",
        "ATTACH DATABASE ':memory:' AS evil",
        "INSERT INTO transactions (id) VALUES ('X')",
        "REPLACE INTO transactions (id) VALUES ('X')",
        "SELECT load_extension('evil.so') FROM transactions",
    ],
)
def test_security_dml_ddl_stacked_and_pragma_attacks_blocked(
    aml_conn: sqlite3.Connection,
    malicious_sql: str,
) -> None:
    cert = audit_sql_query(malicious_sql, aml_conn)
    assert cert.status == "FAILED"
    assert "SQL_FORBIDDEN_DML_OR_DDL" in _codes(cert)
    # Verify warehouse data is completely untouched
    cnt = aml_conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
    assert cnt == 55


def test_security_sqlite_authorizer_blocks_zeroblob_dos_and_restores_connection(
    aml_conn: sqlite3.Connection,
) -> None:
    cert = audit_sql_query("SELECT zeroblob(1000000) FROM transactions", aml_conn)
    assert cert.status == "FAILED"
    assert "SQL_FORBIDDEN_DML_OR_DDL" in _codes(cert)
    # Connection must remain clean (authorizer and progress_handler restored)
    assert aml_conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 55


def test_injected_failure_vm_step_budget_exhaustion_fails_closed(aml_conn: sqlite3.Connection) -> None:
    recursive_bomb = """
    WITH RECURSIVE cnt(x) AS (
        SELECT 1
        UNION ALL
        SELECT x + 1 FROM cnt WHERE x < 1000000
    )
    SELECT t.id, t.amount, t.currency FROM transactions t CROSS JOIN cnt
    """
    cert = audit_sql_query(
        recursive_bomb,
        aml_conn,
        config=SQLAuditConfig(max_vm_steps=50),
    )
    assert cert.status == "INCOMPLETE_FAIL_CLOSED"
    assert "SQL_EXECUTION_BUDGET_EXCEEDED" in _codes(cert)


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "SELECT * FROM transactions /* unclosed comment",
        "SELECT * FROM transactions WHERE id = 'unclosed",
        "SELECT * FROM transactions WHERE \"id = 'TX-001'",
        "SELECT * FROM transactions WHERE [id = 'TX-001'",
        "SELECT * FROM transactions EXCEPT SELECT * FROM transactions WHERE amount = '9500.00'",
        "SELECT * FROM nonexistent_table",
        "SELECT * FROM transactions WHERE (id = 'TX-001'",
    ],
)
def test_unverifiable_complex_or_malformed_queries_fail_closed(
    aml_conn: sqlite3.Connection,
    bad_sql: str,
) -> None:
    cert = audit_sql_query(bad_sql, aml_conn)
    assert cert.status == "INCOMPLETE_FAIL_CLOSED"
    assert "SQL_UNVERIFIABLE_COMPLEX_QUERY" in _codes(cert)


# ── 8. CSV-to-ReadOnly-SQLite Loader, Crypto Tamper & Full E2E Bundle Binding ─


def _csv_bytes(headers: list[str], rows: list[dict[str, str]]) -> bytes:
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=headers)
    writer.writeheader()
    for r in rows:
        writer.writerow({h: r.get(h, "") for h in headers})
    return buf.getvalue().encode("utf-8")


def test_load_csv_tables_to_readonly_sqlite_file_mode_ro_and_dos_guards(tmp_path: Path) -> None:
    tx_csv = _csv_bytes(
        ["id", "event_type", "source_account_id", "target_account_id", "amount", "currency", "event_at", "posted_at", "status"],
        [
            {
                "id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "9500.123456", "currency": "USDC", "event_at": "2026-05-01T10:00:00Z",
                "posted_at": "2026-05-01T10:00:00Z", "status": "POSTED",
            },
            {
                "id": "TX-2", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "9500.000001", "currency": "USDC", "event_at": "2026-05-01T11:00:00Z",
                "posted_at": "2026-05-01T11:00:00Z", "status": "POSTED",
            },
        ],
    )
    db_file = tmp_path / "warehouse.sqlite"
    ro_conn = load_csv_tables_to_readonly_sqlite({"transactions": tx_csv}, db_path=db_file)
    try:
        # Must reject direct writes even outside audit_sql_query
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("DELETE FROM transactions")

        # Audit via Path (re-opens with file:?mode=ro URI) preserves exact 6-decimal USDC sum!
        cert = audit_sql_query("SELECT * FROM transactions ORDER BY id", db_file)
        assert cert.passed is True, cert.violations
        assert cert.returned_amount_by_currency == {"USDC": "19000.123457"}
    finally:
        ro_conn.close()

    # Input & DoS validation checks
    with pytest.raises(SQLProofError, match="At least one"):
        load_csv_tables_to_readonly_sqlite({})
    with pytest.raises(SQLProofError, match="Invalid SQL table name"):
        load_csv_tables_to_readonly_sqlite({"bad-name": tx_csv})
    with pytest.raises(SQLProofError, match="NUL byte"):
        load_csv_tables_to_readonly_sqlite({"transactions": b"id\n\x00bad"})
    with pytest.raises(SQLProofError, match="duplicate CSV headers"):
        load_csv_tables_to_readonly_sqlite({"transactions": b"id,id\n1,2\n"})
    with pytest.raises(SQLProofError, match="Malformed or oversized"):
        load_csv_tables_to_readonly_sqlite({"transactions": ("id,memo\n1," + ("X" * 5000) + "\n")})
    with pytest.raises(SQLProofError, match="not found"):
        audit_sql_query("SELECT * FROM transactions", tmp_path / "missing.sqlite")
    with pytest.raises(SQLProofError, match="Unsupported warehouse"):
        audit_sql_query("SELECT * FROM transactions", 12345)


def test_ed25519_certificate_tamper_detection_and_ledger_fail_closed(aml_conn: sqlite3.Connection) -> None:
    sql_signer = Ed25519Signer.generate()
    other_signer = Ed25519Signer.generate()

    cert = audit_sql_query("SELECT * FROM transactions ORDER BY id", aml_conn, signer=sql_signer)
    ok, errs = verify_sql_certificate_signature(cert, public_key_pem=sql_signer.public_key_pem())
    assert ok is True and errs == []

    # Roundtrip via dict
    cert_dict = cert.to_dict()
    ok_rt, errs_rt = verify_sql_certificate_signature(cert_dict, public_key_pem=sql_signer.public_key_pem())
    assert ok_rt is True and errs_rt == []

    # Signed cert without pubkey, unsigned cert with pubkey, wrong version, malformed dict
    assert verify_sql_certificate_signature(cert)[0] is False
    unsigned_cert = audit_sql_query("SELECT * FROM transactions ORDER BY id", aml_conn)
    assert verify_sql_certificate_signature(unsigned_cert)[0] is True
    assert verify_sql_certificate_signature(unsigned_cert, public_key_pem=sql_signer.public_key_pem())[0] is False
    assert verify_sql_certificate_signature({"bad": "dict"})[0] is False
    bad_ver = {**cert_dict, "certificate_version": "unknown-v99"}
    assert verify_sql_certificate_signature(bad_ver, public_key_pem=sql_signer.public_key_pem())[0] is False

    # Wrong public key rejected
    ok_wrong, _ = verify_sql_certificate_signature(cert, public_key_pem=other_signer.public_key_pem())
    assert ok_wrong is False

    # 1-byte tamper in certificate body rejected
    tampered = dict(cert_dict)
    tampered["returned_row_count"] = 54
    ok_tamp, errs_tamp = verify_sql_certificate_signature(tampered, public_key_pem=sql_signer.public_key_pem())
    assert ok_tamp is False
    assert any("mismatch" in e for e in errs_tamp)

    # Even recomputing digest without private key fails Ed25519 signature check!
    tampered_obj = SQLCompletenessCertificate.from_dict(tampered)
    tampered["certificate_digest"] = tampered_obj.certificate_digest()
    ok_forged, errs_forged = verify_sql_certificate_signature(tampered, public_key_pem=sql_signer.public_key_pem())
    assert ok_forged is False
    assert any("Ed25519 signature invalid" in e for e in errs_forged)

    # Status vs violations mismatch rejected even on unsigned cert
    bad_status = unsigned_cert.to_dict()
    bad_status["status"] = "FAILED"
    bad_status["certificate_digest"] = SQLCompletenessCertificate.from_dict(bad_status).certificate_digest()
    assert verify_sql_certificate_signature(bad_status)[0] is False

    # CanonicalLedger.build fails closed on FAILED certificate (LIMIT 50) and tampered certificate
    failed_cert = audit_sql_query("SELECT * FROM transactions ORDER BY id LIMIT 50", aml_conn, signer=sql_signer)
    assert failed_cert.status == "FAILED"
    with pytest.raises(LedgerIntegrityError, match="non-VERIFIED"):
        CanonicalLedger.build(
            namespace="fail_closed_ns",
            entities=[],
            accounts=[],
            relationships=[],
            transactions=[],
            sql_certificate=failed_cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
    with pytest.raises(LedgerIntegrityError, match="Invalid or tampered"):
        CanonicalLedger.build(
            namespace="tampered_ns",
            entities=[],
            accounts=[],
            relationships=[],
            transactions=[],
            sql_certificate=tampered,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )


def test_full_e2e_sql_proof_to_ledger_to_verifier_to_bundle_zip_roundtrip(tmp_path: Path) -> None:
    """Prove unbroken pi_SQL -> CanonicalLedger -> Verifier -> Signed Bundle -> Offline ZIP Audit."""
    tx_csv = _csv_bytes(
        ["id", "event_type", "source_account_id", "target_account_id", "amount", "currency", "event_at", "posted_at", "status"],
        [
            {
                "id": "TX-001", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
                "amount": "9500.25", "currency": "USD", "event_at": "2026-05-02T10:00:00Z",
                "posted_at": "2026-05-02T10:00:00Z", "status": "POSTED",
            },
            {
                "id": "TX-002", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
                "amount": "9500.00", "currency": "USD", "event_at": "2026-05-02T11:00:00Z",
                "posted_at": "2026-05-02T11:00:00Z", "status": "POSTED",
            },
        ],
    )
    conn = load_csv_tables_to_readonly_sqlite({"transactions": tx_csv})
    try:
        sql_signer = Ed25519Signer.generate()
        compiler = Ed25519Signer.generate()

        cert = audit_sql_query(
            "SELECT * FROM transactions ORDER BY id",
            conn,
            signer=sql_signer,
            audited_at_utc="2026-05-02T12:00:00Z",
        )
        assert cert.passed is True

        ents = [
            {"id": "ENT-1", "entity_type": "BUSINESS", "name": "Meridian Holdings LLC"},
            {"id": "ENT-2", "entity_type": "PERSON", "name": "Jane Doe"},
        ]
        accts = [
            {"id": "ACCT-1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-2", "account_type": "CHECKING", "currency": "USD"},
        ]
        rels = [
            {"id": "REL-1", "entity_id": "ENT-1", "account_id": "ACCT-1", "role": "OWNER",
             "valid_from": "2025-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-2", "entity_id": "ENT-2", "account_id": "ACCT-2", "role": "OWNER",
             "valid_from": "2025-01-01T00:00:00Z", "valid_to": None},
        ]
        txs = [
            {"id": "TX-001", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
             "amount": "9500.25", "currency": "USD", "event_at": "2026-05-02T10:00:00Z", "posted_at": "2026-05-02T10:00:00Z"},
            {"id": "TX-002", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
             "amount": "9500.00", "currency": "USD", "event_at": "2026-05-02T11:00:00Z", "posted_at": "2026-05-02T11:00:00Z"},
        ]
        ledger_unbound = CanonicalLedger.build(
            namespace="e2e_sql_ns", entities=ents, accounts=accts, relationships=rels, transactions=txs,
        )
        ledger = CanonicalLedger.build(
            namespace="e2e_sql_ns",
            entities=ents,
            accounts=accts,
            relationships=rels,
            transactions=txs,
            sql_certificate=cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        assert ledger.reconciliation["sql_proof"]["certificate_digest"] == cert.certificate_digest_hex
        assert ledger.ledger_digest() != ledger_unbound.ledger_digest()
        assert ledger.as_of("2026-05-02T12:00:00Z").reconciliation["sql_proof"]["certificate_digest"] == cert.certificate_digest_hex
        assert CanonicalLedger.from_dict(ledger.to_dict()).ledger_digest() == ledger.ledger_digest()

        proposal = ProposedInvestigation(
            case_id="CASE-SQL-E2E",
            subject_id="ENT-1",
            classification="BSA_PRIVILEGED_SAR_DRAFT",
            typologies=["STRUCTURING"],
            cited_event_ids=["TX-001", "TX-002"],
            cited_entity_ids=["ENT-1", "ENT-2"],
            cited_account_ids=["ACCT-1", "ACCT-2"],
            factual_claims=[
                SumByCurrencyClaim(
                    claim_id="CLM-1",
                    section="WHAT",
                    statement="Two transfers total 19000.25 USD.",
                    cited_event_ids=["TX-001", "TX-002"],
                    currency="USD",
                    claimed_total="19000.25",
                    claimed_count=2,
                )
            ],
            sections=NarrativeSections(
                who="ENT-1 (Meridian Holdings LLC) via ACCT-1 to ACCT-2 (ENT-2).",
                what="Two sub-$10,000 USD transfers totaling USD 19,000.25.",
                where="Not provided in source records.",
                when="2026-05-02T10:00:00+00:00 to 2026-05-02T11:00:00+00:00 UTC.",
                why="Structured transfers TX-001 ($9,500.25) and TX-002 ($9,500) below $10,000.",
                how="Verified SQL-to-Ledger completeness certificate.",
            ),
            contributors=["analyst-sql"],
        )
        ver = verify_investigation(proposal, ledger)
        assert ver.passed is True, ver.violations

        bundle = compile_signed_bundle(proposal, ledger, compiler, compiled_at_utc="2026-05-02T12:05:00Z")
        # Tipping-off safety: audit_receipt carries ONLY sql_proof_digest & status (zero PII, zero SQL query text)
        receipt_str = bundle.audit_receipt_bytes.decode("utf-8")
        assert "Meridian Holdings" not in receipt_str
        assert "SELECT" not in receipt_str
        assert bundle.audit_receipt["sql_proof_digest"] == cert.certificate_digest_hex
        assert bundle.audit_receipt["sql_proof_status"] == "VERIFIED"

        zip_path = write_bundle_zip(bundle, tmp_path / "sql_bound_bundle.zip")
        report = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            sql_certificate=cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        assert report.verified is True, report.errors
        assert report.sql_proof_status == "VERIFIED"
        assert report.sql_proof_digest == cert.certificate_digest_hex

        # Offline tamper test: mismatched or tampered sql_certificate MUST FAIL verification!
        bad_cert_dict = cert.to_dict()
        bad_cert_dict["returned_row_count"] = 99
        tamper_report = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            sql_certificate=bad_cert_dict,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        assert tamper_report.verified is False
        assert tamper_report.sql_proof_status == "FAILED"

        # expected_sql_proof_digest exact match & mismatch + different valid certificate digest mismatch
        ok_exp = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            expected_sql_proof_digest=cert.certificate_digest_hex,
        )
        assert ok_exp.verified is True and ok_exp.sql_proof_status == "VERIFIED"

        bad_exp = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            expected_sql_proof_digest="0" * 64,
        )
        assert bad_exp.verified is False and bad_exp.sql_proof_status == "FAILED"

        other_cert = audit_sql_query(
            "SELECT * FROM transactions",
            conn,
            signer=sql_signer,
            audited_at_utc="2026-05-02T12:01:00Z",
        )
        diff_cert_rep = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            sql_certificate=other_cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        assert diff_cert_rep.verified is False and diff_cert_rep.sql_proof_status == "FAILED"

        # Supplying a sql_certificate against a bundle compiled WITHOUT sql_proof fails closed!
        unbound_bundle = compile_signed_bundle(proposal, ledger_unbound, compiler, compiled_at_utc="2026-05-02T12:05:00Z")
        unbound_zip = write_bundle_zip(unbound_bundle, tmp_path / "unbound_bundle.zip")
        unpinned_rep = verify_bundle_zip(
            unbound_zip,
            compiler_public_key_pem=compiler.public_key_pem(),
            sql_certificate=cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        assert unpinned_rep.verified is False and unpinned_rep.sql_proof_status == "FAILED"
    finally:
        conn.close()


def test_core_4_dep_purity_without_z3_or_duckdb_in_clean_subprocess() -> None:
    """Prove `argus_verify.sql_proof` runs 100% cleanly when both `z3` and `duckdb` are unavailable."""
    code = r"""
import importlib.abc, json, sqlite3, sys

class _BlockOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname in ("z3", "duckdb") or fullname.startswith(("z3.", "duckdb.")):
            raise ModuleNotFoundError(f"Blocked optional dep: {fullname}")
        return None

sys.meta_path.insert(0, _BlockOptional())

import argus_verify
assert argus_verify.is_duckdb_available() is False
conn = sqlite3.connect(":memory:")
conn.executescript(
    "CREATE TABLE transactions (id TEXT PRIMARY KEY, amount TEXT, currency TEXT, event_at TEXT);"
    "INSERT INTO transactions VALUES ('T1', '9500.00', 'USD', '2026-05-01T10:00:00Z');"
    "INSERT INTO transactions VALUES ('T2', '9500.00', 'USD', '2026-05-01T11:00:00Z');"
)
signer = argus_verify.Ed25519Signer.generate()
ok_cert = argus_verify.audit_sql_query("SELECT * FROM transactions", conn, signer=signer)
bad_cert = argus_verify.audit_sql_query("SELECT * FROM transactions LIMIT 1", conn, signer=signer)
v_ok, v_err = argus_verify.verify_sql_certificate_signature(ok_cert, public_key_pem=signer.public_key_pem())
conn.close()
print(json.dumps({
    "ok_passed": ok_cert.passed,
    "sig_ok": v_ok,
    "sig_errs": v_err,
    "bad_codes": [v.code for v in bad_cert.violations],
    "omitted": bad_cert.omitted_amount_by_currency,
}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    out = json.loads(proc.stdout.strip())
    assert out["ok_passed"] is True
    assert out["sig_ok"] is True
    assert out["sig_errs"] == []
    assert out["bad_codes"] == ["SQL_LIMIT_TRUNCATION"]
    assert out["omitted"] == {"USD": "9500"}
    assert isinstance(is_duckdb_available(), bool)


def test_advanced_sql_dialects_bounds_and_bundle_pinning_edges(
    aml_conn: sqlite3.Connection,
    tmp_path: Path,
) -> None:
    """Cover advanced parser/prover edges: IN-subquery LIMIT, INTERSECT, CTE MATERIALIZED, joins, window subquery, row cap."""
    # IN (SELECT ... LIMIT 1) subquery truncation
    cert_in = audit_sql_query(
        "SELECT * FROM transactions WHERE target_account_id IN (SELECT id FROM accounts ORDER BY id LIMIT 1)",
        aml_conn,
    )
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_in)
    assert cert_in.omitted_row_count > 0

    # INTERSECT fails closed with SQL_SET_INTERSECT_OMISSION (v2.9 M305); clean schema.table passes
    cert_int = audit_sql_query(
        "SELECT id, amount, currency FROM main.transactions INTERSECT SELECT id, amount, currency FROM transactions",
        aml_conn,
    )
    assert cert_int.status == "INCOMPLETE_FAIL_CLOSED"
    assert "SQL_SET_INTERSECT_OMISSION" in _codes(cert_int)

    cert_schema = audit_sql_query(
        "SELECT id, amount, currency FROM main.transactions",
        aml_conn,
    )
    assert cert_schema.passed is True, cert_schema.violations

    cert_cte_mat = audit_sql_query(
        """
        WITH c(id, amount, currency) AS MATERIALIZED (
            SELECT id, amount, currency FROM [transactions] WHERE `source_account_id` = :acct AND (1 + 1e1 - 1) > 0
        ),
        c2 AS NOT MATERIALIZED (
            SELECT id, amount, currency FROM c
        )
        SELECT * FROM c2
        """,
        aml_conn,
        params={"acct": "A-SUBJ"},
    )
    assert cert_cte_mat.passed is True, cert_cte_mat.violations

    # Qualified column NULL trap + non-NULL NOT IN list
    cert_qnull = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t WHERE t.status <> 'REVERSED' AND t.status NOT IN ('CANCELLED', 'VOID')",
        aml_conn,
    )
    assert "SQL_NULL_PREDICATE_DROP" in _codes(cert_qnull)

    # FROM-subquery window rank truncation
    cert_sub_rn = audit_sql_query(
        "SELECT id, amount, currency FROM (SELECT id, amount, currency, ROW_NUMBER() OVER (ORDER BY id) AS rn FROM transactions) sub WHERE sub.rn <= 5",
        aml_conn,
    )
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_sub_rn)
    assert cert_sub_rn.omitted_row_count == 50

    # FETCH WITH TIES fails closed
    cert_ties = audit_sql_query(
        "SELECT * FROM transactions ORDER BY id FETCH FIRST 10 ROWS WITH TIES",
        aml_conn,
    )
    assert cert_ties.status == "INCOMPLETE_FAIL_CLOSED"

    # LEFT OUTER JOIN, NATURAL LEFT JOIN, USING (id), RIGHT/FULL JOIN parsing
    cert_outer = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t LEFT OUTER JOIN accounts a ON a.id = t.target_account_id",
        aml_conn,
    )
    assert cert_outer.passed is True, cert_outer.violations

    cert_nat = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t NATURAL LEFT JOIN (SELECT id FROM transactions) k",
        aml_conn,
    )
    assert cert_nat.passed is True, cert_nat.violations

    cert_using = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t LEFT JOIN (SELECT id FROM transactions) k USING (id)",
        aml_conn,
    )
    assert cert_using.passed is True, cert_using.violations

    cert_right = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM accounts a RIGHT JOIN transactions t ON a.id = t.target_account_id",
        aml_conn,
    )
    assert cert_right.passed is True, cert_right.violations

    cert_full = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t FULL OUTER JOIN accounts a ON a.id = t.target_account_id",
        aml_conn,
    )
    assert cert_full.passed is True, cert_full.violations

    # Unqualified right-table column in WHERE degrades LEFT JOIN to INNER JOIN
    cert_unqual = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t LEFT JOIN accounts a ON a.id = t.target_account_id WHERE country = 'US'",
        aml_conn,
    )
    assert "SQL_JOIN_CHASM_DROP" in _codes(cert_unqual)

    # Postgres ::REAL cast syntax fails closed
    cert_pg = audit_sql_query("SELECT id, amount::REAL, currency FROM transactions", aml_conn)
    assert cert_pg.passed is False

    # max_materialized_rows cap fails closed with SQL_EXECUTION_BUDGET_EXCEEDED
    cert_cap = audit_sql_query(
        "SELECT * FROM transactions",
        aml_conn,
        config=SQLAuditConfig(max_materialized_rows=10),
    )
    assert cert_cap.status == "INCOMPLETE_FAIL_CLOSED"
    assert "SQL_EXECUTION_BUDGET_EXCEEDED" in _codes(cert_cap)

    # Empty table with EpistemicBaseline stale-feed check emits SQL_STALE_FEED_ANOMALY
    empty_conn = sqlite3.connect(":memory:")
    try:
        empty_conn.execute("CREATE TABLE transactions (id TEXT PRIMARY KEY, amount TEXT, currency TEXT, event_at TEXT)")
        cert_empty = audit_sql_query(
            "SELECT * FROM transactions",
            empty_conn,
            config=SQLAuditConfig(
                epistemic_baseline=EpistemicBaseline(
                    reference_now_utc="2026-05-01T12:00:00Z",
                    max_feed_staleness_seconds=3600,
                )
            ),
        )
        assert "SQL_STALE_FEED_ANOMALY" in _codes(cert_empty)
    finally:
        empty_conn.close()

    # Multi-table base-table resolution (prefers table with pk + amount) & Path CSV loader + rowid PK fallback
    csv_file = tmp_path / "wires.csv"
    csv_file.write_bytes(_csv_bytes(["wire_ref", "amount", "currency"], [{"wire_ref": "W1", "amount": "500.00", "currency": "USD"}]))
    clients_csv = _csv_bytes(["client_id", "name"], [{"client_id": "C1", "name": "Acme"}])
    path_conn = load_csv_tables_to_readonly_sqlite({"wires": csv_file, "clients": clients_csv}, primary_keys={"clients": "client_id"})
    try:
        cert_w = audit_sql_query("SELECT * FROM wires", path_conn)
        assert cert_w.passed is True
        assert cert_w.pk_column == "rowid"

        cert_c = audit_sql_query("SELECT * FROM clients", path_conn)
        assert cert_c.passed is True
        assert cert_c.pk_column == "client_id"
    finally:
        path_conn.close()

    # Optional .duckdb path fails cleanly with SQLProofError when duckdb is absent
    if not is_duckdb_available():
        with pytest.raises(SQLProofError, match="duckdb"):
            audit_sql_query("SELECT * FROM transactions", tmp_path / "sample.duckdb")


# ── 9. Frontier Zenith Red-Team Regressions (EXPLOIT_1 – EXPLOIT_7) ──────────


def test_exploit_1_bait_and_switch_ledger_parity_and_cross_case_replay_blocked() -> None:
    """EXPLOIT_1: Block post-SQL Python slicing, 1-cent edit, and same-total cross-case cert replay."""
    tx_csv = _csv_bytes(
        ["id", "event_type", "source_account_id", "target_account_id", "amount", "currency", "event_at", "posted_at", "status"],
        [
            {
                "id": "TX-001", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "9500.25", "currency": "USD", "event_at": "2026-05-02T10:00:00Z",
                "posted_at": "2026-05-02T10:00:00Z", "status": "POSTED",
            },
            {
                "id": "TX-002", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "9500.00", "currency": "USD", "event_at": "2026-05-02T11:00:00Z",
                "posted_at": "2026-05-02T11:00:00Z", "status": "POSTED",
            },
        ],
    )
    conn = load_csv_tables_to_readonly_sqlite({"transactions": tx_csv})
    try:
        signer = Ed25519Signer.generate()
        cert = audit_sql_query("SELECT * FROM transactions ORDER BY id", conn, signer=signer)
        assert cert.passed is True
        assert cert.result_set_mode == "ROW_MULTISET_V1"

        accts = [
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ]
        # 1A. Post-SQL Python truncation (`rows[:0]` / `rows[:1]`) MUST fail closed
        with pytest.raises(LedgerIntegrityError, match="bait-and-switch"):
            CanonicalLedger.build(
                namespace="ns_bs_drop",
                entities=[],
                accounts=accts,
                relationships=[],
                transactions=[],
                sql_certificate=cert,
                sql_public_key_pem=signer.public_key_pem(),
            )

        # 1B. Same row count (`2`) but mutated amount (`+0.01`) MUST fail closed
        mutated_amt_txs = [
            {"id": "TX-001", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.26", "currency": "USD", "event_at": "2026-05-02T10:00:00Z", "posted_at": "2026-05-02T10:00:00Z"},
            {"id": "TX-002", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.00", "currency": "USD", "event_at": "2026-05-02T11:00:00Z", "posted_at": "2026-05-02T11:00:00Z"},
        ]
        with pytest.raises(LedgerIntegrityError, match="totals"):
            CanonicalLedger.build(
                namespace="ns_bs_amt",
                entities=[],
                accounts=accts,
                relationships=[],
                transactions=mutated_amt_txs,
                sql_certificate=cert,
                sql_public_key_pem=signer.public_key_pem(),
            )

        # 1C. Same row count (`2`) AND identical currency sum (`$19,000.25`) but DIFFERENT TX IDs (cross-case replay!)
        replayed_txs = [
            {"id": "OTHER-CASE-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.25", "currency": "USD", "event_at": "2026-05-02T10:00:00Z", "posted_at": "2026-05-02T10:00:00Z"},
            {"id": "OTHER-CASE-2", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.00", "currency": "USD", "event_at": "2026-05-02T11:00:00Z", "posted_at": "2026-05-02T11:00:00Z"},
        ]
        with pytest.raises(LedgerIntegrityError, match="multiset digest"):
            CanonicalLedger.build(
                namespace="ns_bs_replay",
                entities=[],
                accounts=accts,
                relationships=[],
                transactions=replayed_txs,
                sql_certificate=cert,
                sql_public_key_pem=signer.public_key_pem(),
            )

        # Standalone compute_result_set_digest is order-independent over rows
        m1, d1 = compute_result_set_digest(
            row_count=2,
            totals_by_currency={"USD": "19000.25"},
            row_tuples=[("TX-001", "USD", "9500.25"), ("TX-002", "USD", "9500")],
        )
        m2, d2 = compute_result_set_digest(
            row_count=2,
            totals_by_currency={"USD": "19000.25"},
            row_tuples=[("TX-002", "USD", "9500"), ("TX-001", "USD", "9500.25")],
        )
        assert m1 == m2 == "ROW_MULTISET_V1" and d1 == d2 == cert.result_set_digest
    finally:
        conn.close()


def test_exploit_2a_flipped_rank_multi_hop_cte_and_demorgan_rank_truncation(
    aml_conn: sqlite3.Connection,
) -> None:
    """EXPLOIT_2A: Catch reversed `2 >= rn`, chained CTE rank propagation, and De Morgan `NOT (rn > 2)`."""
    sql_flipped = """
    WITH ranked AS (
        SELECT id, amount, currency, ROW_NUMBER() OVER (ORDER BY id) AS rn
        FROM transactions
    )
    SELECT id, amount, currency FROM ranked WHERE 2 >= rn
    """
    cert_f = audit_sql_query(sql_flipped, aml_conn)
    assert cert_f.status == "FAILED"
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_f)
    assert cert_f.omitted_row_count == 53

    sql_multihop = """
    WITH s1 AS (
        SELECT id, amount, currency, ROW_NUMBER() OVER (ORDER BY id) AS rn FROM transactions
    ),
    s2 AS (
        SELECT * FROM s1
    )
    SELECT id, amount, currency FROM s2 WHERE NOT (s2.rn > 50)
    """
    cert_m = audit_sql_query(sql_multihop, aml_conn)
    assert cert_m.status == "FAILED"
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_m)
    assert cert_m.omitted_row_count == 5
    assert cert_m.omitted_amount_by_currency == {"USD": "47500"}


def test_exploit_2b_exists_and_nested_subquery_limit_truncation(aml_conn: sqlite3.Connection) -> None:
    """EXPLOIT_2B: Catch `EXISTS (SELECT ... LIMIT k)` truncation while allowing non-truncating `EXISTS (... LIMIT 1)`."""
    sql_exists_trunc = """
    SELECT t.id, t.amount, t.currency
    FROM transactions t
    WHERE EXISTS (
        SELECT 1 FROM (SELECT id FROM transactions ORDER BY id LIMIT 50) s WHERE s.id = t.id
    )
    """
    cert_bad = audit_sql_query(sql_exists_trunc, aml_conn)
    assert cert_bad.status == "FAILED"
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_bad)
    assert cert_bad.omitted_row_count == 5
    assert cert_bad.omitted_amount_by_currency == {"USD": "47500"}

    # Direct EXISTS-scope truncation (`LIMIT 1 OFFSET 1` skips every single matching row!)
    sql_exists_direct_off = """
    SELECT t.id, t.amount, t.currency
    FROM transactions t
    WHERE EXISTS (SELECT 1 FROM transactions x WHERE x.id = t.id LIMIT 1 OFFSET 1)
    """
    cert_off = audit_sql_query(sql_exists_direct_off, aml_conn)
    assert cert_off.status == "FAILED"
    assert "SQL_LIMIT_TRUNCATION" in _codes(cert_off)
    assert cert_off.omitted_row_count == 55

    # Benign short-circuit `EXISTS (... LIMIT 1)` matching all rows has 0 omitted rows -> VERIFIED!
    sql_exists_ok = """
    SELECT t.id, t.amount, t.currency
    FROM transactions t
    WHERE EXISTS (SELECT 1 FROM transactions x WHERE x.id = t.id LIMIT 1)
    """
    cert_ok = audit_sql_query(sql_exists_ok, aml_conn)
    assert cert_ok.passed is True, cert_ok.violations
    assert cert_ok.omitted_row_count == 0


def test_exploit_3_cte_and_subquery_indirected_chasm_and_fanout_caught(aml_conn: sqlite3.Connection) -> None:
    """EXPLOIT_3A & 3B: Catch CTE-indirected and derived-subquery INNER JOIN chasms & 1:N fan-out inflation."""
    # A-CP1 has 1 relationship row; A-OFFSHORE (TX-055, $9,500) has 0 relationship rows -> CTE INNER JOIN chasm!
    sql_cte_chasm = """
    WITH tx AS (SELECT * FROM transactions)
    SELECT tx.id, tx.amount, tx.currency, r.entity_id
    FROM tx
    INNER JOIN relationships r ON r.account_id = tx.target_account_id
    """
    cert_chasm = audit_sql_query(sql_cte_chasm, aml_conn)
    assert cert_chasm.status == "FAILED"
    assert "SQL_JOIN_CHASM_DROP" in _codes(cert_chasm)
    assert cert_chasm.dropped_pk_count == 1
    assert cert_chasm.dropped_amount_by_currency == {"USD": "9500"}

    # 2-hop CTE 1:3 UBO fan-out triples all 5 $9,500 wires ($47,500 -> $142,500; +$95,000 delta)
    sql_cte_fanout = """
    WITH tx1 AS (SELECT * FROM transactions WHERE amount = '9500.00'),
         tx2 AS (SELECT * FROM tx1)
    SELECT tx2.id, tx2.amount, tx2.currency, r.entity_id
    FROM tx2
    LEFT JOIN relationships r ON r.account_id = tx2.source_account_id
    """
    cert_fanout = audit_sql_query(sql_cte_fanout, aml_conn)
    assert cert_fanout.status == "FAILED"
    assert "SQL_JOIN_FANOUT_INFLATION" in _codes(cert_fanout)
    assert cert_fanout.fanout_extra_rows == 10
    assert cert_fanout.inflated_amount_delta_by_currency == {"USD": "95000"}

    # Derived FROM subquery INNER JOIN chasm also caught
    sql_sub_chasm = """
    SELECT sub.id, sub.amount, sub.currency, r.entity_id
    FROM (SELECT * FROM transactions) sub
    INNER JOIN relationships r ON r.account_id = sub.target_account_id
    """
    cert_sub = audit_sql_query(sql_sub_chasm, aml_conn)
    assert cert_sub.status == "FAILED"
    assert "SQL_JOIN_CHASM_DROP" in _codes(cert_sub)
    assert cert_sub.dropped_pk_count == 1
    assert cert_sub.dropped_amount_by_currency == {"USD": "9500"}


def test_exploit_4_select_distinct_structuring_collapse_vs_clean_pk_distinct(
    aml_conn: sqlite3.Connection,
) -> None:
    """EXPLOIT_4: Catch `SELECT DISTINCT` without PK collapsing identical $9,500 wires; 0 FP with PK."""
    sql_bad = """
    SELECT DISTINCT source_account_id, target_account_id, amount, currency
    FROM transactions
    WHERE source_account_id = 'A-SUBJ' AND amount = '9500.00'
    """
    cert_bad = audit_sql_query(sql_bad, aml_conn)
    assert cert_bad.status == "FAILED"
    assert "SQL_DEDUP_OR_HAVING_OMISSION" in _codes(cert_bad)
    assert cert_bad.dedup_or_having_omitted_row_count == 3
    assert cert_bad.dedup_or_having_omitted_amount_by_currency == {"USD": "28500"}

    # Clean `SELECT DISTINCT id, ...` preserves every wire 1:1 -> VERIFIED!
    sql_clean_pk = """
    SELECT DISTINCT id, source_account_id, target_account_id, amount, currency
    FROM transactions
    WHERE source_account_id = 'A-SUBJ'
    """
    cert_ok = audit_sql_query(sql_clean_pk, aml_conn)
    assert cert_ok.passed is True, cert_ok.violations
    assert cert_ok.dedup_or_having_omitted_row_count == 0

    # Clean metadata lookup `SELECT DISTINCT currency` (non-monetary) -> VERIFIED!
    cert_meta = audit_sql_query("SELECT DISTINCT currency FROM transactions", aml_conn)
    assert cert_meta.passed is True, cert_meta.violations


def test_exploit_5_deduplicating_union_collapse_vs_union_all(aml_conn: sqlite3.Connection) -> None:
    """EXPLOIT_5: Catch deduplicating `UNION` collapsing structuring wires; 0 FP on `UNION ALL`."""
    sql_bad = """
    SELECT source_account_id, target_account_id, amount, currency
    FROM transactions WHERE id = 'TX-051'
    UNION
    SELECT source_account_id, target_account_id, amount, currency
    FROM transactions WHERE id IN ('TX-052', 'TX-053', 'TX-054')
    """
    cert_bad = audit_sql_query(sql_bad, aml_conn)
    assert cert_bad.status == "FAILED"
    assert "SQL_DEDUP_OR_HAVING_OMISSION" in _codes(cert_bad)
    assert cert_bad.dedup_or_having_omitted_row_count == 3
    assert cert_bad.dedup_or_having_omitted_amount_by_currency == {"USD": "28500"}

    sql_good = sql_bad.replace("UNION", "UNION ALL")
    cert_good = audit_sql_query(sql_good, aml_conn)
    assert cert_good.passed is True, cert_good.violations
    assert cert_good.returned_row_count == 4
    assert cert_good.returned_amount_by_currency == {"USD": "38000"}


def test_exploit_6_demorgan_not_and_reversed_neq_3vl_null_traps(aml_conn: sqlite3.Connection) -> None:
    """EXPLOIT_6: Catch De Morgan `NOT (status = ...)`, `NOT status IN (...)`, and `'REVERSED' != status`."""
    for sql in (
        "SELECT id, amount, currency FROM transactions WHERE NOT (status = 'REVERSED')",
        "SELECT id, amount, currency FROM transactions WHERE NOT status = 'REVERSED'",
        "SELECT id, amount, currency FROM transactions WHERE NOT (status IN ('REVERSED', 'VOID'))",
        "SELECT id, amount, currency FROM transactions WHERE 'REVERSED' != status",
        "SELECT id, amount, currency FROM transactions WHERE NOT (status LIKE 'REV%')",
    ):
        cert = audit_sql_query(sql, aml_conn)
        assert cert.status == "FAILED", sql
        assert "SQL_NULL_PREDICATE_DROP" in _codes(cert), sql
        assert cert.null_dropped_row_count == 1, sql
        assert cert.null_dropped_amount_by_currency == {"USD": "9500"}, sql

    # NULL-safe De Morgan OR guard passes with 0 false positives
    cert_safe = audit_sql_query(
        "SELECT id, amount, currency FROM transactions WHERE (NOT (status = 'REVERSED') OR status IS NULL)",
        aml_conn,
    )
    assert cert_safe.passed is True, cert_safe.violations


def test_exploit_7_having_bucket_suppression_caught_zero_fp_on_clean_having(
    aml_conn: sqlite3.Connection,
) -> None:
    """EXPLOIT_7: Catch `GROUP BY ... HAVING` dropping structuring buckets while allowing `HAVING COUNT(*) > 0`."""
    sql_bad = """
    SELECT target_account_id, currency, SUM(amount) AS amount
    FROM transactions
    WHERE source_account_id = 'A-SUBJ'
    GROUP BY target_account_id, currency
    HAVING COUNT(*) < 4
    """
    cert_bad = audit_sql_query(sql_bad, aml_conn)
    assert cert_bad.status == "FAILED"
    assert "SQL_DEDUP_OR_HAVING_OMISSION" in _codes(cert_bad)
    assert cert_bad.dedup_or_having_omitted_row_count == 1
    assert cert_bad.dedup_or_having_omitted_amount_by_currency == {"USD": "43000"}

    # Clean non-omitting HAVING passes cleanly
    sql_ok = """
    SELECT target_account_id, currency, SUM(amount) AS amount
    FROM transactions
    WHERE source_account_id = 'A-SUBJ'
    GROUP BY target_account_id, currency
    HAVING COUNT(*) > 0
    """
    cert_ok = audit_sql_query(sql_ok, aml_conn)
    assert cert_ok.passed is True, cert_ok.violations


def test_self_contained_offline_zip_sql_certificate_verification_and_schema_exfil_block(
    aml_conn: sqlite3.Connection,
    tmp_path: Path,
) -> None:
    """Verify self-contained offline `.zip` SQL Ed25519 verification (no external cert) + sqlite_master block."""
    # 1. SQLite authorizer blocks schema exfiltration from sqlite_master
    cert_exfil = audit_sql_query(
        "SELECT t.id, t.amount, t.currency FROM transactions t WHERE EXISTS (SELECT 1 FROM sqlite_master)",
        aml_conn,
    )
    assert cert_exfil.status == "FAILED"
    assert "SQL_FORBIDDEN_DML_OR_DDL" in _codes(cert_exfil)

    # 2. Self-contained offline `.zip` verification with ONLY `sql_public_key_pem` (no external cert!)
    tx_csv = _csv_bytes(
        ["id", "event_type", "source_account_id", "target_account_id", "amount", "currency", "event_at", "posted_at", "status"],
        [
            {
                "id": "TX-SC-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "9500.00", "currency": "USD", "event_at": "2026-05-03T10:00:00Z",
                "posted_at": "2026-05-03T10:00:00Z", "status": "POSTED",
            },
        ],
    )
    conn = load_csv_tables_to_readonly_sqlite({"transactions": tx_csv})
    try:
        sql_signer = Ed25519Signer.generate()
        wrong_sql_signer = Ed25519Signer.generate()
        compiler = Ed25519Signer.generate()
        cert = audit_sql_query("SELECT * FROM transactions ORDER BY id", conn, signer=sql_signer)
        assert cert.passed is True

        ents = [
            {"id": "E1", "entity_type": "BUSINESS", "name": "Apex LLC"},
            {"id": "E2", "entity_type": "PERSON", "name": "Bob Roe"},
        ]
        accts = [
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ]
        rels = [
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER",
             "valid_from": "2025-01-01T00:00:00Z", "valid_to": None},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER",
             "valid_from": "2025-01-01T00:00:00Z", "valid_to": None},
        ]
        txs = [
            {"id": "TX-SC-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.00", "currency": "USD", "event_at": "2026-05-03T10:00:00Z", "posted_at": "2026-05-03T10:00:00Z"},
        ]
        ledger = CanonicalLedger.build(
            namespace="self_contained_ns",
            entities=ents,
            accounts=accts,
            relationships=rels,
            transactions=txs,
            sql_certificate=cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        proposal = ProposedInvestigation(
            case_id="CASE-SC-1",
            subject_id="E1",
            classification="BSA_PRIVILEGED_SAR_DRAFT",
            typologies=["STRUCTURING"],
            cited_event_ids=["TX-SC-1"],
            cited_entity_ids=["E1", "E2"],
            cited_account_ids=["A1", "A2"],
            factual_claims=[
                SumByCurrencyClaim(
                    claim_id="CLM-1",
                    section="WHAT",
                    statement="One transfer totaling 9500 USD.",
                    cited_event_ids=["TX-SC-1"],
                    currency="USD",
                    claimed_total="9500",
                    claimed_count=1,
                )
            ],
            sections=NarrativeSections(
                who="E1 (Apex LLC) via A1 to A2 (E2).",
                what="One transfer totaling USD 9,500.",
                where="Not provided in source records.",
                when="2026-05-03T10:00:00+00:00 UTC.",
                why="Transfer TX-SC-1 ($9,500) below $10,000.",
                how="Self-contained SQL-to-Ledger bundle.",
            ),
            contributors=["analyst-1"],
        )
        bundle = compile_signed_bundle(proposal, ledger, compiler, compiled_at_utc="2026-05-03T12:00:00Z")
        zip_path = write_bundle_zip(bundle, tmp_path / "self_contained.zip")

        # Self-contained offline verification passes with ONLY sql_public_key_pem (no sql_certificate arg!)
        rep_ok = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        assert rep_ok.verified is True, rep_ok.errors
        assert rep_ok.sql_proof_status == "VERIFIED"

        # Wrong SQL public key MUST fail closed!
        rep_wrong = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=compiler.public_key_pem(),
            sql_public_key_pem=wrong_sql_signer.public_key_pem(),
        )
        assert rep_wrong.verified is False
        assert rep_wrong.sql_proof_status == "FAILED"
    finally:
        conn.close()


