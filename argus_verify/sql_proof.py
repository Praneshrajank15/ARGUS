"""Layer-2 Compositional SQL-to-Ledger Completeness Prover (`argus-sql-proof`).

Closes the evidentiary intake firewall between raw SQL data warehouses (SQLite, CSV-backed
read-only SQLite, optional DuckDB) and `CanonicalLedger` at $0.00 runtime LLM tokens and 0 new
mandatory core PyPI dependencies.

Enforces five compositional completeness & epistemic proofs via a deterministic pure-Python SQL
lexer/AST analyzer and read-only shadow counter-queries:
  1. Silent LIMIT / TOP / FETCH FIRST / OFFSET & Window-Rank material truncation (`SQL_LIMIT_TRUNCATION`)
  2. INNER JOIN / implicit-comma / degraded-LEFT chasm drops (`SQL_JOIN_CHASM_DROP`) and
     1:N / CROSS JOIN fan-out sum inflation (`SQL_JOIN_FANOUT_INFLATION`)
  3. IEEE-754 REAL/FLOAT column storage, CAST, and binary64 SUM drift (`SQL_FLOAT_DRIFT_DETECTED`)
  4. SQL 3VL NULL-predicate drops (`!=`, `<>`, `NOT IN`, `NOT LIKE`) (`SQL_NULL_PREDICATE_DROP`)
     and temporal window cut-off omissions (`SQL_TEMPORAL_CUTOFF_OMISSION`)
  5. Jane Street "Clean Too Good" 0-row, stale-feed, and collapsed-volume anomalies
     (`SQL_CLEAN_TOO_GOOD_ZERO_ROWS`, `SQL_STALE_FEED_ANOMALY`, `SQL_COLLAPSED_VOLUME_ANOMALY`)

Protected by a 4-layer read-only defense (token DML/DDL & stacked-statement gate, `?mode=ro` URI,
`PRAGMA query_only = ON`, C-level `sqlite3.Connection.set_authorizer`, and deterministic VDBE step
budget via `set_progress_handler`). Emits RFC-8785 domain-separated Ed25519-signed
`SQLCompletenessCertificate` artifacts bound directly into `CanonicalLedger.reconciliation["sql_proof"]`.
"""
from __future__ import annotations

import csv
import importlib
import importlib.util
import io
import re
import sqlite3
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from .canonical import (
    CanonicalError,
    canonical_digest,
    canonical_json,
    decimal_string,
    exact_sum,
    parse_utc_timestamp,
    sha256_hex,
    uuid7_from_digest,
)
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    validate_signature_envelope_structure,
    verify_any_signature_envelope,
)

SQL_PROOF_VERSION = "argus-sql-proof-v1"
SQL_PROOF_DIGEST_DOMAIN = b"argus.sql.proof.v1"
SQL_PROOF_SIG_DOMAIN = b"argus.sql.proof.sig.v1"
SQL_RESULTSET_DIGEST_DOMAIN = b"argus.sql.resultset.v1"
_SCHEMA_DIGEST_DOMAIN = b"argus.sql.schema.v1"

MAX_CSV_BATCH_BYTES = 50 * 1024 * 1024
MAX_CSV_ROWS_PER_TABLE = 250_000
MAX_CSV_CELL_CHARS = 4_096

CertificateStatus = Literal["VERIFIED", "FAILED", "INCOMPLETE_FAIL_CLOSED"]
ScopeKind = Literal["ROOT", "CTE", "FROM_SUBQUERY", "UNION_BRANCH", "EXPR_SUBQUERY"]
ResultSetMode = Literal["ROW_MULTISET_V1", "AGGREGATE_SUMMARY_V1", "EMPTY_ERROR_V1"]
ExprSubqueryKind = Literal["IN", "EXISTS", "SCALAR"]

_FORBIDDEN_KEYWORDS: frozenset[str] = frozenset({
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "REINDEX",
    "LOAD_EXTENSION",
    "COPY",
    "GRANT",
    "REVOKE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "MERGE",
    "UPSERT",
    "INTO",
    "INSTALL",
    "LOAD",
    "EXPORT",
    "IMPORT",
    "SAVEPOINT",
    "RELEASE",
    "ROLLBACK",
    "COMMIT",
    "BEGIN",
    "ANALYZE",
    "EXPLAIN",
})

_ALLOWED_SQLITE_FUNCTIONS: frozenset[str] = frozenset({
    "ABS",
    "AVG",
    "CAST",
    "COALESCE",
    "COUNT",
    "DATE",
    "DATETIME",
    "DENSE_RANK",
    "FORMAT",
    "GLOB",
    "GROUP_CONCAT",
    "HEX",
    "IFNULL",
    "IIF",
    "INSTR",
    "JULIANDAY",
    "LENGTH",
    "LIKE",
    "LIKELY",
    "LOWER",
    "LTRIM",
    "MAX",
    "MIN",
    "NTILE",
    "NULLIF",
    "PRINTF",
    "QUOTE",
    "RANK",
    "REPLACE",
    "ROUND",
    "ROW_NUMBER",
    "RTRIM",
    "SIGN",
    "STRFTIME",
    "SUBSTR",
    "SUBSTRING",
    "SUM",
    "TIME",
    "TOTAL",
    "TRIM",
    "TYPEOF",
    "UNICODE",
    "UNIXEPOCH",
    "UNLIKELY",
    "UPPER",
})

_AGGREGATE_FUNCTIONS: frozenset[str] = frozenset({
    "AVG",
    "COUNT",
    "GROUP_CONCAT",
    "MAX",
    "MIN",
    "SUM",
    "TOTAL",
})

_RANKING_WINDOW_FUNCTIONS: frozenset[str] = frozenset({
    "ROW_NUMBER",
    "RANK",
    "DENSE_RANK",
    "NTILE",
})

_FLOAT_TYPE_KEYWORDS: frozenset[str] = frozenset({
    "REAL",
    "FLOAT",
    "FLOAT4",
    "FLOAT8",
    "DOUBLE",
    "BINARY_FLOAT",
    "BINARY_DOUBLE",
})

_CLAUSE_BOUNDARY_KEYWORDS: frozenset[str] = frozenset({
    "WHERE",
    "GROUP",
    "HAVING",
    "QUALIFY",
    "WINDOW",
    "ORDER",
    "LIMIT",
    "OFFSET",
    "FETCH",
    "UNION",
    "INTERSECT",
    "EXCEPT",
})

_JOIN_START_KEYWORDS: frozenset[str] = frozenset({
    "JOIN",
    "INNER",
    "LEFT",
    "RIGHT",
    "FULL",
    "CROSS",
    "NATURAL",
    "OUTER",
})

_ALIAS_FORBIDDEN_KEYWORDS: frozenset[str] = (
    _CLAUSE_BOUNDARY_KEYWORDS
    | _JOIN_START_KEYWORDS
    | frozenset({"ON", "USING", "FROM", "SELECT", "AS", "AND", "OR", "SET", "VALUES"})
)

_IDENT_SAFE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SLASH_DATE_RE = re.compile(r"'\d{4}/\d{1,2}/\d{1,2}")
_LOWER_CURRENCY_RE = re.compile(
    r"\b(?:currency|ccy)\s*=\s*'(?:usd|eur|gbp|chf|cad|aud|jpy|cny|inr|btc|usdc|pyusd)'",
)


class SQLProofError(ValueError):
    """Raised on invalid SQL proof configuration, warehouse loading, or adapter errors."""


class _SQLParseFailure(ValueError):
    """Internal fail-closed parse signal mapped to SQL_UNVERIFIABLE_COMPLEX_QUERY."""


class _ExecutionBudgetExceeded(RuntimeError):
    """Internal signal raised when SQLite VDBE VM step budget is exhausted."""


class _AuthorizerDenied(RuntimeError):
    """Internal signal raised when SQLite authorizer denies an operation."""


def is_duckdb_available() -> bool:
    """Return True if the optional `duckdb` package is importable (0 core dependency)."""
    try:
        return importlib.util.find_spec("duckdb") is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


def _quote_ident(name: str) -> str:
    """Safely double-quote a SQL identifier, escaping embedded double quotes."""
    return '"' + name.replace('"', '""') + '"'


def _unquote_ident(tok_text: str) -> str:
    """Remove SQL identifier quotes (\"...\", `...`, [...]) cleanly."""
    if len(tok_text) >= 2:
        if tok_text[0] == '"' and tok_text[-1] == '"':
            return tok_text[1:-1].replace('""', '"')
        if tok_text[0] == "`" and tok_text[-1] == "`":
            return tok_text[1:-1].replace("``", "`")
        if tok_text[0] == "[" and tok_text[-1] == "]":
            return tok_text[1:-1]
    return tok_text


def _parse_exact_decimal(raw: Any) -> Decimal | None:
    """Convert a database cell value to exact Decimal without binary-float coercion when exact."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, Decimal):
        return raw if raw.is_finite() else None
    if isinstance(raw, int):
        return Decimal(raw)
    if isinstance(raw, float):
        # Preserve exact IEEE-754 value so float drift is never masked by repr rounding.
        d = Decimal.from_float(raw)
        return d if d.is_finite() else None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            d = Decimal(text)
            return d if d.is_finite() else None
        except InvalidOperation:
            return None
    return None


def _decimal_map_strings(totals: Mapping[str, Decimal]) -> dict[str, str]:
    """Normalize currency -> Decimal mapping into deterministic plain decimal strings."""
    return {ccy: decimal_string(val) for ccy, val in sorted(totals.items())}


def _subtract_currency_maps(
    full_map: Mapping[str, Decimal],
    sub_map: Mapping[str, Decimal],
) -> dict[str, Decimal]:
    """Return non-zero exact Decimal differences `full - sub` per currency."""
    diff: dict[str, Decimal] = {}
    for ccy in sorted(set(full_map) | set(sub_map)):
        delta = full_map.get(ccy, Decimal("0")) - sub_map.get(ccy, Decimal("0"))
        if delta != 0:
            diff[ccy] = delta
    return diff


def _sum_rows_by_currency(
    rows: Sequence[tuple[Any, ...]],
    *,
    ccy_idx: int | None,
    amt_idx: int | None,
    default_currency: str,
) -> dict[str, Decimal]:
    """Compute exact Python Decimal totals grouped by currency using `canonical.exact_sum`."""
    if amt_idx is None:
        return {}
    buckets: dict[str, list[Decimal]] = {}
    for row in rows:
        if amt_idx >= len(row):
            continue
        amt = _parse_exact_decimal(row[amt_idx])
        if amt is None:
            continue
        raw_ccy = row[ccy_idx] if (ccy_idx is not None and ccy_idx < len(row)) else None
        ccy = str(raw_ccy).strip().upper() if raw_ccy not in (None, "") else default_currency
        buckets.setdefault(ccy, []).append(amt)
    return {ccy: exact_sum(vals) for ccy, vals in sorted(buckets.items())}


def compute_result_set_digest(
    *,
    row_count: int,
    totals_by_currency: Mapping[str, str],
    row_tuples: Sequence[tuple[str, str, str]] | None = None,
) -> tuple[ResultSetMode, str]:
    """Compute RFC-8785 domain-separated digest over SQL result row multisets or currency totals.

    When `row_tuples` (`(pk, currency, exact_decimal_amount)`) is provided, hashes the canonically
    sorted row multiset (`ROW_MULTISET_V1`) under `b"argus.sql.resultset.v1"` with zero PII so
    `CanonicalLedger.build` blocks post-SQL truncation, mutation, or cross-case certificate replay.
    """
    norm_totals = dict(sorted((str(k).strip().upper(), str(v)) for k, v in totals_by_currency.items()))
    if row_tuples is not None:
        sorted_rows = sorted(
            (str(pk).strip(), str(ccy).strip().upper(), str(amt))
            for pk, ccy, amt in row_tuples
        )
        payload: dict[str, Any] = {
            "mode": "ROW_MULTISET_V1",
            "row_count": int(row_count),
            "totals_by_currency": norm_totals,
            "rows": [{"pk": r[0], "currency": r[1], "amount": r[2]} for r in sorted_rows],
        }
        return "ROW_MULTISET_V1", canonical_digest(payload, domain=SQL_RESULTSET_DIGEST_DOMAIN)
    agg_payload: dict[str, Any] = {
        "mode": "AGGREGATE_SUMMARY_V1",
        "row_count": int(row_count),
        "totals_by_currency": norm_totals,
    }
    return "AGGREGATE_SUMMARY_V1", canonical_digest(agg_payload, domain=SQL_RESULTSET_DIGEST_DOMAIN)


def _empty_error_result_set_digest() -> tuple[ResultSetMode, str]:
    payload: dict[str, Any] = {
        "mode": "EMPTY_ERROR_V1",
        "row_count": 0,
        "totals_by_currency": {},
    }
    return "EMPTY_ERROR_V1", canonical_digest(payload, domain=SQL_RESULTSET_DIGEST_DOMAIN)


# ── Configuration, Violation & Certificate Data Models ───────────────────────


@dataclass(frozen=True)
class EpistemicBaseline:
    """Jane Street 'Clean Too Good' baseline expectations for warehouse freshness & coverage."""

    expected_min_rows: int = 0
    expected_min_volume_by_currency: dict[str, str] = field(default_factory=dict)
    reference_now_utc: str | None = None
    max_feed_staleness_seconds: int | None = None
    min_row_ratio_vs_base_table: str | None = None


@dataclass(frozen=True)
class SQLAuditConfig:
    """Configuration for deterministic SQL completeness & epistemic verification."""

    base_table: str | None = None
    pk_column: str = "id"
    amount_column: str = "amount"
    currency_column: str = "currency"
    default_currency: str = "USD"
    event_time_column: str = "event_at"
    posted_time_column: str = "posted_at"
    exact_control_amount_column: str | None = None
    expected_window_start_utc: str | None = None
    expected_window_end_utc: str | None = None
    epistemic_baseline: EpistemicBaseline | None = None
    check_clean_too_good_zero_rows: bool = True
    check_undeclared_temporal_cutoff: bool = True
    strict_no_float_columns: bool = True
    forbid_any_limit_clause: bool = False
    allow_join_row_filtering: bool = False
    allow_dedup_or_having_filtering: bool = False
    max_omitted_rows: int = 0
    max_omitted_amount: Decimal = Decimal("0")
    max_vm_steps: int = 500_000
    max_materialized_rows: int = 250_000


@dataclass(frozen=True)
class SQLProofViolation:
    """Deterministic completeness, safety, float-drift, or epistemic violation."""

    code: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    message: str
    omitted_rows: int = 0
    amount_delta_by_currency: dict[str, str] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "omitted_rows": self.omitted_rows,
            "amount_delta_by_currency": dict(sorted(self.amount_delta_by_currency.items())),
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SQLProofViolation:
        sev = str(data.get("severity", "HIGH"))
        sev_lit: Literal["CRITICAL", "HIGH", "MEDIUM"] = (
            "CRITICAL" if sev == "CRITICAL" else ("MEDIUM" if sev == "MEDIUM" else "HIGH")
        )
        return cls(
            code=str(data["code"]),
            severity=sev_lit,
            message=str(data["message"]),
            omitted_rows=int(data.get("omitted_rows", 0)),
            amount_delta_by_currency={
                str(k): str(v) for k, v in (data.get("amount_delta_by_currency") or {}).items()
            },
            details=dict(data.get("details") or {}),
        )


@dataclass(frozen=True)
class SQLCompletenessCertificate:
    """Cryptographically signed RFC-8785 SQL-to-Ledger completeness certificate."""

    certificate_version: str
    certificate_id: str
    status: CertificateStatus
    audited_at_utc: str
    dialect: str
    query_sha256: str
    warehouse_schema_digest: str
    base_table: str
    pk_column: str
    returned_row_count: int
    untruncated_row_count: int
    omitted_row_count: int
    base_table_row_count: int
    distinct_base_pk_count: int
    dropped_pk_count: int
    fanout_extra_rows: int
    null_dropped_row_count: int
    temporal_omitted_row_count: int
    dedup_or_having_omitted_row_count: int
    returned_amount_by_currency: dict[str, str]
    untruncated_amount_by_currency: dict[str, str]
    omitted_amount_by_currency: dict[str, str]
    dropped_amount_by_currency: dict[str, str]
    inflated_amount_delta_by_currency: dict[str, str]
    float_drift_by_currency: dict[str, str]
    null_dropped_amount_by_currency: dict[str, str]
    temporal_omitted_amount_by_currency: dict[str, str]
    dedup_or_having_omitted_amount_by_currency: dict[str, str]
    result_set_mode: ResultSetMode
    result_set_digest: str
    limit_clause_detected: bool
    float_storage_or_cast_detected: bool
    latest_event_at_utc: str | None
    feed_lag_seconds: str | None
    violations: list[SQLProofViolation]
    certificate_digest_hex: str
    signature: dict[str, str] | None = None

    @property
    def passed(self) -> bool:
        return self.status == "VERIFIED" and len(self.violations) == 0

    def body_dict(self) -> dict[str, Any]:
        return {
            "certificate_version": self.certificate_version,
            "status": self.status,
            "audited_at_utc": self.audited_at_utc,
            "dialect": self.dialect,
            "query_sha256": self.query_sha256,
            "warehouse_schema_digest": self.warehouse_schema_digest,
            "base_table": self.base_table,
            "pk_column": self.pk_column,
            "returned_row_count": self.returned_row_count,
            "untruncated_row_count": self.untruncated_row_count,
            "omitted_row_count": self.omitted_row_count,
            "base_table_row_count": self.base_table_row_count,
            "distinct_base_pk_count": self.distinct_base_pk_count,
            "dropped_pk_count": self.dropped_pk_count,
            "fanout_extra_rows": self.fanout_extra_rows,
            "null_dropped_row_count": self.null_dropped_row_count,
            "temporal_omitted_row_count": self.temporal_omitted_row_count,
            "dedup_or_having_omitted_row_count": self.dedup_or_having_omitted_row_count,
            "returned_amount_by_currency": dict(sorted(self.returned_amount_by_currency.items())),
            "untruncated_amount_by_currency": dict(sorted(self.untruncated_amount_by_currency.items())),
            "omitted_amount_by_currency": dict(sorted(self.omitted_amount_by_currency.items())),
            "dropped_amount_by_currency": dict(sorted(self.dropped_amount_by_currency.items())),
            "inflated_amount_delta_by_currency": dict(sorted(self.inflated_amount_delta_by_currency.items())),
            "float_drift_by_currency": dict(sorted(self.float_drift_by_currency.items())),
            "null_dropped_amount_by_currency": dict(sorted(self.null_dropped_amount_by_currency.items())),
            "temporal_omitted_amount_by_currency": dict(sorted(self.temporal_omitted_amount_by_currency.items())),
            "dedup_or_having_omitted_amount_by_currency": dict(
                sorted(self.dedup_or_having_omitted_amount_by_currency.items())
            ),
            "result_set_mode": self.result_set_mode,
            "result_set_digest": self.result_set_digest,
            "limit_clause_detected": self.limit_clause_detected,
            "float_storage_or_cast_detected": self.float_storage_or_cast_detected,
            "latest_event_at_utc": self.latest_event_at_utc,
            "feed_lag_seconds": self.feed_lag_seconds,
            "violations": [v.to_dict() for v in self.violations],
        }

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.body_dict())

    def certificate_digest(self) -> str:
        return canonical_digest(self.body_dict(), domain=SQL_PROOF_DIGEST_DOMAIN)

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.body_dict(),
            "certificate_id": self.certificate_id,
            "certificate_digest": self.certificate_digest_hex,
            "signature": dict(self.signature) if self.signature is not None else None,
        }

    def ledger_summary(self) -> dict[str, Any]:
        """Compact, zero-PII digest summary + self-contained certificate embedded into `reconciliation['sql_proof']`."""
        return {
            "certificate_version": self.certificate_version,
            "certificate_id": self.certificate_id,
            "certificate_digest": self.certificate_digest_hex,
            "status": self.status,
            "audited_at_utc": self.audited_at_utc,
            "dialect": self.dialect,
            "query_sha256": self.query_sha256,
            "warehouse_schema_digest": self.warehouse_schema_digest,
            "base_table": self.base_table,
            "returned_row_count": self.returned_row_count,
            "untruncated_row_count": self.untruncated_row_count,
            "omitted_row_count": self.omitted_row_count,
            "dropped_pk_count": self.dropped_pk_count,
            "fanout_extra_rows": self.fanout_extra_rows,
            "null_dropped_row_count": self.null_dropped_row_count,
            "temporal_omitted_row_count": self.temporal_omitted_row_count,
            "dedup_or_having_omitted_row_count": self.dedup_or_having_omitted_row_count,
            "result_set_mode": self.result_set_mode,
            "result_set_digest": self.result_set_digest,
            "violation_codes": [v.code for v in self.violations],
            "signer_key_id": self.signature.get("key_id") if self.signature else None,
            "certificate": self.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SQLCompletenessCertificate:
        raw_status = str(data["status"])
        status_lit: CertificateStatus = (
            "VERIFIED"
            if raw_status == "VERIFIED"
            else ("INCOMPLETE_FAIL_CLOSED" if raw_status == "INCOMPLETE_FAIL_CLOSED" else "FAILED")
        )
        raw_mode = str(data.get("result_set_mode", "EMPTY_ERROR_V1"))
        mode_lit: ResultSetMode = (
            "ROW_MULTISET_V1"
            if raw_mode == "ROW_MULTISET_V1"
            else ("AGGREGATE_SUMMARY_V1" if raw_mode == "AGGREGATE_SUMMARY_V1" else "EMPTY_ERROR_V1")
        )
        sig_raw = data.get("signature")
        sig_dict = {str(k): str(v) for k, v in sig_raw.items()} if isinstance(sig_raw, Mapping) else None
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            status=status_lit,
            audited_at_utc=str(data["audited_at_utc"]),
            dialect=str(data["dialect"]),
            query_sha256=str(data["query_sha256"]),
            warehouse_schema_digest=str(data["warehouse_schema_digest"]),
            base_table=str(data["base_table"]),
            pk_column=str(data["pk_column"]),
            returned_row_count=int(data["returned_row_count"]),
            untruncated_row_count=int(data["untruncated_row_count"]),
            omitted_row_count=int(data["omitted_row_count"]),
            base_table_row_count=int(data["base_table_row_count"]),
            distinct_base_pk_count=int(data["distinct_base_pk_count"]),
            dropped_pk_count=int(data["dropped_pk_count"]),
            fanout_extra_rows=int(data["fanout_extra_rows"]),
            null_dropped_row_count=int(data["null_dropped_row_count"]),
            temporal_omitted_row_count=int(data["temporal_omitted_row_count"]),
            dedup_or_having_omitted_row_count=int(data.get("dedup_or_having_omitted_row_count", 0)),
            returned_amount_by_currency={str(k): str(v) for k, v in (data.get("returned_amount_by_currency") or {}).items()},
            untruncated_amount_by_currency={str(k): str(v) for k, v in (data.get("untruncated_amount_by_currency") or {}).items()},
            omitted_amount_by_currency={str(k): str(v) for k, v in (data.get("omitted_amount_by_currency") or {}).items()},
            dropped_amount_by_currency={str(k): str(v) for k, v in (data.get("dropped_amount_by_currency") or {}).items()},
            inflated_amount_delta_by_currency={str(k): str(v) for k, v in (data.get("inflated_amount_delta_by_currency") or {}).items()},
            float_drift_by_currency={str(k): str(v) for k, v in (data.get("float_drift_by_currency") or {}).items()},
            null_dropped_amount_by_currency={str(k): str(v) for k, v in (data.get("null_dropped_amount_by_currency") or {}).items()},
            temporal_omitted_amount_by_currency={str(k): str(v) for k, v in (data.get("temporal_omitted_amount_by_currency") or {}).items()},
            dedup_or_having_omitted_amount_by_currency={
                str(k): str(v)
                for k, v in (data.get("dedup_or_having_omitted_amount_by_currency") or {}).items()
            },
            result_set_mode=mode_lit,
            result_set_digest=str(data.get("result_set_digest", "")),
            limit_clause_detected=bool(data["limit_clause_detected"]),
            float_storage_or_cast_detected=bool(data["float_storage_or_cast_detected"]),
            latest_event_at_utc=str(data["latest_event_at_utc"]) if data.get("latest_event_at_utc") is not None else None,
            feed_lag_seconds=str(data["feed_lag_seconds"]) if data.get("feed_lag_seconds") is not None else None,
            violations=[SQLProofViolation.from_dict(v) for v in (data.get("violations") or [])],
            certificate_digest_hex=str(data["certificate_digest"]),
            signature=sig_dict,
        )


def verify_sql_certificate_signature(
    certificate: SQLCompletenessCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    allow_unkeyed_structural_only: bool = False,
) -> tuple[bool, list[str]]:
    """Independently verify a `SQLCompletenessCertificate`'s digest, internal status consistency, and Ed25519 signature."""
    errors: list[str] = []
    try:
        cert = (
            certificate
            if isinstance(certificate, SQLCompletenessCertificate)
            else SQLCompletenessCertificate.from_dict(certificate)
        )
    except Exception as exc:
        return False, [f"Malformed SQLCompletenessCertificate: {type(exc).__name__}: {exc}"]

    if cert.certificate_version != SQL_PROOF_VERSION:
        errors.append(
            f"Unsupported certificate_version {cert.certificate_version!r} (expected {SQL_PROOF_VERSION!r})"
        )

    try:
        recomputed = cert.certificate_digest()
    except CanonicalError as exc:
        return False, [f"Certificate body failed RFC-8785 canonicalization: {exc}"]

    if cert.certificate_digest_hex != recomputed:
        errors.append(
            f"SQL certificate_digest mismatch: declared {cert.certificate_digest_hex}, recomputed {recomputed}"
        )

    if cert.status == "VERIFIED" and cert.violations:
        errors.append(
            f"Certificate status is VERIFIED but carries {len(cert.violations)} violation(s)"
        )
    if cert.status != "VERIFIED" and not cert.violations:
        errors.append(f"Certificate status is {cert.status} but carries 0 violations")

    if cert.signature is not None:
        if public_key_pem is None:
            if allow_unkeyed_structural_only:
                ok_struct, struct_err = validate_signature_envelope_structure(
                    SQL_PROOF_SIG_DOMAIN,
                    recomputed,
                    cert.signature,
                )
                if not ok_struct:
                    errors.append(
                        f"SQL certificate signature envelope structurally invalid: {struct_err}"
                    )
            else:
                errors.append("public_key_pem is required to verify a signed SQLCompletenessCertificate")
        else:
            ok, sig_err = verify_any_signature_envelope(
                public_key_pem,
                SQL_PROOF_SIG_DOMAIN,
                recomputed,
                cert.signature,
            )
            if not ok or cert.signature.get("signed_digest") != recomputed:
                alg_label = str(cert.signature.get("algorithm") or "Ed25519")
                errors.append(
                    f"SQL certificate {alg_label} signature invalid: {sig_err or 'signed_digest mismatch'}"
                )
    elif public_key_pem is not None:
        errors.append("public_key_pem was supplied but SQLCompletenessCertificate is unsigned")

    return len(errors) == 0, errors


# ── Stage 1: Deterministic Pure-Python SQL Lexer ─────────────────────────────


@dataclass(frozen=True)
class SQLToken:
    """Single SQL lexical token with exact character span in the original query."""

    kind: Literal[
        "WORD",
        "NUMBER",
        "STRING",
        "QUOTED_IDENT",
        "OP",
        "LPAREN",
        "RPAREN",
        "COMMA",
        "SEMI",
        "DOT",
        "STAR",
        "PARAM",
    ]
    text: str
    start: int
    end: int

    @property
    def upper(self) -> str:
        return self.text.upper()

    @property
    def ident_name(self) -> str:
        if self.kind == "QUOTED_IDENT":
            return _unquote_ident(self.text)
        return self.text


def tokenize_sql(sql: str) -> list[SQLToken]:
    """Deterministically tokenize SQL, rejecting NUL bytes and unclosed quotes/comments fail-closed."""
    if not isinstance(sql, str) or "\x00" in sql:
        raise _SQLParseFailure("SQL query must be a non-NUL string")
    n = len(sql)
    i = 0
    tokens: list[SQLToken] = []

    while i < n:
        ch = sql[i]
        # Whitespace
        if ch.isspace():
            i += 1
            continue
        # Line comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        # Block comment: /* ... */ (fail closed if unclosed)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end_idx = sql.find("*/", i + 2)
            if end_idx == -1:
                raise _SQLParseFailure("Unclosed /* block comment in SQL query")
            i = end_idx + 2
            continue
        # Single-quoted string literal (ANSI '' escaping)
        if ch == "'":
            start = i
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise _SQLParseFailure("Unclosed single-quoted string literal in SQL query")
            tokens.append(SQLToken("STRING", sql[start:i], start, i))
            continue
        # Double-quoted or backtick-quoted identifier
        if ch in ('"', "`"):
            quote = ch
            start = i
            i += 1
            closed = False
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise _SQLParseFailure(f"Unclosed {quote} quoted identifier in SQL query")
            tokens.append(SQLToken("QUOTED_IDENT", sql[start:i], start, i))
            continue
        # Bracket-quoted T-SQL/SQLite identifier [...]
        if ch == "[":
            start = i
            end_idx = sql.find("]", i + 1)
            if end_idx == -1:
                raise _SQLParseFailure("Unclosed [...] bracket identifier in SQL query")
            i = end_idx + 1
            tokens.append(SQLToken("QUOTED_IDENT", sql[start:i], start, i))
            continue
        # Numbers (integer, decimal, scientific)
        if ch.isdigit() or (ch == "." and i + 1 < n and sql[i + 1].isdigit()):
            start = i
            seen_dot = ch == "."
            i += 1
            while i < n and (sql[i].isdigit() or (sql[i] == "." and not seen_dot)):
                if sql[i] == ".":
                    seen_dot = True
                i += 1
            if i < n and sql[i] in ("e", "E"):
                exp_pos = i
                i += 1
                if i < n and sql[i] in ("+", "-"):
                    i += 1
                if i < n and sql[i].isdigit():
                    while i < n and sql[i].isdigit():
                        i += 1
                else:
                    i = exp_pos
            tokens.append(SQLToken("NUMBER", sql[start:i], start, i))
            continue
        # Bare identifiers / keywords
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            tokens.append(SQLToken("WORD", sql[start:i], start, i))
            continue
        # Named or positional parameter markers (?, :name, @name, $name)
        if ch == "?":
            tokens.append(SQLToken("PARAM", "?", i, i + 1))
            i += 1
            continue
        if ch in (":", "@", "$") and i + 1 < n and (sql[i + 1].isalnum() or sql[i + 1] == "_"):
            if ch == ":" and i + 1 < n and sql[i + 1] == ":":
                tokens.append(SQLToken("OP", "::", i, i + 2))
                i += 2
                continue
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            tokens.append(SQLToken("PARAM", sql[start:i], start, i))
            continue
        # Two-character operators
        two = sql[i : i + 2]
        if two in ("!=", "<>", "<=", ">=", "||", "::"):
            tokens.append(SQLToken("OP", two, i, i + 2))
            i += 2
            continue
        # Single-character punctuation & operators
        if ch == "(":
            tokens.append(SQLToken("LPAREN", ch, i, i + 1))
        elif ch == ")":
            tokens.append(SQLToken("RPAREN", ch, i, i + 1))
        elif ch == ",":
            tokens.append(SQLToken("COMMA", ch, i, i + 1))
        elif ch == ";":
            tokens.append(SQLToken("SEMI", ch, i, i + 1))
        elif ch == ".":
            tokens.append(SQLToken("DOT", ch, i, i + 1))
        elif ch == "*":
            tokens.append(SQLToken("STAR", ch, i, i + 1))
        elif ch in ("=", "<", ">", "+", "-", "/", "%", "&", "|", "~", "!"):
            tokens.append(SQLToken("OP", ch, i, i + 1))
        else:
            raise _SQLParseFailure(f"Unsupported character {ch!r} at offset {i}")
        i += 1

    return tokens


def _check_readonly_tokens(tokens: list[SQLToken]) -> tuple[list[SQLToken], str | None]:
    """Validate token stream is strictly a single read-only SELECT/WITH statement.

    Returns (clean_tokens_without_trailing_semicolon, violation_reason_or_None).
    """
    if not tokens:
        return [], "EMPTY_QUERY"

    # Reject any semicolon except a single trailing terminator.
    semi_indices = [idx for idx, t in enumerate(tokens) if t.kind == "SEMI"]
    if semi_indices:
        if len(semi_indices) > 1 or semi_indices[0] != len(tokens) - 1:
            return tokens, "Stacked multi-statement SQL (semicolon followed by additional tokens) is forbidden"
        tokens = tokens[:-1]
        if not tokens:
            return [], "EMPTY_QUERY"

    for idx, tok in enumerate(tokens):
        if tok.kind != "WORD":
            continue
        kw = tok.upper
        if kw in _FORBIDDEN_KEYWORDS:
            return tokens, f"Forbidden non-read-only SQL keyword '{kw}' detected at offset {tok.start}"
        if kw == "REPLACE":
            next_is_call = idx + 1 < len(tokens) and tokens[idx + 1].kind == "LPAREN"
            if not next_is_call:
                return tokens, f"Forbidden DML keyword 'REPLACE' detected at offset {tok.start}"

    # Leading keyword (skipping balanced opening parens for compound selects)
    first_idx = 0
    while first_idx < len(tokens) and tokens[first_idx].kind == "LPAREN":
        first_idx += 1
    if first_idx >= len(tokens) or tokens[first_idx].kind != "WORD":
        return tokens, "SQL query must start with SELECT or WITH"
    first_kw = tokens[first_idx].upper
    if first_kw not in ("SELECT", "WITH"):
        return tokens, f"Only read-only SELECT/WITH queries are permitted (found '{first_kw}')"

    # Verify balanced parentheses globally
    depth = 0
    for tok in tokens:
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth -= 1
            if depth < 0:
                return tokens, "UNBALANCED_PARENS"
    if depth != 0:
        return tokens, "UNBALANCED_PARENS"

    return tokens, None


# ── Stage 2: Recursive-Descent Read-Only Select AST ──────────────────────────


@dataclass(frozen=True)
class TruncationClause:
    """Exact character span and semantics of a LIMIT / OFFSET / FETCH / TOP truncation clause."""

    kind: Literal["LIMIT", "OFFSET", "FETCH", "TOP"]
    scope_kind: ScopeKind
    span: tuple[int, int]
    limit_expr: str | None = None
    offset_expr: str | None = None
    insert_limit_at: int | None = None  # For T-SQL TOP lowering to SQLite LIMIT
    percent_or_ties: bool = False


@dataclass(frozen=True)
class TableSource:
    """Single table or derived subquery in a FROM / JOIN chain."""

    table_name: str | None  # Physical or CTE name (None if subquery)
    alias: str | None
    join_type: Literal["BASE", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "IMPLICIT_COMMA", "NATURAL"]
    subquery: QueryNode | None = None
    on_span: tuple[int, int] | None = None
    raw_span: tuple[int, int] = (0, 0)

    @property
    def ref_name(self) -> str:
        return self.alias or self.table_name or ""


@dataclass(frozen=True)
class WhereConjunct:
    """One top-level AND-separated predicate inside a WHERE clause."""

    span: tuple[int, int]
    text: str
    tokens: tuple[SQLToken, ...]
    referenced_qualifiers: frozenset[str]
    unqualified_idents: frozenset[str]


@dataclass(frozen=True)
class NullTrapExpr:
    """Unguarded SQL 3VL negative predicate (`!=`, `<>`, `NOT IN`, `NOT LIKE`) on a column."""

    kind: Literal["NEQ", "NOT_IN_LIST", "NOT_IN_SUBQUERY", "NOT_LIKE"]
    span: tuple[int, int]
    column_expr: str
    subquery_proj: str | None = None
    subquery_rest: str | None = None
    non_null_list_items: tuple[str, ...] = ()


@dataclass(frozen=True)
class WindowRankFilter:
    """Outer WHERE filter bounding a CTE/subquery ranking window alias (e.g., `rn <= 50`)."""

    rank_alias: str
    conjunct_span: tuple[int, int]
    where_span: tuple[int, int]


@dataclass
class SelectCore:
    """Parsed single SELECT core (one branch of a compound query or standalone SELECT)."""

    scope_kind: ScopeKind
    core_span: tuple[int, int]
    select_kw_span: tuple[int, int]
    distinct: bool
    distinct_span: tuple[int, int] | None
    projection_span: tuple[int, int]
    has_aggregates: bool
    has_sum_aggregate: bool
    has_group_by: bool
    has_having: bool
    having_span: tuple[int, int] | None
    having_conjuncts: list[WhereConjunct]
    has_qualify: bool
    qualify_span: tuple[int, int] | None
    window_rank_aliases: list[str]
    top_clause: TruncationClause | None
    tail_truncation: TruncationClause | None
    from_span: tuple[int, int] | None
    tables: list[TableSource]
    where_span: tuple[int, int] | None
    where_conjuncts: list[WhereConjunct]
    float_casts: list[tuple[int, int, str]]
    null_traps: list[NullTrapExpr]
    expr_subqueries: list[tuple[ExprSubqueryKind, QueryNode]]
    cte_prefix_sql: str = ""


@dataclass
class CTEBlock:
    """Common Table Expression inside a WITH clause."""

    name: str
    recursive: bool
    header_end: int
    body_span: tuple[int, int]
    query: QueryNode


@dataclass
class QueryNode:
    """Complete query (optional WITH CTEs + 1..N compound SELECT branches + outer truncation)."""

    scope_kind: ScopeKind
    span: tuple[int, int]
    ctes: list[CTEBlock]
    branches: list[SelectCore]
    set_ops: list[str]
    set_op_spans: list[tuple[str, tuple[int, int]]]
    outer_truncation: TruncationClause | None


def _find_matching_rparen(tokens: list[SQLToken], lparen_idx: int) -> int:
    depth = 0
    for idx in range(lparen_idx, len(tokens)):
        if tokens[idx].kind == "LPAREN":
            depth += 1
        elif tokens[idx].kind == "RPAREN":
            depth -= 1
            if depth == 0:
                return idx
    raise _SQLParseFailure("Unbalanced parentheses in SQL expression")


def _extract_qualifiers_and_idents(
    toks: Sequence[SQLToken],
) -> tuple[frozenset[str], frozenset[str]]:
    """Collect qualified table prefixes (`t.col` -> `t`) and bare column identifiers inside tokens."""
    quals: set[str] = set()
    bare: set[str] = set()
    sql_non_col_words = frozenset({
        "AND", "OR", "NOT", "IS", "NULL", "TRUE", "FALSE", "IN", "LIKE", "GLOB",
        "BETWEEN", "CASE", "WHEN", "THEN", "ELSE", "END", "AS", "CAST", "EXISTS",
        "SELECT", "FROM", "WHERE", "DISTINCT", "ALL", "ASC", "DESC", "ESCAPE",
        "COLLATE", "REGEXP", "MATCH",
    }) | _ALLOWED_SQLITE_FUNCTIONS | _FLOAT_TYPE_KEYWORDS
    n = len(toks)
    i = 0
    while i < n:
        t = toks[i]
        if t.kind in ("WORD", "QUOTED_IDENT"):
            if i + 2 < n and toks[i + 1].kind == "DOT" and toks[i + 2].kind in ("WORD", "QUOTED_IDENT", "STAR"):
                quals.add(t.ident_name.lower())
                i += 3
                continue
            # Skip function names `fn(...)`
            if i + 1 < n and toks[i + 1].kind == "LPAREN":
                i += 1
                continue
            # Skip SQL keywords
            if t.kind == "WORD" and t.upper in sql_non_col_words:
                i += 1
                continue
            # Skip tokens immediately preceded by DOT (column part of qualifier)
            if i > 0 and toks[i - 1].kind == "DOT":
                i += 1
                continue
            bare.add(t.ident_name.lower())
        i += 1
    return frozenset(quals), frozenset(bare)


def _split_top_level_and(sql: str, toks: list[SQLToken]) -> list[WhereConjunct]:
    """Split a WHERE token slice on top-level AND while keeping `BETWEEN a AND b` intact."""
    if not toks:
        return []
    parts: list[list[SQLToken]] = []
    cur: list[SQLToken] = []
    depth = 0
    in_between = False
    for tok in toks:
        if tok.kind == "LPAREN":
            depth += 1
            cur.append(tok)
        elif tok.kind == "RPAREN":
            depth -= 1
            cur.append(tok)
        elif depth == 0 and tok.kind == "WORD" and tok.upper == "BETWEEN":
            in_between = True
            cur.append(tok)
        elif depth == 0 and tok.kind == "WORD" and tok.upper == "AND":
            if in_between:
                in_between = False
                cur.append(tok)
            else:
                if cur:
                    parts.append(cur)
                    cur = []
        else:
            cur.append(tok)
    if cur:
        parts.append(cur)

    result: list[WhereConjunct] = []
    for seg in parts:
        s, e = seg[0].start, seg[-1].end
        quals, bare = _extract_qualifiers_and_idents(seg)
        result.append(
            WhereConjunct(
                span=(s, e),
                text=sql[s:e],
                tokens=tuple(seg),
                referenced_qualifiers=quals,
                unqualified_idents=bare,
            )
        )
    return result


def _strip_outer_parens(toks: Sequence[SQLToken]) -> list[SQLToken]:
    """Strip balanced enclosing parentheses `( ... )` from a predicate token sequence."""
    cur = list(toks)
    while len(cur) >= 2 and cur[0].kind == "LPAREN" and cur[-1].kind == "RPAREN":
        if _find_matching_rparen(cur, 0) == len(cur) - 1:
            cur = cur[1:-1]
        else:
            break
    return cur


def _has_top_level_is_null_guard(toks: Sequence[SQLToken], col_norm: str) -> bool:
    """Return True when a top-level OR disjunction explicitly preserves `<col> IS NULL`."""
    cur = _strip_outer_parens(toks)
    # Split on top-level OR
    branches: list[list[SQLToken]] = []
    seg: list[SQLToken] = []
    depth = 0
    for t in cur:
        if t.kind == "LPAREN":
            depth += 1
        elif t.kind == "RPAREN":
            depth -= 1
        elif depth == 0 and t.kind == "WORD" and t.upper == "OR":
            branches.append(seg)
            seg = []
            continue
        seg.append(t)
    if seg:
        branches.append(seg)
    if len(branches) < 2:
        return False
    for br in branches:
        b = _strip_outer_parens(br)
        # Match `<col> IS NULL` or `<qual>.<col> IS NULL`
        if (
            len(b) >= 3
            and b[-2].kind == "WORD"
            and b[-2].upper == "IS"
            and b[-1].kind == "WORD"
            and b[-1].upper == "NULL"
        ):
            lhs_text = "".join(x.ident_name.lower() if x.kind != "DOT" else "." for x in b[:-2])
            if lhs_text == col_norm or lhs_text.endswith("." + col_norm) or col_norm.endswith("." + lhs_text):
                return True
    return False


def _extract_col_ref(toks: Sequence[SQLToken], end_idx: int) -> tuple[int, str] | None:
    """Extract a bare or qualified column reference ending immediately before `end_idx`.

    Returns `(start_idx, col_text)` or None if wrapped in COALESCE/IFNULL or non-column.
    """
    if end_idx <= 0:
        return None
    last = toks[end_idx - 1]
    if last.kind not in ("WORD", "QUOTED_IDENT"):
        return None
    if last.kind == "WORD" and last.upper in ("NULL", "TRUE", "FALSE", "AND", "OR", "NOT"):
        return None
    if end_idx >= 3 and toks[end_idx - 2].kind == "DOT" and toks[end_idx - 3].kind in ("WORD", "QUOTED_IDENT"):
        # Ensure not preceded by another DOT
        start_idx = end_idx - 3
        if start_idx > 0 and toks[start_idx - 1].kind in ("WORD", "QUOTED_IDENT", "RPAREN"):
            # Could be `SELECT col` or `WHERE col` -> check keyword boundary
            prev = toks[start_idx - 1]
            if prev.kind == "WORD" and prev.upper in ("WHERE", "AND", "OR", "NOT", "ON"):
                pass
            else:
                return None
        return start_idx, f"{toks[start_idx].text}.{last.text}"
    start_idx = end_idx - 1
    if start_idx > 0:
        prev = toks[start_idx - 1]
        if prev.kind == "DOT":
            return None
        if prev.kind == "WORD" and prev.upper not in ("WHERE", "AND", "OR", "NOT", "ON"):
            return None
    return start_idx, last.text


def _extract_col_ref_forward(toks: Sequence[SQLToken], start_idx: int) -> tuple[int, str] | None:
    """Extract a bare or qualified column reference starting at `start_idx` (for reversed `'X' != col`)."""
    n = len(toks)
    if start_idx < 0 or start_idx >= n:
        return None
    first = toks[start_idx]
    if first.kind not in ("WORD", "QUOTED_IDENT"):
        return None
    if first.kind == "WORD" and first.upper in (
        "NULL", "TRUE", "FALSE", "AND", "OR", "NOT", "SELECT", "EXISTS", "CASE", "CAST",
    ):
        return None
    if start_idx + 1 < n and toks[start_idx + 1].kind == "LPAREN":
        return None
    if (
        start_idx + 2 < n
        and toks[start_idx + 1].kind == "DOT"
        and toks[start_idx + 2].kind in ("WORD", "QUOTED_IDENT")
    ):
        if start_idx + 3 < n and toks[start_idx + 3].kind == "LPAREN":
            return None
        return start_idx + 3, f"{first.text}.{toks[start_idx + 2].text}"
    return start_idx + 1, first.text


def _parse_in_paren_trap(
    sql: str,
    inner: Sequence[SQLToken],
    lp_idx: int,
    *,
    span_start: int,
    span_end_override: int | None,
    col_expr: str,
) -> tuple[NullTrapExpr, int]:
    """Parse `(...)` argument of `NOT IN (...)` or `NOT (col IN (...))` into a `NullTrapExpr`."""
    rp = _find_matching_rparen(list(inner), lp_idx)
    sub_toks = inner[lp_idx + 1 : rp]
    span_end = span_end_override if span_end_override is not None else inner[rp].end
    if sub_toks and sub_toks[0].kind == "WORD" and sub_toks[0].upper in ("SELECT", "WITH"):
        sub_proj: str | None = None
        sub_rest: str | None = None
        if sub_toks[0].upper == "SELECT":
            p_idx = 1
            if p_idx < len(sub_toks) and sub_toks[p_idx].kind == "WORD" and sub_toks[p_idx].upper in ("DISTINCT", "ALL"):
                p_idx += 1
            f_idx = p_idx
            sdepth = 0
            while f_idx < len(sub_toks):
                st = sub_toks[f_idx]
                if st.kind == "LPAREN":
                    sdepth += 1
                elif st.kind == "RPAREN":
                    sdepth -= 1
                elif sdepth == 0 and st.kind == "WORD" and st.upper == "FROM":
                    break
                f_idx += 1
            if f_idx > p_idx and f_idx < len(sub_toks):
                sub_proj = sql[sub_toks[p_idx].start : sub_toks[f_idx - 1].end].strip()
                sub_rest = sql[sub_toks[f_idx].start : sub_toks[-1].end].strip()
        return (
            NullTrapExpr(
                kind="NOT_IN_SUBQUERY",
                span=(span_start, span_end),
                column_expr=col_expr,
                subquery_proj=sub_proj,
                subquery_rest=sub_rest,
            ),
            rp,
        )
    non_nulls: list[str] = []
    seg_start = 0
    ldepth = 0
    for k, st in enumerate(sub_toks):
        if st.kind == "LPAREN":
            ldepth += 1
        elif st.kind == "RPAREN":
            ldepth -= 1
        elif ldepth == 0 and st.kind == "COMMA":
            item = sub_toks[seg_start:k]
            if item and not (len(item) == 1 and item[0].kind == "WORD" and item[0].upper == "NULL"):
                non_nulls.append(sql[item[0].start : item[-1].end].strip())
            seg_start = k + 1
    tail_item = sub_toks[seg_start:]
    if tail_item and not (len(tail_item) == 1 and tail_item[0].kind == "WORD" and tail_item[0].upper == "NULL"):
        non_nulls.append(sql[tail_item[0].start : tail_item[-1].end].strip())
    return (
        NullTrapExpr(
            kind="NOT_IN_LIST",
            span=(span_start, span_end),
            column_expr=col_expr,
            non_null_list_items=tuple(non_nulls),
        ),
        rp,
    )


def _extract_demorgan_not_trap(
    sql: str,
    conj_tokens: Sequence[SQLToken],
    not_tok: SQLToken,
    operand_toks: Sequence[SQLToken],
    full_end: int,
) -> NullTrapExpr | None:
    """Detect Kleene 3VL NULL drops hidden behind prefix `NOT (...)` / `NOT <pred>`."""
    op_toks = _strip_outer_parens(operand_toks)
    if not op_toks:
        return None
    # Never flag `NOT EXISTS (...)` or `NOT (col IS [NOT] NULL)`
    if op_toks[0].kind == "WORD" and op_toks[0].upper == "EXISTS":
        return None
    m = len(op_toks)
    for k in range(m - 1):
        if op_toks[k].kind == "WORD" and op_toks[k].upper == "IS":
            if op_toks[k + 1].kind == "WORD" and op_toks[k + 1].upper in ("NULL", "NOT"):
                return None

    depth = 0
    for k, ot in enumerate(op_toks):
        if ot.kind == "LPAREN":
            depth += 1
            continue
        if ot.kind == "RPAREN":
            depth -= 1
            continue
        if depth != 0:
            continue
        if ot.kind == "OP" and ot.text == "=":
            col_ref = _extract_col_ref(op_toks, k)
            if col_ref is None:
                col_ref = _extract_col_ref_forward(op_toks, k + 1)
            if col_ref is not None:
                _, col_expr = col_ref
                col_norm = col_expr.replace('"', "").replace("`", "").lower()
                if not _has_top_level_is_null_guard(conj_tokens, col_norm):
                    return NullTrapExpr(
                        kind="NEQ",
                        span=(not_tok.start, full_end),
                        column_expr=col_expr,
                    )
        if ot.kind == "WORD" and ot.upper == "LIKE":
            col_ref = _extract_col_ref(op_toks, k)
            if col_ref is not None:
                _, col_expr = col_ref
                col_norm = col_expr.replace('"', "").replace("`", "").lower()
                if not _has_top_level_is_null_guard(conj_tokens, col_norm):
                    return NullTrapExpr(
                        kind="NOT_LIKE",
                        span=(not_tok.start, full_end),
                        column_expr=col_expr,
                    )
        if ot.kind == "WORD" and ot.upper == "IN" and k + 1 < m and op_toks[k + 1].kind == "LPAREN":
            col_ref = _extract_col_ref(op_toks, k)
            if col_ref is not None:
                _, col_expr = col_ref
                col_norm = col_expr.replace('"', "").replace("`", "").lower()
                if not _has_top_level_is_null_guard(conj_tokens, col_norm):
                    trap, _ = _parse_in_paren_trap(
                        sql,
                        op_toks,
                        k + 1,
                        span_start=not_tok.start,
                        span_end_override=full_end,
                        col_expr=col_expr,
                    )
                    return trap
    return None


def _find_null_traps_in_conjuncts(sql: str, conjuncts: Sequence[WhereConjunct]) -> list[NullTrapExpr]:
    """Identify unguarded 3VL NULL-dropping predicates (`!=`, `<>`, `NOT IN`, `NOT LIKE`, De Morgan `NOT (...)`)."""
    traps: list[NullTrapExpr] = []
    for conj in conjuncts:
        inner = _strip_outer_parens(conj.tokens)
        n = len(inner)
        i = 0
        depth = 0
        while i < n:
            tok = inner[i]
            if tok.kind == "LPAREN":
                depth += 1
                i += 1
                continue
            if tok.kind == "RPAREN":
                depth -= 1
                i += 1
                continue
            if depth != 0:
                i += 1
                continue

            # Pattern 1: `<col> != <rhs>`, `<col> <> <rhs>`, or reversed `<lit> != <col>`
            if tok.kind == "OP" and tok.text in ("!=", "<>"):
                col_ref = _extract_col_ref(inner, i)
                if col_ref is not None:
                    lhs_start, col_expr = col_ref
                    col_norm = col_expr.replace('"', "").replace("`", "").lower()
                    if not _has_top_level_is_null_guard(conj.tokens, col_norm):
                        rhs_end = i + 1
                        rdepth = 0
                        while rhs_end < n:
                            rt = inner[rhs_end]
                            if rt.kind == "LPAREN":
                                rdepth += 1
                            elif rt.kind == "RPAREN":
                                rdepth -= 1
                            elif rdepth == 0 and rt.kind == "WORD" and rt.upper in ("AND", "OR"):
                                break
                            rhs_end += 1
                        if rhs_end > i + 1:
                            traps.append(
                                NullTrapExpr(
                                    kind="NEQ",
                                    span=(inner[lhs_start].start, inner[rhs_end - 1].end),
                                    column_expr=col_expr,
                                )
                            )
                            i = rhs_end
                            continue
                else:
                    rhs_col = _extract_col_ref_forward(inner, i + 1)
                    if rhs_col is not None and i > 0:
                        rhs_end, col_expr = rhs_col
                        col_norm = col_expr.replace('"', "").replace("`", "").lower()
                        if not _has_top_level_is_null_guard(conj.tokens, col_norm):
                            lhs_start = i - 1
                            while lhs_start > 0:
                                prev_t = inner[lhs_start - 1]
                                if prev_t.kind == "WORD" and prev_t.upper in ("WHERE", "AND", "OR", "NOT", "ON"):
                                    break
                                lhs_start -= 1
                            traps.append(
                                NullTrapExpr(
                                    kind="NEQ",
                                    span=(inner[lhs_start].start, inner[rhs_end - 1].end),
                                    column_expr=col_expr,
                                )
                            )
                            i = rhs_end
                            continue

            # Pattern 2: `<col> NOT IN (...)`, `<col> NOT LIKE <rhs>`, or De Morgan prefix `NOT (...)` / `NOT <pred>`
            if tok.kind == "WORD" and tok.upper == "NOT" and i + 1 < n:
                nxt = inner[i + 1]
                col_ref = _extract_col_ref(inner, i)
                if col_ref is not None and nxt.kind == "WORD" and nxt.upper in ("IN", "LIKE"):
                    lhs_start, col_expr = col_ref
                    col_norm = col_expr.replace('"', "").replace("`", "").lower()
                    if _has_top_level_is_null_guard(conj.tokens, col_norm):
                        i += 2
                        continue
                    if nxt.upper == "LIKE":
                        rhs_end = i + 2
                        rdepth = 0
                        while rhs_end < n:
                            rt = inner[rhs_end]
                            if rt.kind == "LPAREN":
                                rdepth += 1
                            elif rt.kind == "RPAREN":
                                rdepth -= 1
                            elif rdepth == 0 and rt.kind == "WORD" and rt.upper in ("AND", "OR"):
                                break
                            rhs_end += 1
                        if rhs_end > i + 2:
                            traps.append(
                                NullTrapExpr(
                                    kind="NOT_LIKE",
                                    span=(inner[lhs_start].start, inner[rhs_end - 1].end),
                                    column_expr=col_expr,
                                )
                            )
                            i = rhs_end
                            continue
                    elif nxt.upper == "IN" and i + 2 < n and inner[i + 2].kind == "LPAREN":
                        trap, rp = _parse_in_paren_trap(
                            sql,
                            inner,
                            i + 2,
                            span_start=inner[lhs_start].start,
                            span_end_override=None,
                            col_expr=col_expr,
                        )
                        traps.append(trap)
                        i = rp + 1
                        continue
                elif col_ref is None:
                    # De Morgan prefix `NOT (...)` or `NOT col = 'X'` / `NOT col IN (...)`
                    if nxt.kind == "LPAREN":
                        rp = _find_matching_rparen(inner, i + 1)
                        dm_trap = _extract_demorgan_not_trap(
                            sql,
                            conj.tokens,
                            tok,
                            inner[i + 2 : rp],
                            inner[rp].end,
                        )
                        if dm_trap is not None:
                            traps.append(dm_trap)
                            i = rp + 1
                            continue
                    else:
                        end_idx = i + 1
                        rdepth = 0
                        while end_idx < n:
                            rt = inner[end_idx]
                            if rt.kind == "LPAREN":
                                rdepth += 1
                            elif rt.kind == "RPAREN":
                                rdepth -= 1
                            elif rdepth == 0 and rt.kind == "WORD" and rt.upper in ("AND", "OR"):
                                break
                            end_idx += 1
                        if end_idx > i + 1:
                            dm_trap = _extract_demorgan_not_trap(
                                sql,
                                conj.tokens,
                                tok,
                                inner[i + 1 : end_idx],
                                inner[end_idx - 1].end,
                            )
                            if dm_trap is not None:
                                traps.append(dm_trap)
                                i = end_idx
                                continue
            i += 1
    return traps


class _SQLParser:
    """Recursive-descent parser for read-only analytical SQL queries."""

    def __init__(self, sql: str, tokens: list[SQLToken]) -> None:
        self.sql = sql
        self.tokens = tokens
        self.n = len(tokens)
        self.pos = 0

    def _peek(self, offset: int = 0) -> SQLToken | None:
        idx = self.pos + offset
        return self.tokens[idx] if 0 <= idx < self.n else None

    def _is_kw(self, kw: str, offset: int = 0) -> bool:
        t = self._peek(offset)
        return t is not None and t.kind == "WORD" and t.upper == kw

    def _peek_is(self, kind: str, offset: int = 0) -> bool:
        t = self._peek(offset)
        return t is not None and t.kind == kind

    def _consume(self) -> SQLToken:
        if self.pos >= self.n:
            raise _SQLParseFailure("Unexpected end of SQL query")
        t = self.tokens[self.pos]
        self.pos += 1
        return t

    def parse_query(self, scope_kind: ScopeKind, *, inherited_cte_prefix: str = "") -> QueryNode:
        start_tok = self._peek()
        if start_tok is None:
            raise _SQLParseFailure("Empty SQL query")
        query_start = start_tok.start

        ctes: list[CTEBlock] = []
        cte_prefix_sql = inherited_cte_prefix
        if self._is_kw("WITH"):
            with_start = self._consume().start
            recursive = False
            if self._is_kw("RECURSIVE"):
                recursive = True
                self._consume()
            prior_cte_slices: list[str] = []
            while True:
                cte_item_start = self.tokens[self.pos].start
                name_tok = self._consume()
                if name_tok.kind not in ("WORD", "QUOTED_IDENT"):
                    raise _SQLParseFailure(f"Expected CTE name, found {name_tok.text!r}")
                cte_name = name_tok.ident_name
                # Optional CTE column list: `cte(a, b)`
                if self._peek_is("LPAREN"):
                    rp = _find_matching_rparen(self.tokens, self.pos)
                    self.pos = rp + 1
                if not self._is_kw("AS"):
                    raise _SQLParseFailure(f"Expected AS in CTE '{cte_name}'")
                self._consume()
                # Optional SQLite/Postgres `[NOT] MATERIALIZED`
                if self._is_kw("NOT") and self._is_kw("MATERIALIZED", 1):
                    self._consume()
                    self._consume()
                elif self._is_kw("MATERIALIZED"):
                    self._consume()
                lp = self._peek()
                if lp is None or lp.kind != "LPAREN":
                    raise _SQLParseFailure(f"Expected '(' for CTE '{cte_name}' body")
                rp_idx = _find_matching_rparen(self.tokens, self.pos)
                body_tokens = self.tokens[self.pos + 1 : rp_idx]
                if not body_tokens:
                    raise _SQLParseFailure(f"Empty CTE '{cte_name}' body")
                body_span = (body_tokens[0].start, body_tokens[-1].end)
                prior_prefix = (
                    f"WITH {'RECURSIVE ' if recursive else ''}{', '.join(prior_cte_slices)}"
                    if prior_cte_slices
                    else inherited_cte_prefix
                )
                sub_parser = _SQLParser(self.sql, body_tokens)
                cte_q = sub_parser.parse_query("CTE", inherited_cte_prefix=prior_prefix)
                ctes.append(
                    CTEBlock(
                        name=cte_name,
                        recursive=recursive,
                        header_end=lp.start,
                        body_span=body_span,
                        query=cte_q,
                    )
                )
                cte_item_end = self.tokens[rp_idx].end
                prior_cte_slices.append(self.sql[cte_item_start:cte_item_end])
                self.pos = rp_idx + 1
                if self._peek_is("COMMA"):
                    self._consume()
                    continue
                break
            cte_prefix_end = self.tokens[self.pos - 1].end
            cte_prefix_sql = self.sql[with_start:cte_prefix_end]

        branches: list[SelectCore] = []
        set_ops: list[str] = []
        set_op_spans: list[tuple[str, tuple[int, int]]] = []
        first_scope: ScopeKind = scope_kind
        while True:
            branch_scope: ScopeKind = "UNION_BRANCH" if branches else first_scope
            if self._peek_is("LPAREN"):
                rp_idx = _find_matching_rparen(self.tokens, self.pos)
                inner_toks = self.tokens[self.pos + 1 : rp_idx]
                sub_p = _SQLParser(self.sql, inner_toks)
                sub_q = sub_p.parse_query(branch_scope, inherited_cte_prefix=cte_prefix_sql)
                branches.extend(sub_q.branches)
                set_ops.extend(sub_q.set_ops)
                set_op_spans.extend(sub_q.set_op_spans)
                self.pos = rp_idx + 1
            else:
                core = self._parse_select_core(branch_scope, cte_prefix_sql=cte_prefix_sql)
                branches.append(core)

            if self._is_kw("UNION"):
                u_tok = self._consume()
                if self._is_kw("ALL"):
                    a_tok = self._consume()
                    set_ops.append("UNION ALL")
                    set_op_spans.append(("UNION ALL", (u_tok.start, a_tok.end)))
                elif self._is_kw("DISTINCT"):
                    d_tok = self._consume()
                    set_ops.append("UNION")
                    set_op_spans.append(("UNION", (u_tok.start, d_tok.end)))
                else:
                    set_ops.append("UNION")
                    set_op_spans.append(("UNION", (u_tok.start, u_tok.end)))
                continue
            if self._is_kw("INTERSECT"):
                itok = self._consume()
                set_ops.append("INTERSECT")
                set_op_spans.append(("INTERSECT", (itok.start, itok.end)))
                continue
            if self._is_kw("EXCEPT"):
                etok = self._consume()
                set_ops.append("EXCEPT")
                set_op_spans.append(("EXCEPT", (etok.start, etok.end)))
                continue
            break

        # Optional compound-level ORDER BY / LIMIT / OFFSET / FETCH
        if self._is_kw("ORDER") and self._is_kw("BY", 1):
            self._skip_until_clause_boundary({"LIMIT", "OFFSET", "FETCH"})
        outer_trunc = self._parse_tail_truncation(scope_kind)
        if self.pos < self.n:
            extra = self._peek()
            raise _SQLParseFailure(
                f"Unexpected trailing SQL token {extra.text!r} at offset {extra.start}" if extra else "Unexpected trailing SQL"
            )

        query_end = self.tokens[-1].end
        return QueryNode(
            scope_kind=scope_kind,
            span=(query_start, query_end),
            ctes=ctes,
            branches=branches,
            set_ops=set_ops,
            set_op_spans=set_op_spans,
            outer_truncation=outer_trunc,
        )

    def _skip_until_clause_boundary(self, stop_keywords: AbstractSet[str]) -> tuple[int, int]:
        start_idx = self.pos
        depth = 0
        while self.pos < self.n:
            t = self.tokens[self.pos]
            if t.kind == "LPAREN":
                depth += 1
            elif t.kind == "RPAREN":
                depth -= 1
            elif depth == 0 and t.kind == "WORD" and t.upper in stop_keywords:
                break
            self.pos += 1
        return start_idx, self.pos

    def _parse_tail_truncation(self, scope_kind: ScopeKind) -> TruncationClause | None:
        tok = self._peek()
        if tok is None or tok.kind != "WORD":
            return None

        # Form A: LIMIT <e1> [OFFSET <e2>] | LIMIT <e1>, <e2>
        if tok.upper == "LIMIT":
            start = self._consume().start
            e1_start = self.pos
            depth = 0
            while self.pos < self.n:
                t = self.tokens[self.pos]
                if t.kind == "LPAREN":
                    depth += 1
                elif t.kind == "RPAREN":
                    depth -= 1
                elif depth == 0 and (
                    t.kind == "COMMA"
                    or (t.kind == "WORD" and t.upper in ("OFFSET", "UNION", "INTERSECT", "EXCEPT", "FETCH"))
                ):
                    break
                self.pos += 1
            if self.pos == e1_start:
                raise _SQLParseFailure("LIMIT clause missing count expression")
            e1_str = self.sql[self.tokens[e1_start].start : self.tokens[self.pos - 1].end].strip()

            # MySQL/SQLite `LIMIT offset, count`
            if self._peek_is("COMMA"):
                self._consume()
                e2_start = self.pos
                depth = 0
                while self.pos < self.n:
                    t = self.tokens[self.pos]
                    if t.kind == "LPAREN":
                        depth += 1
                    elif t.kind == "RPAREN":
                        depth -= 1
                    elif depth == 0 and t.kind == "WORD" and t.upper in ("UNION", "INTERSECT", "EXCEPT"):
                        break
                    self.pos += 1
                if self.pos == e2_start:
                    raise _SQLParseFailure("LIMIT offset, count missing count expression")
                e2_str = self.sql[self.tokens[e2_start].start : self.tokens[self.pos - 1].end].strip()
                end = self.tokens[self.pos - 1].end
                return TruncationClause(
                    kind="LIMIT",
                    scope_kind=scope_kind,
                    span=(start, end),
                    limit_expr=e2_str,
                    offset_expr=e1_str,
                )

            offset_expr: str | None = None
            if self._is_kw("OFFSET"):
                self._consume()
                off_start = self.pos
                depth = 0
                while self.pos < self.n:
                    t = self.tokens[self.pos]
                    if t.kind == "LPAREN":
                        depth += 1
                    elif t.kind == "RPAREN":
                        depth -= 1
                    elif depth == 0 and t.kind == "WORD" and t.upper in ("ROW", "ROWS", "UNION", "INTERSECT", "EXCEPT"):
                        break
                    self.pos += 1
                if self.pos == off_start:
                    raise _SQLParseFailure("OFFSET clause missing expression")
                offset_expr = self.sql[self.tokens[off_start].start : self.tokens[self.pos - 1].end].strip()
                if self._is_kw("ROW") or self._is_kw("ROWS"):
                    self._consume()
            end = self.tokens[self.pos - 1].end
            return TruncationClause(
                kind="LIMIT",
                scope_kind=scope_kind,
                span=(start, end),
                limit_expr=e1_str,
                offset_expr=offset_expr,
            )

        # Form B: [OFFSET <m> [ROW|ROWS]] FETCH {FIRST|NEXT} [<n>] {ROW|ROWS} {ONLY|WITH TIES}
        if tok.upper in ("OFFSET", "FETCH"):
            start = tok.start
            offset_expr = None
            if self._is_kw("OFFSET"):
                self._consume()
                off_start = self.pos
                depth = 0
                while self.pos < self.n:
                    t = self.tokens[self.pos]
                    if t.kind == "LPAREN":
                        depth += 1
                    elif t.kind == "RPAREN":
                        depth -= 1
                    elif depth == 0 and t.kind == "WORD" and t.upper in ("ROW", "ROWS", "FETCH", "UNION", "INTERSECT", "EXCEPT"):
                        break
                    self.pos += 1
                if self.pos == off_start:
                    raise _SQLParseFailure("OFFSET clause missing expression")
                offset_expr = self.sql[self.tokens[off_start].start : self.tokens[self.pos - 1].end].strip()
                if self._is_kw("ROW") or self._is_kw("ROWS"):
                    self._consume()

            limit_expr: str | None = None
            percent_or_ties = False
            kind: Literal["OFFSET", "FETCH"] = "OFFSET"
            if self._is_kw("FETCH"):
                kind = "FETCH"
                self._consume()
                if self._is_kw("FIRST") or self._is_kw("NEXT"):
                    self._consume()
                cnt_start = self.pos
                depth = 0
                while self.pos < self.n:
                    t = self.tokens[self.pos]
                    if t.kind == "LPAREN":
                        depth += 1
                    elif t.kind == "RPAREN":
                        depth -= 1
                    elif depth == 0 and t.kind == "WORD" and t.upper in ("ROW", "ROWS", "PERCENT"):
                        break
                    self.pos += 1
                limit_expr = (
                    self.sql[self.tokens[cnt_start].start : self.tokens[self.pos - 1].end].strip()
                    if self.pos > cnt_start
                    else "1"
                )
                if self._is_kw("PERCENT"):
                    percent_or_ties = True
                    self._consume()
                if self._is_kw("ROW") or self._is_kw("ROWS"):
                    self._consume()
                if self._is_kw("ONLY"):
                    self._consume()
                elif self._is_kw("WITH") and self._is_kw("TIES", 1):
                    percent_or_ties = True
                    self._consume()
                    self._consume()
            end = self.tokens[self.pos - 1].end
            return TruncationClause(
                kind=kind,
                scope_kind=scope_kind,
                span=(start, end),
                limit_expr=limit_expr,
                offset_expr=offset_expr,
                percent_or_ties=percent_or_ties,
            )

        return None

    def _scan_expr_tokens(
        self,
        toks: list[SQLToken],
        float_casts: list[tuple[int, int, str]],
        expr_subqueries: list[tuple[ExprSubqueryKind, QueryNode]],
        *,
        cte_prefix_sql: str = "",
    ) -> tuple[bool, bool, list[str]]:
        """Scan expression tokens for aggregates, float casts/TOTAL(), window rank aliases, and subqueries."""
        has_agg = False
        has_sum = False
        rank_aliases: list[str] = []
        n = len(toks)
        i = 0
        while i < n:
            t = toks[i]
            # Check subqueries inside expressions: `(SELECT ...)`, `IN (SELECT ...)`, `EXISTS (SELECT ...)`
            if t.kind == "LPAREN" and i + 1 < n and toks[i + 1].kind == "WORD" and toks[i + 1].upper in ("SELECT", "WITH"):
                rp = _find_matching_rparen(toks, i)
                sq_kind: ExprSubqueryKind = "SCALAR"
                if i >= 1 and toks[i - 1].kind == "WORD":
                    prev_kw = toks[i - 1].upper
                    if prev_kw in ("IN", "ANY", "SOME", "ALL"):
                        sq_kind = "IN"
                    elif prev_kw == "EXISTS":
                        sq_kind = "EXISTS"
                sub_p = _SQLParser(self.sql, toks[i + 1 : rp])
                expr_subqueries.append(
                    (sq_kind, sub_p.parse_query("EXPR_SUBQUERY", inherited_cte_prefix=cte_prefix_sql))
                )
                i = rp + 1
                continue

            if t.kind == "WORD" and i + 1 < n and toks[i + 1].kind == "LPAREN":
                fn = t.upper
                rp = _find_matching_rparen(toks, i + 1)
                if fn in _AGGREGATE_FUNCTIONS:
                    has_agg = True
                if fn in ("SUM", "TOTAL", "AVG"):
                    has_sum = True
                if fn == "TOTAL":
                    float_casts.append((t.start, toks[rp].end, "TOTAL()"))
                if fn == "CAST":
                    inner = toks[i + 2 : rp]
                    for k, itok in enumerate(inner):
                        if itok.kind == "WORD" and itok.upper == "AS" and k + 1 < len(inner):
                            tgt = inner[k + 1]
                            if tgt.kind == "WORD" and tgt.upper in _FLOAT_TYPE_KEYWORDS:
                                float_casts.append((t.start, toks[rp].end, f"CAST AS {tgt.upper}"))
                if fn in _RANKING_WINDOW_FUNCTIONS:
                    # Check `OVER (...) [AS] alias`
                    after = rp + 1
                    if after < n and toks[after].kind == "WORD" and toks[after].upper == "OVER":
                        if after + 1 < n and toks[after + 1].kind == "LPAREN":
                            over_rp = _find_matching_rparen(toks, after + 1)
                            al_idx = over_rp + 1
                            if al_idx < n and toks[al_idx].kind == "WORD" and toks[al_idx].upper == "AS":
                                al_idx += 1
                            if al_idx < n and toks[al_idx].kind in ("WORD", "QUOTED_IDENT"):
                                rank_aliases.append(toks[al_idx].ident_name.lower())
                            else:
                                rank_aliases.append("__unaliased_rank__")
            # Postgres/DuckDB `::REAL` / `::DOUBLE` / `::FLOAT` cast syntax
            if t.kind == "OP" and t.text == "::" and i + 1 < n and toks[i + 1].kind == "WORD":
                if toks[i + 1].upper in _FLOAT_TYPE_KEYWORDS:
                    float_casts.append((t.start, toks[i + 1].end, f"::{toks[i + 1].upper}"))
            i += 1
        return has_agg, has_sum, rank_aliases

    def _parse_select_core(self, scope_kind: ScopeKind, *, cte_prefix_sql: str = "") -> SelectCore:
        if not self._is_kw("SELECT"):
            cur = self._peek()
            raise _SQLParseFailure(
                f"Expected SELECT, found {cur.text!r}" if cur else "Expected SELECT"
            )
        sel_tok = self._consume()
        distinct = False
        distinct_span: tuple[int, int] | None = None
        if self._is_kw("DISTINCT"):
            distinct = True
            d_tok = self._consume()
            distinct_span = (d_tok.start, d_tok.end)
        elif self._is_kw("ALL"):
            self._consume()

        # Optional T-SQL / Snowflake `TOP N` or `TOP (N) [PERCENT] [WITH TIES]`
        top_clause: TruncationClause | None = None
        if self._is_kw("TOP"):
            top_start = self._consume().start
            percent_or_ties = False
            if self._peek_is("LPAREN"):
                rp = _find_matching_rparen(self.tokens, self.pos)
                expr_str = self.sql[self.tokens[self.pos + 1].start : self.tokens[rp - 1].end].strip()
                self.pos = rp + 1
            else:
                cnt_tok = self._consume()
                expr_str = cnt_tok.text
            if self._is_kw("PERCENT"):
                percent_or_ties = True
                self._consume()
            if self._is_kw("WITH") and self._is_kw("TIES", 1):
                percent_or_ties = True
                self._consume()
                self._consume()
            top_end = self.tokens[self.pos - 1].end
            top_clause = TruncationClause(
                kind="TOP",
                scope_kind=scope_kind,
                span=(top_start, top_end),
                limit_expr=expr_str,
                percent_or_ties=percent_or_ties,
            )

        # Projection list until top-level FROM or clause boundary
        proj_start_idx, proj_end_idx = self._skip_until_clause_boundary(
            {"FROM"} | _CLAUSE_BOUNDARY_KEYWORDS
        )
        if proj_end_idx == proj_start_idx:
            raise _SQLParseFailure("SELECT missing projection list")
        proj_tokens = self.tokens[proj_start_idx:proj_end_idx]
        projection_span = (proj_tokens[0].start, proj_tokens[-1].end)

        float_casts: list[tuple[int, int, str]] = []
        expr_subqueries: list[tuple[ExprSubqueryKind, QueryNode]] = []
        has_agg, has_sum, rank_aliases = self._scan_expr_tokens(
            proj_tokens, float_casts, expr_subqueries, cte_prefix_sql=cte_prefix_sql
        )

        # Optional FROM + JOIN chain
        from_span: tuple[int, int] | None = None
        tables: list[TableSource] = []
        if self._is_kw("FROM"):
            from_start = self._consume().start
            tables = self._parse_from_tables(float_casts, expr_subqueries, cte_prefix_sql=cte_prefix_sql)
            from_end = self.tokens[self.pos - 1].end
            from_span = (from_start, from_end)

        # Optional WHERE
        where_span: tuple[int, int] | None = None
        where_conjuncts: list[WhereConjunct] = []
        null_traps: list[NullTrapExpr] = []
        if self._is_kw("WHERE"):
            self._consume()
            w_start_idx, w_end_idx = self._skip_until_clause_boundary(
                _CLAUSE_BOUNDARY_KEYWORDS - {"WHERE"}
            )
            if w_end_idx > w_start_idx:
                w_toks = self.tokens[w_start_idx:w_end_idx]
                where_span = (w_toks[0].start, w_toks[-1].end)
                self._scan_expr_tokens(w_toks, float_casts, expr_subqueries, cte_prefix_sql=cte_prefix_sql)
                where_conjuncts = _split_top_level_and(self.sql, w_toks)
                null_traps = _find_null_traps_in_conjuncts(self.sql, where_conjuncts)

        # Optional GROUP BY
        has_group_by = False
        if self._is_kw("GROUP") and self._is_kw("BY", 1):
            has_group_by = True
            self._consume()
            self._consume()
            self._skip_until_clause_boundary(
                {"HAVING", "QUALIFY", "WINDOW", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"}
            )

        # Optional HAVING
        has_having = False
        having_span: tuple[int, int] | None = None
        having_conjuncts: list[WhereConjunct] = []
        if self._is_kw("HAVING"):
            has_having = True
            h_kw = self._consume()
            h_s, h_e = self._skip_until_clause_boundary(
                {"QUALIFY", "WINDOW", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"}
            )
            if h_e > h_s:
                h_toks = self.tokens[h_s:h_e]
                having_span = (h_kw.start, h_toks[-1].end)
                self._scan_expr_tokens(h_toks, float_casts, expr_subqueries, cte_prefix_sql=cte_prefix_sql)
                having_conjuncts = _split_top_level_and(self.sql, h_toks)
            else:
                having_span = (h_kw.start, h_kw.end)

        # Optional WINDOW
        if self._is_kw("WINDOW"):
            self._consume()
            self._skip_until_clause_boundary(
                {"QUALIFY", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"}
            )

        # Optional Snowflake/DuckDB QUALIFY
        has_qualify = False
        qualify_span: tuple[int, int] | None = None
        if self._is_kw("QUALIFY"):
            has_qualify = True
            q_start = self._consume().start
            qs, qe = self._skip_until_clause_boundary(
                {"ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"}
            )
            if qe > qs:
                self._scan_expr_tokens(
                    self.tokens[qs:qe], float_casts, expr_subqueries, cte_prefix_sql=cte_prefix_sql
                )
            qualify_span = (q_start, self.tokens[self.pos - 1].end)

        # Optional ORDER BY
        if self._is_kw("ORDER") and self._is_kw("BY", 1):
            self._consume()
            self._consume()
            self._skip_until_clause_boundary(
                {"LIMIT", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"}
            )

        # Record insertion anchor before tail truncation for T-SQL TOP lowering
        limit_insert_anchor = self.tokens[self.pos - 1].end
        tail_trunc = self._parse_tail_truncation(scope_kind)
        if top_clause is not None:
            if tail_trunc is not None:
                raise _SQLParseFailure("Ambiguous query combines both TOP and LIMIT/FETCH")
            top_clause = TruncationClause(
                kind=top_clause.kind,
                scope_kind=top_clause.scope_kind,
                span=top_clause.span,
                limit_expr=top_clause.limit_expr,
                offset_expr=top_clause.offset_expr,
                insert_limit_at=limit_insert_anchor,
                percent_or_ties=top_clause.percent_or_ties,
            )

        core_end = self.tokens[self.pos - 1].end
        return SelectCore(
            scope_kind=scope_kind,
            core_span=(sel_tok.start, core_end),
            select_kw_span=(sel_tok.start, sel_tok.end),
            distinct=distinct,
            distinct_span=distinct_span,
            projection_span=projection_span,
            has_aggregates=has_agg or has_group_by,
            has_sum_aggregate=has_sum,
            has_group_by=has_group_by,
            has_having=has_having,
            having_span=having_span,
            having_conjuncts=having_conjuncts,
            has_qualify=has_qualify,
            qualify_span=qualify_span,
            window_rank_aliases=rank_aliases,
            top_clause=top_clause,
            tail_truncation=tail_trunc,
            from_span=from_span,
            tables=tables,
            where_span=where_span,
            where_conjuncts=where_conjuncts,
            float_casts=float_casts,
            null_traps=null_traps,
            expr_subqueries=expr_subqueries,
            cte_prefix_sql=cte_prefix_sql,
        )

    def _parse_single_table_item(
        self,
        join_type: Literal["BASE", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "IMPLICIT_COMMA", "NATURAL"],
        *,
        cte_prefix_sql: str = "",
    ) -> TableSource:
        tok = self._peek()
        if tok is None:
            raise _SQLParseFailure("Expected table or subquery in FROM/JOIN clause")

        table_name: str | None = None
        subquery: QueryNode | None = None
        raw_start = tok.start
        raw_end = tok.end
        if tok.kind == "LPAREN":
            rp = _find_matching_rparen(self.tokens, self.pos)
            inner_toks = self.tokens[self.pos + 1 : rp]
            sub_p = _SQLParser(self.sql, inner_toks)
            subquery = sub_p.parse_query("FROM_SUBQUERY", inherited_cte_prefix=cte_prefix_sql)
            raw_end = self.tokens[rp].end
            self.pos = rp + 1
        elif tok.kind in ("WORD", "QUOTED_IDENT"):
            name_tok = self._consume()
            table_name = name_tok.ident_name
            raw_end = name_tok.end
            # Support `schema.table` (take table name after dot)
            if self._peek_is("DOT"):
                self._consume()
                t2 = self._consume()
                table_name = t2.ident_name
                raw_end = t2.end
        else:
            raise _SQLParseFailure(f"Unsupported FROM item {tok.text!r}")

        alias: str | None = None
        if self._is_kw("AS"):
            self._consume()
            al_tok = self._consume()
            alias = al_tok.ident_name
        else:
            nxt = self._peek()
            if nxt is not None and (
                nxt.kind == "QUOTED_IDENT"
                or (nxt.kind == "WORD" and nxt.upper not in _ALIAS_FORBIDDEN_KEYWORDS)
            ):
                alias = self._consume().ident_name

        return TableSource(
            table_name=table_name,
            alias=alias,
            join_type=join_type,
            subquery=subquery,
            raw_span=(raw_start, raw_end),
        )

    def _parse_from_tables(
        self,
        float_casts: list[tuple[int, int, str]],
        expr_subqueries: list[tuple[ExprSubqueryKind, QueryNode]],
        *,
        cte_prefix_sql: str = "",
    ) -> list[TableSource]:
        tables: list[TableSource] = [self._parse_single_table_item("BASE", cte_prefix_sql=cte_prefix_sql)]
        while self.pos < self.n:
            tok = self._peek()
            if tok is None:
                break
            if tok.kind == "COMMA":
                self._consume()
                tables.append(self._parse_single_table_item("IMPLICIT_COMMA", cte_prefix_sql=cte_prefix_sql))
                continue
            if tok.kind == "WORD" and tok.upper in _JOIN_START_KEYWORDS:
                join_type: Literal["INNER", "LEFT", "RIGHT", "FULL", "CROSS", "NATURAL"] = "INNER"
                if tok.upper == "NATURAL":
                    join_type = "NATURAL"
                    self._consume()
                    if self._is_kw("LEFT") or self._is_kw("RIGHT") or self._is_kw("FULL") or self._is_kw("INNER"):
                        self._consume()
                    if self._is_kw("OUTER"):
                        self._consume()
                elif tok.upper == "LEFT":
                    join_type = "LEFT"
                    self._consume()
                    if self._is_kw("OUTER"):
                        self._consume()
                elif tok.upper == "RIGHT":
                    join_type = "RIGHT"
                    self._consume()
                    if self._is_kw("OUTER"):
                        self._consume()
                elif tok.upper == "FULL":
                    join_type = "FULL"
                    self._consume()
                    if self._is_kw("OUTER"):
                        self._consume()
                elif tok.upper == "CROSS":
                    join_type = "CROSS"
                    self._consume()
                elif tok.upper == "INNER":
                    join_type = "INNER"
                    self._consume()
                if not self._is_kw("JOIN"):
                    raise _SQLParseFailure("Expected JOIN keyword after join modifier")
                self._consume()
                src = self._parse_single_table_item(join_type, cte_prefix_sql=cte_prefix_sql)
                on_span: tuple[int, int] | None = None
                if self._is_kw("ON"):
                    self._consume()
                    os, oe = self._skip_until_clause_boundary(
                        _CLAUSE_BOUNDARY_KEYWORDS | _JOIN_START_KEYWORDS
                    )
                    if oe > os:
                        on_toks = self.tokens[os:oe]
                        on_span = (on_toks[0].start, on_toks[-1].end)
                        self._scan_expr_tokens(
                            on_toks, float_casts, expr_subqueries, cte_prefix_sql=cte_prefix_sql
                        )
                elif self._is_kw("USING"):
                    self._consume()
                    if self._peek_is("LPAREN"):
                        rp = _find_matching_rparen(self.tokens, self.pos)
                        on_span = (self.tokens[self.pos].start, self.tokens[rp].end)
                        self.pos = rp + 1
                tables.append(
                    TableSource(
                        table_name=src.table_name,
                        alias=src.alias,
                        join_type=src.join_type,
                        subquery=src.subquery,
                        on_span=on_span,
                        raw_span=src.raw_span,
                    )
                )
                continue
            break
        return tables


def parse_select_ast(sql: str) -> tuple[QueryNode, str]:
    """Tokenize, validate read-only safety, and parse `sql` into a `QueryNode` AST.

    Returns `(ast, normalized_sql_without_trailing_semicolon)`.
    """
    raw_tokens = tokenize_sql(sql)
    clean_tokens, err = _check_readonly_tokens(raw_tokens)
    if err is not None:
        if err in ("EMPTY_QUERY", "UNBALANCED_PARENS"):
            raise _SQLParseFailure(err)
        raise PermissionError(err)
    norm_sql = sql[: clean_tokens[-1].end]
    parser = _SQLParser(norm_sql, clean_tokens)
    return parser.parse_query("ROOT"), norm_sql


def _collect_all_cores(node: QueryNode) -> list[SelectCore]:
    """Walk QueryNode depth-first and collect every SelectCore across CTEs, branches, and subqueries."""
    cores: list[SelectCore] = []
    for cte in node.ctes:
        cores.extend(_collect_all_cores(cte.query))
    for br in node.branches:
        cores.append(br)
        for tbl in br.tables:
            if tbl.subquery is not None:
                cores.extend(_collect_all_cores(tbl.subquery))
        for _, sq in br.expr_subqueries:
            cores.extend(_collect_all_cores(sq))
    return cores


def _collect_truncations(node: QueryNode) -> list[TruncationClause]:
    """Collect every relational-scope, IN, EXISTS, and nested-subquery TruncationClause across the AST."""
    truncs: list[TruncationClause] = []
    for cte in node.ctes:
        truncs.extend(_collect_truncations(cte.query))
    for br in node.branches:
        if br.top_clause is not None:
            truncs.append(br.top_clause)
        if br.tail_truncation is not None:
            truncs.append(br.tail_truncation)
        for tbl in br.tables:
            if tbl.subquery is not None:
                truncs.extend(_collect_truncations(tbl.subquery))
        for sq_kind, sq in br.expr_subqueries:
            if sq_kind in ("IN", "EXISTS"):
                truncs.extend(_collect_truncations(sq))
            else:
                # For scalar subqueries, still catch truncations buried inside nested FROM subqueries/CTEs
                for s_cte in sq.ctes:
                    truncs.extend(_collect_truncations(s_cte.query))
                for s_br in sq.branches:
                    for s_tbl in s_br.tables:
                        if s_tbl.subquery is not None:
                            truncs.extend(_collect_truncations(s_tbl.subquery))
    if node.outer_truncation is not None:
        truncs.append(node.outer_truncation)
    return truncs


def _collect_set_ops(node: QueryNode) -> list[str]:
    ops: list[str] = list(node.set_ops)
    for cte in node.ctes:
        ops.extend(_collect_set_ops(cte.query))
    for br in node.branches:
        for tbl in br.tables:
            if tbl.subquery is not None:
                ops.extend(_collect_set_ops(tbl.subquery))
        for _, sq in br.expr_subqueries:
            ops.extend(_collect_set_ops(sq))
    return ops


def _collect_dedup_union_spans(node: QueryNode) -> list[tuple[int, int]]:
    """Collect spans of deduplicating `UNION` (not `UNION ALL`) set operators across the AST."""
    spans: list[tuple[int, int]] = [sp for op, sp in node.set_op_spans if op == "UNION"]
    for cte in node.ctes:
        spans.extend(_collect_dedup_union_spans(cte.query))
    for br in node.branches:
        for tbl in br.tables:
            if tbl.subquery is not None:
                spans.extend(_collect_dedup_union_spans(tbl.subquery))
        for _, sq in br.expr_subqueries:
            spans.extend(_collect_dedup_union_spans(sq))
    return spans


def _apply_span_edits(sql: str, edits: Sequence[tuple[int, int, str]]) -> str:
    """Apply non-overlapping character span replacements cleanly from right to left."""
    ordered = sorted(edits, key=lambda x: (x[0], x[1]), reverse=True)
    out = sql
    for start, end, repl in ordered:
        out = out[:start] + repl + out[end:]
    return out


def _build_sqlite_executable_sql(norm_sql: str, truncs: Sequence[TruncationClause]) -> str:
    """Lower T-SQL `TOP N` and ANSI `FETCH FIRST N ROWS ONLY` to SQLite-executable `LIMIT`."""
    edits: list[tuple[int, int, str]] = []
    for tr in truncs:
        if tr.kind == "TOP":
            edits.append((tr.span[0], tr.span[1], ""))
            if tr.insert_limit_at is not None and tr.limit_expr is not None:
                edits.append((tr.insert_limit_at, tr.insert_limit_at, f" LIMIT {tr.limit_expr}"))
        elif tr.kind in ("FETCH", "OFFSET"):
            lim = tr.limit_expr if tr.limit_expr is not None else "-1"
            repl = f"LIMIT {lim} OFFSET {tr.offset_expr}" if tr.offset_expr is not None else f"LIMIT {lim}"
            edits.append((tr.span[0], tr.span[1], repl))
    return _apply_span_edits(norm_sql, edits) if edits else norm_sql


def _build_untruncated_sql(norm_sql: str, truncs: Sequence[TruncationClause]) -> str:
    """Strip all relational-scope `LIMIT`/`TOP`/`FETCH`/`OFFSET` spans cleanly."""
    if not truncs:
        return norm_sql
    edits = [(tr.span[0], tr.span[1], "") for tr in truncs]
    return _apply_span_edits(norm_sql, edits)


def _match_rank_filter_in_tokens(
    toks: Sequence[SQLToken],
    local_rank_aliases: AbstractSet[str],
    *,
    negated: bool = False,
) -> str | None:
    """Return bounded rank alias name if `toks` bounds a ranking window alias (forward, reversed, or negated)."""
    cur = _strip_outer_parens(toks)
    if not cur:
        return None
    # Unwrap prefix `NOT (...)` / `NOT <pred>` (e.g., `NOT (rn > 2)`, `NOT (2 < rn)`)
    if cur[0].kind == "WORD" and cur[0].upper == "NOT":
        return _match_rank_filter_in_tokens(cur[1:], local_rank_aliases, negated=not negated)

    forward_ops = (">", ">=") if negated else ("<", "<=", "=")
    reversed_ops = ("<", "<=") if negated else (">", ">=", "=")
    n = len(cur)
    for idx, tok in enumerate(cur):
        if tok.kind not in ("WORD", "QUOTED_IDENT"):
            continue
        alias_l = tok.ident_name.lower()
        if alias_l not in local_rank_aliases:
            continue
        # Forward: `<alias> <op> <rhs>` or `<alias> BETWEEN/IN ...`
        nxt = cur[idx + 1] if idx + 1 < n else None
        if nxt is not None:
            if nxt.kind == "OP" and nxt.text in forward_ops:
                return alias_l
            if not negated and nxt.kind == "WORD" and nxt.upper in ("BETWEEN", "IN"):
                return alias_l
        # Reversed: `<bound> >= <alias>`, `<bound> > <alias>`, `<bound> = <alias>` (including `2 >= sub.rn`)
        lhs_idx = idx - 2 if idx >= 2 and cur[idx - 1].kind == "DOT" else idx
        prev = cur[lhs_idx - 1] if lhs_idx > 0 else None
        if prev is not None and prev.kind == "OP" and prev.text in reversed_ops:
            return alias_l
    return None


def _collect_rank_aliases_for_query(
    node: QueryNode,
    rank_sources: dict[str, set[str]],
) -> set[str]:
    """Propagate window-ranking aliases transitively through chained CTEs and derived FROM subqueries."""
    for cte in node.ctes:
        cte_aliases = _collect_rank_aliases_for_query(cte.query, rank_sources)
        if cte_aliases:
            rank_sources[cte.name.lower()] = cte_aliases
    out: set[str] = set()
    for br in node.branches:
        out.update(br.window_rank_aliases)
        for tbl in br.tables:
            if tbl.table_name and tbl.table_name.lower() in rank_sources:
                out.update(rank_sources[tbl.table_name.lower()])
            if tbl.subquery is not None:
                out.update(_collect_rank_aliases_for_query(tbl.subquery, rank_sources))
    return out


def _find_window_rank_filters(ast: QueryNode) -> list[WindowRankFilter]:
    """Detect outer WHERE/HAVING predicates bounding CTE/subquery ranking aliases (`rn <= K`, `K >= rn`, multi-hop)."""
    rank_sources: dict[str, set[str]] = {}
    _collect_rank_aliases_for_query(ast, rank_sources)

    found: list[WindowRankFilter] = []
    for core in _collect_all_cores(ast):
        local_rank_aliases: set[str] = set()
        for tbl in core.tables:
            if tbl.table_name and tbl.table_name.lower() in rank_sources:
                local_rank_aliases.update(rank_sources[tbl.table_name.lower()])
            if tbl.subquery is not None:
                local_rank_aliases.update(_collect_rank_aliases_for_query(tbl.subquery, dict(rank_sources)))
        if not local_rank_aliases:
            continue
        if core.where_span is not None:
            for conj in core.where_conjuncts:
                matched = _match_rank_filter_in_tokens(conj.tokens, local_rank_aliases)
                if matched is not None:
                    found.append(
                        WindowRankFilter(
                            rank_alias=matched,
                            conjunct_span=conj.span,
                            where_span=core.where_span,
                        )
                    )
        if core.having_span is not None:
            for conj in core.having_conjuncts:
                matched = _match_rank_filter_in_tokens(conj.tokens, local_rank_aliases)
                if matched is not None:
                    found.append(
                        WindowRankFilter(
                            rank_alias=matched,
                            conjunct_span=conj.span,
                            where_span=core.having_span,
                        )
                    )
    return found


def _query_carries_base_lineage(
    node: QueryNode,
    base_table_lower: str,
    lineage_ctes: AbstractSet[str],
) -> bool:
    """Return True if a QueryNode preserves base_table row grain (directly or via CTE/subquery lineage)."""
    local_lineage = set(lineage_ctes)
    for cte in node.ctes:
        if _query_carries_base_lineage(cte.query, base_table_lower, local_lineage):
            local_lineage.add(cte.name.lower())
    for br in node.branches:
        if br.has_group_by:
            continue
        for tbl in br.tables:
            if tbl.table_name is not None:
                lname = tbl.table_name.lower()
                if lname == base_table_lower or lname in local_lineage:
                    return True
            if tbl.subquery is not None and _query_carries_base_lineage(
                tbl.subquery, base_table_lower, local_lineage
            ):
                return True
    return False


def _resolve_base_lineage_ctes(ast: QueryNode, base_table_name: str) -> set[str]:
    """Compute transitive set of lowercase CTE names carrying row-level lineage from `base_table_name`."""
    base_l = base_table_name.lower()
    lineage: set[str] = set()

    def _walk(node: QueryNode) -> None:
        for cte in node.ctes:
            _walk(cte.query)
            if _query_carries_base_lineage(cte.query, base_l, lineage):
                lineage.add(cte.name.lower())
        for br in node.branches:
            for tbl in br.tables:
                if tbl.subquery is not None:
                    _walk(tbl.subquery)

    _walk(ast)
    return lineage


def _source_base_lineage_priority(
    tbl: TableSource,
    base_table_lower: str,
    lineage_ctes: AbstractSet[str],
) -> int:
    """Return 2 for direct physical base_table, 1 for CTE/subquery carrying base_table lineage, else 0."""
    if tbl.table_name is not None:
        lname = tbl.table_name.lower()
        if lname == base_table_lower:
            return 2
        if lname in lineage_ctes:
            return 1
        return 0
    if tbl.subquery is not None and _query_carries_base_lineage(tbl.subquery, base_table_lower, lineage_ctes):
        return 1
    return 0


# ── Stage 3: Read-Only Warehouse Sandbox & CSV Loader ────────────────────────


@dataclass(frozen=True)
class TableSchemaInfo:
    """Introspected physical warehouse table metadata."""

    table_name: str
    columns: tuple[str, ...]
    column_types: dict[str, str]
    primary_key_columns: tuple[str, ...]


class _ReadOnlyWarehouseRunner:
    """4-layer hardened read-only execution wrapper for SQLite (and optional DuckDB)."""

    def __init__(
        self,
        warehouse: str | Path | sqlite3.Connection | Any,
        *,
        max_vm_steps: int,
        max_materialized_rows: int,
    ) -> None:
        self._owns_conn = False
        self._max_vm_steps = max(1, max_vm_steps)
        self._max_rows = max(1, max_materialized_rows)
        self._prev_row_factory: Any = None
        self._prev_defensive: bool | None = None
        self.dialect: str = "sqlite"
        self._sqlite_conn: sqlite3.Connection | None = None
        self._duckdb_conn: Any = None
        self._budget_tripped = False
        self._authorizer_denied_detail: str | None = None

        if isinstance(warehouse, sqlite3.Connection):
            self._sqlite_conn = warehouse
            self._prev_row_factory = warehouse.row_factory
        elif isinstance(warehouse, (str, Path)):
            path_obj = Path(warehouse)
            if path_obj.suffix.lower() in (".duckdb", ".ddb"):
                if not is_duckdb_available():
                    raise SQLProofError(
                        "Optional `duckdb` package is not installed; install duckdb or use SQLite/CSV"
                    )
                duckdb_mod = importlib.import_module("duckdb")
                self._duckdb_conn = duckdb_mod.connect(str(path_obj), read_only=True)
                self._owns_conn = True
                self.dialect = "duckdb"
            else:
                if not path_obj.exists():
                    raise SQLProofError(f"SQLite database file not found: {path_obj}")
                uri = f"file:{path_obj.resolve().as_posix()}?mode=ro"
                self._sqlite_conn = sqlite3.connect(uri, uri=True)
                self._owns_conn = True
        elif type(warehouse).__module__.startswith("duckdb"):
            self._duckdb_conn = warehouse
            self.dialect = "duckdb"
        else:
            raise SQLProofError(
                f"Unsupported warehouse connection type {type(warehouse).__name__}; "
                "expected sqlite3.Connection, Path/str to SQLite DB, or optional duckdb connection"
            )

    def __enter__(self) -> _ReadOnlyWarehouseRunner:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._sqlite_conn is not None:
            try:
                self._sqlite_conn.set_authorizer(None)
                self._sqlite_conn.set_progress_handler(None, 0)
                if not self._owns_conn:
                    self._sqlite_conn.row_factory = self._prev_row_factory
                    if (
                        self._prev_defensive is not None
                        and hasattr(self._sqlite_conn, "setconfig")
                        and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE")
                    ):
                        self._sqlite_conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, self._prev_defensive)
            except Exception:
                pass
            if self._owns_conn:
                self._sqlite_conn.close()
        if self._duckdb_conn is not None and self._owns_conn:
            try:
                self._duckdb_conn.close()
            except Exception:
                pass

    def introspect_schema(self) -> dict[str, TableSchemaInfo]:
        """Read physical table/column metadata before arming the untrusted query authorizer."""
        schemas: dict[str, TableSchemaInfo] = {}
        if self._sqlite_conn is not None:
            self._sqlite_conn.row_factory = None
            cur = self._sqlite_conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            names = [str(r[0]) for r in cur.fetchall()]
            for tname in names:
                info_cur = self._sqlite_conn.execute(f"PRAGMA table_info({_quote_ident(tname)})")
                cols: list[str] = []
                col_types: dict[str, str] = {}
                pk_cols: list[tuple[int, str]] = []
                for row in info_cur.fetchall():
                    cname = str(row[1])
                    ctype = str(row[2] or "").upper()
                    pk_ord = int(row[5] or 0)
                    cols.append(cname)
                    col_types[cname.lower()] = ctype
                    if pk_ord > 0:
                        pk_cols.append((pk_ord, cname))
                pk_cols.sort()
                schemas[tname.lower()] = TableSchemaInfo(
                    table_name=tname,
                    columns=tuple(cols),
                    column_types=col_types,
                    primary_key_columns=tuple(c for _, c in pk_cols),
                )
            # Enforce read-only query mode on SQLite connection
            self._sqlite_conn.execute("PRAGMA query_only = ON")
            return schemas

        # Optional DuckDB introspection
        assert self._duckdb_conn is not None
        rows = self._duckdb_conn.execute("SHOW TABLES").fetchall()
        for r in rows:
            tname = str(r[0])
            desc = self._duckdb_conn.execute(f"DESCRIBE {_quote_ident(tname)}").fetchall()
            cols = [str(d[0]) for d in desc]
            col_types = {str(d[0]).lower(): str(d[1] or "").upper() for d in desc}
            pk_cols_d = tuple(str(d[0]) for d in desc if len(d) > 3 and str(d[3] or "").upper() == "PRI")
            schemas[tname.lower()] = TableSchemaInfo(
                table_name=tname,
                columns=tuple(cols),
                column_types=col_types,
                primary_key_columns=pk_cols_d,
            )
        return schemas

    def arm_readonly_sandbox(self) -> None:
        """Install SQLite C-level defensive mode, authorizer & VDBE step-budget progress handler."""
        if self._sqlite_conn is None:
            return
        self._budget_tripped = False
        self._authorizer_denied_detail = None

        if hasattr(self._sqlite_conn, "setconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
            try:
                if hasattr(self._sqlite_conn, "getconfig"):
                    self._prev_defensive = bool(
                        self._sqlite_conn.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE)
                    )
                self._sqlite_conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            except Exception:
                pass

        def _authorizer(
            action: int,
            arg1: str | None,
            arg2: str | None,
            dbname: str | None,
            source: str | None,
        ) -> int:
            if action == sqlite3.SQLITE_READ:
                if (arg1 or "").lower().startswith("sqlite_"):
                    self._authorizer_denied_detail = f"SQLite authorizer denied internal schema table '{arg1}'"
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION:
                fn = (arg2 or "").upper()
                if fn in _ALLOWED_SQLITE_FUNCTIONS:
                    return sqlite3.SQLITE_OK
                self._authorizer_denied_detail = f"SQLite authorizer denied function '{fn}'"
                return sqlite3.SQLITE_DENY
            self._authorizer_denied_detail = f"SQLite authorizer denied opcode {action} ({arg1}, {arg2})"
            return sqlite3.SQLITE_DENY

        self._sqlite_conn.set_authorizer(_authorizer)

    def execute_query(
        self,
        sql: str,
        params: Sequence[Any] | Mapping[str, Any] | None = None,
    ) -> tuple[list[str], list[tuple[Any, ...]]]:
        """Execute one read-only SQL query under strict authorizer and VM step budget."""
        if self._sqlite_conn is not None:
            steps_used = 0
            chunk = max(1, min(1_000, self._max_vm_steps))
            self._budget_tripped = False
            self._authorizer_denied_detail = None

            def _progress() -> int:
                nonlocal steps_used
                steps_used += chunk
                if steps_used > self._max_vm_steps:
                    self._budget_tripped = True
                    return 1
                return 0

            self._sqlite_conn.set_progress_handler(_progress, chunk)
            try:
                cur = (
                    self._sqlite_conn.execute(sql, params)
                    if params is not None
                    else self._sqlite_conn.execute(sql)
                )
                cols = [str(d[0]) for d in (cur.description or ())]
                rows = cur.fetchmany(self._max_rows + 1)
                if len(rows) > self._max_rows:
                    raise _ExecutionBudgetExceeded(
                        f"Query materialized more than max_materialized_rows={self._max_rows}"
                    )
                return cols, [tuple(r) for r in rows]
            except sqlite3.DatabaseError as exc:
                msg = str(exc).lower()
                if self._budget_tripped or "interrupted" in msg:
                    raise _ExecutionBudgetExceeded(
                        f"SQLite VM execution step budget ({self._max_vm_steps}) exceeded"
                    ) from exc
                if self._authorizer_denied_detail is not None or "not authorized" in msg:
                    raise _AuthorizerDenied(
                        self._authorizer_denied_detail or f"SQLite authorizer rejected query: {exc}"
                    ) from exc
                raise
            finally:
                self._sqlite_conn.set_progress_handler(None, 0)

        # Optional DuckDB execution
        assert self._duckdb_conn is not None
        rel = (
            self._duckdb_conn.execute(sql, list(params))
            if isinstance(params, Sequence) and not isinstance(params, (str, bytes))
            else self._duckdb_conn.execute(sql)
        )
        cols = [str(d[0]) for d in (rel.description or ())]
        rows = rel.fetchmany(self._max_rows + 1)
        if len(rows) > self._max_rows:
            raise _ExecutionBudgetExceeded(
                f"Query materialized more than max_materialized_rows={self._max_rows}"
            )
        return cols, [tuple(r) for r in rows]


def load_csv_tables_to_readonly_sqlite(
    csv_tables: Mapping[str, bytes | str | Path],
    *,
    db_path: Path | None = None,
    primary_keys: Mapping[str, str] | None = None,
    empty_as_null: bool = True,
) -> sqlite3.Connection:
    """Load CSV tables into a read-only SQLite warehouse with exact `TEXT` monetary storage.

    Enforces NUL-byte, batch-byte (`50 MB`), row (`250,000`), and per-cell (`4,096` chars) DoS guards.
    When `db_path` is provided, writes the SQLite DB, closes the writer, and re-opens via
    `file:<path>?mode=ro` (`uri=True`) with `PRAGMA query_only = ON`.
    """
    if not csv_tables:
        raise SQLProofError("At least one CSV table is required")
    pk_map = {k.lower(): v for k, v in (primary_keys or {}).items()}

    raw_by_table: dict[str, bytes] = {}
    total_bytes = 0
    for table_name, src in sorted(csv_tables.items()):
        if not _IDENT_SAFE_RE.fullmatch(table_name):
            raise SQLProofError(f"Invalid SQL table name {table_name!r}")
        if isinstance(src, Path):
            raw = src.read_bytes()
        elif isinstance(src, str):
            raw = src.encode("utf-8")
        elif isinstance(src, bytes):
            raw = src
        else:
            raise SQLProofError(f"Unsupported CSV payload type for table {table_name!r}")
        if b"\x00" in raw:
            raise SQLProofError(f"Invalid NUL byte in CSV payload for table {table_name!r}")
        total_bytes += len(raw)
        if total_bytes > MAX_CSV_BATCH_BYTES:
            raise SQLProofError(f"CSV warehouse batch exceeds {MAX_CSV_BATCH_BYTES} byte cap")
        raw_by_table[table_name] = raw

    conn = sqlite3.connect(str(db_path)) if db_path is not None else sqlite3.connect(":memory:")
    try:
        for table_name, raw in raw_by_table.items():
            reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
            headers = reader.fieldnames or []
            if (
                not headers
                or any(not h or not h.strip() for h in headers)
                or len(headers) != len(set(headers))
            ):
                raise SQLProofError(f"Invalid or duplicate CSV headers in table {table_name!r}")
            pk_col = pk_map.get(table_name.lower(), "id" if "id" in headers else None)
            col_defs: list[str] = []
            for h in headers:
                if pk_col is not None and h == pk_col:
                    col_defs.append(f"{_quote_ident(h)} TEXT PRIMARY KEY")
                else:
                    col_defs.append(f"{_quote_ident(h)} TEXT")
            conn.execute(f"CREATE TABLE {_quote_ident(table_name)} ({', '.join(col_defs)})")

            placeholders = ", ".join("?" for _ in headers)
            insert_sql = f"INSERT INTO {_quote_ident(table_name)} VALUES ({placeholders})"
            batch: list[tuple[str | None, ...]] = []
            for ordinal, row in enumerate(reader, 1):
                if ordinal > MAX_CSV_ROWS_PER_TABLE:
                    raise SQLProofError(
                        f"CSV table {table_name!r} exceeds row budget ({MAX_CSV_ROWS_PER_TABLE})"
                    )
                if None in row or any(v is None or len(v) > MAX_CSV_CELL_CHARS for v in row.values()):
                    raise SQLProofError(f"Malformed or oversized CSV row {ordinal} in table {table_name!r}")
                vals: list[str | None] = []
                for h in headers:
                    cell = row[h]
                    vals.append(None if (empty_as_null and cell == "") else cell)
                batch.append(tuple(vals))
            if batch:
                conn.executemany(insert_sql, batch)
        conn.commit()
    except Exception:
        conn.close()
        raise

    if db_path is not None:
        conn.close()
        ro_uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
        ro_conn = sqlite3.connect(ro_uri, uri=True)
        ro_conn.execute("PRAGMA query_only = ON")
        return ro_conn

    conn.execute("PRAGMA query_only = ON")
    return conn


# ── Stage 4: Compositional Shadow Counter-Query Provers ──────────────────────


def _resolve_base_table(
    ast: QueryNode,
    schemas: Mapping[str, TableSchemaInfo],
    config: SQLAuditConfig,
) -> TableSchemaInfo | None:
    """Resolve the primary physical transaction fact table cleanly or return None to fail closed."""
    if config.base_table is not None:
        return schemas.get(config.base_table.lower())

    cte_names = {c.name.lower() for c in ast.ctes}
    referenced: list[TableSchemaInfo] = []
    seen: set[str] = set()
    for core in _collect_all_cores(ast):
        for tbl in core.tables:
            if tbl.table_name is None:
                continue
            lname = tbl.table_name.lower()
            if lname in cte_names or lname in seen:
                continue
            info = schemas.get(lname)
            if info is not None:
                seen.add(lname)
                referenced.append(info)

    if not referenced:
        return None
    for info in referenced:
        if info.table_name.lower() == "transactions":
            return info
    if len(referenced) == 1:
        return referenced[0]
    # Prefer the table containing both pk_column and amount_column
    for info in referenced:
        cols_l = {c.lower() for c in info.columns}
        if config.pk_column.lower() in cols_l and config.amount_column.lower() in cols_l:
            return info
    return referenced[0]


def _resolve_pk_column(base_info: TableSchemaInfo, config: SQLAuditConfig) -> str:
    cols_lower = {c.lower(): c for c in base_info.columns}
    if config.pk_column.lower() in cols_lower:
        return cols_lower[config.pk_column.lower()]
    if len(base_info.primary_key_columns) == 1:
        return base_info.primary_key_columns[0]
    return "rowid"


def _col_index(cols: Sequence[str], target: str) -> int | None:
    tgt = target.lower()
    for idx, c in enumerate(cols):
        if c.lower() == tgt:
            return idx
    return None


def _find_money_col_index(cols: Sequence[str], amount_col: str) -> int | None:
    idx = _col_index(cols, amount_col)
    if idx is not None:
        return idx
    # Fallback for aggregate queries aliasing SUM(amount)
    for i, c in enumerate(cols):
        cl = c.lower()
        if any(k in cl for k in ("sum(", "total(", "total_amt", "total_amount", "sum_amount", "volume")):
            return i
    return None


def _build_certificate(
    *,
    status: CertificateStatus,
    audited_at_utc: str,
    dialect: str,
    query_sha256: str,
    warehouse_schema_digest: str,
    base_table: str,
    pk_column: str,
    returned_row_count: int = 0,
    untruncated_row_count: int = 0,
    omitted_row_count: int = 0,
    base_table_row_count: int = 0,
    distinct_base_pk_count: int = 0,
    dropped_pk_count: int = 0,
    fanout_extra_rows: int = 0,
    null_dropped_row_count: int = 0,
    temporal_omitted_row_count: int = 0,
    dedup_or_having_omitted_row_count: int = 0,
    returned_amount_by_currency: Mapping[str, Decimal] | None = None,
    untruncated_amount_by_currency: Mapping[str, Decimal] | None = None,
    omitted_amount_by_currency: Mapping[str, Decimal] | None = None,
    dropped_amount_by_currency: Mapping[str, Decimal] | None = None,
    inflated_amount_delta_by_currency: Mapping[str, Decimal] | None = None,
    float_drift_by_currency: Mapping[str, Decimal] | None = None,
    null_dropped_amount_by_currency: Mapping[str, Decimal] | None = None,
    temporal_omitted_amount_by_currency: Mapping[str, Decimal] | None = None,
    dedup_or_having_omitted_amount_by_currency: Mapping[str, Decimal] | None = None,
    result_set_mode: ResultSetMode | None = None,
    result_set_digest: str | None = None,
    limit_clause_detected: bool = False,
    float_storage_or_cast_detected: bool = False,
    latest_event_at_utc: str | None = None,
    feed_lag_seconds: str | None = None,
    violations: Sequence[SQLProofViolation] = (),
    signer: AnySigner | None = None,
) -> SQLCompletenessCertificate:
    if result_set_mode is None or result_set_digest is None:
        rs_mode, rs_digest = _empty_error_result_set_digest()
    else:
        rs_mode, rs_digest = result_set_mode, result_set_digest
    provisional = SQLCompletenessCertificate(
        certificate_version=SQL_PROOF_VERSION,
        certificate_id="",
        status=status,
        audited_at_utc=audited_at_utc,
        dialect=dialect,
        query_sha256=query_sha256,
        warehouse_schema_digest=warehouse_schema_digest,
        base_table=base_table,
        pk_column=pk_column,
        returned_row_count=returned_row_count,
        untruncated_row_count=untruncated_row_count,
        omitted_row_count=omitted_row_count,
        base_table_row_count=base_table_row_count,
        distinct_base_pk_count=distinct_base_pk_count,
        dropped_pk_count=dropped_pk_count,
        fanout_extra_rows=fanout_extra_rows,
        null_dropped_row_count=null_dropped_row_count,
        temporal_omitted_row_count=temporal_omitted_row_count,
        dedup_or_having_omitted_row_count=dedup_or_having_omitted_row_count,
        returned_amount_by_currency=_decimal_map_strings(returned_amount_by_currency or {}),
        untruncated_amount_by_currency=_decimal_map_strings(untruncated_amount_by_currency or {}),
        omitted_amount_by_currency=_decimal_map_strings(omitted_amount_by_currency or {}),
        dropped_amount_by_currency=_decimal_map_strings(dropped_amount_by_currency or {}),
        inflated_amount_delta_by_currency=_decimal_map_strings(inflated_amount_delta_by_currency or {}),
        float_drift_by_currency=_decimal_map_strings(float_drift_by_currency or {}),
        null_dropped_amount_by_currency=_decimal_map_strings(null_dropped_amount_by_currency or {}),
        temporal_omitted_amount_by_currency=_decimal_map_strings(temporal_omitted_amount_by_currency or {}),
        dedup_or_having_omitted_amount_by_currency=_decimal_map_strings(
            dedup_or_having_omitted_amount_by_currency or {}
        ),
        result_set_mode=rs_mode,
        result_set_digest=rs_digest,
        limit_clause_detected=limit_clause_detected,
        float_storage_or_cast_detected=float_storage_or_cast_detected,
        latest_event_at_utc=latest_event_at_utc,
        feed_lag_seconds=feed_lag_seconds,
        violations=list(violations),
        certificate_digest_hex="",
        signature=None,
    )
    digest_hex = provisional.certificate_digest()
    cert_id = uuid7_from_digest(audited_at_utc, digest_hex)
    sig_dict: dict[str, str] | None = None
    if signer is not None:
        sig_dict = serialize_signature_envelope(signer, SQL_PROOF_SIG_DOMAIN, digest_hex)
    return SQLCompletenessCertificate(
        certificate_version=provisional.certificate_version,
        certificate_id=cert_id,
        status=provisional.status,
        audited_at_utc=provisional.audited_at_utc,
        dialect=provisional.dialect,
        query_sha256=provisional.query_sha256,
        warehouse_schema_digest=provisional.warehouse_schema_digest,
        base_table=provisional.base_table,
        pk_column=provisional.pk_column,
        returned_row_count=provisional.returned_row_count,
        untruncated_row_count=provisional.untruncated_row_count,
        omitted_row_count=provisional.omitted_row_count,
        base_table_row_count=provisional.base_table_row_count,
        distinct_base_pk_count=provisional.distinct_base_pk_count,
        dropped_pk_count=provisional.dropped_pk_count,
        fanout_extra_rows=provisional.fanout_extra_rows,
        null_dropped_row_count=provisional.null_dropped_row_count,
        temporal_omitted_row_count=provisional.temporal_omitted_row_count,
        dedup_or_having_omitted_row_count=provisional.dedup_or_having_omitted_row_count,
        returned_amount_by_currency=provisional.returned_amount_by_currency,
        untruncated_amount_by_currency=provisional.untruncated_amount_by_currency,
        omitted_amount_by_currency=provisional.omitted_amount_by_currency,
        dropped_amount_by_currency=provisional.dropped_amount_by_currency,
        inflated_amount_delta_by_currency=provisional.inflated_amount_delta_by_currency,
        float_drift_by_currency=provisional.float_drift_by_currency,
        null_dropped_amount_by_currency=provisional.null_dropped_amount_by_currency,
        temporal_omitted_amount_by_currency=provisional.temporal_omitted_amount_by_currency,
        dedup_or_having_omitted_amount_by_currency=provisional.dedup_or_having_omitted_amount_by_currency,
        result_set_mode=provisional.result_set_mode,
        result_set_digest=provisional.result_set_digest,
        limit_clause_detected=provisional.limit_clause_detected,
        float_storage_or_cast_detected=provisional.float_storage_or_cast_detected,
        latest_event_at_utc=provisional.latest_event_at_utc,
        feed_lag_seconds=provisional.feed_lag_seconds,
        violations=provisional.violations,
        certificate_digest_hex=digest_hex,
        signature=sig_dict,
    )


def _rewrite_null_traps(norm_sql: str, traps: Sequence[NullTrapExpr]) -> str:
    """Rewrite unguarded 3VL NULL traps into NULL-preserving shadow predicates."""
    edits: list[tuple[int, int, str]] = []
    for trap in traps:
        orig_text = norm_sql[trap.span[0] : trap.span[1]]
        if trap.kind in ("NEQ", "NOT_LIKE"):
            repl = f"({orig_text} OR {trap.column_expr} IS NULL)"
        elif trap.kind == "NOT_IN_LIST":
            if trap.non_null_list_items:
                items_sql = ", ".join(trap.non_null_list_items)
                repl = f"({trap.column_expr} IS NULL OR {trap.column_expr} NOT IN ({items_sql}))"
            else:
                repl = "(1 = 1)"
        elif trap.kind == "NOT_IN_SUBQUERY":
            if trap.subquery_proj and trap.subquery_rest:
                repl = (
                    f"({trap.column_expr} IS NULL OR {trap.column_expr} NOT IN ("
                    f"SELECT __argus_ni FROM (SELECT {trap.subquery_proj} AS __argus_ni {trap.subquery_rest}) "
                    f"WHERE __argus_ni IS NOT NULL))"
                )
            else:
                repl = f"({orig_text} OR {trap.column_expr} IS NULL)"
        else:
            continue
        edits.append((trap.span[0], trap.span[1], repl))
    return _apply_span_edits(norm_sql, edits)


def _is_temporal_conjunct(conj: WhereConjunct, time_cols_lower: frozenset[str]) -> bool:
    """Return True if a WHERE conjunct constrains a transaction timestamp column."""
    if any(ident in time_cols_lower for ident in conj.unqualified_idents):
        return True
    toks = conj.tokens
    for idx, tok in enumerate(toks):
        if tok.kind == "DOT" and idx + 1 < len(toks):
            col_tok = toks[idx + 1]
            if col_tok.kind in ("WORD", "QUOTED_IDENT") and col_tok.ident_name.lower() in time_cols_lower:
                return True
    return False


def audit_sql_query(
    sql: str,
    warehouse: str | Path | sqlite3.Connection | Any,
    *,
    config: SQLAuditConfig | None = None,
    params: Sequence[Any] | Mapping[str, Any] | None = None,
    signer: AnySigner | None = None,
    audited_at_utc: str | None = None,
) -> SQLCompletenessCertificate:
    """Audit an untrusted agent SQL query against a read-only warehouse and emit a signed certificate.

    Fails closed on DML/DDL injection, execution budget exhaustion, unverifiable syntax, silent
    LIMIT/TOP/FETCH/window-rank truncation, INNER/comma/degraded-LEFT join chasm drops, 1:N join
    fan-out inflation, IEEE-754 float drift, 3VL NULL-predicate drops, temporal cut-off omissions,
    and Jane Street "Clean Too Good" 0-row/stale-feed/collapsed-volume anomalies.
    """
    cfg = config or SQLAuditConfig()
    audit_ts = (
        parse_utc_timestamp(audited_at_utc).isoformat()
        if audited_at_utc is not None
        else datetime.now(UTC).isoformat()
    )
    query_sha = sha256_hex(sql.encode("utf-8")) if isinstance(sql, str) else sha256_hex(b"")
    fallback_schema_digest = canonical_digest({"tables": []}, domain=_SCHEMA_DIGEST_DOMAIN)

    # ── Layer-1 Defense: Pure-Python Lexer, Read-Only Token Gate & Select AST ─
    try:
        ast, norm_sql = parse_select_ast(sql)
    except PermissionError as exc:
        return _build_certificate(
            status="FAILED",
            audited_at_utc=audit_ts,
            dialect="sqlite",
            query_sha256=query_sha,
            warehouse_schema_digest=fallback_schema_digest,
            base_table=cfg.base_table or "UNKNOWN",
            pk_column=cfg.pk_column,
            violations=[
                SQLProofViolation(
                    code="SQL_FORBIDDEN_DML_OR_DDL",
                    severity="CRITICAL",
                    message=str(exc),
                )
            ],
            signer=signer,
        )
    except _SQLParseFailure as exc:
        return _build_certificate(
            status="INCOMPLETE_FAIL_CLOSED",
            audited_at_utc=audit_ts,
            dialect="sqlite",
            query_sha256=query_sha,
            warehouse_schema_digest=fallback_schema_digest,
            base_table=cfg.base_table or "UNKNOWN",
            pk_column=cfg.pk_column,
            violations=[
                SQLProofViolation(
                    code="SQL_UNVERIFIABLE_COMPLEX_QUERY",
                    severity="CRITICAL",
                    message=f"Fail-closed SQL parse error: {exc}",
                )
            ],
            signer=signer,
        )

    all_cores = _collect_all_cores(ast)
    truncs = _collect_truncations(ast)
    set_ops = _collect_set_ops(ast)
    window_rank_filters = _find_window_rank_filters(ast)

    # Fail closed immediately on non-monotonic EXCEPT set subtraction or QUALIFY / PERCENT / WITH TIES
    qualify_cores = [c for c in all_cores if c.has_qualify]
    if qualify_cores:
        has_rank = any(c.window_rank_aliases for c in qualify_cores) or any(
            fn in norm_sql[c.qualify_span[0] : c.qualify_span[1]].upper()
            for c in qualify_cores
            if c.qualify_span is not None
            for fn in _RANKING_WINDOW_FUNCTIONS
        )
        v_code = "SQL_LIMIT_TRUNCATION" if has_rank else "SQL_UNVERIFIABLE_COMPLEX_QUERY"
        return _build_certificate(
            status="FAILED" if has_rank else "INCOMPLETE_FAIL_CLOSED",
            audited_at_utc=audit_ts,
            dialect="sqlite",
            query_sha256=query_sha,
            warehouse_schema_digest=fallback_schema_digest,
            base_table=cfg.base_table or "UNKNOWN",
            pk_column=cfg.pk_column,
            limit_clause_detected=has_rank,
            violations=[
                SQLProofViolation(
                    code=v_code,
                    severity="CRITICAL",
                    message="QUALIFY window-filter clause can silently truncate evidence rows",
                    details={"mechanism": "QUALIFY"},
                )
            ],
            signer=signer,
        )

    if any(tr.percent_or_ties for tr in truncs):
        return _build_certificate(
            status="INCOMPLETE_FAIL_CLOSED",
            audited_at_utc=audit_ts,
            dialect="sqlite",
            query_sha256=query_sha,
            warehouse_schema_digest=fallback_schema_digest,
            base_table=cfg.base_table or "UNKNOWN",
            pk_column=cfg.pk_column,
            limit_clause_detected=True,
            violations=[
                SQLProofViolation(
                    code="SQL_UNVERIFIABLE_COMPLEX_QUERY",
                    severity="HIGH",
                    message="TOP/FETCH with PERCENT or WITH TIES cannot be safely verified in deterministic audit mode",
                )
            ],
            signer=signer,
        )

    if "EXCEPT" in set_ops:
        return _build_certificate(
            status="INCOMPLETE_FAIL_CLOSED",
            audited_at_utc=audit_ts,
            dialect="sqlite",
            query_sha256=query_sha,
            warehouse_schema_digest=fallback_schema_digest,
            base_table=cfg.base_table or "UNKNOWN",
            pk_column=cfg.pk_column,
            violations=[
                SQLProofViolation(
                    code="SQL_UNVERIFIABLE_COMPLEX_QUERY",
                    severity="HIGH",
                    message="EXCEPT set-difference queries can silently subtract transaction evidence (fail closed)",
                )
            ],
            signer=signer,
        )

    # ── Open 4-Layer Hardened Read-Only Warehouse ────────────────────────────
    with _ReadOnlyWarehouseRunner(
        warehouse,
        max_vm_steps=cfg.max_vm_steps,
        max_materialized_rows=cfg.max_materialized_rows,
    ) as runner:
        schemas = runner.introspect_schema()
        schema_snapshot = {
            "tables": [
                {
                    "name": info.table_name,
                    "columns": [
                        {
                            "name": col,
                            "type": info.column_types.get(col.lower(), ""),
                            "pk": col in info.primary_key_columns,
                        }
                        for col in info.columns
                    ],
                }
                for _, info in sorted(schemas.items())
            ]
        }
        schema_digest = canonical_digest(schema_snapshot, domain=_SCHEMA_DIGEST_DOMAIN)
        base_info = _resolve_base_table(ast, schemas, cfg)
        if base_info is None:
            return _build_certificate(
                status="INCOMPLETE_FAIL_CLOSED",
                audited_at_utc=audit_ts,
                dialect=runner.dialect,
                query_sha256=query_sha,
                warehouse_schema_digest=schema_digest,
                base_table=cfg.base_table or "UNKNOWN",
                pk_column=cfg.pk_column,
                violations=[
                    SQLProofViolation(
                        code="SQL_UNVERIFIABLE_COMPLEX_QUERY",
                        severity="CRITICAL",
                        message="Could not resolve a physical base fact table from query FROM/schema",
                    )
                ],
                signer=signer,
            )

        base_table_name = base_info.table_name
        pk_col = _resolve_pk_column(base_info, cfg)
        base_cols_lower = {c.lower(): c for c in base_info.columns}
        amt_col = base_cols_lower.get(cfg.amount_column.lower())
        ccy_col = base_cols_lower.get(cfg.currency_column.lower())
        evt_col = base_cols_lower.get(cfg.event_time_column.lower())
        post_col = base_cols_lower.get(cfg.posted_time_column.lower())

        # Arm C-level SQLite authorizer BEFORE running ANY agent or shadow SQL
        runner.arm_readonly_sandbox()

        violations: list[SQLProofViolation] = []
        limit_clause_detected = bool(truncs) or bool(window_rank_filters)
        float_storage_or_cast_detected = False

        try:
            # Base table row count (authoritative universe size)
            _, base_cnt_rows = runner.execute_query(
                f"SELECT COUNT(*) FROM {_quote_ident(base_table_name)}"
            )
            base_table_row_count = int(base_cnt_rows[0][0]) if base_cnt_rows else 0

            # Execute agent query (with TOP/FETCH dialect lowering if needed)
            agent_exec_sql = _build_sqlite_executable_sql(norm_sql, truncs)
            ret_cols, ret_rows = runner.execute_query(agent_exec_sql, params)
            returned_row_count = len(ret_rows)

            ret_pk_idx = _col_index(ret_cols, pk_col)
            ret_ccy_idx = _col_index(ret_cols, cfg.currency_column)
            ret_amt_idx = _find_money_col_index(ret_cols, cfg.amount_column)
            returned_amounts = _sum_rows_by_currency(
                ret_rows,
                ccy_idx=ret_ccy_idx,
                amt_idx=ret_amt_idx,
                default_currency=cfg.default_currency,
            )
            returned_amount_strs = _decimal_map_strings(returned_amounts)
            if ret_pk_idx is not None and ret_amt_idx is not None:
                rs_tuples: list[tuple[str, str, str]] = []
                for row in ret_rows:
                    pk_str = "" if row[ret_pk_idx] is None else str(row[ret_pk_idx]).strip()
                    amt_d = _parse_exact_decimal(row[ret_amt_idx])
                    amt_str = decimal_string(amt_d) if amt_d is not None else "NULL"
                    raw_c = row[ret_ccy_idx] if (ret_ccy_idx is not None and ret_ccy_idx < len(row)) else None
                    ccy_str = str(raw_c).strip().upper() if raw_c not in (None, "") else cfg.default_currency
                    rs_tuples.append((pk_str, ccy_str, amt_str))
                result_set_mode, result_set_digest = compute_result_set_digest(
                    row_count=returned_row_count,
                    totals_by_currency=returned_amount_strs,
                    row_tuples=rs_tuples,
                )
            else:
                result_set_mode, result_set_digest = compute_result_set_digest(
                    row_count=returned_row_count,
                    totals_by_currency=returned_amount_strs,
                    row_tuples=None,
                )

            # ── Proof 1: Silent LIMIT / TOP / FETCH / OFFSET / Window-Rank Truncation ─
            untruncated_row_count = returned_row_count
            untruncated_amounts = dict(returned_amounts)
            untruncated_rows = ret_rows
            omitted_row_count = 0
            omitted_amounts: dict[str, Decimal] = {}
            base_trunc_strip_edits: list[tuple[int, int, str]] = [
                (tr.span[0], tr.span[1], "") for tr in truncs
            ] + [(wrf.conjunct_span[0], wrf.conjunct_span[1], "1 = 1") for wrf in window_rank_filters]

            if truncs or window_rank_filters:
                # Build untruncated SQL stripping both LIMIT/TOP/FETCH spans AND window-rank WHERE bounds
                untrunc_sql = _apply_span_edits(norm_sql, base_trunc_strip_edits)
                u_cols, u_rows = runner.execute_query(untrunc_sql, params)
                untruncated_rows = u_rows
                untruncated_row_count = len(u_rows)
                u_ccy_idx = _col_index(u_cols, cfg.currency_column)
                u_amt_idx = _find_money_col_index(u_cols, cfg.amount_column)
                untruncated_amounts = _sum_rows_by_currency(
                    u_rows,
                    ccy_idx=u_ccy_idx,
                    amt_idx=u_amt_idx,
                    default_currency=cfg.default_currency,
                )
                omitted_row_count = max(0, untruncated_row_count - returned_row_count)
                omitted_amounts = _subtract_currency_maps(untruncated_amounts, returned_amounts)

                # Also audit CTE-buried LIMITs feeding an outer GROUP BY/aggregate (where outer row count stays equal!)
                for cte in ast.ctes:
                    cte_truncs = _collect_truncations(cte.query)
                    if not cte_truncs:
                        continue
                    cte_body_sql = norm_sql[cte.body_span[0] : cte.body_span[1]]
                    # Rebase spans relative to cte.body_span[0]
                    rel_truncs = [
                        TruncationClause(
                            kind=tr.kind,
                            scope_kind=tr.scope_kind,
                            span=(tr.span[0] - cte.body_span[0], tr.span[1] - cte.body_span[0]),
                            limit_expr=tr.limit_expr,
                            offset_expr=tr.offset_expr,
                            insert_limit_at=(
                                tr.insert_limit_at - cte.body_span[0]
                                if tr.insert_limit_at is not None
                                else None
                            ),
                            percent_or_ties=tr.percent_or_ties,
                        )
                        for tr in cte_truncs
                    ]
                    cte_pfx = (
                        cte.query.branches[0].cte_prefix_sql
                        if cte.query.branches
                        else ""
                    )
                    cte_trunc_exec = f"{cte_pfx} {_build_sqlite_executable_sql(cte_body_sql, rel_truncs)}".strip()
                    cte_untrunc_exec = f"{cte_pfx} {_build_untruncated_sql(cte_body_sql, rel_truncs)}".strip()
                    c1_cols, c1_rows = runner.execute_query(cte_trunc_exec, params)
                    c2_cols, c2_rows = runner.execute_query(cte_untrunc_exec, params)
                    cte_omitted = max(0, len(c2_rows) - len(c1_rows))
                    if cte_omitted > omitted_row_count:
                        omitted_row_count = cte_omitted
                        untruncated_row_count = max(untruncated_row_count, len(c2_rows))
                        c1_amts = _sum_rows_by_currency(
                            c1_rows,
                            ccy_idx=_col_index(c1_cols, cfg.currency_column),
                            amt_idx=_find_money_col_index(c1_cols, cfg.amount_column),
                            default_currency=cfg.default_currency,
                        )
                        c2_amts = _sum_rows_by_currency(
                            c2_rows,
                            ccy_idx=_col_index(c2_cols, cfg.currency_column),
                            amt_idx=_find_money_col_index(c2_cols, cfg.amount_column),
                            default_currency=cfg.default_currency,
                        )
                        cte_diff = _subtract_currency_maps(c2_amts, c1_amts)
                        if cte_diff:
                            omitted_amounts = cte_diff

                max_omitted_abs = max((abs(v) for v in omitted_amounts.values()), default=Decimal("0"))
                material_trunc = (
                    omitted_row_count > cfg.max_omitted_rows
                    or max_omitted_abs > cfg.max_omitted_amount
                    or (cfg.forbid_any_limit_clause and limit_clause_detected)
                )
                if material_trunc:
                    mechanisms = sorted({tr.kind for tr in truncs} | ({"WINDOW_RANK"} if window_rank_filters else set()))
                    violations.append(
                        SQLProofViolation(
                            code="SQL_LIMIT_TRUNCATION",
                            severity="CRITICAL",
                            message=(
                                f"Silent SQL truncation ({', '.join(mechanisms)}) omitted {omitted_row_count} row(s) "
                                f"(returned={returned_row_count}, untruncated={untruncated_row_count}, "
                                f"omitted_amounts={_decimal_map_strings(omitted_amounts)})"
                            ),
                            omitted_rows=omitted_row_count,
                            amount_delta_by_currency=_decimal_map_strings(omitted_amounts),
                            details={"mechanisms": mechanisms},
                        )
                    )

            # ── Proof 2: INNER/Comma/Degraded-LEFT Join Chasm & 1:N Fan-Out (Direct + CTE/Subquery Lineage) ─
            distinct_base_pk_count = returned_row_count
            dropped_pk_count = 0
            dropped_amounts: dict[str, Decimal] = {}
            fanout_extra_rows = 0
            inflated_deltas: dict[str, Decimal] = {}
            any_join_neutralized_by_distinct = False

            base_table_lower = base_table_name.lower()
            lineage_ctes = _resolve_base_lineage_ctes(ast, base_table_name)
            join_cores = [
                c
                for c in all_cores
                if len(c.tables) >= 2
                and any(
                    _source_base_lineage_priority(t, base_table_lower, lineage_ctes) > 0
                    for t in c.tables
                )
            ]
            for jcore in join_cores:
                base_src = max(
                    (
                        t
                        for t in jcore.tables
                        if _source_base_lineage_priority(t, base_table_lower, lineage_ctes) > 0
                    ),
                    key=lambda t: _source_base_lineage_priority(t, base_table_lower, lineage_ctes),
                )
                is_direct_base = (
                    base_src.table_name is not None and base_src.table_name.lower() == base_table_lower
                )
                base_qual = base_src.ref_name or "__argus_base"
                q_ref = _quote_ident(base_qual)
                if is_direct_base:
                    base_from_sql = f"{_quote_ident(base_table_name)} AS {q_ref}"
                    src_cols_map = dict(base_cols_lower)
                else:
                    raw_src_sql = (
                        norm_sql[base_src.raw_span[0] : base_src.raw_span[1]]
                        if base_src.raw_span[1] > base_src.raw_span[0]
                        else _quote_ident(base_src.table_name or base_table_name)
                    )
                    base_from_sql = f"{raw_src_sql} AS {q_ref}"
                    try:
                        probe_cols, _ = runner.execute_query(
                            f"{jcore.cte_prefix_sql} SELECT * FROM {base_from_sql} LIMIT 0".strip(),
                            params,
                        )
                        src_cols_map = {col.lower(): col for col in probe_cols}
                    except Exception:
                        continue
                    if pk_col.lower() not in src_cols_map:
                        continue

                j_pk_col = src_cols_map.get(pk_col.lower(), pk_col)
                j_ccy_col = src_cols_map.get(cfg.currency_column.lower())
                j_amt_col = src_cols_map.get(cfg.amount_column.lower())

                other_quals_l = {
                    t.ref_name.lower()
                    for t in jcore.tables
                    if t is not base_src and t.ref_name
                }
                other_cols_l: set[str] = set()
                for t in jcore.tables:
                    if t is not base_src and t.table_name:
                        s_info = schemas.get(t.table_name.lower())
                        if s_info is not None:
                            other_cols_l.update(col.lower() for col in s_info.columns)

                # Separate base-table-only WHERE conjuncts from joined-table predicates
                base_only_preds: list[str] = []
                for conj in jcore.where_conjuncts:
                    if conj.referenced_qualifiers & other_quals_l:
                        continue
                    if any(
                        ident in other_cols_l and ident not in src_cols_map
                        for ident in conj.unqualified_idents
                    ):
                        continue
                    base_only_preds.append(conj.text)

                pk_expr = f"{q_ref}.{_quote_ident(j_pk_col)}"
                ccy_expr = f"{q_ref}.{_quote_ident(j_ccy_col)}" if j_ccy_col else f"'{cfg.default_currency}'"
                amt_expr = f"{q_ref}.{_quote_ident(j_amt_col)}" if j_amt_col else "NULL"

                base_where_sql = f" WHERE {' AND '.join(base_only_preds)}" if base_only_preds else ""
                base_probe_sql = (
                    f"{jcore.cte_prefix_sql} SELECT {pk_expr}, {ccy_expr}, {amt_expr} "
                    f"FROM {base_from_sql}{base_where_sql}"
                ).strip()
                _, b_rows = runner.execute_query(base_probe_sql, params)
                base_pk_map: dict[Any, tuple[str, Decimal]] = {}
                for br in b_rows:
                    b_ccy = str(br[1]).strip().upper() if br[1] not in (None, "") else cfg.default_currency
                    b_amt = _parse_exact_decimal(br[2]) or Decimal("0")
                    base_pk_map[br[0]] = (b_ccy, b_amt)

                assert jcore.from_span is not None
                from_clause_text = norm_sql[jcore.from_span[0] : jcore.from_span[1]]
                full_where_sql = (
                    f" WHERE {norm_sql[jcore.where_span[0] : jcore.where_span[1]]}"
                    if jcore.where_span is not None
                    else ""
                )
                join_probe_sql = (
                    f"{jcore.cte_prefix_sql} SELECT {pk_expr}, {ccy_expr}, {amt_expr} "
                    f"{from_clause_text}{full_where_sql}"
                ).strip()
                _, j_rows = runner.execute_query(join_probe_sql, params)

                post_join_pks: set[Any] = set()
                distinct_buckets: dict[str, list[Decimal]] = {}
                raw_buckets: dict[str, list[Decimal]] = {}
                for jr in j_rows:
                    pk_val = jr[0]
                    j_ccy = str(jr[1]).strip().upper() if jr[1] not in (None, "") else cfg.default_currency
                    j_amt = _parse_exact_decimal(jr[2]) or Decimal("0")
                    raw_buckets.setdefault(j_ccy, []).append(j_amt)
                    if pk_val not in post_join_pks:
                        post_join_pks.add(pk_val)
                        distinct_buckets.setdefault(j_ccy, []).append(j_amt)

                distinct_base_pk_count = len(post_join_pks)

                # 2A. Chasm Drop Proof: PKs in base_pk_map lost across JOIN / WHERE-degraded LEFT JOIN
                dropped_pks = set(base_pk_map) - post_join_pks
                if not cfg.allow_join_row_filtering and len(dropped_pks) > cfg.max_omitted_rows:
                    drop_buckets: dict[str, list[Decimal]] = {}
                    for dpk in dropped_pks:
                        d_ccy, d_amt = base_pk_map[dpk]
                        drop_buckets.setdefault(d_ccy, []).append(d_amt)
                    c_dropped_amts = {c: exact_sum(vs) for c, vs in sorted(drop_buckets.items())}
                    dropped_pk_count += len(dropped_pks)
                    for ccy, amt in c_dropped_amts.items():
                        dropped_amounts[ccy] = dropped_amounts.get(ccy, Decimal("0")) + amt
                    join_kinds = sorted({t.join_type for t in jcore.tables[1:]})
                    violations.append(
                        SQLProofViolation(
                            code="SQL_JOIN_CHASM_DROP",
                            severity="CRITICAL",
                            message=(
                                f"JOIN chasm ({', '.join(join_kinds)}) silently dropped {len(dropped_pks)} "
                                f"base '{base_table_name}' row(s) (base_pks={len(base_pk_map)}, "
                                f"post_join_distinct_pks={len(post_join_pks)}, "
                                f"dropped_amounts={_decimal_map_strings(c_dropped_amts)})"
                            ),
                            omitted_rows=len(dropped_pks),
                            amount_delta_by_currency=_decimal_map_strings(c_dropped_amts),
                            details={"join_types": join_kinds, "via_cte_or_subquery": not is_direct_base},
                        )
                    )

                # 2B. 1:N / CROSS JOIN Fan-Out Inflation Proof
                extra = len(j_rows) - len(post_join_pks)
                neutralized_by_distinct = (
                    jcore.distinct
                    and not jcore.has_aggregates
                    and not jcore.has_group_by
                    and returned_row_count == len(post_join_pks)
                )
                if extra > 0 and neutralized_by_distinct:
                    any_join_neutralized_by_distinct = True
                if extra > 0 and not neutralized_by_distinct:
                    raw_totals = {c: exact_sum(vs) for c, vs in sorted(raw_buckets.items())}
                    dist_totals = {c: exact_sum(vs) for c, vs in sorted(distinct_buckets.items())}
                    c_inflated = _subtract_currency_maps(raw_totals, dist_totals)
                    fanout_extra_rows += extra
                    for ccy, amt in c_inflated.items():
                        inflated_deltas[ccy] = inflated_deltas.get(ccy, Decimal("0")) + amt
                    join_kinds = sorted({t.join_type for t in jcore.tables[1:]})
                    violations.append(
                        SQLProofViolation(
                            code="SQL_JOIN_FANOUT_INFLATION",
                            severity="CRITICAL",
                            message=(
                                f"1:N / Cartesian JOIN fan-out ({', '.join(join_kinds)}) duplicated {extra} "
                                f"row(s) (post_join_rows={len(j_rows)} vs distinct_pks={len(post_join_pks)}, "
                                f"inflated_delta={_decimal_map_strings(c_inflated)})"
                            ),
                            omitted_rows=extra,
                            amount_delta_by_currency=_decimal_map_strings(c_inflated),
                            details={
                                "join_types": join_kinds,
                                "post_join_rows": len(j_rows),
                                "via_cte_or_subquery": not is_direct_base,
                            },
                        )
                    )

            # ── Proof 3: IEEE-754 REAL/FLOAT Storage, CAST & Binary64 SUM Drift ─
            float_drift: dict[str, Decimal] = {}
            ast_float_casts = [fc for c in all_cores for fc in c.float_casts]
            float_cast_detected = len(ast_float_casts) > 0

            declared_amt_type = (
                base_info.column_types.get(amt_col.lower(), "") if amt_col is not None else ""
            )
            schema_float_col = any(
                ft in declared_amt_type for ft in ("REAL", "FLOA", "DOUB")
            )
            runtime_real_cells = False
            if amt_col is not None and base_table_row_count > 0:
                _, typeof_rows = runner.execute_query(
                    f"SELECT DISTINCT typeof({_quote_ident(amt_col)}) FROM {_quote_ident(base_table_name)}"
                )
                runtime_real_cells = any(str(r[0]).lower() == "real" for r in typeof_rows)

            float_storage_detected = schema_float_col or runtime_real_cells
            float_storage_or_cast_detected = float_storage_detected or float_cast_detected

            # Check exact control mirror column OR SQLite binary64 SUM() drift when SUM/REAL/CAST applies
            control_col: str | None = None
            if cfg.exact_control_amount_column is not None:
                control_col = base_cols_lower.get(cfg.exact_control_amount_column.lower())
            elif amt_col is not None:
                for cand in (f"{amt_col}_exact", f"{amt_col}_text", "amount_exact", "amount_text"):
                    if cand.lower() in base_cols_lower and cand.lower() != amt_col.lower():
                        control_col = base_cols_lower[cand.lower()]
                        break

            query_uses_sum = any(c.has_sum_aggregate for c in all_cores)
            if amt_col is not None and base_table_row_count > 0 and (
                float_storage_or_cast_detected or query_uses_sum
            ):
                q_tbl = _quote_ident(base_table_name)
                ccy_sel = _quote_ident(ccy_col) if ccy_col else f"'{cfg.default_currency}'"
                exact_src_col = control_col or amt_col
                _, raw_exact_rows = runner.execute_query(
                    f"SELECT {ccy_sel}, {_quote_ident(exact_src_col)} FROM {q_tbl}"
                )
                exact_totals = _sum_rows_by_currency(
                    raw_exact_rows,
                    ccy_idx=0,
                    amt_idx=1,
                    default_currency=cfg.default_currency,
                )
                _, sql_sum_rows = runner.execute_query(
                    f"SELECT {ccy_sel}, SUM(CAST({_quote_ident(amt_col)} AS REAL)) "
                    f"FROM {q_tbl} GROUP BY {ccy_sel}"
                )
                for sr in sql_sum_rows:
                    s_ccy = str(sr[0]).strip().upper() if sr[0] not in (None, "") else cfg.default_currency
                    if sr[1] is None:
                        continue
                    sql_dec = Decimal.from_float(float(sr[1]))
                    exact_dec = exact_totals.get(s_ccy, Decimal("0"))
                    delta = sql_dec - exact_dec
                    if delta != 0:
                        float_drift[s_ccy] = delta

            # Also inspect returned Python float cells directly on SUM queries (filtered scope)
            if query_uses_sum and ret_amt_idx is not None:
                for r in ret_rows:
                    cell = r[ret_amt_idx]
                    if isinstance(cell, float):
                        # Compare full IEEE-754 value vs shortest decimal string
                        exact_from_fp = Decimal.from_float(cell)
                        short_dec = Decimal(str(cell))
                        if exact_from_fp != short_dec:
                            r_ccy = (
                                str(r[ret_ccy_idx]).strip().upper()
                                if (ret_ccy_idx is not None and r[ret_ccy_idx] not in (None, ""))
                                else cfg.default_currency
                            )
                            float_drift.setdefault(r_ccy, exact_from_fp - short_dec)

            if (
                float_cast_detected
                or bool(float_drift)
                or (cfg.strict_no_float_columns and float_storage_detected)
            ):
                reasons: list[str] = []
                if float_cast_detected:
                    reasons.append(f"AST float cast ({', '.join(lbl for _, _, lbl in ast_float_casts)})")
                if float_storage_detected:
                    reasons.append(
                        f"REAL/FLOAT storage on '{base_table_name}.{amt_col}' (declared='{declared_amt_type}')"
                    )
                if float_drift:
                    reasons.append(f"IEEE-754 binary64 SUM drift={_decimal_map_strings(float_drift)}")
                violations.append(
                    SQLProofViolation(
                        code="SQL_FLOAT_DRIFT_DETECTED",
                        severity="HIGH",
                        message=f"IEEE-754 binary float hazard detected: {'; '.join(reasons)}",
                        amount_delta_by_currency=_decimal_map_strings(float_drift),
                        details={
                            "float_cast_detected": float_cast_detected,
                            "float_storage_detected": float_storage_detected,
                            "declared_type": declared_amt_type,
                        },
                    )
                )

            # ── Proof 4A: WHERE Three-Valued Logic NULL-Predicate Trap ───────
            null_dropped_row_count = 0
            null_dropped_amounts: dict[str, Decimal] = {}
            all_null_traps = [t for c in all_cores for t in c.null_traps]
            if all_null_traps:
                base_untrunc_sql = _build_untruncated_sql(norm_sql, truncs)
                # Baseline rows for NULL comparison (untruncated)
                if truncs:
                    nu_cols, nu_rows = runner.execute_query(base_untrunc_sql, params)
                    nu_amts = _sum_rows_by_currency(
                        nu_rows,
                        ccy_idx=_col_index(nu_cols, cfg.currency_column),
                        amt_idx=_find_money_col_index(nu_cols, cfg.amount_column),
                        default_currency=cfg.default_currency,
                    )
                else:
                    nu_rows = ret_rows
                    nu_amts = returned_amounts

                # Rewrite traps against norm_sql first, then strip truncations cleanly
                repaired_raw = _rewrite_null_traps(norm_sql, all_null_traps)
                if truncs:
                    # Re-parse repaired_raw to strip any truncation safely without offset drift
                    rep_ast, rep_norm = parse_select_ast(repaired_raw)
                    repaired_sql = _build_untruncated_sql(rep_norm, _collect_truncations(rep_ast))
                else:
                    repaired_sql = repaired_raw
                nr_cols, nr_rows = runner.execute_query(repaired_sql, params)
                nr_amts = _sum_rows_by_currency(
                    nr_rows,
                    ccy_idx=_col_index(nr_cols, cfg.currency_column),
                    amt_idx=_find_money_col_index(nr_cols, cfg.amount_column),
                    default_currency=cfg.default_currency,
                )
                null_dropped_row_count = max(0, len(nr_rows) - len(nu_rows))
                null_dropped_amounts = _subtract_currency_maps(nr_amts, nu_amts)
                if null_dropped_row_count > cfg.max_omitted_rows or any(
                    abs(v) > cfg.max_omitted_amount for v in null_dropped_amounts.values()
                ):
                    trap_kinds = sorted({t.kind for t in all_null_traps})
                    violations.append(
                        SQLProofViolation(
                            code="SQL_NULL_PREDICATE_DROP",
                            severity="CRITICAL",
                            message=(
                                f"Three-valued SQL NULL predicate ({', '.join(trap_kinds)}) silently dropped "
                                f"{null_dropped_row_count} row(s) "
                                f"(dropped_amounts={_decimal_map_strings(null_dropped_amounts)})"
                            ),
                            omitted_rows=null_dropped_row_count,
                            amount_delta_by_currency=_decimal_map_strings(null_dropped_amounts),
                            details={"trap_kinds": trap_kinds},
                        )
                    )

            # ── Proof 4B: Temporal Window Cut-Off Omission ───────────────────
            temporal_omitted_row_count = 0
            temporal_omitted_amounts: dict[str, Decimal] = {}
            time_cols_lower = frozenset(
                c.lower() for c in (cfg.event_time_column, cfg.posted_time_column) if c
            )
            has_expected_window = (
                cfg.expected_window_start_utc is not None or cfg.expected_window_end_utc is not None
            )
            temporal_conjuncts: list[tuple[SelectCore, WhereConjunct]] = []
            for core in all_cores:
                for conj in core.where_conjuncts:
                    if _is_temporal_conjunct(conj, time_cols_lower):
                        temporal_conjuncts.append((core, conj))

            should_check_temporal = has_expected_window or (
                cfg.check_undeclared_temporal_cutoff
                and bool(temporal_conjuncts)
                and returned_row_count > 0
            )
            if should_check_temporal and (evt_col is not None or post_col is not None):
                t_col = evt_col or post_col
                assert t_col is not None
                # Compare agent untruncated rows against expected window (or full temporal span)
                if temporal_conjuncts:
                    # Replace temporal predicates with expected window or 1=1
                    win_parts: list[str] = []
                    if cfg.expected_window_start_utc is not None:
                        w_start_iso = parse_utc_timestamp(cfg.expected_window_start_utc).isoformat()
                        win_parts.append(f"{_quote_ident(t_col)} >= '{w_start_iso}'")
                    if cfg.expected_window_end_utc is not None:
                        w_end_iso = parse_utc_timestamp(cfg.expected_window_end_utc).isoformat()
                        win_parts.append(f"{_quote_ident(t_col)} <= '{w_end_iso}'")
                    # Use table qualifier from first temporal conjunct if present
                    first_core, first_conj = temporal_conjuncts[0]
                    t_edits: list[tuple[int, int, str]] = [
                        (tr.span[0], tr.span[1], "") for tr in truncs
                    ]
                    if win_parts:
                        # Qualify time column if base table has an alias in that core
                        base_src_t = next(
                            (
                                t
                                for t in first_core.tables
                                if t.table_name and t.table_name.lower() == base_table_name.lower()
                            ),
                            None,
                        )
                        qual_prefix = f"{_quote_ident(base_src_t.ref_name)}." if (base_src_t and base_src_t.alias) else ""
                        q_win_parts: list[str] = []
                        if cfg.expected_window_start_utc is not None:
                            q_win_parts.append(
                                f"{qual_prefix}{_quote_ident(t_col)} >= '{parse_utc_timestamp(cfg.expected_window_start_utc).isoformat()}'"
                            )
                        if cfg.expected_window_end_utc is not None:
                            q_win_parts.append(
                                f"{qual_prefix}{_quote_ident(t_col)} <= '{parse_utc_timestamp(cfg.expected_window_end_utc).isoformat()}'"
                            )
                        repl_first = f"({' AND '.join(q_win_parts)})"
                        t_edits.append((first_conj.span[0], first_conj.span[1], repl_first))
                        for _, extra_conj in temporal_conjuncts[1:]:
                            t_edits.append((extra_conj.span[0], extra_conj.span[1], "1 = 1"))
                    else:
                        for _, conj in temporal_conjuncts:
                            t_edits.append((conj.span[0], conj.span[1], "1 = 1"))

                    full_time_sql = _apply_span_edits(norm_sql, t_edits)
                    ft_cols, ft_rows = runner.execute_query(full_time_sql, params)
                    ft_amts = _sum_rows_by_currency(
                        ft_rows,
                        ccy_idx=_col_index(ft_cols, cfg.currency_column),
                        amt_idx=_find_money_col_index(ft_cols, cfg.amount_column),
                        default_currency=cfg.default_currency,
                    )
                    # Compare strictly within expected window (so rows outside expected window cannot mask omissions inside it)
                    obs_in_win_count = untruncated_row_count
                    obs_in_win_amts = untruncated_amounts
                    if has_expected_window:
                        w_s = parse_utc_timestamp(cfg.expected_window_start_utc) if cfg.expected_window_start_utc else None
                        w_e = parse_utc_timestamp(cfg.expected_window_end_utc) if cfg.expected_window_end_utc else None
                        untime_edits = [(tr.span[0], tr.span[1], "") for tr in truncs] + [
                            (c.span[0], c.span[1], "1 = 1") for _, c in temporal_conjuncts
                        ]
                        ut_cols, ut_rows = runner.execute_query(_apply_span_edits(norm_sql, untime_edits), params)
                        ut_time_idx = _col_index(ut_cols, t_col)
                        if ut_time_idx is not None:
                            in_win_rows: list[tuple[Any, ...]] = []
                            for r in ut_rows:
                                raw_t = r[ut_time_idx]
                                if raw_t is None:
                                    continue
                                try:
                                    dt = parse_utc_timestamp(str(raw_t))
                                except CanonicalError:
                                    continue
                                if (w_s is None or dt >= w_s) and (w_e is None or dt <= w_e):
                                    in_win_rows.append(r)
                            ft_rows = in_win_rows
                            ft_amts = _sum_rows_by_currency(
                                ft_rows,
                                ccy_idx=_col_index(ut_cols, cfg.currency_column),
                                amt_idx=_find_money_col_index(ut_cols, cfg.amount_column),
                                default_currency=cfg.default_currency,
                            )
                        # Also scope agent's untruncated rows strictly to [w_s, w_e]
                        ag_cols_t, ag_rows_t = (
                            runner.execute_query(_build_untruncated_sql(norm_sql, truncs), params)
                            if truncs
                            else (ret_cols, ret_rows)
                        )
                        ag_time_idx = _col_index(ag_cols_t, t_col)
                        if ag_time_idx is not None:
                            ag_in_win: list[tuple[Any, ...]] = []
                            for r in ag_rows_t:
                                raw_t = r[ag_time_idx]
                                if raw_t is None:
                                    continue
                                try:
                                    dt = parse_utc_timestamp(str(raw_t))
                                except CanonicalError:
                                    continue
                                if (w_s is None or dt >= w_s) and (w_e is None or dt <= w_e):
                                    ag_in_win.append(r)
                            obs_in_win_count = len(ag_in_win)
                            obs_in_win_amts = _sum_rows_by_currency(
                                ag_in_win,
                                ccy_idx=_col_index(ag_cols_t, cfg.currency_column),
                                amt_idx=_find_money_col_index(ag_cols_t, cfg.amount_column),
                                default_currency=cfg.default_currency,
                            )

                    temporal_omitted_row_count = max(0, len(ft_rows) - obs_in_win_count)
                    temporal_omitted_amounts = _subtract_currency_maps(ft_amts, obs_in_win_amts)
                    if temporal_omitted_row_count > cfg.max_omitted_rows or any(
                        abs(v) > cfg.max_omitted_amount for v in temporal_omitted_amounts.values()
                    ):
                        violations.append(
                            SQLProofViolation(
                                code="SQL_TEMPORAL_CUTOFF_OMISSION",
                                severity="HIGH",
                                message=(
                                    f"Temporal WHERE predicate narrowed out {temporal_omitted_row_count} "
                                    f"row(s) of activity (omitted_amounts={_decimal_map_strings(temporal_omitted_amounts)})"
                                ),
                                omitted_rows=temporal_omitted_row_count,
                                amount_delta_by_currency=_decimal_map_strings(temporal_omitted_amounts),
                                details={
                                    "expected_window_start_utc": cfg.expected_window_start_utc,
                                    "expected_window_end_utc": cfg.expected_window_end_utc,
                                },
                            )
                        )

            # ── Proof 4C: Silent Deduplication (SELECT DISTINCT / UNION) & HAVING Omission ─
            dedup_or_having_omitted_row_count = 0
            dedup_or_having_omitted_amounts: dict[str, Decimal] = {}
            if not cfg.allow_dedup_or_having_filtering:
                # 4C-1: SELECT DISTINCT omitting primary key collapses identical structuring wires
                distinct_spans = [
                    c.distinct_span for c in all_cores if c.distinct_span is not None
                ]
                if (
                    distinct_spans
                    and not any_join_neutralized_by_distinct
                    and fanout_extra_rows == 0
                ):
                    all_edits = list(base_trunc_strip_edits) + [
                        (sp[0], sp[1], "") for sp in distinct_spans
                    ]
                    all_sql = _apply_span_edits(norm_sql, all_edits)
                    da_cols, da_rows = runner.execute_query(all_sql, params)
                    da_amts = _sum_rows_by_currency(
                        da_rows,
                        ccy_idx=_col_index(da_cols, cfg.currency_column),
                        amt_idx=_find_money_col_index(da_cols, cfg.amount_column),
                        default_currency=cfg.default_currency,
                    )
                    d_rows_diff = max(0, len(da_rows) - len(untruncated_rows))
                    d_amts_diff = _subtract_currency_maps(da_amts, untruncated_amounts)
                    if (
                        (d_rows_diff > cfg.max_omitted_rows and (ret_amt_idx is not None or bool(d_amts_diff)))
                        or any(abs(v) > cfg.max_omitted_amount for v in d_amts_diff.values())
                    ):
                        dedup_or_having_omitted_row_count += d_rows_diff
                        for ccy, amt in d_amts_diff.items():
                            dedup_or_having_omitted_amounts[ccy] = (
                                dedup_or_having_omitted_amounts.get(ccy, Decimal("0")) + amt
                            )
                        violations.append(
                            SQLProofViolation(
                                code="SQL_DEDUP_OR_HAVING_OMISSION",
                                severity="CRITICAL",
                                message=(
                                    f"SELECT DISTINCT (omitting primary key) silently collapsed {d_rows_diff} "
                                    f"duplicate-amount row(s) (omitted_amounts={_decimal_map_strings(d_amts_diff)})"
                                ),
                                omitted_rows=d_rows_diff,
                                amount_delta_by_currency=_decimal_map_strings(d_amts_diff),
                                details={"mechanism": "SELECT_DISTINCT"},
                            )
                        )

                # 4C-2: Deduplicating UNION (vs UNION ALL) collapses identical structuring transfers
                dedup_union_spans = _collect_dedup_union_spans(ast)
                if dedup_union_spans:
                    ua_edits = list(base_trunc_strip_edits) + [
                        (sp[0], sp[1], "UNION ALL") for sp in dedup_union_spans
                    ]
                    ua_sql = _apply_span_edits(norm_sql, ua_edits)
                    ua_cols, ua_rows = runner.execute_query(ua_sql, params)
                    ua_amts = _sum_rows_by_currency(
                        ua_rows,
                        ccy_idx=_col_index(ua_cols, cfg.currency_column),
                        amt_idx=_find_money_col_index(ua_cols, cfg.amount_column),
                        default_currency=cfg.default_currency,
                    )
                    u_rows_diff = max(0, len(ua_rows) - len(untruncated_rows))
                    u_amts_diff = _subtract_currency_maps(ua_amts, untruncated_amounts)
                    if u_rows_diff > cfg.max_omitted_rows or any(
                        abs(v) > cfg.max_omitted_amount for v in u_amts_diff.values()
                    ):
                        dedup_or_having_omitted_row_count += u_rows_diff
                        for ccy, amt in u_amts_diff.items():
                            dedup_or_having_omitted_amounts[ccy] = (
                                dedup_or_having_omitted_amounts.get(ccy, Decimal("0")) + amt
                            )
                        violations.append(
                            SQLProofViolation(
                                code="SQL_DEDUP_OR_HAVING_OMISSION",
                                severity="CRITICAL",
                                message=(
                                    f"Deduplicating UNION (instead of UNION ALL) silently collapsed {u_rows_diff} "
                                    f"row(s) (omitted_amounts={_decimal_map_strings(u_amts_diff)})"
                                ),
                                omitted_rows=u_rows_diff,
                                amount_delta_by_currency=_decimal_map_strings(u_amts_diff),
                                details={"mechanism": "UNION_DEDUP"},
                            )
                        )

                # 4C-3: GROUP BY ... HAVING bucket suppression
                having_spans = [c.having_span for c in all_cores if c.having_span is not None]
                if having_spans:
                    nh_edits = list(base_trunc_strip_edits) + [
                        (sp[0], sp[1], "") for sp in having_spans
                    ]
                    nh_sql = _apply_span_edits(norm_sql, nh_edits)
                    nh_cols, nh_rows = runner.execute_query(nh_sql, params)
                    nh_amts = _sum_rows_by_currency(
                        nh_rows,
                        ccy_idx=_col_index(nh_cols, cfg.currency_column),
                        amt_idx=_find_money_col_index(nh_cols, cfg.amount_column),
                        default_currency=cfg.default_currency,
                    )
                    h_rows_diff = max(0, len(nh_rows) - len(untruncated_rows))
                    h_amts_diff = _subtract_currency_maps(nh_amts, untruncated_amounts)
                    if h_rows_diff > cfg.max_omitted_rows or any(
                        abs(v) > cfg.max_omitted_amount for v in h_amts_diff.values()
                    ):
                        dedup_or_having_omitted_row_count += h_rows_diff
                        for ccy, amt in h_amts_diff.items():
                            dedup_or_having_omitted_amounts[ccy] = (
                                dedup_or_having_omitted_amounts.get(ccy, Decimal("0")) + amt
                            )
                        violations.append(
                            SQLProofViolation(
                                code="SQL_DEDUP_OR_HAVING_OMISSION",
                                severity="CRITICAL",
                                message=(
                                    f"GROUP BY ... HAVING silently suppressed {h_rows_diff} aggregate "
                                    f"group(s) (omitted_amounts={_decimal_map_strings(h_amts_diff)})"
                                ),
                                omitted_rows=h_rows_diff,
                                amount_delta_by_currency=_decimal_map_strings(h_amts_diff),
                                details={"mechanism": "HAVING_GROUP_DROP"},
                            )
                        )

            # ── Proof 5: Jane Street "Clean Too Good" Epistemic Anomaly Monitor ─
            latest_event_at_utc: str | None = None
            feed_lag_seconds: str | None = None
            t_fresh_col = evt_col or post_col
            if t_fresh_col is not None and base_table_row_count > 0:
                _, max_t_rows = runner.execute_query(
                    f"SELECT MAX({_quote_ident(t_fresh_col)}) FROM {_quote_ident(base_table_name)}"
                )
                if max_t_rows and max_t_rows[0][0] is not None:
                    raw_max_t = str(max_t_rows[0][0])
                    try:
                        latest_event_at_utc = parse_utc_timestamp(raw_max_t).isoformat()
                    except CanonicalError:
                        latest_event_at_utc = raw_max_t

            # 5A. Zero-row "Clean Too Good" anomaly on non-empty base table
            if cfg.check_clean_too_good_zero_rows and returned_row_count == 0 and base_table_row_count > 0:
                hints: list[str] = []
                if _SLASH_DATE_RE.search(norm_sql):
                    hints.append("slash-delimited date literal ('YYYY/MM/DD') mismatches ISO-8601 ('YYYY-MM-DD')")
                if _LOWER_CURRENCY_RE.search(norm_sql):
                    hints.append("lowercase currency literal mismatches uppercase ISO-4217 code")
                hint_suffix = f" ({'; '.join(hints)})" if hints else ""
                violations.append(
                    SQLProofViolation(
                        code="SQL_CLEAN_TOO_GOOD_ZERO_ROWS",
                        severity="CRITICAL",
                        message=(
                            f"Jane Street 'Clean Too Good' alert: query returned 0 rows while base table "
                            f"'{base_table_name}' contains {base_table_row_count} row(s){hint_suffix}"
                        ),
                        omitted_rows=base_table_row_count,
                        details={"base_table_row_count": base_table_row_count, "hints": hints},
                    )
                )

            # 5B. EpistemicBaseline: Stale Feed & Collapsed Volume/Row Ratio
            baseline = cfg.epistemic_baseline
            if baseline is not None:
                if (
                    baseline.reference_now_utc is not None
                    and baseline.max_feed_staleness_seconds is not None
                ):
                    ref_dt = parse_utc_timestamp(baseline.reference_now_utc)
                    if latest_event_at_utc is None:
                        violations.append(
                            SQLProofViolation(
                                code="SQL_STALE_FEED_ANOMALY",
                                severity="CRITICAL",
                                message=(
                                    f"Upstream ETL feed stale/empty: no valid '{t_fresh_col}' timestamps found "
                                    f"in '{base_table_name}'"
                                ),
                                details={"max_feed_staleness_seconds": baseline.max_feed_staleness_seconds},
                            )
                        )
                    else:
                        latest_dt = parse_utc_timestamp(latest_event_at_utc)
                        lag_td = ref_dt - latest_dt
                        lag_us = (lag_td.days * 86_400 + lag_td.seconds) * 1_000_000 + lag_td.microseconds
                        lag_dec = Decimal(lag_us) / Decimal(1_000_000)
                        feed_lag_seconds = decimal_string(lag_dec)
                        if lag_dec > Decimal(baseline.max_feed_staleness_seconds):
                            violations.append(
                                SQLProofViolation(
                                    code="SQL_STALE_FEED_ANOMALY",
                                    severity="CRITICAL",
                                    message=(
                                        f"Upstream ETL feed lag ({feed_lag_seconds}s) exceeds maximum "
                                        f"allowed staleness ({baseline.max_feed_staleness_seconds}s); "
                                        f"latest={latest_event_at_utc}, ref_now={ref_dt.isoformat()}"
                                    ),
                                    details={
                                        "feed_lag_seconds": feed_lag_seconds,
                                        "max_feed_staleness_seconds": baseline.max_feed_staleness_seconds,
                                        "latest_event_at_utc": latest_event_at_utc,
                                    },
                                )
                            )

                collapse_reasons: list[str] = []
                collapse_deltas: dict[str, Decimal] = {}
                if baseline.expected_min_rows > 0 and returned_row_count < baseline.expected_min_rows:
                    collapse_reasons.append(
                        f"returned_rows={returned_row_count} < expected_min_rows={baseline.expected_min_rows}"
                    )
                if baseline.min_row_ratio_vs_base_table is not None and base_table_row_count > 0:
                    min_ratio = Decimal(baseline.min_row_ratio_vs_base_table)
                    obs_ratio = Decimal(returned_row_count) / Decimal(base_table_row_count)
                    if obs_ratio < min_ratio:
                        collapse_reasons.append(
                            f"row_ratio={decimal_string(obs_ratio.quantize(Decimal('0.0001')))} < min_ratio={baseline.min_row_ratio_vs_base_table}"
                        )
                for ccy, min_vol_str in sorted(baseline.expected_min_volume_by_currency.items()):
                    min_vol = Decimal(min_vol_str)
                    obs_vol = returned_amounts.get(ccy.upper(), Decimal("0"))
                    if obs_vol < min_vol:
                        collapse_reasons.append(
                            f"{ccy.upper()} volume={decimal_string(obs_vol)} < expected_min={min_vol_str}"
                        )
                        collapse_deltas[ccy.upper()] = min_vol - obs_vol

                if collapse_reasons:
                    violations.append(
                        SQLProofViolation(
                            code="SQL_COLLAPSED_VOLUME_ANOMALY",
                            severity="HIGH",
                            message=f"Jane Street 'Clean Too Good' collapsed volume/coverage: {'; '.join(collapse_reasons)}",
                            omitted_rows=max(0, baseline.expected_min_rows - returned_row_count),
                            amount_delta_by_currency=_decimal_map_strings(collapse_deltas),
                            details={"reasons": collapse_reasons},
                        )
                    )

            status: CertificateStatus = "VERIFIED" if not violations else "FAILED"
            return _build_certificate(
                status=status,
                audited_at_utc=audit_ts,
                dialect=runner.dialect,
                query_sha256=query_sha,
                warehouse_schema_digest=schema_digest,
                base_table=base_table_name,
                pk_column=pk_col,
                returned_row_count=returned_row_count,
                untruncated_row_count=untruncated_row_count,
                omitted_row_count=omitted_row_count,
                base_table_row_count=base_table_row_count,
                distinct_base_pk_count=distinct_base_pk_count,
                dropped_pk_count=dropped_pk_count,
                fanout_extra_rows=fanout_extra_rows,
                null_dropped_row_count=null_dropped_row_count,
                temporal_omitted_row_count=temporal_omitted_row_count,
                dedup_or_having_omitted_row_count=dedup_or_having_omitted_row_count,
                returned_amount_by_currency=returned_amounts,
                untruncated_amount_by_currency=untruncated_amounts,
                omitted_amount_by_currency=omitted_amounts,
                dropped_amount_by_currency=dropped_amounts,
                inflated_amount_delta_by_currency=inflated_deltas,
                float_drift_by_currency=float_drift,
                null_dropped_amount_by_currency=null_dropped_amounts,
                temporal_omitted_amount_by_currency=temporal_omitted_amounts,
                dedup_or_having_omitted_amount_by_currency=dedup_or_having_omitted_amounts,
                result_set_mode=result_set_mode,
                result_set_digest=result_set_digest,
                limit_clause_detected=limit_clause_detected,
                float_storage_or_cast_detected=float_storage_or_cast_detected,
                latest_event_at_utc=latest_event_at_utc,
                feed_lag_seconds=feed_lag_seconds,
                violations=violations,
                signer=signer,
            )

        except _ExecutionBudgetExceeded as exc:
            return _build_certificate(
                status="INCOMPLETE_FAIL_CLOSED",
                audited_at_utc=audit_ts,
                dialect=runner.dialect,
                query_sha256=query_sha,
                warehouse_schema_digest=schema_digest,
                base_table=base_table_name,
                pk_column=pk_col,
                limit_clause_detected=limit_clause_detected,
                violations=[
                    SQLProofViolation(
                        code="SQL_EXECUTION_BUDGET_EXCEEDED",
                        severity="CRITICAL",
                        message=str(exc),
                        details={"max_vm_steps": cfg.max_vm_steps},
                    )
                ],
                signer=signer,
            )
        except _AuthorizerDenied as exc:
            return _build_certificate(
                status="FAILED",
                audited_at_utc=audit_ts,
                dialect=runner.dialect,
                query_sha256=query_sha,
                warehouse_schema_digest=schema_digest,
                base_table=base_table_name,
                pk_column=pk_col,
                limit_clause_detected=limit_clause_detected,
                violations=[
                    SQLProofViolation(
                        code="SQL_FORBIDDEN_DML_OR_DDL",
                        severity="CRITICAL",
                        message=str(exc),
                    )
                ],
                signer=signer,
            )
        except (sqlite3.DatabaseError, _SQLParseFailure, Exception) as exc:
            return _build_certificate(
                status="INCOMPLETE_FAIL_CLOSED",
                audited_at_utc=audit_ts,
                dialect=runner.dialect,
                query_sha256=query_sha,
                warehouse_schema_digest=schema_digest,
                base_table=base_table_name,
                pk_column=pk_col,
                limit_clause_detected=limit_clause_detected,
                violations=[
                    SQLProofViolation(
                        code="SQL_UNVERIFIABLE_COMPLEX_QUERY",
                        severity="CRITICAL",
                        message=f"Fail-closed warehouse execution error: {type(exc).__name__}: {exc}",
                    )
                ],
                signer=signer,
            )


# ── Stage 5: Pure-Python Independent Relational Algebra Oracle (SQL-DRT) ─────


@dataclass(frozen=True)
class RelationalAuditSpec:
    """Pure-Python relational specification for differential randomized testing (`SQL-DRT`)."""

    transactions: tuple[Mapping[str, Any], ...]
    accounts: tuple[Mapping[str, Any], ...] = ()
    relationships: tuple[Mapping[str, Any], ...] = ()
    join_mode: Literal["NONE", "INNER_ACCOUNTS", "LEFT_ACCOUNTS", "LEFT_RELATIONSHIPS"] = "NONE"
    exclude_status_value: str | None = None
    null_safe_status_filter: bool = False
    limit: int | None = None
    offset: int = 0
    default_currency: str = "USD"


@dataclass(frozen=True)
class RelationalOracleResult:
    """Exact pure-Python set/bag relational algebra ground truth independent of SQLite."""

    returned_row_count: int
    untruncated_row_count: int
    omitted_row_count: int
    distinct_base_pk_count: int
    dropped_pk_count: int
    fanout_extra_rows: int
    null_dropped_row_count: int
    returned_amount_by_currency: dict[str, str]
    untruncated_amount_by_currency: dict[str, str]
    omitted_amount_by_currency: dict[str, str]
    dropped_amount_by_currency: dict[str, str]
    inflated_amount_delta_by_currency: dict[str, str]
    null_dropped_amount_by_currency: dict[str, str]


def _oracle_sum(rows: Sequence[Mapping[str, Any]], default_currency: str) -> dict[str, Decimal]:
    buckets: dict[str, list[Decimal]] = {}
    for r in rows:
        amt = _parse_exact_decimal(r.get("amount"))
        if amt is None:
            continue
        raw_c = r.get("currency")
        ccy = str(raw_c).strip().upper() if raw_c not in (None, "") else default_currency
        buckets.setdefault(ccy, []).append(amt)
    return {ccy: exact_sum(vals) for ccy, vals in sorted(buckets.items())}


def evaluate_relational_spec_exact(spec: RelationalAuditSpec) -> RelationalOracleResult:
    """Evaluate a `RelationalAuditSpec` purely in Python with Kleene 3VL & exact Decimal bags."""
    sorted_txs = sorted(spec.transactions, key=lambda r: str(r["id"]))

    # 1. Kleene 3VL status filter vs. NULL-safe complement
    null_dropped_rows: list[Mapping[str, Any]] = []
    filtered_txs: list[Mapping[str, Any]] = []
    if spec.exclude_status_value is not None:
        for tx in sorted_txs:
            st = tx.get("status")
            if st is None:
                if spec.null_safe_status_filter:
                    filtered_txs.append(tx)
                else:
                    null_dropped_rows.append(tx)
            elif str(st) != spec.exclude_status_value:
                filtered_txs.append(tx)
    else:
        filtered_txs = list(sorted_txs)

    # 2. Bipartite join semantics (INNER / LEFT / 1:N relationships)
    acct_ids = {str(a["id"]) for a in spec.accounts}
    rels_by_acct: dict[str, list[Mapping[str, Any]]] = {}
    for rel in spec.relationships:
        rels_by_acct.setdefault(str(rel["account_id"]), []).append(rel)

    joined_rows: list[Mapping[str, Any]] = []
    dropped_txs: list[Mapping[str, Any]] = []
    surviving_distinct_txs: list[Mapping[str, Any]] = []

    if spec.join_mode == "NONE":
        joined_rows = list(filtered_txs)
        surviving_distinct_txs = list(filtered_txs)
    elif spec.join_mode == "INNER_ACCOUNTS":
        for tx in filtered_txs:
            if str(tx.get("target_account_id")) in acct_ids:
                joined_rows.append(tx)
                surviving_distinct_txs.append(tx)
            else:
                dropped_txs.append(tx)
    elif spec.join_mode == "LEFT_ACCOUNTS":
        joined_rows = list(filtered_txs)
        surviving_distinct_txs = list(filtered_txs)
    elif spec.join_mode == "LEFT_RELATIONSHIPS":
        for tx in filtered_txs:
            surviving_distinct_txs.append(tx)
            matches = rels_by_acct.get(str(tx.get("source_account_id")), [])
            if not matches:
                joined_rows.append(tx)
            else:
                for _ in matches:
                    joined_rows.append(tx)

    # 3. Truncation slice (LIMIT / OFFSET)
    untruncated = list(joined_rows)
    if spec.limit is not None:
        returned = untruncated[spec.offset : spec.offset + max(0, spec.limit)]
    else:
        returned = untruncated[spec.offset :] if spec.offset > 0 else list(untruncated)

    ret_sum = _oracle_sum(returned, spec.default_currency)
    untrunc_sum = _oracle_sum(untruncated, spec.default_currency)
    omit_sum = _subtract_currency_maps(untrunc_sum, ret_sum)
    drop_sum = _oracle_sum(dropped_txs, spec.default_currency)
    dist_sum = _oracle_sum(surviving_distinct_txs, spec.default_currency)
    infl_sum = _subtract_currency_maps(untrunc_sum, dist_sum)
    null_drop_sum = _oracle_sum(null_dropped_rows, spec.default_currency)

    return RelationalOracleResult(
        returned_row_count=len(returned),
        untruncated_row_count=len(untruncated),
        omitted_row_count=max(0, len(untruncated) - len(returned)),
        distinct_base_pk_count=len(surviving_distinct_txs),
        dropped_pk_count=len(dropped_txs),
        fanout_extra_rows=max(0, len(joined_rows) - len(surviving_distinct_txs)),
        null_dropped_row_count=len(null_dropped_rows),
        returned_amount_by_currency=_decimal_map_strings(ret_sum),
        untruncated_amount_by_currency=_decimal_map_strings(untrunc_sum),
        omitted_amount_by_currency=_decimal_map_strings(omit_sum),
        dropped_amount_by_currency=_decimal_map_strings(drop_sum),
        inflated_amount_delta_by_currency=_decimal_map_strings(infl_sum),
        null_dropped_amount_by_currency=_decimal_map_strings(null_drop_sum),
    )
