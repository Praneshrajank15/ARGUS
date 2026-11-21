"""Tests for RFC-8785 canonicalization, exact Decimal arithmetic, ledger semantics, and CSV intake."""
from __future__ import annotations

import csv
import io
from decimal import Decimal

import pytest

from argus_verify.adapters.csv_intake import REQUIRED_HEADERS, load_canonical_csv_bytes
from argus_verify.canonical import (
    CanonicalError,
    canonical_json,
    decimal_string,
    exact_sum,
    parse_positive_money,
    parse_utc_timestamp,
)
from argus_verify.ledger import CanonicalLedger, LedgerError


def _csv_bytes(kind: str, rows: list[dict[str, str]], extra_cols: tuple[str, ...] = ()) -> bytes:
    cols = list(REQUIRED_HEADERS[kind]) + list(extra_cols)
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for row in rows:
        writer.writerow({c: row.get(c, "") for c in cols})
    return buf.getvalue().encode("utf-8")


def test_canonical_json_rejects_floats_and_decimals_and_sorts_keys():
    b1 = canonical_json({"b": "1", "a": {"d": 2, "c": "3.14"}})
    b2 = canonical_json({"a": {"c": "3.14", "d": 2}, "b": "1"})
    assert b1 == b2
    assert b1 == b'{"a":{"c":"3.14","d":2},"b":"1"}'

    with pytest.raises(CanonicalError, match="float"):
        canonical_json({"amount": 9500.25})
    with pytest.raises(CanonicalError, match="Decimal"):
        canonical_json({"amount": Decimal("9500.25")})


def test_exact_decimal_precision_beyond_default_28_digits():
    huge = Decimal("12345678901234567890.1234567891")
    tiny = Decimal("0.0000000009")
    total = exact_sum([huge, tiny])
    assert decimal_string(total) == "12345678901234567890.12345679"
    assert decimal_string(parse_positive_money("9500.5000")) == "9500.5"
    with pytest.raises(CanonicalError):
        parse_positive_money("0")
    with pytest.raises(CanonicalError):
        parse_positive_money("-10")
    with pytest.raises(CanonicalError):
        parse_utc_timestamp("2025-01-01T10:00:00")  # naive timestamp rejected


def test_double_posting_collapse_reversal_exclusion_and_temporal_ownership():
    ledger = CanonicalLedger.build(
        namespace="us_bank",
        entities=[
            {"id": "E1", "entity_type": "BUSINESS", "name": "Alpha LLC"},
            {"id": "E2", "entity_type": "PERSON", "name": "Future Owner"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER",
             "valid_from": "2024-01-01T00:00:00Z", "valid_to": "2025-02-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A1", "role": "OWNER",
             "valid_from": "2025-02-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[
            # Paired DEBIT + CREDIT legs -> collapse to PG-1
            {"id": "TX-DR", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.00", "currency": "USD", "event_at": "2025-01-15T10:00:00Z",
             "posted_at": "2025-01-15T10:00:00Z", "posting_group_id": "PG-1", "posting_leg": "DEBIT"},
            {"id": "TX-CR", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.00", "currency": "USD", "event_at": "2025-01-15T10:00:00Z",
             "posted_at": "2025-01-15T10:00:00Z", "posting_group_id": "PG-1", "posting_leg": "CREDIT"},
            # Reversed original + reversal
            {"id": "TX-ORIG", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "5000.00", "currency": "USD", "event_at": "2025-01-16T10:00:00Z", "posted_at": "2025-01-16T10:00:00Z"},
            {"id": "TX-REV", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
             "amount": "5000.00", "currency": "USD", "event_at": "2025-01-16T11:00:00Z", "posted_at": "2025-01-16T11:00:00Z",
             "related_event_id": "TX-ORIG"},
            # Pending event
            {"id": "TX-PEND", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "2000.00", "currency": "USD", "event_at": "2025-01-17T10:00:00Z", "posted_at": "2025-01-17T10:00:00Z",
             "status": "PENDING"},
        ],
    )

    assert "PG-1" in ledger.transactions
    assert ledger.transactions["PG-1"].posting_leg == "PAIRED"
    assert ledger.eligibility("PG-1") == (True, None)
    assert ledger.eligibility("TX-DR") == (False, "COLLAPSED_DOUBLE_POSTING_LEG:PG-1")
    assert ledger.eligibility("TX-ORIG") == (False, "REVERSED_ORIGINAL_EVENT")
    assert ledger.eligibility("TX-REV") == (False, "REVERSAL_EVENT")
    assert ledger.eligibility("TX-PEND") == (False, "PENDING_EVENT")

    # Temporal ownership must never be retrospective
    assert ledger.owners_at("A1", parse_utc_timestamp("2025-01-15T10:00:00Z")) == ["E1"]
    assert ledger.owners_at("A1", parse_utc_timestamp("2025-02-01T00:00:00Z")) == ["E2"]


def test_mismatched_double_posting_legs_rejected():
    with pytest.raises(LedgerError, match="Conflicting amount"):
        CanonicalLedger.build(
            namespace="us_bank",
            entities=[],
            accounts=[
                {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
                {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
            ],
            relationships=[],
            transactions=[
                {"id": "DR", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                 "amount": "100.00", "currency": "USD", "event_at": "2025-01-01T00:00:00Z",
                 "posted_at": "2025-01-01T00:00:00Z", "posting_group_id": "PG-BAD", "posting_leg": "DEBIT"},
                {"id": "CR", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                 "amount": "101.00", "currency": "USD", "event_at": "2025-01-01T00:00:00Z",
                 "posted_at": "2025-01-01T00:00:00Z", "posting_group_id": "PG-BAD", "posting_leg": "CREDIT"},
            ],
        )


def test_csv_intake_reconciliation_reconciled_mismatch_and_unverified():
    files = {
        "entities": _csv_bytes("entities", [{"id": "E1", "entity_type": "BUSINESS", "name": "Acme"}]),
        "accounts": _csv_bytes("accounts", [
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ]),
        "relationships": _csv_bytes("relationships", [
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER",
             "valid_from": "2024-01-01T00:00:00Z", "valid_to": ""},
        ]),
        "transactions": _csv_bytes("transactions", [
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "9500.25", "currency": "USD", "event_at": "2025-01-02T10:00:00Z",
             "posted_at": "2025-01-02T10:00:00Z", "related_event_id": ""},
        ]),
    }

    unverified = load_canonical_csv_bytes(files, "bank_ns")
    assert unverified.reconciliation["status"] == "UNVERIFIED"
    assert len(unverified.source_files) == 4

    decl = {
        "namespace": "bank_ns",
        "kind": "transactions",
        "interval_start": "2025-01-01T00:00:00Z",
        "interval_end": "2025-01-03T00:00:00Z",
        "timezone": "UTC",
        "accounting_basis": "EVENT",
        "account_ids": [],
        "population": "ALL",
        "filters": {},
    }
    good_controls = {
        "declaration": decl,
        "upstream": {
            "origin": "INDEPENDENT_UPSTREAM",
            "system": "core_gl",
            "extract_id": "ext-20250102",
            "sha256": "a" * 64,
            "scope": decl,
            "row_count": 1,
            "gross_totals": {"USD": "9500.25"},
        },
    }
    reconciled = load_canonical_csv_bytes(files, "bank_ns", controls=good_controls)
    assert reconciled.reconciliation["status"] == "RECONCILED"

    bad_controls = {
        "declaration": decl,
        "upstream": {**good_controls["upstream"], "gross_totals": {"USD": "9500.26"}},
    }
    mismatch = load_canonical_csv_bytes(files, "bank_ns", controls=bad_controls)
    assert mismatch.reconciliation["status"] == "MISMATCH"
