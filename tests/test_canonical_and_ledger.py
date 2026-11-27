"""Tests for RFC-8785 canonicalization, exact Decimal arithmetic, ledger semantics, and CSV intake."""
from __future__ import annotations

import csv
import io
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from decimal import Decimal
from typing import Any

import pytest
from pydantic import ValidationError

from argus_verify.adapters.csv_intake import REQUIRED_HEADERS, load_canonical_csv_bytes
from argus_verify.canonical import (
    CanonicalError,
    canonical_json,
    decimal_string,
    exact_sum,
    parse_positive_money,
    parse_utc_timestamp,
    uuid7,
    uuid7_from_digest,
)
from argus_verify.completeness import CounterfactualPolicy, verify_disposition_claims_and_counterfactuals
from argus_verify.ledger import CanonicalLedger, LedgerError, LedgerIntegrityError, TransactionRecord
from argus_verify.proposer import FlowPathClaim, NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from argus_verify.verifier import verify_investigation


def _csv_bytes(kind: str, rows: list[dict[str, str]], extra_cols: tuple[str, ...] = ()) -> bytes:
    cols = list(REQUIRED_HEADERS[kind]) + list(extra_cols)
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for row in rows:
        writer.writerow({c: row.get(c, "") for c in cols})
    return buf.getvalue().encode("utf-8")


def test_canonical_json_rejects_floats_and_decimals_and_sorts_keys() -> None:
    b1 = canonical_json({"b": "1", "a": {"d": 2, "c": "3.14"}})
    b2 = canonical_json({"a": {"c": "3.14", "d": 2}, "b": "1"})
    assert b1 == b2
    assert b1 == b'{"a":{"c":"3.14","d":2},"b":"1"}'

    with pytest.raises(CanonicalError, match="float"):
        canonical_json({"amount": 9500.25})
    with pytest.raises(CanonicalError, match="Decimal"):
        canonical_json({"amount": Decimal("9500.25")})


def test_exact_decimal_precision_beyond_default_28_digits() -> None:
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


def test_double_posting_collapse_reversal_exclusion_and_temporal_ownership() -> None:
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


def test_mismatched_double_posting_legs_rejected() -> None:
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


def test_csv_intake_reconciliation_reconciled_mismatch_and_unverified() -> None:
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

    decl: dict[str, Any] = {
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
    good_upstream: dict[str, Any] = {
        "origin": "INDEPENDENT_UPSTREAM",
        "system": "core_gl",
        "extract_id": "ext-20250102",
        "sha256": "a" * 64,
        "scope": decl,
        "row_count": 1,
        "gross_totals": {"USD": "9500.25"},
    }
    good_controls: dict[str, Any] = {
        "declaration": decl,
        "upstream": good_upstream,
    }
    reconciled = load_canonical_csv_bytes(files, "bank_ns", controls=good_controls)
    assert reconciled.reconciliation["status"] == "RECONCILED"

    bad_controls: dict[str, Any] = {
        "declaration": decl,
        "upstream": {**good_upstream, "gross_totals": {"USD": "9500.26"}},
    }
    mismatch = load_canonical_csv_bytes(files, "bank_ns", controls=bad_controls)
    assert mismatch.reconciliation["status"] == "MISMATCH"


def test_rfc9562_uuid7_layout_monotonicity_and_digest_determinism() -> None:
    u_live = uuid.UUID(uuid7())
    assert u_live.version == 7
    assert u_live.variant == uuid.RFC_4122

    u_earlier = uuid7(timestamp_ms=1_764_000_000_000)
    u_later = uuid7(timestamp_ms=1_764_000_000_001)
    assert u_earlier[:13] < u_later[:13]
    assert (uuid.UUID(u_earlier).int >> 80) == 1_764_000_000_000

    digest_a = "ab" * 32
    digest_b = "cd" * 32
    d1 = uuid7_from_digest("2026-11-25T12:00:00Z", digest_a)
    d2 = uuid7_from_digest("2026-11-25T07:00:00-05:00", digest_a)
    d3 = uuid7_from_digest("2026-11-25T12:00:00Z", digest_b)
    assert d1 == d2
    assert d1 != d3
    assert uuid.UUID(d1).version == 7
    assert uuid.UUID(d1).variant == uuid.RFC_4122

    with pytest.raises(CanonicalError):
        uuid7(timestamp_ms=-1)
    with pytest.raises(CanonicalError):
        uuid7_from_digest(datetime(2026, 11, 25, 12, 0, 0), digest_a)  # naive datetime rejected


def test_bug1_penny_partial_reversal_preserves_net_exposure_and_full_split_reversals() -> None:
    ledger = CanonicalLedger.build(
        namespace="bug1_partial_reversal",
        entities=[
            {"id": "E1", "entity_type": "BUSINESS", "name": "Sender Corp"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Receiver LLC"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-BIG", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "95000.00", "currency": "USD",
                "event_at": "2026-05-01T10:00:00Z", "posted_at": "2026-05-01T10:00:00Z",
            },
            {
                "id": "TX-PENNY-REV", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                "amount": "0.01", "currency": "USD",
                "event_at": "2026-05-01T10:05:00Z", "posted_at": "2026-05-01T10:05:00Z",
                "related_event_id": "TX-BIG",
            },
        ],
    )
    # $0.01 partial reversal MUST NOT wipe out $95,000.00 wire
    assert ledger.eligibility("TX-BIG") == (True, None)
    assert ledger.eligibility("TX-PENNY-REV") == (False, "REVERSAL_EVENT")
    assert ledger.net_amount("TX-BIG") == Decimal("94999.99")
    assert ledger.reconciliation["observed"]["analysis_eligible_count"] == 1

    prop_net = ProposedInvestigation(
        case_id="CASE-PENNY-REV",
        subject_id="E1",
        cited_event_ids=["TX-BIG"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-NET",
                section="WHAT",
                statement="Net conserved USD wire exposure is 94999.99.",
                cited_event_ids=["TX-BIG"],
                currency="USD",
                claimed_total="94999.99",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="E1 (A1) and E2 (A2).",
            what="Wire TX-BIG net exposure USD 94999.99 after penny partial reversal.",
            where="Not provided in source records.",
            when="2026-05-01T10:00:00+00:00 UTC.",
            why="Suspicious transfer TX-BIG ($95,000.00 gross, $94,999.99 net).",
            how="Conserved ledger accounting.",
        ),
    )
    assert verify_investigation(prop_net, ledger).passed is True

    # Two split reversals summing to exact $95,000.00 DO fully reverse TX-BIG
    full_split_ledger = CanonicalLedger.build(
        namespace="split_full_rev",
        entities=[{"id": "E1", "entity_type": "BUSINESS", "name": "S"}, {"id": "E2", "entity_type": "BUSINESS", "name": "R"}],
        accounts=[{"id": "A1", "account_type": "CHECKING", "currency": "USD"}, {"id": "A2", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[],
        transactions=[
            {"id": "TX-BIG", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
             "amount": "95000.00", "currency": "USD", "event_at": "2026-05-01T10:00:00Z", "posted_at": "2026-05-01T10:00:00Z"},
            {"id": "TX-REV-1", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
             "amount": "50000.00", "currency": "USD", "event_at": "2026-05-01T11:00:00Z", "posted_at": "2026-05-01T11:00:00Z",
             "related_event_id": "TX-BIG"},
            {"id": "TX-REV-2", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
             "amount": "45000.00", "currency": "USD", "event_at": "2026-05-01T12:00:00Z", "posted_at": "2026-05-01T12:00:00Z",
             "related_event_id": "TX-BIG"},
        ],
    )
    assert full_split_ledger.eligibility("TX-BIG") == (False, "REVERSED_ORIGINAL_EVENT")
    assert full_split_ledger.net_amount("TX-BIG") == Decimal("0")


def test_m11_invalid_reversals_and_orphan_references_raise_ledger_integrity_error() -> None:
    base_accts = [
        {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
        {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        {"id": "A3", "account_type": "CHECKING", "currency": "EUR"},
    ]
    orig_tx = {
        "id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
        "amount": "1000.00", "currency": "USD",
        "event_at": "2026-05-01T10:00:00Z", "posted_at": "2026-05-01T10:00:00Z",
    }

    # 1. Orphan related_event_id
    with pytest.raises(LedgerIntegrityError, match="invalid original event"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=base_accts, relationships=[],
            transactions=[
                orig_tx,
                {"id": "REV-ORPHAN", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                 "amount": "1000.00", "currency": "USD", "event_at": "2026-05-01T11:00:00Z",
                 "posted_at": "2026-05-01T11:00:00Z", "related_event_id": "TX-MISSING"},
            ],
        )

    # 2. Reverse-chronology reversal (reversal before original event)
    with pytest.raises(LedgerIntegrityError, match="precedes original event"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=base_accts, relationships=[],
            transactions=[
                orig_tx,
                {"id": "REV-EARLY", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                 "amount": "1000.00", "currency": "USD", "event_at": "2026-05-01T09:59:00Z",
                 "posted_at": "2026-05-01T09:59:00Z", "related_event_id": "TX-1"},
            ],
        )

    # 3. Wrong-endpoint reversal (same direction A1 -> A2 instead of inverted A2 -> A1)
    with pytest.raises(LedgerIntegrityError, match="do not invert"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=base_accts, relationships=[],
            transactions=[
                orig_tx,
                {"id": "REV-WRONG-DIR", "event_type": "REVERSAL", "source_account_id": "A1", "target_account_id": "A2",
                 "amount": "1000.00", "currency": "USD", "event_at": "2026-05-01T11:00:00Z",
                 "posted_at": "2026-05-01T11:00:00Z", "related_event_id": "TX-1"},
            ],
        )

    # 4. Currency-mismatch reversal
    with pytest.raises(LedgerIntegrityError, match="currency"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=base_accts, relationships=[],
            transactions=[
                orig_tx,
                {"id": "REV-CUR", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                 "amount": "1000.00", "currency": "EUR", "event_at": "2026-05-01T11:00:00Z",
                 "posted_at": "2026-05-01T11:00:00Z", "related_event_id": "TX-1"},
            ],
        )

    # 5. Over-amount reversal (single & cumulative)
    with pytest.raises(LedgerIntegrityError, match="exceeds original event"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=base_accts, relationships=[],
            transactions=[
                orig_tx,
                {"id": "REV-OVER", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                 "amount": "1000.01", "currency": "USD", "event_at": "2026-05-01T11:00:00Z",
                 "posted_at": "2026-05-01T11:00:00Z", "related_event_id": "TX-1"},
            ],
        )
    with pytest.raises(LedgerIntegrityError, match="Cumulative posted reversals"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=base_accts, relationships=[],
            transactions=[
                orig_tx,
                {"id": "REV-A", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                 "amount": "600.00", "currency": "USD", "event_at": "2026-05-01T11:00:00Z",
                 "posted_at": "2026-05-01T11:00:00Z", "related_event_id": "TX-1"},
                {"id": "REV-B", "event_type": "REVERSAL", "source_account_id": "A2", "target_account_id": "A1",
                 "amount": "400.01", "currency": "USD", "event_at": "2026-05-01T11:05:00Z",
                 "posted_at": "2026-05-01T11:05:00Z", "related_event_id": "TX-1"},
            ],
        )

    # 6. Orphan account reference when default validate_references=True
    with pytest.raises(LedgerIntegrityError, match="unknown account"):
        CanonicalLedger.build(
            namespace="ns", entities=[], accounts=[base_accts[0]], relationships=[],
            transactions=[orig_tx],
        )


def test_conserved_single_row_and_dual_leg_fx_conversion_vs_incomplete_fx() -> None:
    ledger = CanonicalLedger.build(
        namespace="fx_conservation",
        entities=[
            {"id": "E-US", "entity_type": "BUSINESS", "name": "US Treasury"},
            {"id": "E-EU", "entity_type": "BUSINESS", "name": "EU Subsidiary"},
        ],
        accounts=[
            {"id": "A-USD", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EUR", "account_type": "CHECKING", "currency": "EUR"},
        ],
        relationships=[
            {"id": "R-US", "entity_id": "E-US", "account_id": "A-USD", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R-EU", "entity_id": "E-EU", "account_id": "A-EUR", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            # 1. Conserved single-row cross-currency FX transfer
            {
                "id": "FX-SINGLE-1", "event_type": "FX_CONVERSION",
                "source_account_id": "A-USD", "target_account_id": "A-EUR",
                "amount": "1080.00", "currency": "USD",
                "fx_counter_amount": "1000.00", "fx_counter_currency": "EUR",
                "event_at": "2026-06-01T10:00:00Z", "posted_at": "2026-06-01T10:00:00Z",
            },
            # 2. Conserved paired dual-leg cross-currency FX posting (DEBIT USD + CREDIT EUR)
            {
                "id": "FX-LEG-DR", "event_type": "FX_CONVERSION",
                "source_account_id": "A-USD", "target_account_id": None,
                "amount": "2160.00", "currency": "USD",
                "event_at": "2026-06-01T11:00:00Z", "posted_at": "2026-06-01T11:00:00Z",
                "posting_group_id": "PG-FX-DUAL", "posting_leg": "DEBIT",
            },
            {
                "id": "FX-LEG-CR", "event_type": "FX_CONVERSION",
                "source_account_id": None, "target_account_id": "A-EUR",
                "amount": "2000.00", "currency": "EUR",
                "event_at": "2026-06-01T11:00:00Z", "posted_at": "2026-06-01T11:00:00Z",
                "posting_group_id": "PG-FX-DUAL", "posting_leg": "CREDIT",
            },
            # 3. Incomplete legacy FX row lacking fx_counter_amount -> excluded as FX_EVENT_UNSUPPORTED
            {
                "id": "FX-INCOMPLETE", "event_type": "FX_CONVERSION",
                "source_account_id": "A-USD", "target_account_id": "A-EUR",
                "amount": "500.00", "currency": "USD", "fx_counter_currency": "EUR",
                "event_at": "2026-06-01T12:00:00Z", "posted_at": "2026-06-01T12:00:00Z",
            },
        ],
    )
    assert ledger.eligibility("FX-SINGLE-1") == (True, None)
    assert ledger.net_amount("FX-SINGLE-1") == Decimal("1080")
    assert ledger.net_counter_amount("FX-SINGLE-1") == Decimal("1000")

    assert ledger.eligibility("PG-FX-DUAL") == (True, None)
    assert ledger.transactions["PG-FX-DUAL"].posting_leg == "PAIRED"
    assert ledger.transactions["PG-FX-DUAL"].amount == "2160"
    assert ledger.transactions["PG-FX-DUAL"].currency == "USD"
    assert ledger.transactions["PG-FX-DUAL"].fx_counter_amount == "2000"
    assert ledger.transactions["PG-FX-DUAL"].fx_counter_currency == "EUR"
    assert ledger.eligibility("FX-LEG-DR") == (False, "COLLAPSED_DOUBLE_POSTING_LEG:PG-FX-DUAL")

    assert ledger.eligibility("FX-INCOMPLETE") == (False, "FX_EVENT_UNSUPPORTED")


def test_active_relationships_in_window_half_open_and_instantaneous_boundaries() -> None:
    ledger = CanonicalLedger.build(
        namespace="temporal_win",
        entities=[
            {"id": "E-OLD", "entity_type": "PERSON", "name": "Old Owner"},
            {"id": "E-CUR", "entity_type": "PERSON", "name": "Current Owner"},
            {"id": "E-FUT", "entity_type": "PERSON", "name": "Future Owner"},
        ],
        accounts=[{"id": "A-SHARED", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[
            {"id": "REL-OLD", "entity_id": "E-OLD", "account_id": "A-SHARED", "role": "OWNER",
             "valid_from": "2020-01-01T00:00:00Z", "valid_to": "2022-01-01T00:00:00Z"},
            {"id": "REL-CUR", "entity_id": "E-CUR", "account_id": "A-SHARED", "role": "OWNER",
             "valid_from": "2022-01-01T00:00:00Z", "valid_to": "2027-01-01T00:00:00Z"},
            {"id": "REL-FUT", "entity_id": "E-FUT", "account_id": "A-SHARED", "role": "OWNER",
             "valid_from": "2027-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[],
    )
    active_2026 = ledger.active_relationships_in_window("2022-01-01T00:00:00Z", "2027-01-01T00:00:00Z", account_id="A-SHARED")
    assert [r.entity_id for r in active_2026] == ["E-CUR"]

    # Instantaneous point query matches owners_at exactly at handoff boundary
    instant_handoff = ledger.active_relationships_in_window("2022-01-01T00:00:00Z", "2022-01-01T00:00:00Z")
    assert [r.entity_id for r in instant_handoff] == ["E-CUR"]

    with pytest.raises(LedgerError, match="must not follow"):
        ledger.active_relationships_in_window("2026-06-02T00:00:00Z", "2026-06-01T00:00:00Z")


def test_400_day_forward_compatible_additive_csv_columns_tolerated() -> None:
    files = {
        "entities": _csv_bytes(
            "entities",
            [{"id": "E1", "entity_type": "BUSINESS", "name": "Acme", "future_kyc_tier": "TIER_1"}],
            extra_cols=("future_kyc_tier",),
        ),
        "accounts": _csv_bytes(
            "accounts",
            [
                {"id": "A1", "account_type": "STABLECOIN", "currency": "USDC", "chain_id": "eip155:1"},
                {"id": "A2", "account_type": "STABLECOIN", "currency": "USDC", "chain_id": "eip155:8453"},
            ],
            extra_cols=("chain_id",),
        ),
        "relationships": _csv_bytes(
            "relationships",
            [{"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER",
              "valid_from": "2025-01-01T00:00:00Z", "valid_to": "", "ubo_pct": "100"}],
            extra_cols=("ubo_pct",),
        ),
        "transactions": _csv_bytes(
            "transactions",
            [{"id": "TX-USDC-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
              "amount": "9500.123456", "currency": "USDC", "event_at": "2026-05-01T10:00:00Z",
              "posted_at": "2026-05-01T10:00:00Z", "related_event_id": "", "x402_session_id": "sess-99"}],
            extra_cols=("x402_session_id",),
        ),
    }
    ledger = load_canonical_csv_bytes(files, "additive_400d_ns")
    assert ledger.transactions["TX-USDC-1"].amount == "9500.123456"
    assert ledger.accounts["A1"].account_type == "STABLECOIN"

    # Oversized cell payload (>4096 chars) in an unknown column is still blocked against DoS
    dos_files = {
        **files,
        "entities": _csv_bytes(
            "entities",
            [{"id": "E1", "entity_type": "BUSINESS", "name": "Acme", "future_blob": "X" * 5000}],
            extra_cols=("future_blob",),
        ),
    }
    with pytest.raises(LedgerError, match="Malformed row"):
        load_canonical_csv_bytes(dos_files, "additive_400d_ns")


def test_uuid7_rfc9562_sub_ms_strict_monotonicity_concurrency_and_stateless_ts() -> None:
    # Explicit synthetic max timestamp MUST NOT poison live monotonic clock state
    far_future = uuid7(timestamp_ms=(1 << 48) - 1)
    assert uuid.UUID(far_future).version == 7
    live_probe = uuid7()
    assert (uuid.UUID(live_probe).int >> 80) < (1 << 47)

    # 10,000 rapid same-millisecond calls must be strictly monotonic both lexically and numerically
    burst = [uuid7() for _ in range(10_000)]
    assert len(set(burst)) == 10_000
    assert burst == sorted(burst)
    ints = [uuid.UUID(u).int for u in burst]
    assert all(ints[i] < ints[i + 1] for i in range(len(ints) - 1))

    # 4-thread parallel generation preserves per-thread monotonicity and global uniqueness
    def _worker(_: int) -> list[str]:
        return [uuid7() for _ in range(1_000)]

    with ThreadPoolExecutor(max_workers=4) as pool:
        batches = list(pool.map(_worker, range(4)))
    all_concurrent = [u for batch in batches for u in batch]
    assert len(set(all_concurrent)) == 4_000
    for batch in batches:
        assert batch == sorted(batch)


def test_bitemporal_ledger_as_of_non_clairvoyance_and_posting_causality() -> None:
    ledger = CanonicalLedger.build(
        namespace="bitemporal_ns",
        entities=[
            {"id": "E1", "entity_type": "BUSINESS", "name": "Alpha Corp"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Beta LLC"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-1", "entity_id": "E1", "account_id": "A1", "role": "OWNER",
                "valid_from": "2026-05-01T00:00:00Z", "valid_to": "2026-05-03T00:00:00Z",
            },
            {
                "id": "REL-2", "entity_id": "E2", "account_id": "A2", "role": "OWNER",
                "valid_from": "2026-05-02T12:00:00Z", "valid_to": None,
            },
        ],
        transactions=[
            {
                "id": "TX-WIRE", "event_type": "TRANSFER",
                "source_account_id": "A1", "target_account_id": "A2",
                "amount": "50000.00", "currency": "USD",
                "event_at": "2026-05-01T10:00:00Z", "posted_at": "2026-05-01T10:05:00Z",
            },
            {
                # Back-valued to May 1 11:00Z, but settled T+1 on May 2 09:00Z!
                "id": "TX-TPLUS1-REV", "event_type": "REVERSAL",
                "source_account_id": "A2", "target_account_id": "A1",
                "amount": "50000.00", "currency": "USD",
                "event_at": "2026-05-01T11:00:00Z", "posted_at": "2026-05-02T09:00:00Z",
                "related_event_id": "TX-WIRE",
            },
        ],
    )
    # Full ledger sees T+1 reversal
    assert ledger.eligibility("TX-WIRE") == (False, "REVERSED_ORIGINAL_EVENT")

    # Historical decision snapshot on May 1 18:00Z MUST NOT see T+1 reversal or future relationship changes
    snap_day1 = ledger.as_of("2026-05-01T18:00:00Z")
    assert snap_day1.eligibility("TX-WIRE") == (True, None)
    assert snap_day1.net_amount("TX-WIRE") == Decimal("50000")
    assert "TX-TPLUS1-REV" not in snap_day1.transactions
    assert [r.id for r in snap_day1.relationships] == ["REL-1"]
    assert snap_day1.relationships[0].valid_to is None
    assert snap_day1.ledger_digest() == ledger.as_of("2026-05-01T18:00:00Z").ledger_digest()
    assert snap_day1.ledger_digest() != ledger.ledger_digest()

    # Reversal posted BEFORE original transaction posted violates bi-temporal causality
    with pytest.raises(LedgerIntegrityError, match="posted_at"):
        CanonicalLedger.build(
            namespace="bad_posted",
            entities=[],
            accounts=[
                {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
                {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
            ],
            relationships=[],
            transactions=[
                {
                    "id": "TX-1", "event_type": "TRANSFER",
                    "source_account_id": "A1", "target_account_id": "A2",
                    "amount": "100.00", "currency": "USD",
                    "event_at": "2026-05-01T10:00:00Z", "posted_at": "2026-05-01T12:00:00Z",
                },
                {
                    "id": "REV-EARLY-POST", "event_type": "REVERSAL",
                    "source_account_id": "A2", "target_account_id": "A1",
                    "amount": "100.00", "currency": "USD",
                    "event_at": "2026-05-01T10:30:00Z", "posted_at": "2026-05-01T11:00:00Z",
                    "related_event_id": "TX-1",
                },
            ],
        )


def test_fx_repeating_decimal_partial_reversal_quantization_and_dimensional_guards() -> None:
    ledger = CanonicalLedger.build(
        namespace="fx_repeating_ns",
        entities=[],
        accounts=[
            {"id": "A-USD", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EUR", "account_type": "CHECKING", "currency": "EUR"},
        ],
        relationships=[],
        transactions=[
            {
                "id": "FX-300", "event_type": "FX_CONVERSION",
                "source_account_id": "A-USD", "target_account_id": "A-EUR",
                "amount": "300.00", "currency": "USD",
                "fx_counter_amount": "100.00", "fx_counter_currency": "EUR",
                "event_at": "2026-06-01T10:00:00Z", "posted_at": "2026-06-01T10:00:00Z",
            },
            {
                "id": "REV-1USD", "event_type": "REVERSAL",
                "source_account_id": "A-EUR", "target_account_id": "A-USD",
                "amount": "1.00", "currency": "USD",
                "event_at": "2026-06-01T11:00:00Z", "posted_at": "2026-06-01T11:00:00Z",
                "related_event_id": "FX-300",
            },
            {
                "id": "FX-EXACT", "event_type": "FX_CONVERSION",
                "source_account_id": "A-USD", "target_account_id": "A-EUR",
                "amount": "300.00", "currency": "USD",
                "fx_counter_amount": "100.00", "fx_counter_currency": "EUR",
                "event_at": "2026-06-01T12:00:00Z", "posted_at": "2026-06-01T12:00:00Z",
            },
            {
                "id": "REV-EXACT", "event_type": "REVERSAL",
                "source_account_id": "A-EUR", "target_account_id": "A-USD",
                "amount": "150.00", "currency": "USD",
                "fx_counter_amount": "52.50", "fx_counter_currency": "EUR",
                "event_at": "2026-06-01T12:30:00Z", "posted_at": "2026-06-01T12:30:00Z",
                "related_event_id": "FX-EXACT",
            },
        ],
    )
    # 100 * 299 / 300 = 99.6666666667 (bounded cleanly at <= 10 fractional digits)
    c_net = ledger.net_counter_amount("FX-300")
    assert c_net == Decimal("99.6666666667")
    assert parse_positive_money(decimal_string(c_net)) == c_net
    assert ledger.net_counter_amount("FX-EXACT") == Decimal("47.5")

    # Dimensional guards: currency-less counter amount or FX fields on TRANSFER rejected
    with pytest.raises(ValidationError):
        TransactionRecord(
            id="BAD-FX-1",
            event_type="FX_CONVERSION",
            source_account_id="A-USD",
            target_account_id="A-EUR",
            amount="100",
            currency="USD",
            fx_counter_amount="90",
            fx_counter_currency=None,
            event_at="2026-06-01T10:00:00Z",
            posted_at="2026-06-01T10:00:00Z",
        )
    with pytest.raises(ValidationError):
        TransactionRecord(
            id="BAD-FX-2",
            event_type="TRANSFER",
            source_account_id="A-USD",
            target_account_id="A-EUR",
            amount="100",
            currency="USD",
            fx_counter_currency="EUR",
            event_at="2026-06-01T10:00:00Z",
            posted_at="2026-06-01T10:00:00Z",
        )


def test_partial_reversal_decoy_cannot_evade_layering_scatter_gather_or_flow_claims() -> None:
    # Attacker inflates hop 3 gross to $95,000 then posts a $48,000 partial reversal (net = $47,000, 3.09% decay)
    ledger = CanonicalLedger.build(
        namespace="decoy_layering_ns",
        entities=[{"id": "E0", "entity_type": "BUSINESS", "name": "Originator LLC"}],
        accounts=[
            {"id": "A0", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A3", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R0", "entity_id": "E0", "account_id": "A0", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "H1", "event_type": "TRANSFER", "source_account_id": "A0", "target_account_id": "A1",
                "amount": "50000.00", "currency": "USD",
                "event_at": "2026-07-01T10:00:00Z", "posted_at": "2026-07-01T10:00:00Z",
            },
            {
                "id": "H2", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2",
                "amount": "48500.00", "currency": "USD",
                "event_at": "2026-07-01T11:00:00Z", "posted_at": "2026-07-01T11:00:00Z",
            },
            {
                "id": "H3", "event_type": "TRANSFER", "source_account_id": "A2", "target_account_id": "A3",
                "amount": "95000.00", "currency": "USD",
                "event_at": "2026-07-01T12:00:00Z", "posted_at": "2026-07-01T12:00:00Z",
            },
            {
                "id": "H3-DECOY-REV", "event_type": "REVERSAL", "source_account_id": "A3", "target_account_id": "A2",
                "amount": "48000.00", "currency": "USD",
                "event_at": "2026-07-01T12:05:00Z", "posted_at": "2026-07-01T12:05:00Z",
                "related_event_id": "H3",
            },
        ],
    )
    assert ledger.net_amount("H3") == Decimal("47000")

    dismissal = ProposedInvestigation(
        case_id="CASE-DECOY-DISMISS",
        subject_id="E0",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["H1"],
        cited_entity_ids=["E0"],
        cited_account_ids=["A0", "A1"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-1",
                section="WHAT",
                statement="Single outgoing transfer of 50000 USD.",
                cited_event_ids=["H1"],
                currency="USD",
                claimed_total="50000",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="E0 (A0).",
            what="USD 50000 transfer.",
            where="Not provided in source records.",
            when="2026-07-01T10:00:00+00:00 UTC.",
            why="Routine dismissal.",
            how="Automated triage.",
        ),
    )
    cf_viols = verify_disposition_claims_and_counterfactuals(dismissal, ledger, CounterfactualPolicy())
    assert any(v.code == "COUNTERFACTUAL_FALSE_DISMISSAL" and "3-hop" in v.message for v in cf_viols)

    # FlowPathClaim verifies net conserved end amount ($47,000) and rejects stale gross ($95,000)
    sar_prop = ProposedInvestigation(
        case_id="CASE-DECOY-SAR",
        subject_id="E0",
        cited_event_ids=["H1", "H2", "H3"],
        cited_entity_ids=["E0"],
        cited_account_ids=["A0", "A1", "A2", "A3"],
        factual_claims=[
            FlowPathClaim(
                claim_id="FLOW-NET",
                section="HOW",
                statement="3-hop chain from 50000 USD to 47000 USD net.",
                cited_event_ids=["H1", "H2", "H3"],
                currency="USD",
                claimed_start_amount="50000",
                claimed_end_amount="47000",
            )
        ],
        sections=NarrativeSections(
            who="E0 across A0, A1, A2, A3.",
            what="Three hops totaling USD 145500.",
            where="Not provided in source records.",
            when="2026-07-01T10:00:00+00:00 to 2026-07-01T12:00:00+00:00 UTC.",
            why="3-hop decaying layering chain ending at net USD 47000.",
            how="H1 ($50,000) -> H2 ($48,500) -> H3 ($47,000 net).",
        ),
    )
    assert verify_investigation(sar_prop, ledger).passed is True

    bad_gross_flow = sar_prop.model_copy(deep=True)
    assert isinstance(bad_gross_flow.factual_claims[0], FlowPathClaim)
    bad_gross_flow.factual_claims[0].claimed_end_amount = "95000"
    res_bad = verify_investigation(bad_gross_flow, ledger)
    assert res_bad.passed is False
    assert any(v.code == "FLOW_AMOUNT_MISMATCH" for v in res_bad.violations)
