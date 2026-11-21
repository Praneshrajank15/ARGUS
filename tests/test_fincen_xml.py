"""Tests for official FinCEN SAR XML Schema 2.0 (EFilingBatchXML) compiler and strict validator."""
from __future__ import annotations

from decimal import Decimal

import pytest

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.fincen_xml import (
    FilingInstitutionConfig,
    compile_fincen_sar_xml,
    fincen_whole_dollar_ceiling,
    validate_fincen_sar_xml,
)
from argus_verify.verifier import verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal


def test_fincen_whole_dollar_ceiling_rounding():
    assert fincen_whole_dollar_ceiling(Decimal("19000.00")) == Decimal("19000")
    assert fincen_whole_dollar_ceiling(Decimal("19000.01")) == Decimal("19001")
    assert fincen_whole_dollar_ceiling(Decimal("19000.99")) == Decimal("19001")
    assert fincen_whole_dollar_ceiling(Decimal("0")) == Decimal("0")


def test_compile_and_validate_fincen_sar_xml_2_0_with_chunking():
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)
    assert ver.passed is True

    # Build a 9,500-char narrative -> must split cleanly into 3 ActivityNarrativeInformation blocks (4000+4000+1500)
    long_narrative = ("Verified structuring evidence summary. " * 250)[:9500]
    compiled = compile_fincen_sar_xml(
        proposal,
        case.ledger,
        long_narrative,
        ver.computed_totals_by_currency,
        institution=FilingInstitutionConfig(
            transmitter_name="First Regional Bank",
            transmitter_tin="123456789",
            filing_institution_name="First Regional Bank",
            filing_institution_tin="123456789",
            activity_institution_name="Downtown Branch 01",
            filing_date_yyyymmdd="20261121",
        ),
    )

    assert compiled.narrative_block_count == 3
    exact_usd = Decimal(ver.computed_totals_by_currency["USD"])
    assert Decimal(compiled.fincen_whole_dollar_usd) - exact_usd == Decimal(compiled.rounding_delta_usd)

    val = validate_fincen_sar_xml(compiled.xml_bytes, expected_exact_usd_total=exact_usd)
    assert val.valid is True, f"Unexpected FinCEN XML validation errors: {val.errors}"
    assert set(("35", "37", "30", "34", "33")).issubset(set(val.party_type_codes))
    assert val.narrative_blocks == 3
    assert val.narrative_total_chars == 9500


def test_fincen_validator_rejects_xxe_duplicate_legal_name_duplicate_subtype_and_amount_drift():
    # 1. XXE DTD attack rejected
    xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><x/>'
    assert validate_fincen_sar_xml(xxe).valid is False

    # 2. Build valid XML then inject FinCEN schema rule violations
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)
    compiled = compile_fincen_sar_xml(proposal, case.ledger, "Concise narrative.", ver.computed_totals_by_currency)
    xml_str = compiled.xml_bytes.decode("utf-8")

    # 2a. Wrong expected USD total caught
    wrong_amt = validate_fincen_sar_xml(compiled.xml_bytes, expected_exact_usd_total=Decimal("999999.00"))
    assert wrong_amt.valid is False
    assert any("TotalSuspiciousAmountText" in e for e in wrong_amt.errors)

    # 2b. Duplicate Legal Name ('L') on a single Party caught
    dup_name_xml = xml_str.replace(
        "</fc2:PartyName>",
        "</fc2:PartyName><fc2:PartyName SeqNum='999'><fc2:PartyNameTypeCode>L</fc2:PartyNameTypeCode><fc2:RawPartyFullName>Dup</fc2:RawPartyFullName></fc2:PartyName>",
        1,
    ).encode("utf-8")
    dup_name_val = validate_fincen_sar_xml(dup_name_xml)
    assert dup_name_val.valid is False
    assert any("exactly 1 legal PartyName" in e for e in dup_name_val.errors)

    # 2c. Duplicate SuspiciousActivityClassification subtype caught
    dup_sub_xml = xml_str.replace(
        "</fc2:SuspiciousActivityClassification>",
        "</fc2:SuspiciousActivityClassification><fc2:SuspiciousActivityClassification SeqNum='998'><fc2:SuspiciousActivityTypeID>1</fc2:SuspiciousActivityTypeID><fc2:SuspiciousActivitySubtypeID>111</fc2:SuspiciousActivitySubtypeID></fc2:SuspiciousActivityClassification>",
        1,
    ).encode("utf-8")
    dup_sub_val = validate_fincen_sar_xml(dup_sub_xml)
    assert dup_sub_val.valid is False
    assert any("duplicate SuspiciousActivityClassification" in e for e in dup_sub_val.errors)


def test_fincen_narrative_over_20000_chars_rejected():
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)
    with pytest.raises(ValueError, match="20000"):
        compile_fincen_sar_xml(proposal, case.ledger, "A" * 20001, ver.computed_totals_by_currency)
