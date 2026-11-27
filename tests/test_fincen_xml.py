"""Tests for official FinCEN SAR XML Schema 2.0 (EFilingBatchXML) compiler and strict validator."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from decimal import Decimal

import pytest

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite
from argus_verify.fincen_xml import (
    FINCEN_NS,
    FINCEN_SCHEMA_LOCATION,
    FilingInstitutionConfig,
    compile_fincen_sar_xml,
    fincen_whole_dollar_ceiling,
    validate_fincen_sar_xml,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from argus_verify.verifier import verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal


def test_fincen_whole_dollar_ceiling_rounding() -> None:
    assert fincen_whole_dollar_ceiling(Decimal("19000.00")) == Decimal("19000")
    assert fincen_whole_dollar_ceiling(Decimal("19000.01")) == Decimal("19001")
    assert fincen_whole_dollar_ceiling(Decimal("19000.99")) == Decimal("19001")
    assert fincen_whole_dollar_ceiling(Decimal("0")) == Decimal("0")


def test_compile_and_validate_fincen_sar_xml_2_0_with_chunking() -> None:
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


def test_fincen_validator_rejects_xxe_duplicate_legal_name_duplicate_subtype_and_amount_drift() -> None:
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


def test_fincen_narrative_over_20000_chars_rejected() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)
    with pytest.raises(ValueError, match="20000"):
        compile_fincen_sar_xml(proposal, case.ledger, "A" * 20001, ver.computed_totals_by_currency)


def test_bug5_party_count_exact_when_subject_omitted_from_cited_entities_and_no_dead_xsd_url() -> None:
    assert "http://" not in FINCEN_SCHEMA_LOCATION
    assert "https://" not in FINCEN_SCHEMA_LOCATION

    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    # Omit subject_id from cited_entity_ids to trigger the v1.1.0 @PartyCount off-by-one condition
    proposal_omitted_subj = proposal.model_copy(deep=True)
    proposal_omitted_subj.cited_entity_ids = [
        eid for eid in proposal.cited_entity_ids if eid != proposal.subject_id
    ]
    assert len(proposal_omitted_subj.cited_entity_ids) >= 1

    ver = verify_investigation(proposal_omitted_subj, case.ledger)
    compiled = compile_fincen_sar_xml(proposal_omitted_subj, case.ledger, "Grounded SAR narrative.", ver.computed_totals_by_currency)
    root = ET.fromstring(compiled.xml_bytes)
    actual_parties = root.findall(f".//{{{FINCEN_NS}}}Party")
    assert int(root.attrib["PartyCount"]) == len(actual_parties)

    val = validate_fincen_sar_xml(compiled.xml_bytes, expected_exact_usd_total=Decimal(ver.computed_totals_by_currency["USD"]))
    assert val.valid is True, val.errors

    # Tampering @PartyCount, @ActivityCount, or @TotalAmount MUST fail validation
    xml_text = compiled.xml_bytes.decode("utf-8")
    bad_pc = validate_fincen_sar_xml(xml_text.replace(f'PartyCount="{len(actual_parties)}"', 'PartyCount="999"', 1).encode("utf-8"))
    assert bad_pc.valid is False
    assert any("@PartyCount" in e for e in bad_pc.errors)

    bad_ac = validate_fincen_sar_xml(xml_text.replace('ActivityCount="1"', 'ActivityCount="2"', 1).encode("utf-8"))
    assert bad_ac.valid is False
    assert any("@ActivityCount" in e for e in bad_ac.errors)

    bad_tot = validate_fincen_sar_xml(
        xml_text.replace(f'TotalAmount="{compiled.fincen_whole_dollar_usd}"', 'TotalAmount="9999999"', 1).encode("utf-8")
    )
    assert bad_tot.valid is False
    assert any("@TotalAmount" in e for e in bad_tot.errors)


def test_bug5_suspicious_activity_strict_xsd_child_sequence_and_zero_usd_unknown_indicator() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)

    # 1. Positive USD case: FromDateText -> ToDateText -> TotalSuspiciousAmountText -> SuspiciousActivityClassification
    compiled = compile_fincen_sar_xml(proposal, case.ledger, "Sequence check narrative.", ver.computed_totals_by_currency)
    root = ET.fromstring(compiled.xml_bytes)
    susp = root.find(f".//{{{FINCEN_NS}}}SuspiciousActivity")
    assert susp is not None
    local_tags = [child.tag.split("}", 1)[1] for child in susp]
    assert local_tags[:3] == [
        "SuspiciousActivityFromDateText",
        "SuspiciousActivityToDateText",
        "TotalSuspiciousAmountText",
    ]
    assert all(t == "SuspiciousActivityClassification" for t in local_tags[3:])

    # 2. Non-USD ($0 USD) case: AmountUnknownIndicator -> FromDateText -> ToDateText -> SuspiciousActivityClassification
    non_usd = compile_fincen_sar_xml(proposal, case.ledger, "EUR only narrative.", {"EUR": "28500.00"})
    non_usd_val = validate_fincen_sar_xml(non_usd.xml_bytes, expected_exact_usd_total=Decimal("0"))
    assert non_usd_val.valid is True, non_usd_val.errors
    susp_zero = ET.fromstring(non_usd.xml_bytes).find(f".//{{{FINCEN_NS}}}SuspiciousActivity")
    assert susp_zero is not None
    zero_tags = [child.tag.split("}", 1)[1] for child in susp_zero]
    assert zero_tags[:3] == [
        "AmountUnknownIndicator",
        "SuspiciousActivityFromDateText",
        "SuspiciousActivityToDateText",
    ]

    # 3. Inverted sequence (TotalSuspiciousAmountText placed BEFORE SuspiciousActivityFromDateText) MUST fail!
    inverted_root = ET.fromstring(compiled.xml_bytes)
    inv_susp = inverted_root.find(f".//{{{FINCEN_NS}}}SuspiciousActivity")
    assert inv_susp is not None
    children = list(inv_susp)
    for ch in children:
        inv_susp.remove(ch)
    # Move TotalSuspiciousAmountText (index 2) to index 0
    reordered = [children[2], children[0], children[1], *children[3:]]
    for ch in reordered:
        inv_susp.append(ch)
    inv_res = validate_fincen_sar_xml(ET.tostring(inverted_root, encoding="utf-8"))
    assert inv_res.valid is False
    assert any("XSD sequence" in e for e in inv_res.errors)


def test_m06_suspicious_activity_from_date_after_to_date_rejected() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)
    compiled = compile_fincen_sar_xml(proposal, case.ledger, "Chronology narrative.", ver.computed_totals_by_currency)

    root = ET.fromstring(compiled.xml_bytes)
    from_el = root.find(f".//{{{FINCEN_NS}}}SuspiciousActivityFromDateText")
    to_el = root.find(f".//{{{FINCEN_NS}}}SuspiciousActivityToDateText")
    assert from_el is not None and to_el is not None
    from_el.text = "20260915"
    to_el.text = "20260901"

    bad_dates = validate_fincen_sar_xml(ET.tostring(root, encoding="utf-8"))
    assert bad_dates.valid is False
    assert any("SuspiciousActivityFromDateText (20260915) > ToDateText (20260901)" in e for e in bad_dates.errors)


def test_fincen_batch_unique_seqnum_subject_account_association_and_expired_owner_exclusion() -> None:
    ledger = CanonicalLedger.build(
        namespace="fincen_temporal_subj",
        entities=[
            {"id": "E-SUBJ", "entity_type": "BUSINESS", "name": "Horizon Exports LLC"},
            {"id": "E-CPTY", "entity_type": "BUSINESS", "name": "Counterparty Corp"},
        ],
        accounts=[
            {"id": "A-EXPIRED-2021", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-ACTIVE-2026", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-CPTY", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-OLD", "entity_id": "E-SUBJ", "account_id": "A-EXPIRED-2021", "role": "OWNER",
                "valid_from": "2020-01-01T00:00:00Z", "valid_to": "2022-01-01T00:00:00Z",
            },
            {
                "id": "REL-ACT", "entity_id": "E-SUBJ", "account_id": "A-ACTIVE-2026", "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z", "valid_to": None,
            },
            {
                "id": "REL-CP", "entity_id": "E-CPTY", "account_id": "A-CPTY", "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z", "valid_to": None,
            },
        ],
        transactions=[
            {
                "id": "TX-2026-1", "event_type": "TRANSFER",
                "source_account_id": "A-ACTIVE-2026", "target_account_id": "A-CPTY",
                "amount": "9500.00", "currency": "USD",
                "event_at": "2026-08-10T10:00:00Z", "posted_at": "2026-08-10T10:00:00Z",
            },
        ],
    )
    proposal = ProposedInvestigation(
        case_id="CASE-FINCEN-SEQ",
        subject_id="E-SUBJ",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-2026-1"],
        cited_entity_ids=["E-SUBJ"],
        cited_account_ids=[],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-1",
                section="WHAT",
                statement="USD 9500 transfer.",
                cited_event_ids=["TX-2026-1"],
                currency="USD",
                claimed_total="9500",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="E-SUBJ (Horizon Exports LLC).",
            what="Transfer TX-2026-1 for USD 9500.",
            where="Not provided in source records.",
            when="2026-08-10T10:00:00+00:00 UTC.",
            why="Structuring indicator.",
            how="Wire transfer.",
        ),
    )
    compiled = compile_fincen_sar_xml(proposal, ledger, "Verified SAR narrative.", {"USD": "9500"})
    val = validate_fincen_sar_xml(compiled.xml_bytes, expected_exact_usd_total=Decimal("9500"))
    assert val.valid is True, val.errors

    root = ET.fromstring(compiled.xml_bytes)
    assert root.attrib["SeqNum"] == "1"
    act = root.find(f"{{{FINCEN_NS}}}Activity")
    assert act is not None and act.attrib["SeqNum"] == "2"

    # All @SeqNum attributes across the batch must be unique positive integers
    seq_vals = [int(el.attrib["SeqNum"]) for el in root.iter() if "SeqNum" in el.attrib]
    assert len(seq_vals) == len(set(seq_vals))

    # Subject Party (33) includes A-ACTIVE-2026 with PartyAccountAssociationTypeCode=7 and excludes A-EXPIRED-2021
    subj_parties = [
        p for p in root.findall(f".//{{{FINCEN_NS}}}Party")
        if (p.findtext(f"{{{FINCEN_NS}}}ActivityPartyTypeCode") or "").strip() == "33"
    ]
    assert len(subj_parties) == 1
    acct_nums = [
        (a.findtext(f"{{{FINCEN_NS}}}AccountNumberText") or "").strip()
        for a in subj_parties[0].findall(f"{{{FINCEN_NS}}}Account")
    ]
    assert acct_nums == ["A-ACTIVE-2026"]
    paa_codes = [
        (a.findtext(f".//{{{FINCEN_NS}}}PartyAccountAssociationTypeCode") or "").strip()
        for a in subj_parties[0].findall(f"{{{FINCEN_NS}}}Account")
    ]
    assert paa_codes == ["7"]

    # Duplicate @SeqNum injection MUST fail validation
    dup_seq_xml = compiled.xml_bytes.decode("utf-8").replace('SeqNum="3"', 'SeqNum="2"', 1).encode("utf-8")
    dup_res = validate_fincen_sar_xml(dup_seq_xml)
    assert dup_res.valid is False
    assert any("Duplicate @SeqNum=2" in e for e in dup_res.errors)


def test_fincen_multi_activity_batch_allows_each_activity_up_to_20000_chars() -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)
    ver = verify_investigation(proposal, case.ledger)
    compiled = compile_fincen_sar_xml(proposal, case.ledger, "B" * 12000, ver.computed_totals_by_currency)

    root = ET.fromstring(compiled.xml_bytes)
    act1 = root.find(f"{{{FINCEN_NS}}}Activity")
    assert act1 is not None
    act2 = ET.fromstring(ET.tostring(act1, encoding="utf-8"))
    # Re-number SeqNum on cloned second Activity so all SeqNum attributes remain batch-unique
    next_seq = max(int(el.attrib["SeqNum"]) for el in root.iter() if "SeqNum" in el.attrib) + 1
    for el in act2.iter():
        if "SeqNum" in el.attrib:
            el.attrib["SeqNum"] = str(next_seq)
            next_seq += 1
    root.append(act2)
    root.attrib["ActivityCount"] = "2"
    root.attrib["PartyCount"] = str(int(root.attrib["PartyCount"]) * 2)
    root.attrib["TotalAmount"] = str(int(root.attrib["TotalAmount"]) * 2)

    batch_val = validate_fincen_sar_xml(ET.tostring(root, encoding="utf-8"))
    assert batch_val.valid is True, batch_val.errors
    assert batch_val.narrative_total_chars == 24000
