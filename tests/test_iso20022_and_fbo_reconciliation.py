"""Tests for Pillar 4: ISO 20022 (pacs.008 & camt.053) Adapters & FDIC 12 CFR Part 375 Custodial FBO Reconciliation."""
from __future__ import annotations

import pytest

from argus_verify.adapters.iso20022 import (
    ISO20022Error,
    parse_iso20022_camt053,
    parse_iso20022_pacs008,
)
from argus_verify.canonical import parse_utc_timestamp
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger
from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from argus_verify.reconciliation import (
    BeneficialOwnerBalance,
    reconcile_custodial_fbo,
    verify_fbo_attestation,
)
from argus_verify.transparency import TransparencyLog
from argus_verify.verifier import verify_investigation

PACS008_SAMPLE = b"""<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.10">
  <FIToFICstmrCdtTrf>
    <GrpHdr>
      <MsgId>FEDWIRE-2026-TEST-01</MsgId>
      <CreDtTm>2026-07-10T15:30:00Z</CreDtTm>
      <IntrBkSttlmDt>2026-07-10</IntrBkSttlmDt>
    </GrpHdr>
    <CdtTrfTxInf>
      <PmtId>
        <EndToEndId>E2E-1001</EndToEndId>
        <UETR>11111111-2222-4333-8444-555555555555</UETR>
      </PmtId>
      <IntrBkSttlmAmt Ccy="USD">25000.50</IntrBkSttlmAmt>
      <Dbtr><Nm>Berlin Trade GmbH</Nm><PstlAdr><Ctry>DE</Ctry></PstlAdr></Dbtr>
      <DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI><Nm>Commerzbank AG</Nm></FinInstnId></DbtrAgt>
      <Cdtr><Nm>Sponsor FBO Custodial</Nm><PstlAdr><Ctry>US</Ctry></PstlAdr></Cdtr>
      <CdtrAcct><Id><Othr><Id>FBO-ACCT-900</Id></Othr></Id></CdtrAcct>
      <CdtrAgt><FinInstnId><BICFI>SPNBUS33XXX</BICFI><Nm>Sponsor Bank NA</Nm></FinInstnId></CdtrAgt>
    </CdtTrfTxInf>
    <CdtTrfTxInf>
      <PmtId>
        <EndToEndId>E2E-1002</EndToEndId>
        <UETR>aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee</UETR>
      </PmtId>
      <IntrBkSttlmAmt Ccy="USD">5000.50</IntrBkSttlmAmt>
      <Dbtr><Nm>Sponsor FBO Custodial</Nm><PstlAdr><Ctry>US</Ctry></PstlAdr></Dbtr>
      <DbtrAcct><Id><Othr><Id>FBO-ACCT-900</Id></Othr></Id></DbtrAcct>
      <Cdtr><Nm>Acme Merchant Corp</Nm><PstlAdr><Ctry>US</Ctry></PstlAdr></Cdtr>
      <CdtrAcct><Id><Othr><Id>ACCT-MERCH-1</Id></Othr></Id></CdtrAcct>
    </CdtTrfTxInf>
  </FIToFICstmrCdtTrf>
</Document>"""


CAMT053_BALANCED = b"""<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt>
    <GrpHdr><MsgId>CAMT-2026-07-10</MsgId><CreDtTm>2026-07-10T23:55:00Z</CreDtTm></GrpHdr>
    <Stmt>
      <Id>STMT-FBO-900</Id>
      <CreDtTm>2026-07-10T23:55:00Z</CreDtTm>
      <Acct>
        <Id><Othr><Id>FBO-ACCT-900</Id></Othr></Id>
        <Ccy>USD</Ccy>
        <Svcr><FinInstnId><BICFI>SPNBUS33XXX</BICFI></FinInstnId></Svcr>
      </Acct>
      <Bal>
        <Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="USD">100000.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
      </Bal>
      <Bal>
        <Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="USD">120000.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
      </Bal>
      <Ntry>
        <Amt Ccy="USD">25000.50</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-07-10</Dt></BookgDt>
        <NtryDtls><TxDtls><Refs><UETR>11111111-2222-4333-8444-555555555555</UETR></Refs></TxDtls></NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="USD">5000.50</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-07-10</Dt></BookgDt>
        <NtryDtls><TxDtls><Refs><UETR>aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee</UETR></Refs></TxDtls></NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="USD">999.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>PDNG</Cd></Sts>
        <BookgDt><Dt>2026-07-10</Dt></BookgDt>
        <NtryDtls><TxDtls><Refs><EndToEndId>PENDING-IGNORE</EndToEndId></Refs></TxDtls></NtryDtls>
      </Ntry>
    </Stmt>
  </BkToCstmrStmt>
</Document>"""


def test_pacs008_parser_extracts_uetr_exact_amounts_bic_and_country_provenance() -> None:
    ledger = parse_iso20022_pacs008(PACS008_SAMPLE, namespace="fedwire_test")
    assert len(ledger.transactions) == 2
    tx1 = ledger.transactions["11111111-2222-4333-8444-555555555555"]
    assert tx1.amount == "25000.5"
    assert tx1.currency == "USD"
    assert tx1.payment_format == "ISO20022_PACS008"
    assert ledger.accounts["DE89370400440532013000"].bank_id == "COBADEFFXXX"
    assert ledger.entities["ENT-DE89370400440532013000"].country == "DE"
    assert ledger.entities["ENT-FBO-ACCT-900"].country == "US"

    # Grounded proposal referencing Germany ("DE") & US passes geography audit, while Cayman Islands fails!
    base = ProposedInvestigation(
        case_id="ISO-CASE-1",
        subject_id="ENT-FBO-ACCT-900",
        cited_event_ids=["11111111-2222-4333-8444-555555555555", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-1",
                section="WHAT",
                statement="Two ISO 20022 wires total 30001 USD.",
                cited_event_ids=["11111111-2222-4333-8444-555555555555", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
                currency="USD",
                claimed_total="30001.00",
                claimed_count=2,
            )
        ],
        sections=NarrativeSections(
            who="ENT-DE89370400440532013000 and ENT-FBO-ACCT-900.",
            what="Two wires totaling USD 30001.",
            where="Cross-border wire from DE to US per ISO 20022 postal address.",
            when="2026-07-10 UTC.",
            why="Wire review.",
            how="Parsed from ISO 20022 pacs.008.",
        ),
    )
    assert verify_investigation(base, ledger).passed

    bad_geo = base.model_copy(deep=True)
    bad_geo.sections.where = "Funds routed through Cayman Islands."
    res_bad = verify_investigation(bad_geo, ledger)
    assert not res_bad.passed
    assert any(v.code == "NARRATIVE_FABRICATED_GEOGRAPHY" for v in res_bad.violations)


def test_iso20022_parsers_reject_xxe_payloads() -> None:
    xxe_payload = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document/>'
    with pytest.raises(ISO20022Error, match="XXE"):
        parse_iso20022_pacs008(xxe_payload)
    with pytest.raises(ISO20022Error, match="XXE"):
        parse_iso20022_camt053(xxe_payload)


def test_fdic_part_375_3way_fbo_reconciliation_clean_signed_and_scitt_verified() -> None:
    wire_ledger = parse_iso20022_pacs008(PACS008_SAMPLE, namespace="fbo_wires")
    stmt = parse_iso20022_camt053(CAMT053_BALANCED)
    assert stmt.internally_balanced is True
    assert stmt.closing_balance == "120000"

    owners = [
        BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="75000.25"),
        BeneficialOwnerBalance(owner_id="CUST-2", account_id="SUB-2", currency="USD", balance="44999.75"),
    ]
    signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-fbo-test-log", log_signer)

    att = reconcile_custodial_fbo(stmt, owners, wire_ledger=wire_ledger, signer=signer, transparency_log=tlog)
    assert att.status == "RECONCILED"
    assert att.custodial_variance == "0"
    assert att.wires_matched == 2
    assert att.breaks == []
    assert att.scitt_inclusion_proof is not None

    att_dict = att.to_dict()
    ok, errs = verify_fbo_attestation(
        att_dict,
        public_key_pem=signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok, errs

    # Tampering with reconciled cash balance breaks digest + Ed25519 signature
    tampered = dict(att_dict)
    tampered["bank_closing_balance"] = "120001"
    ok_bad, errs_bad = verify_fbo_attestation(
        tampered,
        public_key_pem=signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert not ok_bad
    assert len(errs_bad) >= 2


def test_fdic_part_375_catches_shortfall_surplus_imbalance_and_unmatched_wires() -> None:
    wire_ledger = parse_iso20022_pacs008(PACS008_SAMPLE, namespace="fbo_wires")
    stmt = parse_iso20022_camt053(CAMT053_BALANCED)

    # 1. Single-cent shortfall + duplicate + currency mismatch + negative balance
    bad_owners = [
        BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="120000.01"),
        BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="10.00"),
        BeneficialOwnerBalance(owner_id="CUST-EUR", account_id="SUB-E", currency="EUR", balance="500.00"),
    ]
    att_short = reconcile_custodial_fbo(stmt, bad_owners, wire_ledger=wire_ledger)
    assert att_short.status == "BREAK_DETECTED"
    kinds = {b.kind for b in att_short.breaks}
    assert "CUSTODIAL_SHORTFALL" in kinds
    assert "DUPLICATE_OWNER_ACCOUNT" in kinds
    assert "CURRENCY_MISMATCH" in kinds

    # 2. Custodial surplus (unallocated commingled funds)
    surplus_att = reconcile_custodial_fbo(
        stmt,
        [BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="119000.00")],
    )
    assert surplus_att.status == "BREAK_DETECTED"
    assert any(b.kind == "CUSTODIAL_SURPLUS" and b.delta == "1000" for b in surplus_att.breaks)

    # 3. Statement internal balance conservation failure (CLBD altered by $10) + wire amount mismatch
    imbalanced_camt = CAMT053_BALANCED.replace(b">120000.00<", b">120010.00<").replace(b">25000.50<", b">25001.50<")
    bad_stmt = parse_iso20022_camt053(imbalanced_camt)
    assert bad_stmt.internally_balanced is False
    att_imb = reconcile_custodial_fbo(
        bad_stmt,
        [BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="120010.00")],
        wire_ledger=wire_ledger,
    )
    imb_kinds = {b.kind for b in att_imb.breaks}
    assert "STATEMENT_IMBALANCE" in imb_kinds
    assert "WIRE_AMOUNT_MISMATCH" in imb_kinds


def test_bug6_duplicate_camt053_uetr_emits_duplicate_statement_reference_break() -> None:
    wire_ledger = parse_iso20022_pacs008(PACS008_SAMPLE, namespace="fbo_dup_uetr")
    dup_uetr_camt = CAMT053_BALANCED.replace(
        b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        b"11111111-2222-4333-8444-555555555555",
    )
    stmt = parse_iso20022_camt053(dup_uetr_camt)
    owners = [
        BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="120000.00"),
    ]
    att = reconcile_custodial_fbo(stmt, owners, wire_ledger=wire_ledger)
    assert att.status == "BREAK_DETECTED"
    dup_breaks = [b for b in att.breaks if b.kind == "DUPLICATE_STATEMENT_REFERENCE"]
    assert len(dup_breaks) == 1
    assert dup_breaks[0].reference_id == "11111111-2222-4333-8444-555555555555"
    # First entry (CRDT USD 25000.5) was NOT overwritten by second entry (DBIT USD 5000.5)
    assert not any(
        b.kind == "WIRE_AMOUNT_MISMATCH" and b.reference_id == "11111111-2222-4333-8444-555555555555"
        for b in att.breaks
    )


def test_genius_act_6_decimal_usdc_1_to_1_reserve_attestation_and_micro_shortfall() -> None:
    usdc_camt = b"""<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.10">
  <BkToCstmrStmt>
    <GrpHdr><MsgId>GENIUS-STMT-01</MsgId><CreDtTm>2026-11-25T23:59:00Z</CreDtTm></GrpHdr>
    <Stmt>
      <Id>STMT-USDC-RESERVE-01</Id>
      <CreDtTm>2026-11-25T23:59:00Z</CreDtTm>
      <Acct><Id><Othr><Id>RESERVE-USDC-001</Id></Othr></Id><Ccy>USDC</Ccy></Acct>
      <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USDC">100000.000000</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
      <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USDC">125000.123456</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
      <Ntry>
        <Amt Ccy="USDC">25000.123456</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <NtryDtls><TxDtls><Refs><UETR>22222222-3333-4444-8555-666666666666</UETR></Refs></TxDtls></NtryDtls>
      </Ntry>
    </Stmt>
  </BkToCstmrStmt>
</Document>"""
    stmt = parse_iso20022_camt053(usdc_camt)
    assert stmt.internally_balanced is True

    holders = [
        BeneficialOwnerBalance(owner_id="HOLDER-1", account_id="WALLET-1", currency="USDC", balance="75000.123450"),
        BeneficialOwnerBalance(owner_id="HOLDER-2", account_id="WALLET-2", currency="USDC", balance="50000.000006"),
    ]
    signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("genius-reserve-log", log_signer)

    att = reconcile_custodial_fbo(
        stmt,
        holders,
        signer=signer,
        transparency_log=tlog,
        regulatory_profile="GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    )
    assert att.status == "RECONCILED"
    assert att.regulatory_profile == "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE"
    assert "Pub. L. 119-27" in att.regulatory_citation
    ok, errs = verify_fbo_attestation(
        att.to_dict(),
        public_key_pem=signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok is True, errs

    # 10^-6 micro-USDC shortfall caught deterministically
    short_holders = [
        BeneficialOwnerBalance(owner_id="HOLDER-1", account_id="WALLET-1", currency="USDC", balance="75000.123451"),
        BeneficialOwnerBalance(owner_id="HOLDER-2", account_id="WALLET-2", currency="USDC", balance="50000.000006"),
    ]
    short_att = reconcile_custodial_fbo(
        stmt,
        short_holders,
        regulatory_profile="GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    )
    assert short_att.status == "BREAK_DETECTED"
    assert any(b.kind == "CUSTODIAL_SHORTFALL" and b.delta == "-0.000001" for b in short_att.breaks)


def test_historical_pre_2020_pacs008_derives_dynamic_valid_from_for_temporal_ownership() -> None:
    historical_xml = PACS008_SAMPLE.replace(b"2026-07-10T15:30:00Z", b"2018-05-15T10:30:00Z").replace(
        b"2026-07-10", b"2018-05-15"
    )
    ledger = parse_iso20022_pacs008(historical_xml, namespace="hist_2018_pacs008")
    for rel in ledger.relationships:
        assert rel.valid_from.startswith("2018-05-15")
    owners = ledger.owners_at("DE89370400440532013000", parse_utc_timestamp("2018-05-15T10:30:00Z"))
    assert owners == ["ENT-DE89370400440532013000"]


def test_genius_act_occ_part_15_overcollateralized_reserve_vs_fdic_part_375_surplus() -> None:
    overcollat_camt = b"""<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.10">
  <BkToCstmrStmt>
    <GrpHdr><MsgId>GENIUS-OVERCOLLAT-01</MsgId><CreDtTm>2026-11-26T00:00:00Z</CreDtTm></GrpHdr>
    <Stmt>
      <Id>STMT-USDC-BUFFER-01</Id>
      <CreDtTm>2026-11-26T00:00:00Z</CreDtTm>
      <Acct><Id><Othr><Id>RESERVE-USDC-BUF</Id></Othr></Id><Ccy>USDC</Ccy></Acct>
      <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USDC">100500.000000</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
      <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USDC">100500.000000</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
    </Stmt>
  </BkToCstmrStmt>
</Document>"""
    stmt = parse_iso20022_camt053(overcollat_camt)
    holders = [
        BeneficialOwnerBalance(owner_id="HOLDER-1", account_id="W-1", currency="USDC", balance="60000.000000"),
        BeneficialOwnerBalance(owner_id="HOLDER-2", account_id="W-2", currency="USDC", balance="40000.000000"),
    ]
    signer = Ed25519Signer.generate()

    # 1. GENIUS Act / OCC 12 CFR Part 15 (>= 1:1 backing): 100.5% reserve cushion is RECONCILED!
    att_genius = reconcile_custodial_fbo(
        stmt,
        holders,
        signer=signer,
        regulatory_profile="GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    )
    assert att_genius.status == "RECONCILED"
    assert att_genius.breaks == []
    assert att_genius.allow_overcollateralization is True
    assert att_genius.reserve_coverage_ratio == "1.005"
    assert "12 CFR Part 15" in att_genius.regulatory_citation
    ok_g, errs_g = verify_fbo_attestation(att_genius.to_dict(), public_key_pem=signer.public_key_pem())
    assert ok_g is True, errs_g

    # 2. Explicit strict parity mode on GENIUS profile flags surplus with GENIUS/OCC label (never FDIC Part 375)
    att_strict_genius = reconcile_custodial_fbo(
        stmt,
        holders,
        regulatory_profile="GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
        allow_overcollateralization=False,
    )
    assert att_strict_genius.status == "BREAK_DETECTED"
    assert len(att_strict_genius.breaks) == 1
    assert att_strict_genius.breaks[0].kind == "CUSTODIAL_SURPLUS"
    assert "OCC 12 CFR Part 15" in att_strict_genius.breaks[0].message
    assert "FDIC Part 375" not in att_strict_genius.breaks[0].message

    # 3. Proposed FDIC 12 CFR Part 375 FBO profile defaults to strict pass-through equality (surplus = break)
    att_fdic = reconcile_custodial_fbo(
        stmt,
        holders,
        regulatory_profile="PROPOSED_FDIC_12_CFR_PART_375_FBO",
    )
    assert att_fdic.status == "BREAK_DETECTED"
    assert att_fdic.allow_overcollateralization is False
    assert any(
        b.kind == "CUSTODIAL_SURPLUS" and "Proposed FDIC 12 CFR Part 375" in b.message
        for b in att_fdic.breaks
    )


def test_unreferenced_booked_camt053_entry_and_partial_reversal_wire_matching() -> None:
    # 1. Booked camt.053 entry lacking any UETR/reference_id MUST be caught in 3-way wire reconciliation
    unref_camt = CAMT053_BALANCED.replace(
        b"<NtryDtls><TxDtls><Refs><UETR>aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee</UETR></Refs></TxDtls></NtryDtls>",
        b"",
    )
    stmt_unref = parse_iso20022_camt053(unref_camt)
    wire_ledger = parse_iso20022_pacs008(PACS008_SAMPLE, namespace="fbo_unref")
    owners = [BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="120000.00")]

    att_unref = reconcile_custodial_fbo(stmt_unref, owners, wire_ledger=wire_ledger)
    assert att_unref.status == "BREAK_DETECTED"
    assert any(
        b.kind == "UNMATCHED_STATEMENT_ENTRY" and b.reference_id == "UNREFERENCED_ENTRY_2"
        for b in att_unref.breaks
    )

    # 2. Settled wire with a partial reversal reconciles cleanly against net booked camt.053 entry
    net_wire_ledger = CanonicalLedger.build(
        namespace="fbo_partial_rev_wires",
        entities=[],
        accounts=[
            {"id": "DE89370400440532013000", "account_type": "WIRE", "currency": "USD"},
            {"id": "FBO-ACCT-900", "account_type": "FBO", "currency": "USD"},
            {"id": "ACCT-MERCH-1", "account_type": "WIRE", "currency": "USD"},
        ],
        relationships=[],
        transactions=[
            {
                "id": "11111111-2222-4333-8444-555555555555", "event_type": "TRANSFER",
                "source_account_id": "DE89370400440532013000", "target_account_id": "FBO-ACCT-900",
                "amount": "30000.50", "currency": "USD",
                "event_at": "2026-07-10T10:00:00Z", "posted_at": "2026-07-10T10:00:00Z",
            },
            {
                "id": "REV-PARTIAL-5K", "event_type": "REVERSAL",
                "source_account_id": "FBO-ACCT-900", "target_account_id": "DE89370400440532013000",
                "amount": "5000.00", "currency": "USD",
                "event_at": "2026-07-10T11:00:00Z", "posted_at": "2026-07-10T11:00:00Z",
                "related_event_id": "11111111-2222-4333-8444-555555555555",
            },
            {
                "id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "event_type": "TRANSFER",
                "source_account_id": "FBO-ACCT-900", "target_account_id": "ACCT-MERCH-1",
                "amount": "5000.50", "currency": "USD",
                "event_at": "2026-07-10T12:00:00Z", "posted_at": "2026-07-10T12:00:00Z",
            },
        ],
    )
    stmt_clean = parse_iso20022_camt053(CAMT053_BALANCED)
    att_net = reconcile_custodial_fbo(stmt_clean, owners, wire_ledger=net_wire_ledger)
    assert att_net.status == "RECONCILED", [b.to_dict() for b in att_net.breaks]
    assert att_net.wires_matched == 2
