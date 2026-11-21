"""Tests for Pillar 4: ISO 20022 (pacs.008 & camt.053) Adapters & FDIC 12 CFR Part 375 Custodial FBO Reconciliation."""
from __future__ import annotations

import pytest

from argus_verify.adapters.iso20022 import (
    ISO20022Error,
    parse_iso20022_camt053,
    parse_iso20022_pacs008,
)
from argus_verify.crypto import Ed25519Signer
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


def test_pacs008_parser_extracts_uetr_exact_amounts_bic_and_country_provenance():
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


def test_iso20022_parsers_reject_xxe_payloads():
    xxe_payload = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document/>'
    with pytest.raises(ISO20022Error, match="XXE"):
        parse_iso20022_pacs008(xxe_payload)
    with pytest.raises(ISO20022Error, match="XXE"):
        parse_iso20022_camt053(xxe_payload)


def test_fdic_part_375_3way_fbo_reconciliation_clean_signed_and_scitt_verified():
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


def test_fdic_part_375_catches_shortfall_surplus_imbalance_and_unmatched_wires():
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
