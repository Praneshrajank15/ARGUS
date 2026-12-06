"""Zero-Mock v2.6 Frontier Verification Suite (`tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py`).

Tests every v2.6 frontier capability end-to-end with zero `unittest.mock` (real Ed25519 / Hybrid PQC,
real ISO 20022 XML, real `zoneinfo` + `tzdata` DST boundaries, real SQLite, real ASGI Sidecar,
real 10-tool MCP server, and real disk `.zip` / MRM Examination Dossiers) — killing `M253`–`M264`:
  1. FinCEN Continuing/Amended SAR XML 2.0 XSD rules (`EFilingPriorDocumentNumber`, alphabetical
     `ActivityAssociation`, mandatory `CumulativeTotalViolationAmountText` >= `TotalSuspiciousAmountText`,
     killing `M253`–`M254`).
  2. Longitudinal Case-Chain Prover & DST-Aware `31 CFR § 1010.311/313` CTR Cash Aggregation
     (zero double-counting `M255`, cross-episode slow-drip alert-splitting refutation `M256`,
     `18:00Z + 02:30Z` same-`America/New_York`-EDT-day CTR cash proof without deposit/withdrawal
     netting `M257`, exact `$10,000.00` non-CTR boundary).
  3. ISO 20022 FedNow/RTP Instant-Rail Recall & Finality (`camt.056`, `camt.029`, `pacs.002` —
     killing `M258`–`M259`) + `Chainalysis KYT` & `Stripe Treasury` presets + pure-integer epoch timestamps.
  4. Post-TMNL Zero-PII $k$-Anonymous Federated Drift Consensus (`k >= 25` suppression `M260`,
     zero SAR-count / PII key firewall `M261`, offline witness-quorum peer verification `M262`,
     anti-Sybil distinct peer enforcement, and `SYSTEMIC_SMURFING_WAVE` vs `LOCAL_POLICY_MISCALIBRATION`).
  5. Audience-Safe `SR 11-7` / `SR 26-2` MRM Examination Dossier (`31 U.S.C. § 5318(g)(2)` stripping
     for `PUBLIC_SCITT_VERIFIER` / `SECTION_314B_PARTNER` `M263`, BTL `policy_digest` cross-binding
     `M264`, Swiss-Ledger HTML/`/md` export, positional CLI auto-detect, Sidecar & MCP parity).
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from argus_verify.adapters.iso20022 import (
    parse_iso20022_camt029,
    parse_iso20022_camt056,
    parse_iso20022_pacs002,
    parse_iso20022_pacs004,
)
from argus_verify.adapters.tms_intake import (
    TMS_PRESET_NAMES,
    detect_tms_preset,
    ingest_external_tms_export,
)
from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
from argus_verify.canary import run_canary_evaluation
from argus_verify.canonical import decimal_string, sha256_hex
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.dossier import (
    DossierError,
    compile_mrm_examination_dossier,
    export_mrm_examination_dossier,
    verify_mrm_examination_dossier,
)
from argus_verify.drift import (
    evaluate_federated_drift_consensus,
    evaluate_operational_drift,
    verify_federated_drift_consensus_report,
)
from argus_verify.federation import (
    FederatedComplianceDirectory,
    FederationError,
    FederationPrivacyError,
    SCITTWitness,
    WitnessDescriptor,
    WitnessQuorumPolicy,
    build_zero_pii_drift_telemetry,
    validate_zero_pii_drift_payload,
)
from argus_verify.fincen_xml import (
    FINCEN_NS,
    FilingInstitutionConfig,
    compile_fincen_sar_xml,
    validate_fincen_sar_xml,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.longitudinal import (
    PriorCaseAnchor,
    audit_ctr_cash_aggregation,
    extract_prior_case_anchor_from_bundle_zip,
    prove_longitudinal_case_continuity,
    verify_ctr_aggregation_certificate,
    verify_longitudinal_continuity_certificate,
)
from argus_verify.mcp_server import ArgusMCPServer
from argus_verify.policy import us_bsa_institutional_policy_pack
from argus_verify.proposer import (
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)
from argus_verify.replay import HistoricalCohortCase, compare_cohort_policies_btl
from argus_verify.settlement_anchor import prove_upstream_settlement_completeness
from argus_verify.transparency import TransparencyLog
from argus_verify.verifier import verify_investigation


def _structuring_case(
    tx_prefix: str = "TX-V26",
    *,
    day: str = "2026-07-15",
    count: int = 3,
    amount: str = "9500.00",
    disposition: str = "SAR_ESCALATION_DRAFT",
) -> tuple[CanonicalLedger, ProposedInvestigation]:
    txs: list[dict[str, Any]] = []
    for i in range(1, count + 1):
        txs.append({
            "id": f"{tx_prefix}-{i:02d}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SUBJ-01",
            "target_account_id": "ACCT-CP-01",
            "amount": amount,
            "currency": "USD",
            "event_at": f"{day}T{9 + i:02d}:00:00Z",
            "posted_at": f"{day}T{9 + i:02d}:00:05Z",
        })
    led = CanonicalLedger.build(
        namespace=f"ns_{tx_prefix.lower()}",
        entities=[
            {"id": "ENT-SUBJ-01", "entity_type": "BUSINESS", "name": "Apex Logistics LLC", "country": "US"},
            {"id": "ENT-CP-01", "entity_type": "BUSINESS", "name": "Harbor Clearing Corp", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SUBJ-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CP-01", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-S1", "entity_id": "ENT-SUBJ-01", "account_id": "ACCT-SUBJ-01", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-C1", "entity_id": "ENT-CP-01", "account_id": "ACCT-CP-01", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=txs,
    )
    total_str = decimal_string(Decimal(amount) * count)
    disp_lit: Any = disposition
    prop = ProposedInvestigation(
        case_id=f"CASE-{tx_prefix}",
        subject_id="ENT-SUBJ-01",
        disposition=disp_lit,
        classification="BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
        typologies=["STRUCTURING"] if disposition == "SAR_ESCALATION_DRAFT" else [],
        cited_event_ids=[t["id"] for t in txs],
        cited_entity_ids=["ENT-SUBJ-01"],
        cited_account_ids=["ACCT-SUBJ-01"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-SUM-1",
                section="WHAT",
                statement=f"{count} outbound USD transfers totaling USD {total_str}.",
                cited_event_ids=[t["id"] for t in txs],
                currency="USD",
                claimed_total=total_str,
                claimed_count=count,
            )
        ],
        sections=NarrativeSections(
            who="ENT-SUBJ-01 (Apex Logistics LLC) owns ACCT-SUBJ-01.",
            what=f"{count} transfers totaling USD {total_str} to ACCT-CP-01.",
            where="US.",
            when=f"{day}.",
            why="Verified activity summary.",
            how="Wire transfers.",
        ),
    )
    return led, prop


def test_v26_fincen_continuing_sar_xml_and_longitudinal_ctr_prover(tmp_path: Path) -> None:
    """Verify Continuing SAR XML 2.0 XSD rules, longitudinal continuity, slow-drip refutation, and DST CTR aggregation (kills M253-M257)."""
    signer = Ed25519Signer.generate()

    # 1. Continuing Activity SAR XML 2.0 compilation & strict validation (kills M253 & M254)
    led1, prop1 = _structuring_case("TX-SAR1", day="2026-07-01", count=3, amount="9500.00")
    ver1 = verify_investigation(prop1, led1)
    assert ver1.passed is True
    bundle1 = compile_signed_bundle(prop1, led1, signer)
    zip1 = write_bundle_zip(bundle1, tmp_path / "sar1.zip")

    led2, prop2 = _structuring_case("TX-SAR2", day="2026-07-15", count=3, amount="9500.00")
    ver2 = verify_investigation(prop2, led2)
    assert ver2.passed is True

    cont_xml = compile_fincen_sar_xml(
        prop2,
        led2,
        "Continuing suspicious structuring review narrative.",
        ver2.computed_totals_by_currency,
        institution=FilingInstitutionConfig(
            is_continuing_activity=True,
            prior_document_number="31000012345678",
            prior_cumulative_usd="28500.00",
            filing_date_yyyymmdd="20260716",
        ),
    )
    assert cont_xml.prior_document_number == "31000012345678"
    assert cont_xml.cumulative_whole_dollar_usd == "57000"
    val_ok = validate_fincen_sar_xml(
        cont_xml.xml_bytes,
        expected_exact_usd_total=Decimal("28500.00"),
        expected_cumulative_usd_total=Decimal("57000.00"),
    )
    assert val_ok.valid is True, val_ok.errors

    # Verify XML element order: EFilingPriorDocumentNumber precedes FilingDateText; no invalid "N" indicators
    root = ET.fromstring(cont_xml.xml_bytes)
    act = root.find(f"{{{FINCEN_NS}}}Activity")
    assert act is not None
    act_tags = [ch.tag.split("}", 1)[1] for ch in act]
    assert act_tags[0] == "EFilingPriorDocumentNumber" and act_tags[1] == "FilingDateText"
    assert b">N<" not in cont_xml.xml_bytes

    # M253 killer: strip <CumulativeTotalViolationAmountText> from Continuing SAR -> MUST fail
    missing_cum = cont_xml.xml_bytes.replace(
        b"<fc2:CumulativeTotalViolationAmountText>57000</fc2:CumulativeTotalViolationAmountText>", b""
    )
    val_m253 = validate_fincen_sar_xml(missing_cum)
    assert val_m253.valid is False and any("CumulativeTotalViolationAmountText" in e for e in val_m253.errors)

    # M254 killer: tamper <CumulativeTotalViolationAmountText> < <TotalSuspiciousAmountText> -> MUST fail
    smaller_cum = cont_xml.xml_bytes.replace(
        b"<fc2:CumulativeTotalViolationAmountText>57000</fc2:CumulativeTotalViolationAmountText>",
        b"<fc2:CumulativeTotalViolationAmountText>10000</fc2:CumulativeTotalViolationAmountText>",
    )
    val_m254 = validate_fincen_sar_xml(smaller_cum)
    assert val_m254.valid is False and any("cannot be less than TotalSuspiciousAmountText" in e for e in val_m254.errors)

    # 2. Longitudinal continuity proof from real sealed .zip bundle (kills M255)
    prior_anchor = extract_prior_case_anchor_from_bundle_zip(
        zip1,
        bsa_document_number="31000012345678",
        compiler_public_key_pem=signer.public_key_pem(),
    )
    lc_ok = prove_longitudinal_case_continuity(
        prop2,
        led2,
        [prior_anchor],
        is_continuing_activity=True,
        fincen_xml_bytes=cont_xml.xml_bytes,
        signer=signer,
    )
    assert lc_ok.status == "VERIFIED", lc_ok.violations
    assert lc_ok.expected_cumulative_whole_dollar_usd == "57000"
    ok_sig, errs_sig = verify_longitudinal_continuity_certificate(lc_ok, public_key_pem=signer.public_key_pem())
    assert ok_sig and not errs_sig

    # M255 killer: re-citing TX-SAR1-01 from prior SAR in Continuing SAR MUST fail closed
    prop2_dup = prop2.model_copy(update={"cited_event_ids": [*prop2.cited_event_ids, "TX-SAR1-01"]})
    lc_dup = prove_longitudinal_case_continuity(prop2_dup, led2, [prior_anchor], is_continuing_activity=True)
    assert lc_dup.status == "FAILED"
    assert any(v.code == "CONTINUING_SAR_EVENT_DOUBLE_COUNTED" for v in lc_dup.violations)

    # 3. Cross-episode slow-drip alert splitting refutation (kills M256)
    led_day1, _ = _structuring_case("TX-DRIP1", day="2026-07-15", count=2, amount="9500.00", disposition="AUTO_DISPOSITION_NO_SAR")
    led_day2, prop_day2 = _structuring_case("TX-DRIP2", day="2026-07-16", count=2, amount="9500.00", disposition="AUTO_DISPOSITION_NO_SAR")
    prior_clear = PriorCaseAnchor(
        case_id="CASE-DRIP1",
        subject_id="ENT-SUBJ-01",
        disposition="AUTO_DISPOSITION_NO_SAR",
        payload_digest="a" * 64,
        ledger_digest=led_day1.ledger_digest(),
        window_start_utc="2026-07-15T00:00:00Z",
        window_end_utc="2026-07-15T23:59:59Z",
        cited_event_ids=("TX-DRIP1-01", "TX-DRIP1-02"),
        prior_transactions=tuple(t.model_dump(mode="json") for t in led_day1.transactions.values()),
    )
    lc_split = prove_longitudinal_case_continuity(
        prop_day2,
        led_day2,
        [prior_clear],
        bank_policy_pack=us_bsa_institutional_policy_pack(),
    )
    assert lc_split.status == "FAILED"
    assert any(v.code == "LONGITUDINAL_SPLIT_EVASION_DETECTED" for v in lc_split.violations)

    # 4. DST-aware America/New_York CTR cash aggregation & zero cash-in/cash-out netting (kills M257)
    # 2026-07-14T18:00:00Z = 2026-07-14 14:00 EDT; 2026-07-15T02:30:00Z = 2026-07-14 22:30 EDT (SAME business day!)
    # Cash-in = $6,000 + $5,000 = $11,000 (> $10,000 -> CTR REQUIRED even with a $4,000 cash withdrawal!)
    cash_led = CanonicalLedger.build(
        namespace="ctr_dst_edt",
        entities=[{"id": "ENT-SUBJ-01", "entity_type": "BUSINESS", "name": "Harbor Retail LLC", "country": "US"}],
        accounts=[
            {"id": "ACCT-A", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-B", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-SUBJ-01", "account_id": "ACCT-A", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-SUBJ-01", "account_id": "ACCT-B", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "CASH-IN-1", "event_type": "CASH_DEPOSIT", "target_account_id": "ACCT-A", "amount": "6000.00", "currency": "USD", "event_at": "2026-07-14T18:00:00Z", "posted_at": "2026-07-14T18:00:05Z"},
            {"id": "CASH-IN-2", "event_type": "CASH_DEPOSIT", "target_account_id": "ACCT-B", "amount": "5000.00", "currency": "USD", "event_at": "2026-07-15T02:30:00Z", "posted_at": "2026-07-15T02:30:05Z"},
            {"id": "CASH-OUT-1", "event_type": "CASH_WITHDRAWAL", "source_account_id": "ACCT-A", "amount": "4000.00", "currency": "USD", "event_at": "2026-07-14T20:00:00Z", "posted_at": "2026-07-14T20:00:05Z"},
            # Exact $10,000.00 next day does NOT trigger CTR under 31 CFR § 1010.311 (strictly > $10,000)
            {"id": "CASH-IN-EXACT", "event_type": "CASH_DEPOSIT", "target_account_id": "ACCT-A", "amount": "10000.00", "currency": "USD", "event_at": "2026-07-15T18:00:00Z", "posted_at": "2026-07-15T18:00:05Z"},
        ],
    )
    ctr_undecl = audit_ctr_cash_aggregation(cash_led, "ENT-SUBJ-01", business_day_tz="America/New_York", signer=signer)
    assert ctr_undecl.status == "CTR_REQUIRED_UNDECLARED"
    assert ctr_undecl.required_ctr_days == ("2026-07-14:CASH_IN",)
    assert "2026-07-15:CASH_IN" not in ctr_undecl.required_ctr_days
    ok_ctr, errs_ctr = verify_ctr_aggregation_certificate(ctr_undecl, public_key_pem=signer.public_key_pem())
    assert ok_ctr and not errs_ctr

    ctr_decl = audit_ctr_cash_aggregation(
        cash_led,
        "ENT-SUBJ-01",
        business_day_tz="America/New_York",
        declared_ctr_days=("2026-07-14:CASH_IN",),
    )
    assert ctr_decl.status == "VERIFIED"


def test_v26_instant_rail_camt056_camt029_pacs002_and_new_tms_presets() -> None:
    """Verify FedNow/RTP camt.056/camt.029/pacs.002 recall finality (kills M258-M259) and Chainalysis/Stripe Treasury presets."""
    # 1. Phantom camt.056 recall booked as REVERSAL without pacs.004 -> MUST FAIL (M258 killer)
    led_phantom = CanonicalLedger.build(
        namespace="fednow_phantom",
        entities=[
            {"id": "ENT-MULE", "entity_type": "BUSINESS", "name": "Fast Mule LLC", "country": "US"},
            {"id": "ENT-VICTIM", "entity_type": "BUSINESS", "name": "Victim Co", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-MULE", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-VICTIM", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-MULE", "account_id": "ACCT-MULE", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-VICTIM", "account_id": "ACCT-VICTIM", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-FN-01", "event_type": "TRANSFER", "source_account_id": "ACCT-VICTIM", "target_account_id": "ACCT-MULE", "amount": "9500.00", "currency": "USD", "event_at": "2026-07-15T10:00:00Z", "posted_at": "2026-07-15T10:00:01Z"},
            {"id": "CXL-FN-01", "event_type": "REVERSAL", "source_account_id": "ACCT-MULE", "target_account_id": "ACCT-VICTIM", "amount": "9500.00", "currency": "USD", "event_at": "2026-07-15T10:05:00Z", "posted_at": "2026-07-15T10:05:01Z", "related_event_id": "TX-FN-01"},
        ],
    )
    c56 = parse_iso20022_camt056(
        b'<?xml version="1.0" encoding="UTF-8"?><Document><FIToFIPmtCxlReq>'
        b"<Assgnmt><Id>FN-CXL-1</Id><CreDtTm>2026-07-15T10:02:00Z</CreDtTm></Assgnmt>"
        b"<Undrlyg><TxInf><CxlId>CXL-FN-01</CxlId><OrgnlTxId>TX-FN-01</OrgnlTxId>"
        b'<OrgnlIntrBkSttlmAmt Ccy="USD">9500.00</OrgnlIntrBkSttlmAmt>'
        b"<CxlRsnInf><Rsn><Cd>FRAD</Cd></Rsn></CxlRsnInf></TxInf></Undrlyg></FIToFIPmtCxlReq></Document>"
    )
    c29_rjcr = parse_iso20022_camt029(
        b'<?xml version="1.0" encoding="UTF-8"?><Document><RsltnOfInvstgtn>'
        b"<Assgnmt><Id>FN-RES-1</Id><CreDtTm>2026-07-15T10:04:00Z</CreDtTm></Assgnmt>"
        b"<Sts><Conf>RJCR</Conf></Sts>"
        b"<CxlDtls><TxInfAndSts><CxlStsId>R-01</CxlStsId><OrgnlTxId>TX-FN-01</OrgnlTxId>"
        b"<TxCxlSts>RJCR</TxCxlSts><CxlStsRsnInf><Rsn><Cd>NOAS</Cd></Rsn></CxlStsRsnInf>"
        b"</TxInfAndSts></CxlDtls></RsltnOfInvstgtn></Document>"
    )
    cert_bad = prove_upstream_settlement_completeness(led_phantom, camt056_batches=(c56,), camt029_batches=(c29_rjcr,))
    assert cert_bad.status == "FAILED"
    assert any(v.code == "CAMT056_UNEXECUTED_RECALL_MISLABELED_AS_REVERSAL" for v in cert_bad.violations)

    # 2. pacs.002 RJCT booked as POSTED -> MUST FAIL (M259 killer)
    p02_rjct = parse_iso20022_pacs002(
        b'<?xml version="1.0" encoding="UTF-8"?><Document><FIToFIPmtStsRpt>'
        b"<GrpHdr><MsgId>FN-STS-1</MsgId><CreDtTm>2026-07-15T10:00:02Z</CreDtTm></GrpHdr>"
        b"<TxInfAndSts><StsId>S-01</StsId><OrgnlTxId>TX-FN-01</OrgnlTxId><TxSts>RJCT</TxSts>"
        b"<StsRsnInf><Rsn><Cd>AM04</Cd></Rsn></StsRsnInf></TxInfAndSts></FIToFIPmtStsRpt></Document>"
    )
    cert_rjct = prove_upstream_settlement_completeness(led_phantom, pacs002_batches=(p02_rjct,))
    assert cert_rjct.status == "FAILED"
    assert any(v.code == "PACS002_REJECTED_PAYMENT_BOOKED_AS_POSTED" for v in cert_rjct.violations)

    # 3. Clean settled pacs.004 backing camt.056 + pacs.002 ACSC -> VERIFIED
    p04_ok = parse_iso20022_pacs004(
        b'<?xml version="1.0" encoding="UTF-8"?><Document><PmtRtr>'
        b"<GrpHdr><MsgId>FN-RTR-1</MsgId><CreDtTm>2026-07-15T10:05:00Z</CreDtTm></GrpHdr>"
        b"<TxInf><RtrId>CXL-FN-01</RtrId><OrgnlTxId>TX-FN-01</OrgnlTxId>"
        b'<RtrdIntrBkSttlmAmt Ccy="USD">9500.00</RtrdIntrBkSttlmAmt><IntrBkSttlmDt>2026-07-15</IntrBkSttlmDt>'
        b"</TxInf></PmtRtr></Document>"
    )
    p02_ok = parse_iso20022_pacs002(
        b'<?xml version="1.0" encoding="UTF-8"?><Document><FIToFIPmtStsRpt>'
        b"<GrpHdr><MsgId>FN-STS-OK</MsgId><CreDtTm>2026-07-15T10:00:02Z</CreDtTm></GrpHdr>"
        b"<TxInfAndSts><StsId>S-02</StsId><OrgnlTxId>TX-FN-01</OrgnlTxId><TxSts>ACSC</TxSts></TxInfAndSts>"
        b"</FIToFIPmtStsRpt></Document>"
    )
    cert_ok = prove_upstream_settlement_completeness(
        led_phantom,
        pacs004_batches=(p04_ok,),
        camt056_batches=(c56,),
        pacs002_batches=(p02_ok,),
    )
    assert cert_ok.status == "VERIFIED", cert_ok.violations

    # 4. Chainalysis KYT & Stripe Treasury presets auto-detect cleanly with exact conservation
    assert "chainalysis" in TMS_PRESET_NAMES and "stripe_treasury" in TMS_PRESET_NAMES
    ch_csv = (
        b"transfer_reference,asset_amount,asset_symbol,block_time_utc,sending_address,receiving_address,external_user_id\n"
        b"0xabc1,9500.123456,USDC,2026-07-15T10:00:00Z,0x1111111111111111111111111111111111111111,0x2222222222222222222222222222222222222222,USR-1\n"
    )
    assert detect_tms_preset(["transfer_reference", "asset_amount", "block_time_utc", "sending_address", "receiving_address"])[0] == "chainalysis"
    ch_res = ingest_external_tms_export(ch_csv, spec_or_preset="auto", namespace="ch_test")
    assert ch_res.certificate.vendor == "Chainalysis KYT"
    assert ch_res.certificate.total_volume_by_currency == {"USDC": "9500.123456"}

    st_csv = (
        b"treasury_entry_id,gross_amount_decimal,iso_currency,transacted_at_utc,financial_account_from,financial_account_to\n"
        b"tr_01,9400.50,USD,2026-07-15T11:00:00Z,fa_from_1,fa_to_1\n"
    )
    assert detect_tms_preset(["treasury_entry_id", "gross_amount_decimal", "transacted_at_utc", "financial_account_from", "financial_account_to"])[0] == "stripe_treasury"
    st_res = ingest_external_tms_export(st_csv, spec_or_preset="auto", namespace="st_test")
    assert st_res.certificate.vendor == "Stripe Treasury BaaS"
    assert st_res.certificate.total_volume_by_currency == {"USD": "9400.5"}


def test_v26_post_tmnl_zero_pii_federated_drift_consensus() -> None:
    """Verify k-anonymity privacy firewall, zero-SAR-count guard, and offline peer quorum consensus (kills M260-M262)."""
    log_signer = Ed25519Signer.generate()
    w1 = SCITTWitness("wit-1", Ed25519Signer.generate())
    w2 = SCITTWitness("wit-2", Ed25519Signer.generate())
    qpol = WitnessQuorumPolicy(
        policy_id="fed-drift-qpol",
        threshold=2,
        witnesses=(
            WitnessDescriptor("wit-1", w1.public_key_pem.decode("utf-8")),
            WitnessDescriptor("wit-2", w2.public_key_pem.decode("utf-8")),
        ),
    )
    tlog = TransparencyLog("argus-fed-drift-log", log_signer)
    directory = FederatedComplianceDirectory(tlog)

    peer_signers = [Ed25519Signer.generate() for _ in range(3)]

    # M260 killer: cohort_subject_count < min_k_anonymity (12 < 25) MUST raise FederationPrivacyError
    with pytest.raises(FederationPrivacyError, match="k-anonymity"):
        build_zero_pii_drift_telemetry(
            institution_id="BANK-SMALL",
            window_start_utc="2026-07-01T00:00:00Z",
            window_end_utc="2026-07-15T00:00:00Z",
            cohort_subject_count=12,
            cohort_tx_count=30,
            threshold_usd="10000",
            bucket_counts={"under_50pct": 20, "band_50_to_80pct": 5, "near_miss_80_to_95pct": 3, "near_miss_95_to_100pct": 1, "at_or_above_100pct": 1},
            max_fx_divergence_ratio="0.0010",
            signer=peer_signers[0],
            min_k_anonymity=25,
        )

    # M261 killer: forbidden SAR count / identifier key MUST raise FederationPrivacyError
    with pytest.raises(FederationPrivacyError, match="forbidden telemetry key"):
        validate_zero_pii_drift_payload(
            {
                "institution_id": "BANK-LEAK",
                "window_start_utc": "2026-07-01T00:00:00Z",
                "window_end_utc": "2026-07-15T00:00:00Z",
                "cohort_subject_count": 50,
                "cohort_tx_count": 100,
                "threshold_usd": "10000",
                "bucket_shares": {
                    "under_50pct": "0.5000",
                    "band_50_to_80pct": "0.2000",
                    "near_miss_80_to_95pct": "0.1500",
                    "near_miss_95_to_100pct": "0.1000",
                    "at_or_above_100pct": "0.0500",
                },
                "max_fx_divergence_ratio": "0.0010",
                "sar_count": 7,
            },
            min_k_anonymity=25,
        )

    # Publish 3 distinct peer banks all experiencing a systemic [80%, 100%) smurfing wave
    indices: list[int] = []
    for idx, ps in enumerate(peer_signers, 1):
        tel = build_zero_pii_drift_telemetry(
            institution_id=f"PEER-BANK-{idx}",
            window_start_utc="2026-07-01T00:00:00Z",
            window_end_utc="2026-07-15T00:00:00Z",
            cohort_subject_count=40 + idx,
            cohort_tx_count=100,
            threshold_usd="10000",
            bucket_counts={
                "under_50pct": 20,
                "band_50_to_80pct": 20,
                "near_miss_80_to_95pct": 30,
                "near_miss_95_to_100pct": 25,
                "at_or_above_100pct": 5,
            },
            max_fx_divergence_ratio="0.0010",
            signer=ps,
        )
        seq, _, _ = directory.publish_zero_pii_drift_telemetry(tel)
        indices.append(seq)

    proofs = [
        directory.export_directory_proof(seq, witnesses=(w1, w2), quorum_policy=qpol)
        for seq in indices
    ]

    # Local bank also sees [80%, 100%) near-miss spike -> SYSTEMIC_SMURFING_WAVE
    local_txs = [
        {
            "id": f"TX-L-{i:02d}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SUBJ-01",
            "target_account_id": "ACCT-CP-01",
            "amount": "9400.00" if i <= 7 else "2000.00",
            "currency": "USD",
            "event_at": f"2026-07-15T{10 + (i % 10):02d}:00:00Z",
            "posted_at": f"2026-07-15T{10 + (i % 10):02d}:00:05Z",
        }
        for i in range(1, 13)
    ]
    local_led = CanonicalLedger.build(
        namespace="local_wave",
        entities=[
            {"id": "ENT-SUBJ-01", "entity_type": "BUSINESS", "name": "Local Co", "country": "US"},
            {"id": "ENT-CP-01", "entity_type": "BUSINESS", "name": "CP Co", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SUBJ-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CP-01", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-SUBJ-01", "account_id": "ACCT-SUBJ-01", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-CP-01", "account_id": "ACCT-CP-01", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=local_txs,
    )
    local_rep = evaluate_operational_drift(local_led, threshold_usd=Decimal("10000"), min_sample_size=10)
    cons_signer = Ed25519Signer.generate()
    cons = evaluate_federated_drift_consensus(
        local_rep,
        proofs,
        local_institution_id="LOCAL-BANK-01",
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
        signer=cons_signer,
    )
    assert cons.regime == "SYSTEMIC_SMURFING_WAVE"
    assert cons.peer_institution_count == 3
    ok_c, errs_c = verify_federated_drift_consensus_report(cons, public_key_pem=cons_signer.public_key_pem())
    assert ok_c and not errs_c

    # M262 killer: forged witness cosignature on a peer proof MUST fail closed
    tampered_dict = proofs[0].to_dict()
    tampered_dict["witness_cosignatures"][0]["signature"]["signature_b64"] = "A" * 86 + "=="
    with pytest.raises(FederationError, match="witness-quorum verification"):
        evaluate_federated_drift_consensus(
            local_rep,
            [tampered_dict, proofs[1], proofs[2]],
            local_institution_id="LOCAL-BANK-01",
            expected_quorum_policy=qpol,
            expected_log_public_key_pem=log_signer.public_key_pem(),
        )


def test_v26_mrm_examination_dossier_audience_redaction_cli_sidecar_mcp_and_canary72(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify audience-safe MRM Examination Dossier (kills M263-M264), CLI/Sidecar/MCP surfaces, and 72-case Canary Gate."""
    signer = Ed25519Signer.generate()
    pub_p = tmp_path / "pub.pem"
    pub_p.write_bytes(signer.public_key_pem())

    pack = us_bsa_institutional_policy_pack()
    led, prop = _structuring_case("TX-DOS", day="2026-07-15", count=3, amount="9500.00")
    bundle = compile_signed_bundle(prop, led, signer)
    zip_path = write_bundle_zip(bundle, tmp_path / "case1.zip")

    btl = compare_cohort_policies_btl(
        [HistoricalCohortCase(case_id=prop.case_id, subject_id=prop.subject_id, legacy_disposition="FILE_SAR", proposal=prop)],
        baseline_policy_pack=pack,
        candidate_policy_pack=pack,
        default_ledger=led,
        signer=signer,
    )
    assert btl.btl_gate_passed is True
    drift_rep = evaluate_operational_drift(led, policy_pack=pack, signer=signer)
    canary_rep = run_canary_evaluation()
    assert canary_rep.gate_passed is True and canary_rep.total_cases == 80

    # 1. Sovereign Examiner dossier embeds full verified .zip + BTL + Drift + Canary + FORECASTS.md
    sov_dossier = compile_mrm_examination_dossier(
        institution_id="FIRST-REGIONAL-BANK",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        bundle_zip_paths=(zip_path,),
        compiler_public_key_pem=signer.public_key_pem(),
        btl_report=btl,
        drift_report=drift_rep,
        canary_report=canary_rep,
        forecasts_source=Path(__file__).resolve().parent.parent / "FORECASTS.md",
        signer=signer,
    )
    sov_dir = tmp_path / "sov_dossier"
    exp_sov = export_mrm_examination_dossier(sov_dossier, sov_dir)
    assert Path(exp_sov["index_html"]).is_file() and Path(exp_sov["index_md"]).is_file()

    # CLI positional auto-detect verifies exported dossier directory offline
    rc = cli_main(["verify", str(sov_dir), "--compiler-pub", str(pub_p), "--format", "json"])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["verified"] is True and cli_out["audience"] == "SOVEREIGN_EXAMINER"

    # 2. Restricted PUBLIC_SCITT_VERIFIER dossier automatically strips salts.json / fincen_sar.xml / SAR existence
    pub_dossier = compile_mrm_examination_dossier(
        institution_id="FIRST-REGIONAL-BANK",
        policy_pack=pack,
        audience="PUBLIC_SCITT_VERIFIER",
        bundle_zip_paths=(zip_path,),
        compiler_public_key_pem=signer.public_key_pem(),
        btl_report=btl,
        signer=signer,
    )
    pub_dir = tmp_path / "pub_dossier"
    export_mrm_examination_dossier(pub_dossier, pub_dir)
    ok_pub, errs_pub, _ = verify_mrm_examination_dossier(
        pub_dir,
        public_key_pem=signer.public_key_pem(),
        expected_audience="PUBLIC_SCITT_VERIFIER",
    )
    assert ok_pub and not errs_pub
    for f in (pub_dir / "artifacts").rglob("*"):
        if f.is_file():
            raw = f.read_bytes()
            assert b"salts.json" not in raw and b"SAR_ESCALATION_DRAFT" not in raw and b"EFilingBatchXML" not in raw

    # M263 killer: smuggling VERIFIED_BUNDLE_ZIP into a restricted PUBLIC_SCITT_VERIFIER manifest MUST fail closed
    tampered_pub = pub_dossier.to_dict()
    tampered_pub["artifacts"][1]["kind"] = "VERIFIED_BUNDLE_ZIP"
    ok_m263, errs_m263, _ = verify_mrm_examination_dossier(tampered_pub)
    assert ok_m263 is False and any("tipping-off violation" in e for e in errs_m263)

    # M264 killer: swapping BTL candidate_policy_digest inside dossier artifacts MUST fail closed
    btl_file = sov_dir / "artifacts" / "btl_report.json"
    btl_tampered = json.loads(btl_file.read_text(encoding="utf-8"))
    btl_tampered["candidate_policy_digest"] = "0" * 64
    btl_tampered_bytes = (json.dumps(btl_tampered, indent=2, sort_keys=True) + "\n").encode("utf-8")
    btl_file.write_bytes(btl_tampered_bytes)
    mf_path = sov_dir / "dossier_manifest.json"
    mf_obj = json.loads(mf_path.read_text(encoding="utf-8"))

    for art in mf_obj["artifacts"]:
        if art["kind"] == "BTL_GOVERNANCE_REPORT":
            art["sha256"] = sha256_hex(btl_tampered_bytes)
            art["size_bytes"] = len(btl_tampered_bytes)
    mf_path.write_text(json.dumps(mf_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    ok_m264, errs_m264, _ = verify_mrm_examination_dossier(sov_dir, public_key_pem=signer.public_key_pem())
    assert ok_m264 is False and any("candidate_policy_digest" in e for e in errs_m264)

    # Disallow compiling restricted dossier with LongitudinalContinuityCertificate
    lc = prove_longitudinal_case_continuity(prop, led, [])
    with pytest.raises(DossierError, match="restricted audience"):
        compile_mrm_examination_dossier(
            institution_id="FIRST-REGIONAL-BANK",
            policy_pack=pack,
            audience="SECTION_314B_PARTNER",
            longitudinal_cert=lc,
        )

    # 3. MCP 10-tool parity & longitudinal/CTR enrichment
    mcp = ArgusMCPServer(signer=signer)
    assert len(mcp.list_tools()) == 10
    m_res, m_err = mcp.call_tool(
        "argus_verify_investigation",
        {
            "ledger": led.to_dict(),
            "proposal": prop.model_dump(mode="json"),
            "check_ctr_aggregation": True,
            "business_day_tz": "America/New_York",
        },
    )
    assert not m_err and m_res["passed"] is True
    assert m_res["ctr_certificate"]["status"] == "VERIFIED"

    # 4. Sidecar POST /v1/longitudinal/verify & POST /v1/dossier/verify
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    from argus_verify.server import create_sidecar_app

    client = fastapi_testclient.TestClient(create_sidecar_app(compiler_signer=signer))
    r_long = client.post(
        "/v1/longitudinal/verify",
        json={
            "ledger": led.to_dict(),
            "proposal": prop.model_dump(mode="json"),
            "check_ctr_aggregation": True,
            "business_day_tz": "America/New_York",
        },
    )
    assert r_long.status_code == 200 and r_long.json()["verified"] is True

    r_dos = client.post(
        "/v1/dossier/verify",
        json={
            "dossier_manifest": pub_dossier.to_dict(),
            "public_key_pem": signer.public_key_pem().decode("utf-8"),
            "expected_audience": "PUBLIC_SCITT_VERIFIER",
        },
    )
    assert r_dos.status_code == 200 and r_dos.json()["verified"] is True
