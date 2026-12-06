"""Zero-mock fail-closed edge, tamper, and security coverage suite (Part 2).

Exercises fail-closed XSD/XXE, SOP compiler, deterministic directive repair,
classical/hybrid-PQC cryptography, and offline Evidence Bundle verification paths
across BOTH 4-dep and [smt] modes. Zero `unittest.mock` usage.
"""
from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from argus_verify import (
    AgentDelegation,
    AgentInvestigationTrace,
    AggregateMetricBinding,
    BankPolicyPack,
    CanonicalLedger,
    ClaimIR,
    Ed25519Signer,
    GoAMLReportingEntityConfig,
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
    TemporalOwnershipBinding,
    TransparencyLog,
    VerificationPolicy,
    compile_claim_ir_to_proposal,
    compile_fincen_sar_xml,
    compile_goaml_str_xml,
    compile_signed_bundle,
    sign_agent_trace,
    us_bsa_institutional_policy_pack,
    validate_fincen_sar_xml,
    validate_goaml_str_xml,
    verify_bundle_files,
)
from argus_verify.bundle import BUNDLE_QUORUM_DOMAIN, RECEIPT_DIGEST_DOMAIN
from argus_verify.canonical import canonical_digest, canonical_json, decimal_string, sha256_hex
from argus_verify.crypto import (
    HYBRID_PQC_ALGORITHM,
    MLDSA65_SIGNATURE_BYTES,
    RECEIPT_SIG_DOMAIN,
    CryptoError,
    HybridEd25519MLDSA65Signer,
    _decode_strict_base64url,
    _split_private_key_pem_blocks,
    extract_cose_public_keys,
    has_mldsa65_public_key,
    is_mldsa65_available,
    load_any_signer_from_private_pem,
    parse_public_key_pem_bundle,
    resolve_cose_signer_alg_and_kid,
    serialize_signature_envelope,
    sign_cose_sig_structure,
    verify_any_signature_envelope,
    verify_hybrid_ed25519_mldsa65_signature,
    verify_mldsa65_raw_bytes,
)
from argus_verify.federation import SCITTWitness, WitnessDescriptor, WitnessQuorumPolicy
from argus_verify.fincen_xml import FINCEN_NS, FilingInstitutionConfig
from argus_verify.goaml_xml import (
    _has_placeholder_entity_name,
    _is_placeholder_rentity_id,
    _reject_goaml_float,
    load_goaml_reporting_entity_config,
)
from argus_verify.policy import PolicyRule, parse_policy_expr
from argus_verify.policy_compiler import (
    MAX_SOP_LINES,
    PolicyCompilationError,
    _build_pack_from_csv,
    _normalize_raw_pack_dict,
    _parse_bool_scalar,
    _parse_bounded_sop_yaml,
    _parse_int_scalar,
    _parse_yaml_inline_list,
    compile_policy_from_csv,
    compile_policy_from_json,
    compile_policy_from_yaml,
    compile_sop_policy,
)
from argus_verify.proposer import (
    FlowPathClaim,
    NoThresholdBreachClaim,
    ReconciliationStatusClaim,
    TemporalOwnershipClaim,
)
from argus_verify.repair import (
    RepairDirective,
    RepairFeedback,
    _directive_for_violation,
    apply_deterministic_repair_directives,
    verify_and_repair,
)
from argus_verify.verifier import Violation


def _structuring_case(
    prefix: str = "TX-P2",
    *,
    day: str = "2026-07-15",
    count: int = 3,
    amount: str = "9500.00",
    disposition: str = "SAR_ESCALATION_DRAFT",
) -> tuple[CanonicalLedger, ProposedInvestigation]:
    txs: list[dict[str, Any]] = []
    for i in range(1, count + 1):
        txs.append({
            "id": f"{prefix}-{i:02d}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SUBJ-01",
            "target_account_id": "ACCT-CP-01",
            "amount": amount,
            "currency": "USD",
            "event_at": f"{day}T{9 + i:02d}:00:00Z",
            "posted_at": f"{day}T{9 + i:02d}:00:05Z",
        })
    led = CanonicalLedger.build(
        namespace=f"ns_{prefix.lower()}",
        entities=[
            {"id": "ENT-SUBJ-01", "entity_type": "BUSINESS", "name": "Apex Logistics LLC", "country": "US"},
            {"id": "ENT-CP-01", "entity_type": "BUSINESS", "name": "Harbor Clearing Corp", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SUBJ-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CP-01", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-S1",
                "entity_id": "ENT-SUBJ-01",
                "account_id": "ACCT-SUBJ-01",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
            },
            {
                "id": "REL-C1",
                "entity_id": "ENT-CP-01",
                "account_id": "ACCT-CP-01",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
            },
        ],
        transactions=txs,
    )
    total_str = decimal_string(Decimal(amount) * count)
    disp_lit: Any = disposition
    prop = ProposedInvestigation(
        case_id=f"CASE-{prefix}",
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
            why="Verified structuring summary.",
            how="Wire transfers.",
        ),
    )
    return led, prop


# ── 1. UNODC goAML 5.0 XML Compiler & Validator Coverage ────────────────────


def test_goaml_config_compiler_and_validator_all_error_paths(tmp_path: Path) -> None:
    """Exercise every config, compiler, XXE, schema, wallet, and total guard in goaml_xml.py."""
    with pytest.raises(ValueError, match="IEEE-754"):
        _reject_goaml_float("1.5")
    assert _is_placeholder_rentity_id("") is True
    assert _is_placeholder_rentity_id("0000000") is True
    assert _is_placeholder_rentity_id("DE-BANK-42") is False
    assert _has_placeholder_entity_name("") is True

    for bad_cfg in (
        {"rentity_id": "   "},
        {"submission_code": "X"},
        {"report_code": "BAD"},
        {"currency_code_local": "12"},
        {"amla_sector": "INVALID_SECTOR"},
        {"fiu_country_code": "USA"},
        {"submission_date_utc": "not-iso"},
    ):
        with pytest.raises(ValueError):
            GoAMLReportingEntityConfig(**bad_cfg)

    ready_cfg = GoAMLReportingEntityConfig(
        rentity_id="DE-FIU-9001",
        reporting_entity_name="Rheinische Kreditbank AG",
        submission_date_utc="2026-07-15T18:00:00Z",
    )
    assert ready_cfg.is_submission_ready() is True
    assert load_goaml_reporting_entity_config(ready_cfg) is ready_cfg
    assert load_goaml_reporting_entity_config(ready_cfg.to_dict()).rentity_id == "DE-FIU-9001"
    with pytest.raises(ValueError):
        GoAMLReportingEntityConfig.from_dict("not-a-map")  # type: ignore[arg-type]

    nul_cfg = tmp_path / "nul.json"
    nul_cfg.write_bytes(b'{"rentity_id":"A\x00B"}')
    with pytest.raises(ValueError, match="NUL"):
        load_goaml_reporting_entity_config(nul_cfg)

    flt_cfg = tmp_path / "flt.json"
    flt_cfg.write_text('{"rentity_id": 1.25}', encoding="utf-8")
    with pytest.raises(ValueError, match="IEEE-754"):
        load_goaml_reporting_entity_config(flt_cfg)

    arr_cfg = tmp_path / "arr.json"
    arr_cfg.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="object"):
        load_goaml_reporting_entity_config(arr_cfg)

    led, prop = _structuring_case("TX-GOAML")
    with pytest.raises(ValueError, match="at least one cited eligible"):
        compile_goaml_str_xml(prop.model_copy(update={"cited_event_ids": ["NO-SUCH-TX"]}), led)

    # Empty typologies fallback to STR_OTHER_SUSPICIOUS
    compiled_no_typ = compile_goaml_str_xml(prop.model_copy(update={"typologies": []}), led, config=ready_cfg)
    assert b"STR_OTHER_SUSPICIOUS" in compiled_no_typ.xml_bytes
    assert compiled_no_typ.to_dict()["filing_readiness"] == "GOAML_SUBMISSION_READY"

    # validate_goaml_str_xml fail-closed paths
    assert not validate_goaml_str_xml(b"").valid
    assert not validate_goaml_str_xml(b"<report>\x00</report>").valid
    assert not validate_goaml_str_xml(b"<!DOCTYPE x><report/>").valid
    assert not validate_goaml_str_xml(b"<report><broken>").valid
    assert not validate_goaml_str_xml(b"<wrongroot/>").valid

    # Rich malformed goAML document hitting every field & transaction validator
    bad_goaml = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b"<report>"
        b"<rentity_id>0000</rentity_id>"
        b"<submission_code>Z</submission_code>"
        b"<report_code>ZZZ</report_code>"
        b"<entity_reference>CASE-1</entity_reference>"
        b"<submission_date>not-a-date</submission_date>"
        b"<currency_code_local>12</currency_code_local>"
        b"<amla_metadata><reporting_entity_name>ARGUS DRAFT</reporting_entity_name></amla_metadata>"
        b"<transaction>"
        b"  <transactionnumber></transactionnumber>"
        b"  <date_transaction></date_transaction>"
        b"  <amount_local>-5</amount_local>"
        b"  <t_to_my_client><to_wallet><wallet_address>0x" + b"a" * 38 + b"</wallet_address></to_wallet></t_to_my_client>"
        b"</transaction>"
        b"<transaction>"
        b"  <transactionnumber>T2</transactionnumber>"
        b"  <date_transaction>bad-ts</date_transaction>"
        b"  <amount_local>not-a-dec</amount_local>"
        b"</transaction>"
        b"</report>"
    )
    vres = validate_goaml_str_xml(bad_goaml)
    assert not vres.valid and len(vres.errors) >= 10
    assert vres.to_dict()["filing_readiness"] == "DRAFT_PLACEHOLDER_RENTITY"

    # Zero transactions + currency mismatch + exact total mismatch
    no_tx_goaml = (
        b"<report><rentity_id>DE-1</rentity_id><submission_code>E</submission_code>"
        b"<report_code>STR</report_code><entity_reference>C1</entity_reference>"
        b"<submission_date>2026-07-15T10:00:00Z</submission_date>"
        b"<currency_code_local>EUR</currency_code_local><reason>Test</reason>"
        b"<report_indicators><indicator>STR_LAYERING</indicator></report_indicators></report>"
    )
    vres_notx = validate_goaml_str_xml(no_tx_goaml, expected_currency="USD")
    assert not vres_notx.valid and any("at least one <transaction>" in e for e in vres_notx.errors)
    assert any("expected currency" in e for e in vres_notx.errors)

    vres_tot = validate_goaml_str_xml(compiled_no_typ.xml_bytes, expected_exact_total="999999")
    assert not vres_tot.valid and any("aggregate <amount_local> total" in e for e in vres_tot.errors)


# ── 2. FinCEN SAR XML 2.0 XSD & Business Rules Coverage ─────────────────────


def test_fincen_sar_xml_all_xsd_sequence_cardinality_and_rule_rejections() -> None:
    """Exercise every fail-closed XSD sequence, SeqNum, association, party, amount, and narrative guard in fincen_xml.py."""
    led, prop = _structuring_case("TX-FC")
    inst_cfg = FilingInstitutionConfig(
        filing_institution_name="Pacific Meridian Bank",
        filing_institution_tin="123456789",
        transmitter_name="Pacific Meridian Bank",
        transmitter_tin="123456789",
    )
    base_res = compile_fincen_sar_xml(
        prop,
        led,
        narrative_text="Verified structuring summary across 3 USD transfers totaling USD 28500.",
        computed_totals_by_currency={"USD": "28500"},
        institution=inst_cfg,
    )
    assert validate_fincen_sar_xml(base_res.xml_bytes).valid is True

    # XXE, malformed XML, wrong root, missing FormTypeCode, zero activities
    assert not validate_fincen_sar_xml(b"<!DOCTYPE x><a/>").valid
    assert not validate_fincen_sar_xml(b"<broken").valid
    assert not validate_fincen_sar_xml(b"<wrong/>").valid

    def q(tag: str) -> str:
        return f"{{{FINCEN_NS}}}{tag}"

    def _mutate(fn: Any) -> bytes:
        root = ET.fromstring(base_res.xml_bytes)
        fn(root)
        return bytes(ET.tostring(root, encoding="utf-8"))

    # 1. Invalid & duplicate SeqNum + ActivityCount/PartyCount/TotalAmount mismatch
    def _m_seq(root: ET.Element) -> None:
        root.attrib["ActivityCount"] = "99"
        root.attrib["PartyCount"] = "99"
        root.attrib["TotalAmount"] = "99"
        act = root.find(q("Activity"))
        assert act is not None
        act.attrib["SeqNum"] = "0"
        parties = act.findall(q("Party"))
        parties[0].attrib["SeqNum"] = "777"
        parties[1].attrib["SeqNum"] = "777"
        ET.SubElement(act, q("UnsupportedActivityChild"))

    r1 = validate_fincen_sar_xml(_mutate(_m_seq))
    assert not r1.valid and len(r1.errors) >= 6

    # 2. Activity sequence out of order, bad FilingDateText, missing ActivityAssociation & SuspiciousActivity & Narrative
    def _m_missing_blocks(root: ET.Element) -> None:
        act = root.find(q("Activity"))
        assert act is not None
        fd = act.find(q("FilingDateText"))
        assert fd is not None
        fd.text = "BAD"
        for tag in ("ActivityAssociation", "SuspiciousActivity", "ActivityNarrativeInformation"):
            for el in list(act.findall(q(tag))):
                act.remove(el)
        # Out-of-order: append another FilingDateText at end
        ET.SubElement(act, q("FilingDateText")).text = "20260715"

    r2 = validate_fincen_sar_xml(_mutate(_m_missing_blocks))
    assert not r2.valid and len(r2.errors) >= 5

    # 3. ActivityAssociation errors: bad child, out-of-order, non-'Y', mutually exclusive Initial+Continuing, prior doc errors
    def _m_assoc(root: ET.Element) -> None:
        act = root.find(q("Activity"))
        assert act is not None
        assoc = act.find(q("ActivityAssociation"))
        assert assoc is not None
        ET.SubElement(assoc, q("ContinuingActivityReportIndicator")).text = "N"
        ET.SubElement(assoc, q("BogusAssocChild")).text = "Y"
        # Put prior doc number in invalid format on initial filing
        pdoc = ET.Element(q("EFilingPriorDocumentNumber"))
        pdoc.text = "123"
        act.insert(1, pdoc)

    r3 = validate_fincen_sar_xml(_mutate(_m_assoc))
    assert not r3.valid and len(r3.errors) >= 4

    # 4. Continuing SAR missing prior doc + bad cumulative amount + non-continuing cumulative forbidden + mutual exclusion
    def _m_cont(root: ET.Element) -> None:
        act = root.find(q("Activity"))
        assert act is not None
        assoc = act.find(q("ActivityAssociation"))
        assert assoc is not None
        assoc.clear()
        ET.SubElement(assoc, q("ContinuingActivityReportIndicator")).text = "Y"
        susp = act.find(q("SuspiciousActivity"))
        assert susp is not None
        ET.SubElement(susp, q("CumulativeTotalViolationAmountText")).text = "00010"
        ET.SubElement(susp, q("AmountUnknownIndicator")).text = "Y"
        ET.SubElement(susp, q("SuspiciousActivityFromDateText")).text = "20260801"
        ET.SubElement(susp, q("BogusSuspChild"))

    r4 = validate_fincen_sar_xml(_mutate(_m_cont))
    assert not r4.valid and len(r4.errors) >= 5

    # 5. Continuing SAR valid cumulative mismatch & non-initial no-indicators & empty/bad narrative/IP/cyber/classification
    def _m_party_and_narr(root: ET.Element) -> None:
        act = root.find(q("Activity"))
        assert act is not None
        parties = act.findall(q("Party"))
        # Corrupt first party: remove TIN, add bad ElectronicAddress, add bad Account (empty, >40 chars, truncated EVM), add bogus child
        p0 = parties[0]
        for pid in list(p0.findall(q("PartyIdentification"))):
            p0.remove(pid)
        ET.SubElement(p0, q("BogusPartyChild"))
        ea = ET.SubElement(p0, q("ElectronicAddress"))
        ET.SubElement(ea, q("ElectronicAddressTypeCode")).text = "Z"
        ET.SubElement(ea, q("ElectronicAddressText")).text = ""
        # Subject party (type 33)
        subj_p = next(p for p in parties if p.findtext(q("ActivityPartyTypeCode")) == "33")
        acc1 = ET.SubElement(subj_p, q("Account"))
        ET.SubElement(acc1, q("AccountNumberText")).text = ""
        acc2 = ET.SubElement(subj_p, q("Account"))
        ET.SubElement(acc2, q("AccountNumberText")).text = "A" * 45
        acc3 = ET.SubElement(subj_p, q("Account"))
        ET.SubElement(acc3, q("AccountNumberText")).text = "0x" + "b" * 38
        # Bad IP & incomplete CyberEvent
        ip_el = ET.SubElement(act, q("ActivityIPAddress"))
        ET.SubElement(ip_el, q("IPAddressText")).text = "999.999.999.999"
        cyb_el = ET.SubElement(act, q("CyberEventIndicators"))
        ET.SubElement(cyb_el, q("CyberEventIndicatorsTypeCode")).text = ""
        # Bad classification (missing subtype + duplicate)
        susp = act.find(q("SuspiciousActivity"))
        assert susp is not None
        c_empty = ET.SubElement(susp, q("SuspiciousActivityClassification"))
        ET.SubElement(c_empty, q("SuspiciousActivityTypeID")).text = ""
        # Bad narrative blocks: wrong seq num, empty text, >4000 chars
        narr = act.find(q("ActivityNarrativeInformation"))
        assert narr is not None
        n_seq = narr.find(q("ActivityNarrativeSequenceNumber"))
        n_txt = narr.find(q("ActivityNarrativeText"))
        assert n_seq is not None and n_txt is not None
        n_seq.text = "9"
        n_txt.text = "   "
        narr2 = ET.SubElement(act, q("ActivityNarrativeInformation"))
        ET.SubElement(narr2, q("ActivityNarrativeSequenceNumber")).text = "2"
        ET.SubElement(narr2, q("ActivityNarrativeText")).text = "X" * 4005

    r5 = validate_fincen_sar_xml(_mutate(_m_party_and_narr))
    assert not r5.valid and len(r5.errors) >= 10
    assert any("missing a 9-digit TIN" in w for w in r5.placeholder_warnings)

    # 6. Non-continuing cumulative forbidden, decimal amount rejected, missing amount for positive expected total
    def _m_amt(root: ET.Element) -> None:
        act = root.find(q("Activity"))
        assert act is not None
        susp = act.find(q("SuspiciousActivity"))
        assert susp is not None
        ET.SubElement(susp, q("CumulativeTotalViolationAmountText")).text = "100"
        amt = susp.find(q("TotalSuspiciousAmountText"))
        assert amt is not None
        amt.text = "123.45"

    r6 = validate_fincen_sar_xml(_mutate(_m_amt))
    assert not r6.valid and any("whole dollars only" in e for e in r6.errors)

    def _m_no_amt(root: ET.Element) -> None:
        act = root.find(q("Activity"))
        assert act is not None
        susp = act.find(q("SuspiciousActivity"))
        assert susp is not None
        amt = susp.find(q("TotalSuspiciousAmountText"))
        assert amt is not None
        susp.remove(amt)

    r7 = validate_fincen_sar_xml(_mutate(_m_no_amt), expected_exact_usd_total=Decimal("100"))
    assert not r7.valid and any("missing TotalSuspiciousAmountText" in e for e in r7.errors)


# ── 3. Policy Compiler YAML/CSV/JSON Coverage ───────────────────────────────


def test_policy_compiler_yaml_csv_json_fail_closed_edges(tmp_path: Path) -> None:
    """Exercise all parser guards, error paths, and auto-detection branches in policy_compiler.py."""
    assert _parse_bool_scalar("false", "enabled") is False
    with pytest.raises(PolicyCompilationError):
        _parse_bool_scalar("maybe", "enabled")
    with pytest.raises(PolicyCompilationError):
        _parse_int_scalar("12.3", "window_seconds")
    assert _parse_yaml_inline_list("[]") == []
    with pytest.raises(PolicyCompilationError):
        _parse_yaml_inline_list("not-a-list")

    # YAML error paths
    with pytest.raises(PolicyCompilationError, match="MAX_SOP_LINES"):
        _parse_bounded_sop_yaml("\n" * (MAX_SOP_LINES + 5))
    for bad_yaml in (
        "policy_id: 'A'\n\trules: []\n",
        "--- \npolicy_id: 'A'\n",
        "no_colon_line\n",
        "rules: bad_scalar\n",
        "fx_rates_to_usd: bad_scalar\n",
        "policy_id: 'A'\n  unexpected_indent: 1\n",
        "exempt_entity_ids:\n  not_a_dash\n",
        "fx_rates_to_usd:\n  NO_COLON\n",
        "rules:\n  - no_colon_after_dash\n",
        "rules:\n  orphan_field: 1\n",
    ):
        with pytest.raises(PolicyCompilationError):
            _parse_bounded_sop_yaml(bad_yaml)

    # Rich valid YAML hitting rules: [], fx_rates_to_usd: {}, null scalar, int top fields, ubo_subset_rules int fields & enabled on `-`
    rich_yaml = (
        'policy_id: "YAML-RICH"\n'
        'policy_version: "1.0"\n'
        "default_currency: null\n"
        "structuring_window_seconds: 172800\n"
        "fx_rates_to_usd: {}\n"
        "rules: []\n"
        "ubo_subset_rules:\n"
        "  - enabled: true\n"
        '    rule_id: "UBO-1"\n'
        '    description: "UBO structuring"\n'
        '    effect: "MANDATORY_ESCALATE"\n'
        '    min_tx_amount: "3000"\n'
        '    min_subset_total: "10000"\n'
        "    min_subset_count: 2\n"
        "    window_seconds: 172800\n"
        "    max_subset_count: null\n"
    )
    parsed_rich = _parse_bounded_sop_yaml(rich_yaml)
    assert parsed_rich["structuring_window_seconds"] == 172800 and parsed_rich["default_currency"] is None

    # _normalize_raw_pack_dict with PolicyRule passthrough, non-dict rule, invalid pack
    r_obj = PolicyRule(
        rule_id="R1",
        effect="MANDATORY_ESCALATE",
        description="Test rule",
        condition=parse_policy_expr("total_volume >= 10000"),
    )
    p_norm = _normalize_raw_pack_dict({"policy_id": "N1", "policy_version": "1.0", "rules": [r_obj]})
    assert len(p_norm.rules) == 1
    with pytest.raises(PolicyCompilationError, match="must be an object"):
        _normalize_raw_pack_dict({"policy_id": "N1", "policy_version": "1.0", "rules": ["bad"]})
    with pytest.raises(PolicyCompilationError, match="Invalid BankPolicyPack"):
        _normalize_raw_pack_dict({"policy_id": "", "policy_version": "1.0"})

    # CSV SOP compiler errors & tabular denominator + payroll/merchant exclusions + UBO rules
    with pytest.raises(PolicyCompilationError, match="MAX_SOP_LINES"):
        _build_pack_from_csv("\n" * (MAX_SOP_LINES + 5), policy_id="P", policy_version="1.0")
    for bad_csv in (
        "rule_id,rule_id,effect,description,condition\n",
        "rule_id,effect,description\n",
        "rule_id,effect,description,condition\nR1,MANDATORY_ESCALATE,d,total_volume >= 1,EXTRA\n",
        "rule_id,effect,description,condition\n,MANDATORY_ESCALATE,d,total_volume >= 1\n",
        "rule_id,rule_type,effect,description,condition\nU1,UBO_SUBSET_RULE,AUTO_EXEMPT,d,\n",
        "rule_id,rule_type,effect,description,min_subset_total\nU1,UBO_SUBSET_RULE,MANDATORY_ESCALATE,d,not_num\n",
        "rule_id,rule_type,effect,description,condition\nR1,BOGUS_TYPE,MANDATORY_ESCALATE,d,total_volume >= 1\n",
        "rule_id,effect,description,metric,op,threshold\nR1,MANDATORY_ESCALATE,d,bad_metric,>=,10\n",
        "rule_id,effect,description,condition\nR1,BOGUS_EFF,d,total_volume >= 1\n",
        "rule_id,effect,description,condition\nR1,MANDATORY_ESCALATE,d,not valid expr ???\n",
        "rule_id,effect,description,condition\n",
    ):
        with pytest.raises(PolicyCompilationError):
            _build_pack_from_csv(bad_csv, policy_id="P", policy_version="1.0")

    good_tabular_csv = (
        "rule_id,effect,description,metric,op,threshold,denominator,min_denominator,exclude_verified_payroll,exclude_verified_merchant\n"
        "R-RATIO,MANDATORY_ESCALATE,Rapid outflow ratio,total_outflow,>=,0.85,total_inflow,1000,true,yes\n"
    )
    tab_pack = _build_pack_from_csv(good_tabular_csv, policy_id="TAB-1", policy_version="1.0")
    assert len(tab_pack.rules) == 1

    # Top-level JSON/CSV/YAML UTF-8 & auto-detection errors
    with pytest.raises(PolicyCompilationError, match="JSON object"):
        compile_policy_from_json("[]", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="UTF-8"):
        compile_policy_from_csv(b"\xff\xfe", policy_id="P", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="UTF-8"):
        compile_policy_from_yaml(b"\xff\xfe", require_smt_audit=False)
    with pytest.raises(PolicyCompilationError, match="not found"):
        compile_sop_policy(tmp_path / "does_not_exist.yaml", require_smt_audit=False)
    assert compile_sop_policy(good_tabular_csv, policy_id="AUTO-CSV", require_smt_audit=False).source_format == "CSV"
    assert compile_sop_policy(rich_yaml, require_smt_audit=False).source_format == "YAML"


# ── 4. Repair Directive & Deterministic Repair Operator Coverage ────────────


def test_repair_directives_fx_and_fail_closed_edges() -> None:
    """Exercise all _directive_for_violation branches and apply_deterministic_repair_directives edges."""
    for code, fld in (
        ("ARITHMETIC_TOTAL_MISMATCH", "f"),
        ("ARITHMETIC_COUNT_MISMATCH", "f"),
        ("MIXED_CURRENCY_SUM", "f"),
        ("INELIGIBLE_TRANSACTION_CITED", "f"),
        ("TEMPORAL_OWNERSHIP_VIOLATION", "f"),
        ("COUNTERFACTUAL_FALSE_DISMISSAL", "f"),
        ("MATERIAL_OMISSION_CHERRY_PICK", "f"),
        ("UNGROUNDED_DEFENSIVE_SAR", "disposition"),
        ("UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL", "disposition"),
        ("SMT_POLICY_VIOLATION", "factual_claims[0]"),
        ("SMT_POLICY_VIOLATION", "disposition"),
        ("SMT_SOLVER_UNKNOWN_ESCALATE", "disposition"),
        ("OTHER_CODE", "f"),
    ):
        d = _directive_for_violation(Violation(code=code, field=fld, message="m", expected="1", observed="2"))
        assert d.to_dict()["code"] == code

    # FX ledger + ClaimIR + various claim types for apply_deterministic_repair_directives
    fx_led = CanonicalLedger.build(
        namespace="ns_rep_fx",
        entities=[
            {"id": "ENT-S", "entity_type": "BUSINESS", "name": "Sender Co", "country": "US"},
            {"id": "ENT-R", "entity_type": "BUSINESS", "name": "Receiver Co", "country": "US"},
        ],
        accounts=[
            {"id": "A-EUR", "account_type": "CHECKING", "currency": "EUR"},
            {"id": "A-USD", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EXT", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-S", "account_id": "A-EUR", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-S", "account_id": "A-USD", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R3", "entity_id": "ENT-R", "account_id": "A-EXT", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "FX-1",
                "event_type": "FX_CONVERSION",
                "source_account_id": "A-EUR",
                "target_account_id": "A-USD",
                "amount": "1000.00",
                "currency": "EUR",
                "fx_counter_currency": "USD",
                "fx_counter_amount": "1100.00",
                "event_at": "2026-07-15T10:00:00Z",
                "posted_at": "2026-07-15T10:00:05Z",
            },
            {
                "id": "TX-PEND",
                "event_type": "TRANSFER",
                "source_account_id": "A-USD",
                "target_account_id": "A-EXT",
                "amount": "500.00",
                "currency": "USD",
                "status": "PENDING",
                "event_at": "2026-07-15T11:00:00Z",
                "posted_at": "2026-07-15T11:00:05Z",
            },
            {
                "id": "TX-OUT-WIN",
                "event_type": "TRANSFER",
                "source_account_id": "A-USD",
                "target_account_id": "A-EXT",
                "amount": "200.00",
                "currency": "USD",
                "event_at": "2026-08-15T11:00:00Z",
                "posted_at": "2026-08-15T11:00:05Z",
            },
            {
                "id": "TX-OTHER-ACCT",
                "event_type": "TRANSFER",
                "source_account_id": "A-EXT",
                "target_account_id": "A-EXT",
                "amount": "300.00",
                "currency": "USD",
                "event_at": "2026-07-15T12:00:00Z",
                "posted_at": "2026-07-15T12:00:05Z",
            },
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-REP",
        subject_id="ENT-S",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        cited_event_ids=["FX-1", "FX-1", "TX-PEND"],
        cited_entity_ids=["ENT-S"],
        cited_account_ids=["A-EUR", "A-USD"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="C1",
                section="WHAT",
                statement="USD counter leg.",
                cited_event_ids=["FX-1"],
                currency="USD",
                claimed_total="100.00",
                claimed_count=1,
            ),
            TemporalOwnershipClaim(
                claim_id="C2",
                section="WHO",
                statement="Missing account.",
                entity_id="ENT-S",
                account_id="A-NO-SUCH",
                at_utc="2026-07-15T10:00:00Z",
            ),
            NoThresholdBreachClaim(
                claim_id="C3",
                section="WHY",
                statement="No breach.",
                account_ids=["A-USD"],
                currency="USD",
                window_start_utc="2026-07-15T00:00:00Z",
                window_end_utc="2026-07-15T23:59:59Z",
                max_claimed_volume="0",
            ),
            ReconciliationStatusClaim(
                claim_id="C4",
                section="HOW",
                statement="Reconciled.",
                claimed_status="RECONCILED",
            ),
            FlowPathClaim(
                claim_id="C5",
                section="HOW",
                statement="Pending leg dropped.",
                cited_event_ids=["FX-1", "TX-PEND"],
                currency="EUR",
                claimed_start_amount="1000.00",
                claimed_end_amount="1000.00",
            ),
        ],
        sections=NarrativeSections(who="ENT-S", what="FX", where="US", when="2026-07-15", why="Test", how="FX"),
    )

    fb_ungrounded = RepairFeedback(
        attempt=1,
        violation_count=1,
        directives=[RepairDirective("UNGROUNDED_DEFENSIVE_SAR", "disposition", None, None, "downgrade")],
        verified_totals_by_currency={"USD": "1100"},
        ledger_digest=fx_led.ledger_digest(),
        smt_unsat_core=["R1"],
        smt_witness_event_ids=["FX-1", "TX-OUT-WIN"],
        policy_digest="a" * 64,
    )
    assert "Z3 UBO subset witness events" in fb_ungrounded.to_prompt_text()
    repaired_1 = apply_deterministic_repair_directives(prop, fx_led, fb_ungrounded)
    assert repaired_1.disposition == "ESCALATE_HUMAN_REVIEW"
    assert any(isinstance(c, SumByCurrencyClaim) and c.claimed_total == "1100" for c in repaired_1.factual_claims)
    assert any(isinstance(c, NoThresholdBreachClaim) and c.max_claimed_volume == "1100" for c in repaired_1.factual_claims)

    fb_unknown = RepairFeedback(
        attempt=1,
        violation_count=1,
        directives=[RepairDirective("SMT_SOLVER_UNKNOWN_ESCALATE", "disposition", None, None, "escalate")],
        verified_totals_by_currency={},
        ledger_digest=fx_led.ledger_digest(),
    )
    # Invalid ClaimIR forces exception fallback and clearing of claim_ir
    bad_ir = ClaimIR(
        case_id="CASE-REP",
        subject_id="ENT-S",
        aggregates=(
            AggregateMetricBinding(
                binding_id="B1",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("NONEXISTENT-TX",),
            ),
        ),
    )
    repaired_2 = apply_deterministic_repair_directives(
        prop.model_copy(update={"disposition": "AUTO_DISPOSITION_NO_SAR", "claim_ir": bad_ir}),
        fx_led,
        fb_unknown,
    )
    assert repaired_2.disposition == "ESCALATE_HUMAN_REVIEW" and repaired_2.claim_ir is None

    with pytest.raises(ValueError, match="max_retries"):
        verify_and_repair(lambda _a, _f: prop, fx_led, max_retries=0)


# ── 5. Classical & Hybrid PQC Cryptography Fail-Closed Coverage ─────────────


def test_crypto_pem_cose_and_hybrid_signature_fail_closed_edges() -> None:
    """Exercise PEM splitting, unsupported keys, COSE alg guards, and hybrid signature rejection paths in crypto.py."""
    ed = Ed25519Signer.generate()
    ed_pub = ed.public_key_pem()
    ed_priv = ed.private_key_pem()
    dig = sha256_hex(b"crypto-cov")
    dom = b"argus.test.cov.v1"

    # Private PEM block splitting guards
    assert len(_split_private_key_pem_blocks(ed_priv.rstrip(b"\n"))) == 1
    assert load_any_signer_from_private_pem(ed_priv).key_id == ed.key_id
    with pytest.raises(CryptoError):
        _split_private_key_pem_blocks(b"")
    with pytest.raises(CryptoError):
        _split_private_key_pem_blocks(b"not a pem")
    with pytest.raises(CryptoError):
        _split_private_key_pem_blocks(b"GARBAGE\n" + ed_priv)
    with pytest.raises(CryptoError):
        _split_private_key_pem_blocks(ed_priv + b"\nGARBAGE")

    # Unsupported key type (EC P-256 public key) for parse_public_key_pem_bundle & extract_cose_public_keys
    ec_pub_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    for fn in (parse_public_key_pem_bundle, extract_cose_public_keys):
        with pytest.raises(CryptoError):
            fn(b"")
        with pytest.raises(CryptoError):
            fn(ed_priv)
        with pytest.raises(CryptoError):
            fn(b"no-pem-here")
        with pytest.raises(CryptoError):
            fn(b"PREFIX\n" + ed_pub)
        with pytest.raises(CryptoError):
            fn(ed_pub + b"\nSUFFIX")
        with pytest.raises(CryptoError):
            fn(ed_pub + ed_pub)
        with pytest.raises(CryptoError):
            fn(ec_pub_pem)
        with pytest.raises(CryptoError):
            fn(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")

    assert has_mldsa65_public_key(b"garbage") is False
    assert has_mldsa65_public_key(ed_pub) is False

    # COSE helper error paths
    class _DummyEdWrapper:
        algorithm = "Ed25519"
        ed25519_signer = ed

    class _DummyBadSigner:
        algorithm = "UNKNOWN"
        key_id = "k"

        def sign_digest(self, _d: bytes, _h: str) -> Any:
            return 12345

    assert resolve_cose_signer_alg_and_kid(_DummyEdWrapper()) == (-8, ed.key_id)
    assert len(sign_cose_sig_structure(-8, _DummyEdWrapper(), b"payload")) == 64
    with pytest.raises(CryptoError):
        resolve_cose_signer_alg_and_kid(_DummyBadSigner())
    with pytest.raises(CryptoError):
        sign_cose_sig_structure(-49, ed, b"payload")
    with pytest.raises(CryptoError):
        sign_cose_sig_structure(-8, _DummyBadSigner(), b"payload")
    with pytest.raises(CryptoError):
        sign_cose_sig_structure(-99, ed, b"payload")
    with pytest.raises(CryptoError):
        serialize_signature_envelope(_DummyBadSigner(), dom, dig)  # type: ignore[arg-type]

    # _decode_strict_base64url
    assert _decode_strict_base64url("!!!", 64, "sig")[0] is None
    assert _decode_strict_base64url("A", 64, "sig")[0] is None
    assert _decode_strict_base64url("AAAA", 64, "sig")[0] is None

    # verify_any_signature_envelope fail-closed paths
    ed_env = serialize_signature_envelope(ed, dom, dig)
    assert verify_any_signature_envelope(ed_pub, dom, dig, "not-map")[0] is False  # type: ignore[arg-type]
    assert verify_any_signature_envelope(b"bad", dom, dig, ed_env)[0] is False
    assert verify_any_signature_envelope(ed_pub, b"\xff", dig, ed_env)[0] is False
    assert verify_any_signature_envelope(ed_pub, dom, dig, {**ed_env, "domain": "wrong"})[0] is False
    assert verify_any_signature_envelope(ed_pub, dom, dig, {**ed_env, "signed_digest": "0" * 64})[0] is False
    assert verify_any_signature_envelope(ed_pub, dom, dig, {**ed_env, "key_id": ""})[0] is False
    assert verify_any_signature_envelope(ed_pub, dom, dig, {**ed_env, "algorithm": "RSA"})[0] is False
    assert verify_any_signature_envelope(ed_pub, dom, dig, {**ed_env, "algorithm": HYBRID_PQC_ALGORITHM})[0] is False

    # Hybrid PQC fail-closed paths when native ML-DSA-65 is available (cryptography >= 46)
    if is_mldsa65_available():
        hyb = HybridEd25519MLDSA65Signer.generate()
        hyb2 = HybridEd25519MLDSA65Signer.generate()
        hyb_env = hyb.sign_digest(dom, dig).to_dict()
        ed_h_pub, ml_h_pub = parse_public_key_pem_bundle(hyb.public_key_pem())
        assert ml_h_pub is not None
        _, ml_h2_pub = parse_public_key_pem_bundle(hyb2.public_key_pem())
        assert ml_h2_pub is not None

        # Standalone ML-DSA-65 PEM rejected by parse_public_key_pem_bundle, accepted by extract_cose_public_keys
        with pytest.raises(CryptoError, match="Ed25519"):
            parse_public_key_pem_bundle(ml_h_pub)
        with pytest.raises(CryptoError, match="Duplicate ML-DSA-65"):
            parse_public_key_pem_bundle(ml_h_pub + ml_h_pub)
        with pytest.raises(CryptoError, match="Duplicate ML-DSA-65"):
            extract_cose_public_keys(ml_h_pub + ml_h_pub)

        # verify_mldsa65_raw_bytes error paths
        assert verify_mldsa65_raw_bytes(b"bad", b"m", b"s")[0] is False
        assert verify_mldsa65_raw_bytes(ed_pub, b"m", b"s")[0] is False
        assert verify_mldsa65_raw_bytes(hyb.public_key_pem(), b"m", b"s", expected_key_id="wrong")[0] is False
        assert verify_mldsa65_raw_bytes(hyb.public_key_pem(), b"m", b"short")[0] is False
        assert verify_mldsa65_raw_bytes(hyb.public_key_pem(), b"m", b"\x00" * MLDSA65_SIGNATURE_BYTES)[0] is False

        # verify_any_signature_envelope hybrid errors
        assert verify_any_signature_envelope(hyb.public_key_pem(), dom, dig, hyb_env, mldsa65_public_key_pem=ml_h2_pub)[0] is False
        assert verify_any_signature_envelope(hyb.public_key_pem(), dom, dig, {**hyb_env, "key_id": ""})[0] is False

        # verify_hybrid_ed25519_mldsa65_signature error paths
        assert verify_hybrid_ed25519_mldsa65_signature(
            hyb_env, b"\xff", dig, ed25519_public_key_pem=ed_h_pub, mldsa65_public_key_pem=ml_h_pub
        )[0] is False
        assert verify_hybrid_ed25519_mldsa65_signature(
            {**hyb_env, "ed25519_key_id": "wrong"}, dom, dig, ed25519_public_key_pem=ed_h_pub, mldsa65_public_key_pem=ml_h_pub
        )[0] is False
        assert verify_hybrid_ed25519_mldsa65_signature(
            {**hyb_env, "key_id": "wrong"}, dom, dig, ed25519_public_key_pem=ed_h_pub, mldsa65_public_key_pem=ml_h_pub
        )[0] is False
        assert verify_hybrid_ed25519_mldsa65_signature(
            {**hyb_env, "ed25519_signature_b64": "!!!"}, dom, dig, ed25519_public_key_pem=ed_h_pub, mldsa65_public_key_pem=ml_h_pub
        )[0] is False
        assert verify_hybrid_ed25519_mldsa65_signature(
            {**hyb_env, "ed25519_signature_b64": base64.urlsafe_b64encode(b"short").decode("ascii")},
            dom, dig, ed25519_public_key_pem=ed_h_pub, mldsa65_public_key_pem=ml_h_pub
        )[0] is False


# ── 6. Offline Evidence Bundle Verification Fail-Closed Coverage ────────────


def test_bundle_verify_files_comprehensive_tamper_and_cross_binding_matrix() -> None:
    """Exercise every fail-closed tamper, mismatch, quorum, cutoff, and trace guard in bundle.py."""
    compiler = Ed25519Signer.generate()
    other = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("log-bun", log_signer)
    w1 = SCITTWitness("w1", Ed25519Signer.generate())
    w_pol = WitnessQuorumPolicy(
        policy_id="WQP-B",
        threshold=1,
        witnesses=(WitnessDescriptor(witness_id="w1", public_key_pem=w1.public_key_pem.decode("ascii")),),
    )
    pack = us_bsa_institutional_policy_pack()
    alt_pack = BankPolicyPack.model_validate({**pack.model_dump(mode="json"), "policy_id": "ALT-B-2"})
    led, prop = _structuring_case("TX-BN")
    tr = sign_agent_trace(
        AgentInvestigationTrace.start("S-BN", prop.case_id, prop.subject_id, created_at_utc="2026-07-15T15:00:00Z")
        .append_step("SQL_AUDIT", status="PASSED", ledger_digest=led.ledger_digest(), recorded_at_utc="2026-07-15T15:10:00Z"),
        compiler,
    )
    prop_with_deleg = prop.model_copy(
        update={
            "contributors": ["AGENT-BN"],
            "agent_delegation": AgentDelegation(
                agent_id="AGENT-BN",
                delegator_principal_id="MLRO-1",
                allowed_scopes=["DRAFT_INVESTIGATION"],
                expires_at_utc="2026-07-20T00:00:00Z",
            ),
        }
    )
    bundle = compile_signed_bundle(
        prop_with_deleg,
        led,
        compiler,
        policy=VerificationPolicy(
            bank_policy_pack=pack,
            allow_exact_policy_fallback=True,
            agent_trace=tr,
            agent_trace_public_key_pem=compiler.public_key_pem(),
            knowledge_cutoff_utc="2026-07-16T00:00:00Z",
        ),
        agent_trace=tr,
        transparency_log=tlog,
        compiled_at_utc="2026-07-15T16:00:00Z",
    )

    # 1. Malformed manifest JSON & malformed signatures.json & non-canonical manifest
    r_mal = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=b"{broken",
        signatures_bytes=bundle.signatures_bytes,
    )
    assert not r_mal.verified and "Invalid manifest JSON" in r_mal.errors[0]

    r_noncanon = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=json.dumps(bundle.manifest, indent=2).encode("utf-8"),
        signatures_bytes=b"{broken",
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    assert not r_noncanon.verified and any("not canonical RFC-8785" in e for e in r_noncanon.errors)
    assert any("Invalid signatures.json" in e for e in r_noncanon.errors)

    # 2. Tampered audit_receipt.json, salts.json, policy_pack.json, signatures.json mismatches
    sigs_bad = {
        **json.loads(bundle.signatures_bytes.decode("utf-8")),
        "policy_digest": "0" * 64,
        "policy_pack_sha256": "0" * 64,
        "sql_proof_digest": "0" * 64,
        "agent_trace_digest": "0" * 64,
        "settlement_anchor_digest": "0" * 64,
        "intake_mapping_digest": "0" * 64,
    }
    rcpt_bad = {
        **json.loads(bundle.audit_receipt_bytes.decode("utf-8")),
        "policy_digest": "0" * 64,
        "payload_digest": "0" * 64,
        "ledger_digest": "0" * 64,
        "field_merkle_root": "0" * 64,
        "total_committed_fields": 999,
        "sql_proof_digest": "0" * 64,
        "agent_trace_digest": "0" * 64,
        "agent_trace_status": "FAILED",
    }
    r_mism = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=canonical_json(sigs_bad),
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        audit_receipt_bytes=json.dumps(rcpt_bad, indent=2).encode("utf-8"),
        salts_bytes=b"{bad_salts",
        policy_pack_bytes=b"{bad_pack",
        compiler_public_key_pem=compiler.public_key_pem(),
        expected_policy_digest="1" * 64,
        policy_pack=alt_pack,
        expected_sql_proof_digest="1" * 64,
        sql_public_key_pem=compiler.public_key_pem(),
        expected_knowledge_cutoff_utc="2026-07-17T00:00:00Z",
        require_witness_quorum=True,
        allow_exact_policy_fallback=True,
    )
    assert not r_mism.verified and len(r_mism.errors) >= 12

    # 3. Valid receipt digest with missing signature & wrong compiler sig
    rcpt_nosig = json.loads(bundle.audit_receipt_bytes.decode("utf-8"))
    rcpt_nosig.pop("receipt_signature", None)
    r_rnosig = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        audit_receipt_bytes=canonical_json(rcpt_nosig),
        compiler_public_key_pem=compiler.public_key_pem(),
        allow_exact_policy_fallback=True,
    )
    assert not r_rnosig.verified and any("missing required receipt_signature" in e for e in r_rnosig.errors)

    r_rwrong = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=other.public_key_pem(),
        allow_exact_policy_fallback=True,
    )
    assert not r_rwrong.verified and any("audit_receipt.json signature invalid" in e for e in r_rwrong.errors)

    # 4. require_embedded_policy_file=True missing policy_pack.json + non-canonical/tampered policy_pack.json
    r_reqpol = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
        require_embedded_policy_file=True,
        allow_exact_policy_fallback=True,
    )
    assert not r_reqpol.verified and any("policy_pack.json is missing" in e for e in r_reqpol.errors)

    r_badpol = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        policy_pack_bytes=json.dumps(alt_pack.model_dump(mode="json"), indent=2).encode("utf-8"),
        compiler_public_key_pem=compiler.public_key_pem(),
        allow_exact_policy_fallback=True,
    )
    assert not r_badpol.verified and any("not canonical RFC-8785" in e for e in r_badpol.errors)

    # 5. scitt_quorum.json fail-closed checks: malformed, non-canonical, mismatched fields, missing log key, require without policy
    r_qmal = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        scitt_quorum_bytes=b"[]",
        compiler_public_key_pem=compiler.public_key_pem(),
        allow_exact_policy_fallback=True,
    )
    assert not r_qmal.verified and any("Malformed scitt_quorum.json" in e for e in r_qmal.errors)

    assert bundle.scitt_inclusion_proof is not None
    sth = bundle.scitt_inclusion_proof.sth
    cosig = w1.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem())
    q_body: dict[str, Any] = {
        "bundle_id": "WRONG-BID",
        "payload_digest": "0" * 64,
        "sth": sth.to_dict(),
        "witness_cosignatures": [cosig.to_dict()],
    }
    q_doc = {**q_body, "quorum_digest": "0" * 64}
    r_qbad = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        scitt_quorum_bytes=json.dumps(q_doc, indent=2).encode("utf-8"),
        compiler_public_key_pem=compiler.public_key_pem(),
        witness_quorum_policy=w_pol,
        expected_log_id="wrong-log-id",
        allow_exact_policy_fallback=True,
    )
    assert not r_qbad.verified and any("scitt_quorum.json" in e for e in r_qbad.errors)

    q_valid_body = {
        "bundle_id": bundle.bundle_id,
        "payload_digest": bundle.payload_digest,
        "sth": sth.to_dict(),
        "witness_cosignatures": [cosig.to_dict()],
    }
    q_valid_bytes = canonical_json(
        {**q_valid_body, "quorum_digest": canonical_digest(q_valid_body, domain=BUNDLE_QUORUM_DOMAIN)}
    )
    r_q_nopol = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        scitt_quorum_bytes=q_valid_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
        require_witness_quorum=True,
        allow_exact_policy_fallback=True,
    )
    assert not r_q_nopol.verified and any("witness_quorum_policy is required" in e for e in r_q_nopol.errors)

    # 6. Manifest semantic tamper: expired agent_delegation, missing contributor, post-cutoff tx & rel, malformed trace/settlement/intake
    mf_tamper = json.loads(bundle.manifest_bytes.decode("utf-8"))
    mf_tamper["filing_status"] = "FILED"
    mf_tamper["case"]["material_contributors"] = []
    mf_tamper["case"]["agent_delegation"]["expires_at_utc"] = "2026-07-01T00:00:00Z"
    mf_tamper["ledger"]["knowledge_cutoff_utc"] = "2020-01-01T00:00:00Z"
    mf_tamper["case"]["agent_trace"] = "not-a-dict"
    mf_tamper["ledger"]["reconciliation"] = {
        "status": "RECONCILED",
        "sql_proof": {"certificate_digest": "0" * 64, "status": "FAILED", "certificate": {"bad": 1}},
        "settlement_anchor": {"bad": 1},
        "intake_mapping": {"bad": 1},
    }
    r_mft = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=canonical_json(mf_tamper),
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
        allow_exact_policy_fallback=True,
    )
    assert not r_mft.verified and len(r_mft.errors) >= 8

    # 7. Valid bundle with ClaimIR -> verify claim_ir_proof.ledger_digest tamper + missing agent_trace when key supplied
    ir = ClaimIR(
        case_id="CASE-IR-BN",
        subject_id="ENT-SUBJ-01",
        aggregates=(
            AggregateMetricBinding(
                binding_id="A1",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-BN-01", "TX-BN-02", "TX-BN-03"),
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="O1",
                section="WHO",
                entity_id="ENT-SUBJ-01",
                account_id="ACCT-SUBJ-01",
                event_id="TX-BN-01",
            ),
        ),
    )
    ir_prop, _ = compile_claim_ir_to_proposal(ir, led, disposition="SAR_ESCALATION_DRAFT", typologies=["STRUCTURING"])
    ir_bundle = compile_signed_bundle(ir_prop, led, compiler, compiled_at_utc="2026-07-15T16:00:00Z")
    ir_mf = json.loads(ir_bundle.manifest_bytes.decode("utf-8"))
    ir_mf["claim_ir_proof"]["ledger_digest"] = "0" * 64
    r_ir_tamp = verify_bundle_files(
        narrative_bytes=ir_bundle.narrative_bytes,
        manifest_bytes=canonical_json(ir_mf),
        signatures_bytes=ir_bundle.signatures_bytes,
        fincen_xml_bytes=ir_bundle.fincen_xml_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
        agent_trace_public_key_pem=compiler.public_key_pem(),
        policy_pack_bytes=canonical_json(pack.model_dump(mode="json")),
        policy_pack=pack,
        allow_exact_policy_fallback=True,
    )
    assert not r_ir_tamp.verified and any("claim_ir_proof.ledger_digest" in e for e in r_ir_tamp.errors)
    assert any("agent_trace is missing" in e for e in r_ir_tamp.errors)
    assert any("Unpinned policy_pack.json" in e for e in r_ir_tamp.errors)
    assert any("Bundle has no pinned policy_digest" in e for e in r_ir_tamp.errors)

    # Confirm RECEIPT_DIGEST_DOMAIN / RECEIPT_SIG_DOMAIN exact binding round-trip on valid bundle
    rcpt_ok = json.loads(bundle.audit_receipt_bytes.decode("utf-8"))
    rcpt_body = {k: v for k, v in rcpt_ok.items() if k not in ("receipt_digest", "receipt_signature")}
    assert rcpt_ok["receipt_digest"] == canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
    assert verify_any_signature_envelope(
        compiler.public_key_pem(), RECEIPT_SIG_DOMAIN, rcpt_ok["receipt_digest"], rcpt_ok["receipt_signature"]
    )[0] is True
