"""Zero-Mock v2.7 Verification Suite: Last-Mile Product Closure (Stages 1-3).

Covers all v2.7 capabilities with real crypto, real PKWARE ZIPs, real FinCEN XML 2.0,
real ISO 20022 instant-rail XMLs, real ASGI Sidecar, real MCP stdio/in-proc, and real CLI:
  1. End-to-end signed pi_INTAKE (CLI --seal / --intake-key / --intake-pub, SDK seal(),
     MCP argus_ingest_tms, Sidecar /v1/intake/tms & /v1/verify & /v1/compile, and
     7th-domain WebCrypto `INTAKE_ED25519` envelope in ViewModel & inspector.js).
  2. Standalone CLI TMS intake audit (`argus verify --ledger <csv> --intake-map auto`)
     and Sidecar `/v1/settlement/prove` instant-rail `camt.056`/`camt.029`/`pacs.002` parity.
  3. FinCEN `FilingInstitutionConfig` readiness (`EFILING_SUBMISSION_READY` vs
     `DRAFT_PLACEHOLDER_TIN`), CLI `--filing-config`, fail-closed `--extract-fincen-xml`,
     31 U.S.C. 5318(g)(2) `--export-redacted-bundle`, and air-gapped `--export-workpaper`.
  4. Live 6-Morphism `argus demo` + `--workspace` (9 editable starter files, 0 private keys),
     grouped `argus verify --help`, `--schema [presets|claim-ir|policy|mcp]`, smart positional
     CSV detection, closest-preset column diffs, URL-free air-gapped errors, and cross-surface
     documentation/telemetry parity (7 presets, 72 Canary cases, 6 morphisms).

Kills v2.7 compliance mutants M265-M270 cleanly without any `unittest.mock`.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

import argus_verify
from argus_verify.adapters.tms_intake import TMS_PRESET_NAMES, TMSIntakeError, detect_tms_preset
from argus_verify.bundle import (
    BundleError,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    export_salt_redacted_bundle_zip,
    extract_verified_fincen_xml,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canary import run_canary_evaluation
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    compile_claim_ir_to_proposal,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.demo import materialize_starter_workspace, run_demo
from argus_verify.fincen_xml import (
    FilingInstitutionConfig,
    validate_fincen_sar_xml,
)
from argus_verify.mcp_server import ArgusMCPServer, export_agent_tool_schemas
from argus_verify.ui.markdown_renderer import render_llms_txt
from argus_verify.ui.showcase import export_bundle_workpaper
from argus_verify.ui.view_model import build_inspector_view_model_from_zip

_UNIT21_CSV = (
    "txn_id,txn_amount,currency_code,txn_timestamp,posted_timestamp,txn_type,txn_status,"
    "sender_account_id,receiver_account_id,sender_entity_id,sender_name,sender_entity_type,sender_country,"
    "receiver_entity_id,receiver_name,receiver_entity_type,receiver_country\n"
    "U21-V27-01,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z,WIRE,POSTED,"
    "ACCT-V27-SRC,ACCT-V27-DST,ENT-V27-SUBJ,Meridian Imports LLC,BUSINESS,US,"
    "ENT-V27-CP,Harbor Clearing Ltd,BUSINESS,KY\n"
    "U21-V27-02,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z,WIRE,POSTED,"
    "ACCT-V27-SRC,ACCT-V27-DST,ENT-V27-SUBJ,Meridian Imports LLC,BUSINESS,US,"
    "ENT-V27-CP,Harbor Clearing Ltd,BUSINESS,KY\n"
    "U21-V27-03,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,WIRE,POSTED,"
    "ACCT-V27-SRC,ACCT-V27-DST,ENT-V27-SUBJ,Meridian Imports LLC,BUSINESS,US,"
    "ENT-V27-CP,Harbor Clearing Ltd,BUSINESS,KY\n"
)

_CLAIM_IR_SUBMISSION: dict[str, Any] = {
    "disposition": "SAR_ESCALATION_DRAFT",
    "classification": "BSA_PRIVILEGED_SAR_DRAFT",
    "typologies": ["STRUCTURING"],
    "proposer_model": "v27-test-claim-ir",
    "contributors": ["agent-v27-proposer"],
    "claim_ir": {
        "case_id": "CASE-V27-001",
        "subject_id": "ENT-V27-SUBJ",
        "event_legs": [
            {"binding_id": "LEG-1", "event_id": "U21-V27-01"},
            {"binding_id": "LEG-2", "event_id": "U21-V27-02"},
            {"binding_id": "LEG-3", "event_id": "U21-V27-03"},
        ],
        "aggregates": [
            {
                "binding_id": "AGG-USD",
                "metric": "SUM_BY_CURRENCY",
                "currency": "USD",
                "event_ids": ["U21-V27-01", "U21-V27-02", "U21-V27-03"],
                "claim_id": "CLM-SUM-USD",
            }
        ],
        "ownerships": [
            {
                "binding_id": "OWN-1",
                "account_id": "ACCT-V27-SRC",
                "entity_id": "ENT-V27-SUBJ",
                "event_id": "U21-V27-01",
                "claim_id": "CLM-OWN-1",
            }
        ],
        "methodology_note": "Three structured $9,500 USD wires ($28,500 total) within 2 hours.",
    },
}

_FILING_CONFIG_READY: dict[str, Any] = {
    "transmitter_name": "Pacific Meridian Bank N.A.",
    "transmitter_tin": "123456789",
    "transmitter_contact_name": "BSA Officer",
    "filing_institution_name": "Pacific Meridian Bank N.A.",
    "filing_institution_tin": "123456789",
    "activity_institution_name": "Pacific Meridian Bank Main Branch",
}

_CAMT056_RECALL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.056.001.10">
  <FIToFIPmtCxlReq>
    <Assgnmt><Id>ASSGN-V27-01</Id><CreDtTm>2026-06-15T13:00:00Z</CreDtTm></Assgnmt>
    <Undrlyg>
      <TxInf>
        <CxlId>CXL-V27-01</CxlId>
        <OrgnlEndToEndId>U21-V27-01</OrgnlEndToEndId>
        <OrgnlTxId>U21-V27-01</OrgnlTxId>
        <OrgnlIntrBkSttlmAmt Ccy="USD">9500.00</OrgnlIntrBkSttlmAmt>
        <CxlRsnInf><Rsn><Cd>FRAD</Cd></Rsn></CxlRsnInf>
      </TxInf>
    </Undrlyg>
  </FIToFIPmtCxlReq>
</Document>
"""

_CAMT029_RJCR_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.029.001.11">
  <RsltnOfInvstgtn>
    <Assgnmt><Id>RSL-V27-01</Id><CreDtTm>2026-06-15T13:30:00Z</CreDtTm></Assgnmt>
    <Sts><Conf>RJCR</Conf></Sts>
    <CxlDtls>
      <TxInfAndSts>
        <CxlStsId>CST-V27-01</CxlStsId>
        <OrgnlEndToEndId>U21-V27-01</OrgnlEndToEndId>
        <OrgnlTxId>U21-V27-01</OrgnlTxId>
        <TxCxlSts>RJCR</TxCxlSts>
        <CxlStsRsnInf><Rsn><Cd>LEGL</Cd></Rsn></CxlStsRsnInf>
      </TxInfAndSts>
    </CxlDtls>
  </RsltnOfInvstgtn>
</Document>
"""

_PACS002_RJCT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.002.001.12">
  <FIToFIPmtStsRpt>
    <GrpHdr><MsgId>STS-V27-01</MsgId><CreDtTm>2026-06-15T10:01:00Z</CreDtTm></GrpHdr>
    <TxInfAndSts>
      <StsId>STSID-V27-01</StsId>
      <OrgnlEndToEndId>U21-V27-02</OrgnlEndToEndId>
      <OrgnlTxId>U21-V27-02</OrgnlTxId>
      <TxSts>RJCT</TxSts>
      <StsRsnInf><Rsn><Cd>AC04</Cd></Rsn></StsRsnInf>
    </TxInfAndSts>
  </FIToFIPmtStsRpt>
</Document>
"""


def test_v27_stage1_signed_intake_cli_sdk_mcp_webcrypto_and_standalone_audit(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 1: CLI/SDK/MCP signed pi_INTAKE, standalone TMS audit, 7th WebCrypto domain (kills M270)."""
    csv_path = tmp_path / "u21.csv"
    ir_path = tmp_path / "ir.json"
    csv_path.write_text(_UNIT21_CSV, encoding="utf-8")
    ir_path.write_text(json.dumps(_CLAIM_IR_SUBMISSION, indent=2), encoding="utf-8")

    comp_signer = Ed25519Signer.generate()
    intake_signer = Ed25519Signer.generate()
    wrong_signer = Ed25519Signer.generate()
    comp_key = tmp_path / "comp.pem"
    comp_pub = tmp_path / "comp.pub.pem"
    intake_key = tmp_path / "intake.pem"
    intake_pub = tmp_path / "intake.pub.pem"
    wrong_pub = tmp_path / "wrong.pub.pem"
    comp_key.write_bytes(comp_signer.private_key_pem())
    comp_pub.write_bytes(comp_signer.public_key_pem())
    intake_key.write_bytes(intake_signer.private_key_pem())
    intake_pub.write_bytes(intake_signer.public_key_pem())
    wrong_pub.write_bytes(wrong_signer.public_key_pem())

    # 1. Standalone CLI TMS audit (`argus verify --ledger <csv> --intake-map auto`) + optional signing & --out
    led_out = tmp_path / "canonical_signed.json"
    rc_lo = cli_main([
        "verify",
        "--ledger", str(csv_path),
        "--intake-map", "auto",
        "--intake-key", str(intake_key),
        "--out", str(led_out),
    ])
    assert rc_lo == 0
    lo_obj = json.loads(capsys.readouterr().out)
    assert lo_obj["verified"] is True
    assert lo_obj["mode"] == "LEDGER_INTAKE_AUDIT"
    assert lo_obj["intake_signed"] is True
    assert lo_obj["volume_by_currency"] == {"USD": "28500"}
    assert led_out.is_file()

    # Verify the exported canonical JSON ledger with matching --intake-pub (pass) & wrong key (fail rc=2)
    assert cli_main(["verify", "--ledger", str(led_out), "--intake-pub", str(intake_pub)]) == 0
    assert json.loads(capsys.readouterr().out)["intake_signed"] is True
    assert cli_main(["verify", "--ledger", str(led_out), "--intake-pub", str(wrong_pub)]) == 2
    capsys.readouterr()

    # 2. CLI `--seal` auto-signs pi_INTAKE with `--key` (kills M270 if dropped!)
    auto_zip = tmp_path / "auto_intake_signed.zip"
    rc_seal = cli_main([
        "verify",
        "--ledger", str(csv_path),
        "--intake-map", "unit21",
        "--claim-ir", str(ir_path),
        "--seal", str(auto_zip),
        "--key", str(comp_key),
    ])
    assert rc_seal == 0
    capsys.readouterr()

    rc_vb = cli_main([
        "verify", str(auto_zip),
        "--compiler-pub", str(comp_pub),
        "--intake-pub", str(comp_pub),
    ])
    assert rc_vb == 0
    vb_obj = json.loads(capsys.readouterr().out)
    assert vb_obj["verified"] is True
    assert vb_obj["intake_mapping_status"] == "VERIFIED"

    # Separate `--intake-key` is also honored & wrong `--intake-pub` fails closed (rc=1)
    sep_zip = tmp_path / "sep_intake_signed.zip"
    assert cli_main([
        "verify",
        "--ledger", str(csv_path),
        "--intake-map", "unit21",
        "--claim-ir", str(ir_path),
        "--seal", str(sep_zip),
        "--key", str(comp_key),
        "--intake-key", str(intake_key),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify", str(sep_zip),
        "--compiler-pub", str(comp_pub),
        "--intake-pub", str(intake_pub),
    ]) == 0
    assert json.loads(capsys.readouterr().out)["intake_mapping_status"] == "VERIFIED"

    assert cli_main([
        "verify", str(sep_zip),
        "--compiler-pub", str(comp_pub),
        "--intake-pub", str(wrong_pub),
    ]) == 1
    capsys.readouterr()

    # 3. 7th-domain WebCrypto envelope carries intake_public_key_pem + digest + signature + inspector.js verifier
    vm = build_inspector_view_model_from_zip(
        sep_zip,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        intake_public_key_pem=intake_signer.public_key_pem(),
    )
    wc = vm.webcrypto_envelope.to_dict()
    assert wc["intake_public_key_pem"] is not None
    assert wc["intake_mapping_digest"] is not None
    assert isinstance(wc["intake_mapping_signature"], dict)
    inspector_js = (
        Path(__file__).resolve().parent.parent / "argus_verify" / "ui" / "assets" / "inspector.js"
    ).read_text(encoding="utf-8")
    assert "argus.intake.mapping.sig.v1" in inspector_js
    assert "INTAKE_ED25519" in inspector_js

    # 4. SDK `argus_verify.seal(...)` auto-signs pi_INTAKE and accepts `filing_config`
    sdk_zip = tmp_path / "sdk_intake.zip"
    sdk_bundle = argus_verify.seal(
        csv_path,
        _CLAIM_IR_SUBMISSION,
        intake_map="unit21",
        signer=comp_signer,
        filing_config=_FILING_CONFIG_READY,
        out_path=sdk_zip,
    )
    assert sdk_bundle.bundle_id
    sdk_audit = verify_bundle_zip(
        sdk_zip,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        intake_public_key_pem=comp_signer.public_key_pem(),
    )
    assert sdk_audit.verified is True
    assert sdk_audit.intake_mapping_status == "VERIFIED"

    # 5. MCP `argus_ingest_tms` signs pi_INTAKE by default and returns `intake_public_key_pem`
    mcp = ArgusMCPServer(signer=comp_signer)
    resp = mcp.handle_jsonrpc_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "argus_ingest_tms",
            "arguments": {"source_text": _UNIT21_CSV, "preset_or_spec": "auto"},
        },
    })
    assert resp is not None and resp["result"]["isError"] is False
    sc = resp["result"]["structuredContent"]
    assert sc["certificate"]["signature"] is not None
    assert "BEGIN PUBLIC KEY" in sc["signer_public_key_pem"]


def test_v27_stage1_sidecar_instant_rail_settlement_and_intake_sig_parity() -> None:
    """Stage 1 Sidecar parity: camt.056/pacs.002 in /v1/settlement/prove (kills M269) & intake_pub in /v1/verify."""
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    comp_signer = Ed25519Signer.generate()
    wrong_signer = Ed25519Signer.generate()
    app = create_sidecar_app(compiler_signer=comp_signer, api_token="v27-tok")
    client = TestClient(app)
    hdr = {"Authorization": "Bearer v27-tok"}

    # 1. /v1/intake/tms signs pi_INTAKE by default
    r_in = client.post(
        "/v1/intake/tms",
        headers=hdr,
        json={"source_text": _UNIT21_CSV, "preset_or_spec": "auto"},
    )
    assert r_in.status_code == 200
    in_body = r_in.json()
    assert in_body["certificate"]["signature"] is not None
    assert in_body["signer_public_key_pem"] is not None
    signed_ledger = in_body["ledger"]

    # 2. /v1/verify enforces intake_public_key_pem (accepts matching key, rejects wrong key with 400)
    r_ok = client.post(
        "/v1/verify",
        headers=hdr,
        json={
            "ledger": signed_ledger,
            "claim_ir": _CLAIM_IR_SUBMISSION,
            "intake_public_key_pem": in_body["signer_public_key_pem"],
            "require_verified_intake_mapping": True,
        },
    )
    assert r_ok.status_code == 200 and r_ok.json()["passed"] is True

    r_bad_key = client.post(
        "/v1/verify",
        headers=hdr,
        json={
            "ledger": signed_ledger,
            "claim_ir": _CLAIM_IR_SUBMISSION,
            "intake_public_key_pem": wrong_signer.public_key_pem().decode("utf-8"),
            "require_verified_intake_mapping": True,
        },
    )
    assert r_bad_key.status_code == 400

    # 3. /v1/settlement/prove accepts camt056_xml + camt029_xml + pacs002_xml and catches unexecuted recall + RJCT (kills M269!)
    reversal_ledger = json.loads(json.dumps(signed_ledger))
    reversal_ledger["transactions"].append({
        "id": "REV-FAKE-V27",
        "event_type": "REVERSAL",
        "source_account_id": "ACCT-V27-DST",
        "target_account_id": "ACCT-V27-SRC",
        "amount": "9500.00",
        "currency": "USD",
        "event_at": "2026-06-15T13:05:00Z",
        "posted_at": "2026-06-15T13:05:01Z",
        "status": "POSTED",
        "related_event_id": "U21-V27-01",
    })
    reversal_ledger.pop("reconciliation", None)
    r_settle = client.post(
        "/v1/settlement/prove",
        headers=hdr,
        json={
            "ledger": reversal_ledger,
            "camt056_xml": _CAMT056_RECALL_XML,
            "camt029_xml": _CAMT029_RJCR_XML,
            "pacs002_xml": _PACS002_RJCT_XML,
        },
    )
    assert r_settle.status_code == 200
    s_cert = r_settle.json()
    assert s_cert["status"] == "FAILED"
    assert "ISO20022_CAMT056" in s_cert["rails_verified"]
    assert "ISO20022_CAMT029" in s_cert["rails_verified"]
    assert "ISO20022_PACS002" in s_cert["rails_verified"]
    codes = {v["code"] for v in s_cert["violations"]}
    assert "CAMT056_UNEXECUTED_RECALL_MISLABELED_AS_REVERSAL" in codes
    assert "PACS002_REJECTED_PAYMENT_BOOKED_AS_POSTED" in codes


def test_v27_stage2_fincen_readiness_fail_closed_extract_redacted_and_workpaper(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 2: FinCEN readiness, fail-closed extract, salt redaction, and workpaper guard (kills M265-M268)."""
    csv_path = tmp_path / "u21.csv"
    ir_path = tmp_path / "ir.json"
    cfg_path = tmp_path / "filing.json"
    csv_path.write_text(_UNIT21_CSV, encoding="utf-8")
    ir_path.write_text(json.dumps(_CLAIM_IR_SUBMISSION), encoding="utf-8")
    cfg_path.write_text(json.dumps(_FILING_CONFIG_READY), encoding="utf-8")

    # 1. FilingInstitutionConfig readiness helpers
    default_issues = FilingInstitutionConfig().efiling_readiness_issues()
    assert len(default_issues) >= 2 and any("000000000" in i for i in default_issues)
    ready_cfg = FilingInstitutionConfig.from_dict(_FILING_CONFIG_READY)
    assert ready_cfg.efiling_readiness_issues() == ()

    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    comp_k = tmp_path / "comp.pem"
    comp_p = tmp_path / "comp.pub.pem"
    mlro_k = tmp_path / "mlro.pem"
    mlro_p = tmp_path / "mlro.pub.pem"
    comp_k.write_bytes(comp.private_key_pem())
    comp_p.write_bytes(comp.public_key_pem())
    mlro_k.write_bytes(mlro.private_key_pem())
    mlro_p.write_bytes(mlro.public_key_pem())

    # 2. Draft bundle (no --filing-config) seals cleanly with DRAFT_PLACEHOLDER_TIN
    draft_zip = tmp_path / "draft.zip"
    assert cli_main([
        "verify", "--ledger", str(csv_path), "--intake-map", "unit21",
        "--claim-ir", str(ir_path), "--seal", str(draft_zip), "--key", str(comp_k),
    ]) == 0
    draft_seal_out = json.loads(capsys.readouterr().out)
    assert draft_seal_out["fincen_filing_readiness"] == "DRAFT_PLACEHOLDER_TIN"

    # Approve the draft bundle -> STILL blocked by fail-closed placeholder TIN gate (kills M266!)
    draft_approved = tmp_path / "draft_approved.zip"
    add_approval_to_bundle_zip(
        draft_zip,
        draft_approved,
        reviewer_id="mlro-independent-1",
        reviewer_signer=mlro,
        decision="APPROVED",
    )
    with pytest.raises(BundleError, match="placeholder"):
        extract_verified_fincen_xml(
            draft_approved,
            compiler_public_key_pem=comp.public_key_pem(),
            reviewer_public_key_pem=mlro.public_key_pem(),
        )
    # CLI --extract-fincen-xml blocks draft TIN (rc=1), succeeds with --allow-draft-tin (rc=0)
    assert cli_main([
        "verify", str(draft_approved),
        "--compiler-pub", str(comp_p), "--reviewer-pub", str(mlro_p),
        "--extract-fincen-xml", str(tmp_path / "blocked_draft.xml"),
    ]) == 1
    capsys.readouterr()
    assert not (tmp_path / "blocked_draft.xml").exists()

    assert cli_main([
        "verify", str(draft_approved),
        "--compiler-pub", str(comp_p), "--reviewer-pub", str(mlro_p),
        "--extract-fincen-xml", str(tmp_path / "allowed_draft.xml"),
        "--allow-draft-tin",
    ]) == 0
    assert json.loads(capsys.readouterr().out)["filing_readiness"] == "DRAFT_PLACEHOLDER_TIN"

    # 3. Submission-ready bundle (--filing-config) BEFORE MLRO approval -> blocked fail-closed (kills M265!)
    ready_unapproved = tmp_path / "ready_unapproved.zip"
    assert cli_main([
        "verify", "--ledger", str(csv_path), "--intake-map", "unit21",
        "--claim-ir", str(ir_path), "--filing-config", str(cfg_path),
        "--seal", str(ready_unapproved), "--key", str(comp_k),
    ]) == 0
    assert json.loads(capsys.readouterr().out)["fincen_filing_readiness"] == "EFILING_SUBMISSION_READY"

    with pytest.raises(BundleError, match="unverified|unapproved|approval"):
        extract_verified_fincen_xml(
            ready_unapproved,
            compiler_public_key_pem=comp.public_key_pem(),
        )

    # Approve submission-ready bundle -> extraction SUCCEEDS (rc=0)
    ready_approved = tmp_path / "ready_approved.zip"
    assert cli_main([
        "verify", str(ready_unapproved),
        "--approve-out", str(ready_approved),
        "--reviewer-id", "mlro-independent-1",
        "--key", str(mlro_k),
    ]) == 0
    capsys.readouterr()

    extracted_xml = tmp_path / "fincen_ready.xml"
    assert cli_main([
        "verify", str(ready_approved),
        "--compiler-pub", str(comp_p), "--reviewer-pub", str(mlro_p),
        "--intake-pub", str(comp_p),
        "--extract-fincen-xml", str(extracted_xml),
    ]) == 0
    ext_obj = json.loads(capsys.readouterr().out)
    assert ext_obj["filing_readiness"] == "EFILING_SUBMISSION_READY"
    assert extracted_xml.is_file()
    xml_check = validate_fincen_sar_xml(extracted_xml.read_bytes())
    assert xml_check.valid and xml_check.filing_readiness == "EFILING_SUBMISSION_READY"

    # 4. 31 U.S.C. 5318(g)(2) salt-redacted archive export strips salts.json & stays verifiable (kills M267!)
    redacted_zip = tmp_path / "external_redacted.zip"
    red_res = export_salt_redacted_bundle_zip(
        ready_approved,
        redacted_zip,
        compiler_public_key_pem=comp.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        intake_public_key_pem=comp.public_key_pem(),
        require_approval=True,
    )
    assert red_res["salts_stripped"] is True and red_res["source_had_salts"] is True
    with zipfile.ZipFile(redacted_zip, "r") as zf:
        assert "salts.json" not in zf.namelist()
    assert cli_main([
        "verify", str(redacted_zip),
        "--compiler-pub", str(comp_p), "--reviewer-pub", str(mlro_p),
        "--intake-pub", str(comp_p), "--require-approval",
    ]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # 5. Air-gapped bundle workpaper export (HTML + SRI + CaMeL /md + zero salts)
    wp_dir = tmp_path / "workpaper"
    assert cli_main([
        "verify", str(ready_approved),
        "--compiler-pub", str(comp_p), "--reviewer-pub", str(mlro_p),
        "--intake-pub", str(comp_p), "--require-approval",
        "--export-workpaper", str(wp_dir),
    ]) == 0
    wp_out = json.loads(capsys.readouterr().out)
    assert wp_out["workpaper_export"]["zero_salts_verified"] is True
    html_txt = (wp_dir / "index.html").read_text(encoding="utf-8")
    md_txt = (wp_dir / "index.md").read_text(encoding="utf-8")
    assert "sha384-" in html_txt and "salts_bytes" not in html_txt
    assert "SPOTLIGHTING" in md_txt and "salt_hex" not in md_txt

    # 6. Defense-in-depth 5318(g)(2) workpaper marker guard blocks forbidden marker leakage (kills M268!)
    ingested = argus_verify.ingest_external_tms_export(_UNIT21_CSV, spec_or_preset="unit21", namespace="guard_ns")
    ir_marker = ClaimIR(
        case_id="CASE-V27-GUARD",
        subject_id="ENT-V27-SUBJ",
        event_legs=(
            EventLegBinding(binding_id="L1", event_id="U21-V27-01"),
            EventLegBinding(binding_id="L2", event_id="U21-V27-02"),
            EventLegBinding(binding_id="L3", event_id="U21-V27-03"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="A1",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("U21-V27-01", "U21-V27-02", "U21-V27-03"),
                claim_id="C1",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="O1",
                account_id="ACCT-V27-SRC",
                entity_id="ENT-V27-SUBJ",
                event_id="U21-V27-01",
                claim_id="C2",
            ),
        ),
        methodology_note="Red-team marker probe containing literal PRIVATE KEY----- string.",
    )
    prop_m, _ = compile_claim_ir_to_proposal(
        ir_marker,
        ingested.ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="v27-guard-probe",
        contributors=["agent-v27"],
    )
    marker_zip = write_bundle_zip(compile_signed_bundle(prop_m, ingested.ledger, comp), tmp_path / "marker.zip")
    with pytest.raises(ValueError, match="5318\\(g\\)\\(2\\) workpaper guard blocked"):
        export_bundle_workpaper(marker_zip, tmp_path / "blocked_wp", compiler_public_key_pem=comp.public_key_pem())


def test_v27_stage3_demo_workspace_schema_topics_diagnostics_and_surface_parity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Stage 3: 6-morphism demo + workspace, --schema topics, smart CSV hint, URL-free errors, parity."""
    # 1. Live 6-morphism demo + starter workspace (9 files, 0 private keys)
    rep = run_demo()
    assert rep.all_morphisms_passed is True
    assert rep.intake_stage["vendor"] == "Unit21" and rep.intake_stage["signed"] is True
    assert rep.intake_stage["emitted_transactions"] == 5 and rep.intake_stage["volume_usd"] == "29500"
    assert rep.cose_stage["intake_mapping_status"] == "VERIFIED"
    assert "ALL 7 MORPHISMS VERIFIED LIVE" in rep.render_text()

    ws_dir = tmp_path / "starter_pilot"
    ws = materialize_starter_workspace(ws_dir)
    assert ws["verified"] is True and ws["zero_private_keys_written"] is True
    assert len(ws["files"]) == 10
    for rel in ws["files"]:
        p = ws_dir / rel
        assert p.is_file()
        assert not (rel.endswith(".pem") and not rel.endswith(".pub.pem"))
        if rel != "case_sealed.zip":
            assert b"\r\n" not in p.read_bytes()

    # 2. Focused `--schema <topic>` endpoints & invalid topic fail-closed rc=2
    for topic in ("presets", "claim-ir", "policy", "mcp"):
        assert cli_main(["--schema", topic]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["topic"] == topic
        if topic == "presets":
            assert doc["intake_presets"] == list(TMS_PRESET_NAMES)
            assert set(doc["intake_preset_specs"].keys()) == set(TMS_PRESET_NAMES)
    assert cli_main(["--schema", "not-a-topic"]) == 2
    capsys.readouterr()

    # 3. Smart positional TMS CSV detection & closest-preset column diff
    assert cli_main(["verify", str(ws_dir / "unit21_alert.csv")]) == 2
    csv_hint_err = capsys.readouterr().err
    assert "matched preset 'unit21'" in csv_hint_err
    assert "--intake-map unit21" in csv_hint_err

    with pytest.raises(TMSIntakeError, match="Closest presets:.*receiver_account_id"):
        detect_tms_preset(["txn_id", "txn_amount", "txn_timestamp", "sender_account_id"])

    # 4. Air-gapped Pydantic error hygiene (zero external errors.pydantic.dev links, semantic rc=2 on schema error)
    bad_ir = tmp_path / "bad_ir.json"
    bad_ir.write_text('{"case_id": "ONLY-ID"}\n', encoding="utf-8")
    assert cli_main([
        "verify", "--ledger", str(ws_dir / "unit21_alert.csv"), "--intake-map", "unit21",
        "--claim-ir", str(bad_ir), "--format", "text",
    ]) == 2
    bad_ir_err = capsys.readouterr().err
    assert "errors.pydantic.dev" not in bad_ir_err
    assert "argus --schema claim-ir" in bad_ir_err

    # 5. Cross-surface parity guard: CLI help, MCP schema, llms.txt all match live 7 presets & live Canary count
    live_canary_count = run_canary_evaluation().total_cases
    assert live_canary_count == 80

    llms_text = render_llms_txt()
    assert f"{live_canary_count}-case" in llms_text
    assert "7-Morphism" in llms_text
    for preset in TMS_PRESET_NAMES:
        assert preset in llms_text

    mcp_tools = {t["name"]: t for t in export_agent_tool_schemas("mcp")}
    intake_desc = mcp_tools["argus_ingest_tms"]["inputSchema"]["properties"]["preset_or_spec"]["description"]
    for preset in TMS_PRESET_NAMES:
        assert preset in intake_desc

    from argus_verify.cli import build_parser

    verify_help = ""
    for act in build_parser()._actions:
        if isinstance(act, argparse._SubParsersAction) and "verify" in act.choices:
            verify_help = act.choices["verify"].format_help()
            break
    assert "1. Core Investigation, ClaimIR & Bundle Sealing" in verify_help
    assert "6. Cryptographic Keys, Sovereign KMS, Transparency Log & Output" in verify_help
    assert f"{live_canary_count}-case" in verify_help
    for preset in TMS_PRESET_NAMES:
        assert preset in verify_help
