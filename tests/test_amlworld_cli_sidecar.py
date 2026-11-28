"""Tests for IBM AMLworld adapter, 20-class benchmark, repair/FBO eval, CLI v1.0 E2E, and FastAPI sidecar."""
from __future__ import annotations

import base64
import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from argus_verify.adapters.amlworld import generate_synthetic_amlworld_suite, load_amlworld_dataset
from argus_verify.bundle import compile_signed_bundle
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.proposer import SumByCurrencyClaim
from argus_verify.server import create_sidecar_app
from argus_verify.transparency import TransparencyLog
from benchmarks.amlworld_benchmark import (
    build_clean_proposal,
    run_iso20022_fbo_benchmark,
    run_offline_adversarial_benchmark,
    run_repair_loop_benchmark,
    run_residual_risk_boundary_report,
)
from tests.test_iso20022_and_fbo_reconciliation import CAMT053_BALANCED, PACS008_SAMPLE


def test_ibm_amlworld_raw_csv_and_patterns_adapter(tmp_path: Path) -> None:
    trans_csv = tmp_path / "HI-Small_Trans.csv"
    trans_csv.write_text(
        "Timestamp,From Bank,Account,To Bank,Account.1,Amount Received,Receiving Currency,Amount Paid,Payment Currency,Payment Format,Is Laundering\n"
        "2022/09/01 00:20,010,8000EBD30,011,8000F4580,9500.25,US Dollar,9500.25,US Dollar,Wire,1\n"
        "2022/09/01 01:15,011,8000F4580,012,8001A9900,9215.24,US Dollar,9215.24,US Dollar,Wire,1\n"
        "2022/09/01 02:00,012,8001A9900,010,8000EBD30,8938.78,US Dollar,8938.78,US Dollar,Wire,1\n"
        "2022/09/01 03:00,010,8000EBD30,015,8009ZZ111,500.00,Euro,540.00,US Dollar,Wire,0\n",
        encoding="utf-8",
    )
    patterns_txt = tmp_path / "HI-Small_Patterns.txt"
    patterns_txt.write_text(
        "BEGIN LAUNDERING ATTEMPT - CYCLE: Max 3 hops\n"
        "2022/09/01 00:20,010,8000EBD30,011,8000F4580,9500.25,US Dollar,9500.25,US Dollar,Wire,1\n"
        "2022/09/01 01:15,011,8000F4580,012,8001A9900,9215.24,US Dollar,9215.24,US Dollar,Wire,1\n"
        "2022/09/01 02:00,012,8001A9900,010,8000EBD30,8938.78,US Dollar,8938.78,US Dollar,Wire,1\n"
        "END LAUNDERING ATTEMPT\n",
        encoding="utf-8",
    )

    ledger, patterns = load_amlworld_dataset(trans_csv, patterns_path=patterns_txt)
    assert len(ledger.transactions) == 4
    assert ledger.transactions["IBM-0000004"].event_type == "FX_CONVERSION"
    assert ledger.transactions["IBM-0000004"].fx_counter_amount == "500"
    assert ledger.transactions["IBM-0000004"].fx_counter_currency == "EUR"
    assert ledger.eligibility("IBM-0000004") == (True, None)
    assert len(patterns) == 1
    assert patterns[0].typology == "CYCLE"
    assert patterns[0].transaction_ids == ["IBM-0000001", "IBM-0000002", "IBM-0000003"]


def test_offline_20_class_frontier_benchmark_zero_leakage_and_fbo_and_repair() -> None:
    cases = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=2)
    report = run_offline_adversarial_benchmark(cases)
    assert report["clean_baseline"]["false_rejection_rate"] == 0.0
    assert report["clean_baseline"]["signed_bundles_verified_offline"] == len(cases)
    assert report["clean_baseline"]["fincen_xml_2_0_valid"] == len(cases)
    assert report["clean_baseline"]["scitt_transparency_verified"] == len(cases)
    assert report["clean_baseline"]["selective_disclosure_verified"] == len(cases)
    assert report["adversarial_summary"]["failure_classes"] == 20
    assert report["adversarial_summary"]["overall_catch_rate"] == 1.0
    assert report["adversarial_summary"]["verified_leakage_rate"] == 0.0
    assert report["latency_ms"]["verify_p95"] < 250.0

    repair = run_repair_loop_benchmark(cases)
    assert repair["pass_at_1_rate"] == 0.0
    assert repair["pass_at_2_repaired_rate"] == 1.0
    assert repair["post_gate_unverified_leakage"] == 0.0

    fbo = run_iso20022_fbo_benchmark()
    assert fbo["clean_3way_reconciled"] is True
    assert fbo["clean_ed25519_and_scitt_verified"] is True
    assert fbo["single_cent_shortfall_caught"] is True
    assert fbo["synapse_65m_shortfall_caught"] is True

    residual = run_residual_risk_boundary_report()
    assert residual["out_of_scope_case_count"] == 3


def test_cli_full_end_to_end_roundtrip_including_scitt_disclosure_and_fbo(tmp_path: Path) -> None:
    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    proposal = build_clean_proposal(case)

    ledger_path = tmp_path / "ledger.json"
    proposal_path = tmp_path / "proposal.json"
    keys_dir = tmp_path / "keys"
    bundle_zip = tmp_path / "draft.zip"
    approved_zip = tmp_path / "approved.zip"
    scitt_log_file = tmp_path / "scitt.jsonl"
    sth1_path = tmp_path / "sth1.json"
    sd_proof_path = tmp_path / "disclosure.json"

    ledger_path.write_text(json.dumps(case.ledger.to_dict()), encoding="utf-8")
    proposal_path.write_text(proposal.model_dump_json(), encoding="utf-8")

    # 1. Keygen compiler, reviewer, and SCITT log keys
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "compiler"]) == 0
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "reviewer"]) == 0
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "log"]) == 0

    # 2. Verify proposal
    assert cli_main(["verify-proposal", "--ledger", str(ledger_path), "--proposal", str(proposal_path)]) == 0

    # 3. Compile signed bundle (.zip) WITH SCITT transparency log registration
    assert cli_main([
        "compile", "--ledger", str(ledger_path), "--proposal", str(proposal_path),
        "--key", str(keys_dir / "compiler.pem"), "--out", str(bundle_zip),
        "--log-file", str(scitt_log_file), "--log-key", str(keys_dir / "log.pem"),
    ]) == 0

    # 4. Attach independent reviewer Ed25519 approval
    assert cli_main([
        "approve", "--bundle", str(bundle_zip), "--reviewer-id", "reviewer-independent",
        "--key", str(keys_dir / "reviewer.pem"), "--out", str(approved_zip), "--note", "Approved via CLI",
    ]) == 0

    # 5. Offline auditor verification requiring BOTH independent approval AND SCITT receipt
    assert cli_main([
        "verify-bundle", "--bundle", str(approved_zip),
        "--compiler-pub", str(keys_dir / "compiler.pub.pem"),
        "--reviewer-pub", str(keys_dir / "reviewer.pub.pem"),
        "--log-pub", str(keys_dir / "log.pub.pem"),
        "--require-approval", "--require-scitt",
    ]) == 0

    # 6. Append second checkpoint to SCITT log and verify RFC 9162 consistency proof
    assert cli_main([
        "log-append", "--bundle", str(approved_zip),
        "--log-file", str(scitt_log_file), "--log-key", str(keys_dir / "log.pem"),
        "--out-sth", str(sth1_path),
    ]) == 0
    assert cli_main([
        "log-append", "--bundle", str(approved_zip),
        "--log-file", str(scitt_log_file), "--log-key", str(keys_dir / "log.pem"),
    ]) == 0
    assert cli_main([
        "log-verify-consistency", "--first-sth", str(sth1_path),
        "--log-file", str(scitt_log_file), "--log-key", str(keys_dir / "log.pem"),
        "--log-pub", str(keys_dir / "log.pub.pem"),
    ]) == 0

    # 7. Generate & verify salted selective disclosure proof bound to SCITT log
    assert cli_main([
        "disclose", "--bundle", str(approved_zip),
        "--fields", "disposition,reconciliation_status,verification_status",
        "--out", str(sd_proof_path),
    ]) == 0
    assert cli_main([
        "verify-disclosure", "--proof", str(sd_proof_path),
        "--log-pub", str(keys_dir / "log.pub.pem"),
    ]) == 0

    # 8. Extract FinCEN XML 2.0 and validate via CLI
    xml_out = tmp_path / "fincen_sar.xml"
    with zipfile.ZipFile(approved_zip, "r") as zf:
        xml_out.write_bytes(zf.read("fincen_sar.xml"))
    assert cli_main(["validate-fincen", "--xml", str(xml_out)]) == 0

    # 9. ISO 20022 ingest & FDIC Part 375 FBO reconciliation CLI
    pacs_path = tmp_path / "pacs008.xml"
    camt_path = tmp_path / "camt053.xml"
    owners_path = tmp_path / "owners.json"
    iso_ledger_out = tmp_path / "iso_ledger.json"
    fbo_att_out = tmp_path / "fbo_attestation.json"

    pacs_path.write_bytes(PACS008_SAMPLE)
    camt_path.write_bytes(CAMT053_BALANCED)
    owners_path.write_text(
        json.dumps([
            {"owner_id": "CUST-1", "account_id": "SUB-1", "currency": "USD", "balance": "75000.25"},
            {"owner_id": "CUST-2", "account_id": "SUB-2", "currency": "USD", "balance": "44999.75"},
        ]),
        encoding="utf-8",
    )
    assert cli_main(["ingest-iso20022", "--xml", str(pacs_path), "--out", str(iso_ledger_out)]) == 0
    assert cli_main([
        "reconcile-fbo", "--camt053", str(camt_path), "--owners", str(owners_path),
        "--pacs008", str(pacs_path), "--key", str(keys_dir / "compiler.pem"),
        "--log-file", str(scitt_log_file), "--log-key", str(keys_dir / "log.pem"),
        "--out", str(fbo_att_out),
    ]) == 0


def test_stateless_fastapi_sidecar_v1_endpoints() -> None:
    app = create_sidecar_app()
    client = TestClient(app)

    root = client.get("/")
    assert root.status_code == 200
    root_body = root.json()
    assert root_body["version"] == "1.1.0"
    assert root_body["docs_url"] == "/docs"
    assert root_body["health_url"] == "/health"

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["version"] == "1.1.0"
    assert health.json()["status"] == "ok"

    api_health = client.get("/api/health")
    assert api_health.status_code == 200
    assert api_health.json() == health.json()

    pub_info = client.get("/v1/public-key").json()
    assert pub_info["algorithm"] == "Ed25519"
    assert "log_public_key_pem" in pub_info

    case = generate_synthetic_amlworld_suite(seed=42, cases_per_typology=1)[0]
    clean = build_clean_proposal(case)

    v_resp = client.post("/v1/verify", json={"ledger": case.ledger.to_dict(), "proposal": clean.model_dump()})
    assert v_resp.status_code == 200
    assert v_resp.json()["passed"] is True

    # Verify disposition endpoint catches unsafe No-SAR dismissal AND emits repair directives
    false_dismiss = clean.model_copy(deep=True)
    false_dismiss.disposition = "AUTO_DISPOSITION_NO_SAR"
    vd_resp = client.post(
        "/v1/verify-disposition",
        json={"ledger": case.ledger.to_dict(), "proposal": false_dismiss.model_dump()},
    )
    assert vd_resp.status_code == 200
    vd_body = vd_resp.json()
    assert vd_body["passed"] is False
    assert any(d["code"] == "COUNTERFACTUAL_FALSE_DISMISSAL" for d in vd_body["repair_directives"])

    # Compile signed bundle + SCITT log over HTTP (BUG_9: zero salt bytes leaked over HTTP!)
    c_resp = client.post("/v1/compile", json={"ledger": case.ledger.to_dict(), "proposal": clean.model_dump()})
    assert c_resp.status_code == 200
    body = c_resp.json()
    assert "salts" not in body
    assert "salt_hex" not in c_resp.text
    assert body["audit_receipt"]["bsa_tipping_off_redacted"] is True
    assert body["audit_receipt"]["total_committed_fields"] >= 14
    assert body["scitt_inclusion_proof"] is not None
    assert body["scitt_cose_receipt_b64"] is not None

    # Verify compiled bundle + RFC 9942 COSE & legacy JSON SCITT receipts back via HTTP
    scitt_b64 = base64.b64encode(json.dumps(body["scitt_inclusion_proof"]).encode("utf-8")).decode("ascii")
    vb_resp = client.post("/v1/verify-bundle", json={
        "narrative_b64": body["narrative_b64"],
        "manifest_b64": body["manifest_b64"],
        "signatures_b64": body["signatures_b64"],
        "fincen_xml_b64": body["fincen_xml_b64"],
        "audit_receipt_b64": body["audit_receipt_b64"],
        "scitt_receipt_b64": scitt_b64,
        "scitt_cose_receipt_b64": body["scitt_cose_receipt_b64"],
        "compiler_public_key_pem": pub_info["public_key_pem"],
        "log_public_key_pem": pub_info["log_public_key_pem"],
        "require_scitt": True,
    })
    assert vb_resp.status_code == 200
    assert vb_resp.json()["verified"] is True
    assert vb_resp.json()["scitt_log_status"] == "VERIFIED"

    # Selective disclosure endpoint using custodian-sealed salts (never sourced from /v1/compile HTTP body)
    custodian_log = TransparencyLog("custodian-log", Ed25519Signer.generate())
    custodian_bundle = compile_signed_bundle(
        clean,
        case.ledger,
        Ed25519Signer.generate(),
        transparency_log=custodian_log,
    )
    assert custodian_bundle.scitt_inclusion_proof is not None
    sd_resp = client.post("/v1/disclose", json={
        "bundle_id": custodian_bundle.bundle_id,
        "salts": custodian_bundle.claim_tree.to_salts_dict(),
        "reveal_fields": ["disposition", "verification_status"],
        "scitt_leaf_payload": custodian_bundle.audit_receipt,
        "scitt_inclusion_proof": custodian_bundle.scitt_inclusion_proof.to_dict(),
    })
    assert sd_resp.status_code == 200
    assert len(sd_resp.json()["disclosed_fields"]) == 2

    # FDIC Part 375 FBO reconciliation endpoint
    fbo_resp = client.post("/v1/reconcile/fbo", json={
        "camt053_xml": CAMT053_BALANCED.decode("utf-8"),
        "pacs008_xml": PACS008_SAMPLE.decode("utf-8"),
        "owner_balances": [
            {"owner_id": "CUST-1", "account_id": "SUB-1", "currency": "USD", "balance": "75000.25"},
            {"owner_id": "CUST-2", "account_id": "SUB-2", "currency": "USD", "balance": "44999.75"},
        ],
    })
    assert fbo_resp.status_code == 200
    assert fbo_resp.json()["status"] == "RECONCILED"
    assert fbo_resp.json()["scitt_inclusion_proof"] is not None

    # Transparency STH & append endpoints
    app_resp = client.post("/v1/transparency/append", json={"leaf_payload": {"digest": "0" * 64}})
    assert app_resp.status_code == 200
    sth_resp = client.get("/v1/transparency/sth")
    assert sth_resp.status_code == 200
    assert sth_resp.json()["tree_size"] >= 3

    # Fail-closed 422 on hallucinated proposal
    bad = clean.model_copy(deep=True)
    assert isinstance(bad.factual_claims[0], SumByCurrencyClaim)
    bad.factual_claims[0].claimed_total = "999999.99"
    bad_resp = client.post("/v1/compile", json={"ledger": case.ledger.to_dict(), "proposal": bad.model_dump()})
    assert bad_resp.status_code == 422
    assert bad_resp.json()["detail"]["error"] == "VERIFICATION_FAILED"
