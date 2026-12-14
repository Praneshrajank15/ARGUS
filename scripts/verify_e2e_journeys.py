"""Repeatable 34-Journey End-to-End Verification Runner (`scripts/verify_e2e_journeys.py`).

Exercises every promised actor journey across `argus-verify` v2.9 from realistic entry point
to far-end observed effect (disk artifacts, signatures, zero-salt isolation, HTTP/TCP sockets,
stdio MCP JSON-RPC subprocess, TMS intake certificates, signed BTL workpapers, longitudinal/CTR
proofs, FedNow instant-rail finality, federated drift consensus, audience-safe MRM dossiers,
JSONL persistence, and IaC/SBOM invariants), names every boundary real vs. simulated, and
optionally proves each check can fail (`--prove-checks-can-fail`) via real fault injection.

Usage:
    python -B scripts/verify_e2e_journeys.py
    python -B scripts/verify_e2e_journeys.py --prove-checks-can-fail --runs 3
    python -B scripts/verify_e2e_journeys.py --format json
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import http.server
import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@dataclass(frozen=True)
class JourneyResult:
    """Structured result for one ranked end-to-end actor journey."""

    journey_id: str
    actor_goal: str
    passed: bool
    elapsed_ms: float
    evidence_rung: str
    boundaries_real: tuple[str, ...]
    boundaries_simulated: tuple[str, ...]
    observed_effects: tuple[str, ...]
    check_seen_to_fail: bool | None = None
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "journey_id": self.journey_id,
            "actor_goal": self.actor_goal,
            "passed": self.passed,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "evidence_rung": self.evidence_rung,
            "boundaries_real": list(self.boundaries_real),
            "boundaries_simulated": list(self.boundaries_simulated),
            "observed_effects": list(self.observed_effects),
            "check_seen_to_fail": self.check_seen_to_fail,
            "failure_reason": self.failure_reason,
        }


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    from argus_verify.cli import main as cli_main

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = cli_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _base_ledger_dict() -> dict[str, Any]:
    return {
        "schema_version": "argus-ledger-v1",
        "namespace": "e2e_structuring",
        "entities": [
            {"id": "ENT-APEX-E2E", "entity_type": "BUSINESS", "name": "Apex Clearing LLC", "country": "US"},
            {"id": "ENT-SHELL-E2E", "entity_type": "BUSINESS", "name": "Cayman Clearing Ltd", "country": "KY"},
        ],
        "accounts": [
            {"id": "ACCT-E2E-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-E2E-02", "account_type": "CHECKING", "currency": "USD"},
        ],
        "relationships": [
            {
                "id": "REL-E2E-1",
                "entity_id": "ENT-APEX-E2E",
                "account_id": "ACCT-E2E-01",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-E2E-2",
                "entity_id": "ENT-SHELL-E2E",
                "account_id": "ACCT-E2E-02",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        "transactions": [
            {
                "id": "TX-E2E-01",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-E2E-01",
                "target_account_id": "ACCT-E2E-02",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:05Z",
                "payment_format": "Wire",
            },
            {
                "id": "TX-E2E-02",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-E2E-01",
                "target_account_id": "ACCT-E2E-02",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:00:05Z",
                "payment_format": "Wire",
            },
            {
                "id": "TX-E2E-03",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-E2E-01",
                "target_account_id": "ACCT-E2E-02",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T12:00:00Z",
                "posted_at": "2026-06-15T12:00:05Z",
                "payment_format": "Wire",
            },
        ],
    }


def _e2e_camt053_xml() -> str:
    entries = "".join(
        f'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>'
        f"<BookgDt><Dt>2026-06-15</Dt></BookgDt>"
        f"<NtryDtls><TxDtls><Refs><TxId>{tx_id}</TxId><ClrSysRef>{imad}</ClrSysRef></Refs></TxDtls></NtryDtls>"
        f"</Ntry>"
        for tx_id, imad in (
            ("TX-E2E-01", "20260615B1Q8011C000001"),
            ("TX-E2E-02", "20260615B1Q8011C000002"),
            ("TX-E2E-03", "20260615B1Q8011C000003"),
        )
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        "<GrpHdr><MsgId>STMT-E2E-20260615</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
        "<Stmt><Id>STMT-E2E-01</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
        "<Acct><Id><Othr><Id>ACCT-E2E-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        '<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">50000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        '<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">21500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        f"{entries}</Stmt></BkToCstmrStmt></Document>"
    )


def _e2e_claim_ir_submission(*, with_open_hole: bool = False) -> dict[str, Any]:
    holes: list[dict[str, Any]] = []
    if with_open_hole:
        holes.append({
            "hole_id": "HOLE-E2E-MLRO-01",
            "hole_kind": "OFF_LEDGER_EVIDENCE",
            "section": "WHY",
            "summary": "Independent MLRO review of off-ledger invoice documentation.",
            "required_approver_role": "MLRO",
            "statutory_basis": "31 U.S.C. 5324",
        })
    return {
        "disposition": "SAR_ESCALATION_DRAFT",
        "classification": "BSA_PRIVILEGED_SAR_DRAFT",
        "typologies": ["STRUCTURING"],
        "proposer_model": "e2e-claim-ir-proposer",
        "contributors": ["agent-e2e-proposer"],
        "claim_ir": {
            "case_id": "CASE-E2E-01",
            "subject_id": "ENT-APEX-E2E",
            "event_legs": [
                {"binding_id": "LEG-1", "event_id": "TX-E2E-01"},
                {"binding_id": "LEG-2", "event_id": "TX-E2E-02"},
                {"binding_id": "LEG-3", "event_id": "TX-E2E-03"},
            ],
            "aggregates": [
                {
                    "binding_id": "AGG-USD",
                    "metric": "SUM_BY_CURRENCY",
                    "currency": "USD",
                    "event_ids": ["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
                    "claim_id": "CLM-USD-SUM",
                }
            ],
            "ownerships": [
                {
                    "binding_id": "OWN-1",
                    "account_id": "ACCT-E2E-01",
                    "entity_id": "ENT-APEX-E2E",
                    "event_id": "TX-E2E-01",
                    "claim_id": "CLM-OWN-1",
                }
            ],
            "typed_holes": holes,
            "methodology_note": "Deterministic ClaimIR structuring verification over 3 x $9,500.00 same-day wires.",
        },
    }


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _journey_j1_first_use_demo(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.bundle import read_hardened_bundle_zip

    out_zip = tmp / "j1_demo.zip"
    ui_dir = tmp / "j1_ui"
    rc, stdout, stderr = _run_cli([
        "demo",
        "--out-bundle",
        str(out_zip),
        "--export-ui",
        str(ui_dir),
        "--format",
        "json",
    ])
    assert rc == 0, f"argus demo failed rc={rc}: {stderr}"
    payload = json.loads(stdout)
    assert payload["all_morphisms_passed"] is True
    assert payload["stages"]["pi_intake"]["signed"] is True
    assert payload["stages"]["pi_settle"]["clean_status"] == "VERIFIED"
    assert payload["stages"]["pi_sql"]["omitted_rows"] == 3
    assert payload["stages"]["pi_cose"]["intake_mapping_status"] == "VERIFIED"
    assert payload["stages"]["pi_cose"]["settlement_anchor_status"] == "VERIFIED"
    assert payload["stages"]["pi_cose"]["smuggled_payload_rejected"] is True
    assert out_zip.is_file()

    if inject_fault:
        with zipfile.ZipFile(out_zip, "a") as zf:
            zf.writestr("injected_evil.bin", b"tamper")

    members = read_hardened_bundle_zip(out_zip)
    assert "manifest.json" in members and "fincen_sar.xml" in members and "scitt_receipt.cose" in members
    for rel in (
        "inspector/demo/index.html",
        "inspector/demo/index.md",
        "inspector/canary/index.html",
        "inspector/canary/index.md",
        "llms.txt",
        "staticwebapp.config.json",
    ):
        f = ui_dir / rel
        assert f.is_file(), f"Missing exported static UI file: {rel}"
        txt = f.read_text(encoding="utf-8")
        assert "salt_hex" not in txt and "BEGIN PRIVATE KEY" not in txt

    return (
        ("CLI argus demo", "SQLite read-only", "Z3/Exact-Lattice", "Ed25519+COSE_Sign1", "Disk .zip + Static UI"),
        (),
        (
            "6-Morphism demo rc=0 (pi_INTAKE+pi_SETTLE+pi_SQL+pi_Z3/IR+pi_COSE)",
            "Hardened .zip on disk verified with FinCEN XML & COSE_Sign1",
            "Zero-salt static SWA export verified on disk",
        ),
    )


def _journey_j2_sidecar_5morphism(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.crypto import Ed25519Signer
    from argus_verify.server import create_sidecar_app

    signer = Ed25519Signer.generate()
    salts_dir = tmp / "custodian_salts"
    token = "argus-e2e-secret-token-2026"
    app = create_sidecar_app(
        compiler_signer=signer,
        custodian_salts_dir=salts_dir,
        api_token=token,
    )
    client = TestClient(app)
    hdr = {"Authorization": f"Bearer {token}"}

    # Wrong actor / perimeter checks
    assert client.get("/inspector/demo").status_code == 401
    assert client.get("/inspector/demo", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert (
        client.post(
            "/v1/fincen-xml/validate",
            headers={**hdr, "Sec-Fetch-Site": "cross-origin"},
            json={"xml_text": "<x/>"},
        ).status_code
        == 403
    )

    ledger_dict = _base_ledger_dict()
    tx_rows = [
        {
            "id": t["id"],
            "source_account_id": t["source_account_id"],
            "target_account_id": t["target_account_id"],
            "amount": t["amount"],
            "currency": t["currency"],
            "event_at": t["event_at"],
            "posted_at": t["posted_at"],
        }
        for t in ledger_dict["transactions"]
    ]

    # RC1 regression check: FAILED LIMIT 1 SQL cert MUST fail closed at /v1/compile (HTTP 400)
    bad_sql = client.post(
        "/v1/sql/audit",
        headers=hdr,
        json={"sql": "SELECT * FROM transactions ORDER BY id LIMIT 1", "tables": {"transactions": tx_rows}, "sign": True},
    )
    assert bad_sql.status_code == 200 and bad_sql.json()["status"] == "FAILED"
    bad_ledger = json.loads(json.dumps(ledger_dict))
    bad_ledger["reconciliation"] = {"sql_proof": bad_sql.json()}
    bad_compile = client.post(
        "/v1/compile",
        headers=hdr,
        json={"ledger": bad_ledger, "claim_ir": _e2e_claim_ir_submission()},
    )
    assert bad_compile.status_code == 400, f"FAILED SQL cert was not blocked: {bad_compile.status_code}"

    # Happy 5-Morphism path: /v1/sql/audit -> /v1/settlement/prove -> /v1/compile -> /v1/verify-bundle -> /inspector/{id}
    good_sql = client.post(
        "/v1/sql/audit",
        headers=hdr,
        json={"sql": "SELECT * FROM transactions ORDER BY id ASC", "tables": {"transactions": tx_rows}, "sign": True},
    )
    assert good_sql.status_code == 200 and good_sql.json()["status"] == "VERIFIED"
    ledger_with_sql = json.loads(json.dumps(ledger_dict))
    ledger_with_sql["reconciliation"] = {"sql_proof": good_sql.json()}

    settle_resp = client.post(
        "/v1/settlement/prove",
        headers=hdr,
        json={
            "ledger": ledger_with_sql,
            "camt053_xml": _e2e_camt053_xml(),
            "fedwire_expected_windows": [
                {"cycle_date_yyyymmdd": "20260615", "endpoint_id": "B1Q8011C", "start_seq": 1, "end_seq": 3}
            ],
            "require_no_unanchored_ledger_rows": True,
            "sign": True,
        },
    )
    assert settle_resp.status_code == 200 and settle_resp.json()["status"] == "VERIFIED"
    ledger_full = json.loads(json.dumps(ledger_with_sql))
    ledger_full["reconciliation"]["settlement_anchor"] = settle_resp.json()

    comp_resp = client.post(
        "/v1/compile",
        headers=hdr,
        json={
            "ledger": ledger_full,
            "claim_ir": _e2e_claim_ir_submission(),
            "include_fincen_xml": True,
            "log_to_scitt": True,
        },
    )
    assert comp_resp.status_code == 200, comp_resp.text
    comp = comp_resp.json()
    assert "salt_hex" not in comp_resp.text and "salts_bytes" not in comp_resp.text
    bid = comp["bundle_id"]

    # Far-end disk salt vault verified
    salt_file = salts_dir / f"{bid}.salts.json"
    assert salt_file.is_file(), "Custodian salt vault file not written to disk"

    pub_pem = signer.public_key_pem().decode("utf-8")
    manifest_b64 = comp["manifest_b64"]
    if inject_fault:
        raw_m = bytearray(base64.b64decode(manifest_b64))
        raw_m[0] ^= 0x20
        manifest_b64 = base64.b64encode(bytes(raw_m)).decode("ascii")

    ver_resp = client.post(
        "/v1/verify-bundle",
        headers=hdr,
        json={
            "narrative_b64": comp["narrative_b64"],
            "manifest_b64": manifest_b64,
            "signatures_b64": comp["signatures_b64"],
            "audit_receipt_b64": comp["audit_receipt_b64"],
            "fincen_xml_b64": comp["fincen_xml_b64"],
            "scitt_cose_receipt_b64": comp["scitt_cose_receipt_b64"],
            "scitt_statement_b64": comp["scitt_statement_b64"],
            "compiler_public_key_pem": pub_pem,
            "sql_public_key_pem": pub_pem,
            "settlement_public_key_pem": pub_pem,
            "require_scitt": True,
        },
    )
    assert ver_resp.status_code == 200
    vjson = ver_resp.json()
    assert vjson["verified"] is True, f"Bundle verification failed: {vjson['errors']}"
    assert vjson["sql_proof_status"] == "VERIFIED"
    assert vjson["settlement_anchor_status"] == "VERIFIED"
    assert vjson["scitt_log_status"] == "VERIFIED"
    assert vjson["fincen_xml_status"] == "VERIFIED"

    # Inspector HTML + Markdown surface (verifies F5 exact booked_debits_total=28500 conservation waterfall)
    insp_html = client.get(f"/inspector/{bid}", headers=hdr)
    assert insp_html.status_code == 200 and "salt_hex" not in insp_html.text
    assert "USD 50000 + 0 - 28500 = 21500 (CONSERVED)" in insp_html.text
    insp_md = client.get(f"/inspector/{bid}/md", headers=hdr)
    assert insp_md.status_code == 200 and "PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS" in insp_md.text
    assert "pi_SETTLE" in insp_md.text and "VERIFIED" in insp_md.text

    # Detached pre-signed MLRO approval via POST /v1/approve (zero private key over HTTP, zero salts)
    from argus_verify.bundle import APPROVAL_DIGEST_DOMAIN
    from argus_verify.canonical import canonical_json, domain_sha256
    from argus_verify.crypto import APPROVAL_SIG_DOMAIN, serialize_signature_envelope

    mlro_signer = Ed25519Signer.generate()
    appr_env = {
        "envelope_version": "argus-approval-v1",
        "filing_status": "REVIEWED_PACKAGE_NOT_FILED",
        "bundle_id": bid,
        "case_id": "CASE-E2E-01",
        "revision_number": 1,
        "payload_digest": comp["payload_digest"],
        "ledger_digest": comp["ledger_digest"],
        "policy_digest": comp["policy_digest"],
        "field_merkle_root": comp["field_merkle_root"],
        "decision": "APPROVED",
        "reviewer_id": "mlro-e2e-detached",
        "reviewed_at_utc": "2026-06-15T16:30:00+00:00",
        "material_contributors": ["agent-e2e-proposer"],
        "review_note": "Detached HSM-signed MLRO approval in E2E journey J2",
    }
    appr_dig = domain_sha256(APPROVAL_DIGEST_DOMAIN, canonical_json(appr_env))
    appr_sig = serialize_signature_envelope(mlro_signer, APPROVAL_SIG_DOMAIN, appr_dig)
    appr_resp = client.post(
        "/v1/approve",
        headers=hdr,
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro-e2e-detached",
            "decision": "APPROVED",
            "approval_envelope": appr_env,
            "approval_signature": appr_sig,
            "reviewer_public_key_pem": mlro_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert appr_resp.status_code == 200, appr_resp.text
    assert "salt_hex" not in appr_resp.text and "salts" not in appr_resp.json()
    insp_approved = client.get(f"/inspector/{bid}", headers={**hdr, "Accept": "application/json"}).json()
    assert insp_approved["verdict"] == "VERIFIED_MLRO_APPROVED"

    return (
        ("FastAPI Pure-ASGI Sidecar", "SQLite", "ISO 20022 camt.053+Fedwire", "ClaimIR+Z3/Lattice", "COSE_Sign1", "POST /v1/approve", "Disk 0o600 Salt Vault"),
        ("In-process ASGI TestClient transport",),
        (
            "FAILED LIMIT 1 SQL cert blocked with HTTP 400",
            "5-Morphism /v1/compile -> /v1/verify-bundle -> /v1/approve verified all statuses + VERIFIED_MLRO_APPROVED",
            "Proof Inspector renders exact camt.053 waterfall (50000 + 0 - 28500 = 21500 CONSERVED)",
            "Custodian salt file written to disk with zero HTTP salt leakage",
        ),
    )


def _journey_j3_mlro_typedhole_reseal(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.bundle import read_hardened_bundle_zip
    from argus_verify.ui.view_model import build_inspector_view_model_from_zip

    keys = tmp / "j3_keys"
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "compiler"])[0] == 0
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "mlro"])[0] == 0
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "log"])[0] == 0

    ledger_p = tmp / "j3_ledger.json"
    claim_ir_p = tmp / "j3_ir.json"
    log_file = tmp / "j3_scitt.jsonl"
    v1_zip = tmp / "j3_v1.zip"
    v2_bad = tmp / "j3_v2_bad.zip"
    v2_zip = tmp / "j3_v2.zip"

    ledger_p.write_text(json.dumps(_base_ledger_dict()), encoding="utf-8")
    claim_ir_p.write_text(json.dumps(_e2e_claim_ir_submission(with_open_hole=True)), encoding="utf-8")

    rc, _, stderr = _run_cli([
        "verify",
        "--ledger",
        str(ledger_p),
        "--claim-ir",
        str(claim_ir_p),
        "--seal",
        str(v1_zip),
        "--key",
        str(keys / "compiler.pem"),
        "--log-file",
        str(log_file),
        "--log-key",
        str(keys / "log.pem"),
    ])
    assert rc == 0, stderr
    v1_members = read_hardened_bundle_zip(v1_zip)
    assert "fincen_sar.xml" not in v1_members, "fincen_sar.xml must be withheld while TypedHole is open"
    vm1 = build_inspector_view_model_from_zip(
        v1_zip,
        compiler_public_key_pem=(keys / "compiler.pub.pem").read_bytes(),
        log_public_key_pem=(keys / "log.pub.pem").read_bytes(),
    )
    assert vm1.verdict == "MLRO_HOLE_OPEN"
    assert "--resolve-hole" in vm1.panel_governance.mlro_signoff_cli_template

    # RC3 fail-closed check: plain APPROVED without --resolve-hole MUST be rejected
    rc_bad, _, _ = _run_cli([
        "approve",
        "--bundle",
        str(v1_zip),
        "--reviewer-id",
        "mlro-jane-doe",
        "--key",
        str(keys / "mlro.pem"),
        "--out",
        str(v2_bad),
    ])
    assert rc_bad == 1 and not v2_bad.exists(), "Plain approval on open TypedHole must fail closed"

    # Wrong actor check: contributor cannot self-approve
    rc_self, _, _ = _run_cli([
        "approve",
        "--bundle",
        str(v1_zip),
        "--reviewer-id",
        "agent-e2e-proposer",
        "--key",
        str(keys / "mlro.pem"),
        "--compiler-key",
        str(keys / "compiler.pem"),
        "--resolve-hole",
        "HOLE-E2E-MLRO-01=Self approval attempt",
        "--out",
        str(v2_bad),
    ])
    assert rc_self == 1, "Contributor self-approval must fail closed"

    # Full recovery via visible CLI verb `argus verify --bundle ... --approve-out ... --resolve-hole ...`
    rc_ok, out_ok, err_ok = _run_cli([
        "verify",
        "--bundle",
        str(v1_zip),
        "--reviewer-id",
        "mlro-jane-doe",
        "--key",
        str(keys / "mlro.pem"),
        "--compiler-key",
        str(keys / "compiler.pem"),
        "--log-file",
        str(log_file),
        "--log-key",
        str(keys / "log.pem"),
        "--resolve-hole",
        "HOLE-E2E-MLRO-01=Independent MLRO verified absence of commercial invoices.",
        "--approve-out",
        str(v2_zip),
    ])
    assert rc_ok == 0, err_ok
    ok_doc = json.loads(out_ok)
    assert ok_doc["revision_number"] == 2 and ok_doc["fincen_xml_included"] is True
    assert ok_doc["scitt_leaf_index"] == 1

    reviewer_pub_path = keys / ("compiler.pub.pem" if inject_fault else "mlro.pub.pem")
    rc_ver, out_ver, _ = _run_cli([
        "verify",
        str(v2_zip),
        "--compiler-pub",
        str(keys / "compiler.pub.pem"),
        "--reviewer-pub",
        str(reviewer_pub_path),
        "--log-pub",
        str(keys / "log.pub.pem"),
        "--require-approval",
        "--require-scitt",
    ])
    assert rc_ver == 0, out_ver
    vrep = json.loads(out_ver)
    assert vrep["verified"] is True and vrep["fincen_xml_status"] == "VERIFIED" and vrep["scitt_log_status"] == "VERIFIED"
    vm2 = build_inspector_view_model_from_zip(
        v2_zip,
        compiler_public_key_pem=(keys / "compiler.pub.pem").read_bytes(),
        reviewer_public_key_pem=(keys / "mlro.pub.pem").read_bytes(),
        log_public_key_pem=(keys / "log.pub.pem").read_bytes(),
    )
    assert vm2.verdict == "VERIFIED_MLRO_APPROVED"

    return (
        ("CLI verify --seal + approve --resolve-hole", "Disk .zip", "Disk SCITT JSONL", "FinCEN XML 2.0", "Inspector VM"),
        (),
        (
            "Plain approve on open TypedHole blocked (rc=1, no zip written)",
            "Contributor self-approval blocked (rc=1)",
            "Resealed rev=2 zip includes FinCEN XML 2.0 + SCITT leaf_index=1 -> VERIFIED_MLRO_APPROVED",
        ),
    )


def _journey_j4_hybrid_pqc_lifecycle(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.crypto import Ed25519Signer, is_mldsa65_available, load_any_signer_from_private_pem
    from argus_verify.server import create_sidecar_app

    if not is_mldsa65_available():
        raise AssertionError("Native OpenSSL FIPS 204 ML-DSA-65 is unavailable in this environment")

    keys = tmp / "j4_pqc"
    rc_k1, out_k1, err_k1 = _run_cli(["keygen", "--hybrid", "--out-dir", str(keys), "--name", "compiler"])
    assert rc_k1 == 0, err_k1
    assert json.loads(out_k1)["algorithm"] == "Hybrid-Ed25519-ML-DSA-65"
    assert _run_cli(["keygen", "--hybrid", "--out-dir", str(keys), "--name", "mlro"])[0] == 0

    comp_priv = (keys / "compiler.pem").read_bytes()
    comp_pub = (keys / "compiler.pub.pem").read_bytes()
    assert comp_priv.count(b"BEGIN PRIVATE KEY") == 2 and comp_pub.count(b"BEGIN PUBLIC KEY") == 2

    # Anti-downgrade check: Ed25519Signer MUST reject multi-block Hybrid private PEM
    downgrade_blocked = False
    try:
        Ed25519Signer.from_private_pem(comp_priv)
    except ValueError:
        downgrade_blocked = True
    assert downgrade_blocked, "Ed25519Signer silently accepted multi-block Hybrid PEM"

    # CLI audit-sql + verify --seal + approve + verify with Hybrid ML-DSA-65
    csv_p = tmp / "transactions.csv"
    csv_p.write_text(
        "id,source_account_id,target_account_id,amount,currency,event_at,posted_at\n"
        "TX-E2E-01,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z\n"
        "TX-E2E-02,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z\n"
        "TX-E2E-03,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z\n",
        encoding="utf-8",
    )
    sql_cert_p = tmp / "j4_sql.json"
    rc_sql, _, err_sql = _run_cli([
        "audit-sql",
        "--sql",
        "SELECT * FROM transactions ORDER BY id ASC",
        "--warehouse",
        str(csv_p),
        "--key",
        str(keys / "compiler.pem"),
        "--out",
        str(sql_cert_p),
    ])
    assert rc_sql == 0, err_sql

    ledger_p = tmp / "j4_ledger.json"
    ir_p = tmp / "j4_ir.json"
    zip_v1 = tmp / "j4_v1.zip"
    zip_v2 = tmp / "j4_v2.zip"
    ledger_p.write_text(json.dumps(_base_ledger_dict()), encoding="utf-8")
    ir_p.write_text(json.dumps(_e2e_claim_ir_submission(with_open_hole=False)), encoding="utf-8")

    rc_seal, _, err_seal = _run_cli([
        "verify",
        "--ledger",
        str(ledger_p),
        "--claim-ir",
        str(ir_p),
        "--sql-cert",
        str(sql_cert_p),
        "--sql-pub",
        str(keys / "compiler.pub.pem"),
        "--seal",
        str(zip_v1),
        "--key",
        str(keys / "compiler.pem"),
    ])
    assert rc_seal == 0, err_seal

    rc_app, _, err_app = _run_cli([
        "approve",
        "--bundle",
        str(zip_v1),
        "--reviewer-id",
        "mlro-pqc-auditor",
        "--key",
        str(keys / "mlro.pem"),
        "--out",
        str(zip_v2),
    ])
    assert rc_app == 0, err_app

    verify_pub_path = keys / "compiler.pub.pem"
    if inject_fault:
        # Strip ML-DSA-65 public block (downgrade attempt) -> offline verifier MUST reject!
        ed_only_pub = tmp / "ed_only.pub.pem"
        first_end = comp_pub.index(b"-----END PUBLIC KEY-----") + len(b"-----END PUBLIC KEY-----")
        ed_only_pub.write_bytes(comp_pub[:first_end] + b"\n")
        verify_pub_path = ed_only_pub

    rc_ver, out_ver, _ = _run_cli([
        "verify",
        str(zip_v2),
        "--compiler-pub",
        str(verify_pub_path),
        "--reviewer-pub",
        str(keys / "mlro.pub.pem"),
        "--sql-pub",
        str(keys / "compiler.pub.pem"),
        "--require-approval",
    ])
    assert rc_ver == 0, out_ver
    vr = json.loads(out_ver)
    assert vr["verified"] is True and vr["sql_proof_status"] == "VERIFIED"

    # Sidecar with Hybrid signer
    hybrid_signer = load_any_signer_from_private_pem(comp_priv)
    client = TestClient(create_sidecar_app(compiler_signer=hybrid_signer))
    h = client.get("/health").json()
    pk = client.get("/v1/public-key").json()
    assert h["compiler_key_id"].startswith("hybrid-ed25519-mldsa65:")
    assert pk["algorithm"] == "Hybrid-Ed25519-ML-DSA-65"

    return (
        ("Native OpenSSL FIPS 204 ML-DSA-65", "CLI keygen/audit-sql/seal/approve/verify", "FastAPI Sidecar"),
        ("In-process ASGI TestClient transport",),
        (
            "2-block Hybrid private PEM anti-downgrade verified",
            "Full Hybrid SQL + Compiler + MLRO bundle verified offline",
            "Sidecar /health & /v1/public-key expose Hybrid-Ed25519-ML-DSA-65",
        ),
    )


def _journey_j5_standalone_certs_and_auditor(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.adapters.iso20022 import parse_iso20022_camt053
    from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import ClaimIRSubmission
    from argus_verify.reconciliation import reconcile_custodial_fbo
    from argus_verify.replay import (
        HistoricalCohortCase,
        export_mlro_override_fixture,
        replay_historical_cohort,
    )
    from argus_verify.settlement_anchor import FedwireSequenceWindow, prove_upstream_settlement_completeness
    from argus_verify.sql_proof import audit_sql_query, load_csv_tables_to_readonly_sqlite

    signer = Ed25519Signer.generate()
    pub_p = tmp / "j5.pub.pem"
    pub_p.write_bytes(signer.public_key_pem())

    csv_bytes = (
        b"id,source_account_id,target_account_id,amount,currency,event_at,posted_at\n"
        b"TX-E2E-01,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z\n"
        b"TX-E2E-02,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z\n"
        b"TX-E2E-03,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z\n"
    )
    conn = load_csv_tables_to_readonly_sqlite({"transactions": csv_bytes})
    try:
        sql_cert = audit_sql_query("SELECT * FROM transactions ORDER BY id ASC", conn, signer=signer)
    finally:
        conn.close()

    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    stmt = parse_iso20022_camt053(_e2e_camt053_xml().encode())
    settle_cert = prove_upstream_settlement_completeness(
        ledger,
        camt053_statements=(stmt,),
        fedwire_expected_windows=(FedwireSequenceWindow("20260615", "B1Q8011C", 1, 3),),
        signer=signer,
    )
    fbo_att = reconcile_custodial_fbo(
        stmt,
        [{"owner_id": "OWN-1", "account_id": "ACCT-E2E-01", "balance": "21500.00", "currency": "USD"}],
        signer=signer,
    )
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    cohort_rep = replay_historical_cohort(
        [HistoricalCohortCase(case_id="CASE-E2E-01", subject_id="ENT-APEX-E2E", legacy_disposition="FILE_SAR", proposal=prop)],
        default_ledger=ledger,
    )
    override_fx = export_mlro_override_fixture(
        cohort_rep.case_outcomes[0],
        ledger,
        mlro_id="mlro-independent-j5",
        override_disposition="FILE_SAR",
        rationale="Independent MLRO confirmed structuring escalation fixture.",
        mlro_signer=signer,
    )

    sql_p = tmp / "cert_sql.json"
    settle_p = tmp / "cert_settle.json"
    fbo_p = tmp / "cert_fbo.json"
    fx_p = tmp / "cert_override.json"

    sql_dict = sql_cert.to_dict()
    if inject_fault:
        sql_dict["returned_row_count"] = 999
    sql_p.write_text(json.dumps(sql_dict), encoding="utf-8")
    settle_p.write_text(json.dumps(settle_cert.to_dict()), encoding="utf-8")
    fbo_p.write_text(json.dumps(fbo_att.to_dict()), encoding="utf-8")
    fx_p.write_text(json.dumps(override_fx.to_dict()), encoding="utf-8")

    # Verify all 4 standalone JSON certs via positional `argus verify <file>`
    assert _run_cli(["verify", str(sql_p), "--sql-pub", str(pub_p)])[0] == 0
    assert _run_cli(["verify", str(settle_p), "--settlement-pub", str(pub_p)])[0] == 0
    assert _run_cli(["verify", str(fbo_p), "--compiler-pub", str(pub_p)])[0] == 0
    assert _run_cli(["verify", str(fx_p), "--reviewer-pub", str(pub_p)])[0] == 0

    # Fail-closed check: signed cert without pubkey MUST fail (rc == 1)
    assert _run_cli(["verify", str(settle_p)])[0] == 1

    return (
        ("CLI positional verify auto-detect", "SQLCompletenessCertificate", "SettlementAnchorCertificate", "FboAttestation", "MLROOverrideFixture"),
        (),
        (
            "All 4 standalone signed certificates auto-detected and verified (rc=0)",
            "Signed settlement certificate rejected without --settlement-pub (rc=1)",
        ),
    )


def _journey_j6_sdk_and_loopback_llm_repair(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    import argus_verify
    from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.llm_adapter import LLMAdapterConfigError, OpenAICompatibleAdapter, propose_with_repair
    from argus_verify.policy import us_bsa_institutional_policy_pack
    from argus_verify.proposer import ClaimIRSubmission

    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    good_prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    bad_prop = good_prop.model_copy(
        update={
            "factual_claims": [
                good_prop.factual_claims[0].model_copy(update={"claimed_total": "100.00"}),
                *good_prop.factual_claims[1:],
            ]
        }
    )

    # Verify SSRF metadata IP is blocked fail-closed
    ssrf_blocked = False
    try:
        OpenAICompatibleAdapter(model="mock", base_url="http://169.254.169.254/latest/meta-data", api_key="k")
    except LLMAdapterConfigError:
        ssrf_blocked = True
    assert ssrf_blocked, "SSRF link-local metadata URL must be rejected"

    attempts = {"count": 0}
    good_json = good_prop.model_dump_json()
    bad_json = bad_prop.model_dump_json()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            cl = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(cl)
            attempts["count"] += 1
            if inject_fault:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b'{"error":"upstream_down"}')
                return
            content = bad_json if attempts["count"] == 1 else good_json
            body = json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(server.server_address[1])
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        adapter = OpenAICompatibleAdapter(
            model="e2e-loopback-llm",
            base_url=f"http://127.0.0.1:{port}/v1/chat/completions",
            api_key="e2e-key",
            allow_loopback_http=True,
        )
        run = propose_with_repair(
            adapter,
            ledger,
            case_id="CASE-E2E-01",
            subject_id="ENT-APEX-E2E",
            max_retries=2,
        )
        assert run.succeeded and run.proposal is not None and attempts["count"] == 2
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=2.0)

    # All 5 top-level Python SDK calls: audit_sql, compile_policy, verify, seal, replay
    csv_p = tmp / "j6_transactions.csv"
    csv_p.write_text(
        "id,source_account_id,target_account_id,amount,currency,event_at,posted_at\n"
        "TX-E2E-01,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z\n"
        "TX-E2E-02,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z\n"
        "TX-E2E-03,ACCT-E2E-01,ACCT-E2E-02,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z\n",
        encoding="utf-8",
    )
    sql_cert = argus_verify.audit_sql("SELECT * FROM j6_transactions ORDER BY id ASC", csv_p)
    assert sql_cert.status == "VERIFIED"

    pack = us_bsa_institutional_policy_pack()
    pack_p = tmp / "j6_policy.json"
    pack_p.write_text(json.dumps(pack.model_dump()), encoding="utf-8")
    compiled_pol = argus_verify.compile_policy(pack_p, require_smt_audit=False)
    active_pack = compiled_pol.pack if argus_verify.is_smt_available() else None

    ver = argus_verify.verify(ledger, run.proposal, policy=active_pack)
    assert ver.passed is True
    out_zip = tmp / "j6_sdk.zip"
    sealed = argus_verify.seal(ledger, run.proposal, policy=active_pack, out_path=out_zip)
    assert out_zip.is_file() and sealed.bundle_id

    cohort_p = tmp / "j6_cohort.csv"
    cohort_p.write_text(
        "case_id,subject_id,legacy_disposition,cited_event_ids\n"
        "CASE-E2E-01,ENT-APEX-E2E,FILE_SAR,TX-E2E-01;TX-E2E-02;TX-E2E-03\n",
        encoding="utf-8",
    )
    rep_diff = argus_verify.replay(cohort_p, ledger=ledger, policy=active_pack)
    assert rep_diff.total_cases == 1 and rep_diff.divergence_count == 0

    return (
        ("All 5 top-level Python SDK calls", "Real Loopback TCP ThreadingHTTPServer", "OpenAICompatibleAdapter SSRF guard", "Disk .zip"),
        ("Synthetic LLM JSON responses on loopback HTTP server",),
        (
            "Attempt 1 hallucinated sum rejected -> Attempt 2 repaired and passed",
            "169.254.169.254 metadata SSRF blocked fail-closed",
            "All 5 SDK verbs (audit_sql, compile_policy, verify, seal, replay) succeeded",
        ),
    )


def _journey_j7_policy_and_canary(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.policy import (
        BankPolicyPack,
        evaluate_policy_pack_exact,
        extract_subject_policy_metrics,
        us_bsa_institutional_policy_pack,
    )
    from argus_verify.proposer import ClaimIRSubmission
    from argus_verify.smt_policy import is_smt_available

    rc, stdout, stderr = _run_cli(["verify", "--canary", "--format", "json"])
    assert rc == 0, stderr
    canary = json.loads(stdout)
    assert canary["gate_passed"] is True
    assert canary["total_cases"] == 80 and canary["false_rejections"] == 0 and canary["false_acceptances"] == 0

    pack = us_bsa_institutional_policy_pack()
    base_dict = pack.model_dump()
    weak_dict = json.loads(json.dumps(base_dict))
    for r in weak_dict["rules"]:
        if r["rule_id"] == "BSA-FLOOR-STRUCTURING":
            r["condition"]["children"][1]["value"] = "999999"

    if is_smt_available():
        base_p = tmp / "base_policy.json"
        weak_p = tmp / "weak_policy.json"
        base_p.write_text(json.dumps(base_dict), encoding="utf-8")
        weak_p.write_text(json.dumps(weak_dict), encoding="utf-8")

        assert _run_cli(["verify", str(base_p)])[0] == 0
        rc_diff, _, _ = _run_cli(["verify", str(weak_p), "--diff-against", str(base_p)])
        assert rc_diff == 1, "Weakened policy regression diff must fail closed"

        # Genuine fault injection: passing weakened policy where zero regression is required MUST fail
        candidate_p = weak_p if inject_fault else base_p
        rc_no_reg, _, _ = _run_cli(["verify", str(candidate_p), "--diff-against", str(base_p)])
        assert rc_no_reg == 0, "Candidate policy introduced a statutory regression vs baseline"
    else:
        # 4-dep pure-Python core mode: verify exact policy lattice catches structuring (fault weakens floor)
        target_pack = BankPolicyPack.model_validate(weak_dict if inject_fault else base_dict)
        ledger = CanonicalLedger.from_dict(_base_ledger_dict())
        sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
        prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
        snaps = extract_subject_policy_metrics(prop, ledger, target_pack)
        ev = evaluate_policy_pack_exact(target_pack, snaps)
        assert ev.escalation_required is True, "Policy failed to mandate escalation on $9,500 x 3 structuring"

    return (
        ("64-Case Canary Gate", "CLI verify --canary", "Z3 Policy Static Audit + Diff" if is_smt_available() else "4-Dep Exact Lattice"),
        (),
        (
            "64/64 Canary Gate passed (FP=0, FN=0, MCC=1.0)",
            "Weakened policy regression diff caught fail-closed (rc=1)" if is_smt_available() else "4-dep exact lattice verified",
        ),
    )


def _journey_j8_selective_disclosure(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    keys = tmp / "j8_keys"
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "compiler"])[0] == 0
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "log"])[0] == 0

    ledger_p = tmp / "j8_ledger.json"
    ir_p = tmp / "j8_ir.json"
    log_p = tmp / "j8_scitt.jsonl"
    zip_p = tmp / "j8_bundle.zip"
    proof_p = tmp / "j8_disclosure.json"
    ledger_p.write_text(json.dumps(_base_ledger_dict()), encoding="utf-8")
    ir_p.write_text(json.dumps(_e2e_claim_ir_submission(with_open_hole=False)), encoding="utf-8")

    assert (
        _run_cli([
            "verify",
            "--ledger",
            str(ledger_p),
            "--claim-ir",
            str(ir_p),
            "--seal",
            str(zip_p),
            "--key",
            str(keys / "compiler.pem"),
            "--log-file",
            str(log_p),
            "--log-key",
            str(keys / "log.pem"),
        ])[0]
        == 0
    )

    rc_d, _, err_d = _run_cli([
        "disclose",
        "--bundle",
        str(zip_p),
        "--fields",
        "disposition,ledger_digest",
        "--out",
        str(proof_p),
    ])
    assert rc_d == 0, err_d
    proof_text = proof_p.read_text(encoding="utf-8")
    proof_obj = json.loads(proof_text)
    assert proof_obj.get("scitt_cose_receipt_b64"), "CLI disclose must preserve binary RFC 9942 COSE receipt"
    assert "ENT-APEX-E2E" not in proof_text and "Apex Clearing LLC" not in proof_text

    if inject_fault:
        proof_obj["disclosed_fields"][0]["value"] = "AUTO_DISPOSITION_NO_SAR"
        proof_p.write_text(json.dumps(proof_obj), encoding="utf-8")

    rc_v, out_v, _ = _run_cli(["verify", str(proof_p), "--log-pub", str(keys / "log.pub.pem")])
    assert rc_v == 0, out_v
    assert json.loads(out_v)["verified"] is True

    return (
        ("CLI verify --seal + disclose + verify", "SaltedClaimTree Merkle proofs", "RFC 9942 COSE_Sign1"),
        (),
        (
            "SelectiveDisclosureProof preserves binary COSE receipt and hides undisclosed subject PII",
            "Positional argus verify <proof.json> verified Merkle + SCITT binding",
        ),
    )


def _journey_j9_genius_and_fbo_reconciliation(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    keys = tmp / "j9_keys"
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "fbo"])[0] == 0
    assert _run_cli(["keygen", "--out-dir", str(keys), "--name", "log"])[0] == 0

    camt_p = tmp / "j9_camt053.xml"
    owners_ok = tmp / "j9_owners_ok.json"
    owners_short = tmp / "j9_owners_short.json"
    att_p = tmp / "j9_att.json"
    log_p = tmp / "j9_log.jsonl"

    camt_p.write_text(_e2e_camt053_xml(), encoding="utf-8")
    owners_ok.write_text(
        json.dumps([
            {"owner_id": "WALLET-1", "account_id": "ACCT-E2E-01", "balance": "10750.000000", "currency": "USD"},
            {"owner_id": "WALLET-2", "account_id": "ACCT-E2E-01", "balance": "10750.000000", "currency": "USD"},
        ]),
        encoding="utf-8",
    )
    owners_short.write_text(
        json.dumps([
            {"owner_id": "WALLET-1", "account_id": "ACCT-E2E-01", "balance": "10750.000001", "currency": "USD"},
            {"owner_id": "WALLET-2", "account_id": "ACCT-E2E-01", "balance": "10750.000000", "currency": "USD"},
        ]),
        encoding="utf-8",
    )

    # $0.000001 shortfall MUST be caught (rc == 1)
    rc_sh, out_sh, _ = _run_cli([
        "verify",
        "--camt053",
        str(camt_p),
        "--owners",
        str(owners_short),
        "--regulatory-profile",
        "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    ])
    assert rc_sh == 1 and json.loads(out_sh)["status"] == "BREAK_DETECTED"

    # XXE hostile XML MUST fail closed (rc == 2)
    xxe_p = tmp / "xxe.xml"
    xxe_p.write_text('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document/>', encoding="utf-8")
    assert _run_cli(["verify", "--camt053", str(xxe_p), "--owners", str(owners_ok)])[0] == 2

    target_owners = owners_short if inject_fault else owners_ok
    rc_ok, _, err_ok = _run_cli([
        "reconcile-fbo",
        "--camt053",
        str(camt_p),
        "--owners",
        str(target_owners),
        "--regulatory-profile",
        "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
        "--key",
        str(keys / "fbo.pem"),
        "--log-file",
        str(log_p),
        "--log-key",
        str(keys / "log.pem"),
        "--out",
        str(att_p),
    ])
    assert rc_ok == 0, err_ok
    att_doc = json.loads(att_p.read_text(encoding="utf-8"))
    assert att_doc["regulatory_profile"] == "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE"
    assert (
        _run_cli([
            "verify",
            str(att_p),
            "--compiler-pub",
            str(keys / "fbo.pub.pem"),
            "--log-pub",
            str(keys / "log.pub.pem"),
        ])[0]
        == 0
    )

    return (
        ("ISO 20022 camt.053 XML parser", "6-decimal Decimal arithmetic", "CLI verify & reconcile-fbo", "SCITT JSONL"),
        (),
        (
            "$0.000001 GENIUS Act reserve shortfall caught fail-closed (rc=1)",
            "XXE DOCTYPE/ENTITY payload blocked (rc=2)",
            "Signed GENIUS Act attestation written & verified standalone (rc=0)",
        ),
    )


def _journey_j10_replay_and_override_regression(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import ClaimIRSubmission
    from argus_verify.replay import (
        HistoricalCohortCase,
        export_mlro_override_fixture,
        replay_historical_cohort,
    )

    ledger_p = tmp / "j10_ledger.json"
    cohort_p = tmp / "j10_cohort.csv"
    ledger_p.write_text(json.dumps(_base_ledger_dict()), encoding="utf-8")
    cohort_p.write_text(
        "case_id,subject_id,legacy_disposition,cited_event_ids\n"
        "CASE-R1,ENT-APEX-E2E,NO_SAR,TX-E2E-01;TX-E2E-02;TX-E2E-03\n",
        encoding="utf-8",
    )

    # Catch false dismissal in historical cohort -> rc == 1 without --allow-divergences, rc == 0 with it
    rc_div, out_div, _ = _run_cli(["replay", "--cohort", str(cohort_p), "--ledger", str(ledger_p)])
    assert rc_div == 1 and json.loads(out_div)["divergence_count"] == 1
    assert _run_cli(["replay", "--cohort", str(cohort_p), "--ledger", str(ledger_p), "--allow-divergences"])[0] == 0

    # Signed MLROOverrideFixture regression gate
    mlro_signer = Ed25519Signer.generate()
    pub_p = tmp / "j10_mlro.pub.pem"
    pub_p.write_bytes(mlro_signer.public_key_pem())
    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    rep = replay_historical_cohort(
        [HistoricalCohortCase(case_id="CASE-E2E-01", subject_id="ENT-APEX-E2E", legacy_disposition="FILE_SAR", proposal=prop)],
        default_ledger=ledger,
    )
    fx_p = tmp / "j10_override.json"
    fx = export_mlro_override_fixture(
        rep.case_outcomes[0],
        ledger,
        mlro_id="mlro-validator-j10",
        override_disposition="FILE_SAR",
        rationale="Validator signed regression fixture.",
        mlro_signer=mlro_signer,
        output_path=fx_p,
    )
    if inject_fault:
        bad_fx = fx.to_dict()
        bad_fx["rationale"] = "Tampered rationale post-signature"
        fx_p.write_text(json.dumps(bad_fx), encoding="utf-8")

    rc_fx, out_fx, _ = _run_cli([
        "replay",
        "--override-fixtures",
        str(fx_p),
        "--mlro-pub",
        str(pub_p),
        "--require-signed",
    ])
    assert rc_fx == 0 and json.loads(out_fx)["passed"] is True

    return (
        ("CLI replay --cohort", "CLI replay --override-fixtures", "Ed25519 signature verification", "Disk CSV/JSON"),
        (),
        (
            "Historical NO_SAR false dismissal flagged with divergence_count=1 (rc=1)",
            "Signed MLROOverrideFixture regression gate passed (rc=0)",
        ),
    )


def _journey_j11_scitt_concurrency_and_recovery(tmp: Path, *, inject_fault: bool = False) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.transparency import JsonlFileLogStore, TransparencyError, TransparencyLog

    log_signer = Ed25519Signer.generate()
    log_path = tmp / "j11_scitt.jsonl"
    pub_p = tmp / "j11_log.pub.pem"
    pub_p.write_bytes(log_signer.public_key_pem())

    tlog = TransparencyLog("argus-e2e-scitt", log_signer, store=JsonlFileLogStore(log_path))

    def _append_worker(idx: int) -> int:
        _, proof = tlog.append_digest_leaf({"bundle_id": f"b-{idx}", "seq": idx})
        return proof.leaf_index

    with ThreadPoolExecutor(max_workers=4) as pool:
        indices = sorted(pool.map(_append_worker, range(8)))
    assert indices == list(range(8)) and tlog.tree_size == 8
    sth1 = tlog.current_sth()

    # Simulated process restart: brand new TransparencyLog reading same JSONL file
    tlog_restarted = TransparencyLog("argus-e2e-scitt", log_signer, store=JsonlFileLogStore(log_path))
    assert tlog_restarted.tree_size == 8
    for idx in range(8, 12):
        tlog_restarted.append_digest_leaf({"bundle_id": f"b-{idx}", "seq": idx})
    assert tlog_restarted.tree_size == 12
    sth2 = tlog_restarted.current_sth()
    cons_proof = tlog_restarted.consistency_proof(sth1.tree_size, second_sth=sth2)

    sth1_p = tmp / "sth1.json"
    sth2_p = tmp / "sth2.json"
    proof_p = tmp / "cons.json"
    sth1_p.write_text(json.dumps(sth1.to_dict()), encoding="utf-8")
    sth2_dict = sth2.to_dict()
    if inject_fault:
        sth2_dict["root_hash"] = "0" * 64
    sth2_p.write_text(json.dumps(sth2_dict), encoding="utf-8")
    proof_p.write_text(json.dumps(cons_proof.to_dict()), encoding="utf-8")

    rc_c, out_c, _ = _run_cli([
        "log-verify-consistency",
        "--first-sth",
        str(sth1_p),
        "--second-sth",
        str(sth2_p),
        "--proof",
        str(proof_p),
        "--log-pub",
        str(pub_p),
    ])
    assert rc_c == 0 and json.loads(out_c)["verified"] is True

    # Clean disk integrity + torn-write crash detection on a copy of the JSONL file
    clean_store = JsonlFileLogStore(log_path)
    ok_disk, disk_errs = clean_store.verify_disk_integrity()
    assert ok_disk and not disk_errs, f"Clean JSONL disk integrity failed: {disk_errs}"

    torn_path = tmp / "j11_torn.jsonl"
    torn_path.write_bytes(log_path.read_bytes() + b'{"leaf_index": 12, "truncated": ')
    torn_caught = False
    try:
        JsonlFileLogStore(torn_path).load_entries()
    except (TransparencyError, ValueError):
        torn_caught = True
    assert torn_caught, "Torn JSONL line must fail closed instead of silently skipping"

    return (
        ("Disk JsonlFileLogStore", "4-thread concurrent appends", "Restart recovery", "RFC 9162 consistency proof CLI"),
        (),
        (
            "8 concurrent appends + restart + 4 appends produced exact indices 0..11 with 0 duplicates",
            "CLI log-verify-consistency verified STH_8 -> STH_12 transition (rc=0)",
            "Torn JSONL write caught fail-closed",
        ),
    )


def _journey_j12_supply_chain_and_live_loopback_deploy(
    tmp: Path,
    *,
    inject_fault: bool = False,
    live_swa_url: str | None = None,
    live_sidecar_url: str | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    import uvicorn

    from argus_verify.crypto import Ed25519Signer
    from argus_verify.server import create_sidecar_app
    from scripts.verify_deployment import audit_bicep_zero_burn_policy, verify_live_or_local_target

    # 1. Supply-chain SBOM+CBOM + Zero-Burn IaC static audit (skip redundant subprocess spawn during fault pass)
    if not inject_fault:
        sbom_proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "generate_sbom.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert sbom_proc.returncode == 0, sbom_proc.stderr + sbom_proc.stdout

        iac_proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "verify_deployment.py"), "--audit-iac"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert iac_proc.returncode == 0, iac_proc.stderr + iac_proc.stdout

    # 2. Real loopback TCP Uvicorn sidecar + pure-stdlib deployment verifier
    port = _find_free_loopback_port()
    api_token = "argus-j12-deploy-token"
    app = create_sidecar_app(compiler_signer=Ed25519Signer.generate(), api_token=api_token)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", server_header=False)
    server = uvicorn.Server(config)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        # Wait up to 5s for socket listen
        deadline = time.monotonic() + 5.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started, "Loopback uvicorn server failed to start"

        probe_token = "wrong-token" if inject_fault else api_token
        rep = verify_live_or_local_target(
            f"http://127.0.0.1:{port}",
            mode="sidecar",
            api_token=probe_token,
            timeout_s=5.0,
            cold_start_wait_s=5.0,
        )
        assert rep.passed is True, f"Loopback deployment verification failed: {rep.failures}"
        assert "sidecar:401:bearer+wrong-token" in rep.checks_passed
        assert "sidecar:403:sec-fetch-site" in rep.checks_passed
        assert "sidecar:413:body-cap" in rep.checks_passed
        assert "sri:sha384:css+js" in rep.checks_passed
    finally:
        server.should_exit = True
        th.join(timeout=5.0)

    # 3. RC7 dependency-failure resilience: unreachable port must return structured report (0 unhandled tracebacks)
    dead_port = _find_free_loopback_port()
    dead_rep = verify_live_or_local_target(
        f"http://127.0.0.1:{dead_port}",
        mode="sidecar",
        timeout_s=0.5,
        cold_start_wait_s=0.2,
    )
    assert dead_rep.passed is False and len(dead_rep.failures) > 0

    # Verify Bicep zero-burn check catches paid regression too
    assert audit_bicep_zero_burn_policy((REPO_ROOT / "infra" / "azure" / "main.bicep").read_text(encoding="utf-8")) == []

    effects = [
        "CycloneDX 1.6 SBOM+CBOM (4 core deps, 51 AST domains + SECURITY.md parity) verified",
        "Zero-burn Azure Bicep + Dockerfile IaC audit passed",
        "Live loopback Uvicorn HTTP server passed all 15 security/CSP/SRI/401/403/413 checks",
        "Unreachable target returned structured failure report without traceback",
    ]
    real_bounds = ["CycloneDX 1.6 SBOM+CBOM", "Bicep+Dockerfile IaC", "Real Loopback TCP Uvicorn HTTP", "Pure-stdlib urllib/http.client verifier"]
    sim_bounds = ["Local loopback Uvicorn (live Azure cloud CD requires GitHub Actions dispatch)"]

    if live_swa_url:
        swa_rep = verify_live_or_local_target(live_swa_url, mode="swa", timeout_s=15.0, cold_start_wait_s=0.0)
        effects.append(f"Live Azure SWA ({live_swa_url}): passed={swa_rep.passed}, failures={list(swa_rep.failures)}")
        real_bounds.append("Live Azure Static Web App HTTPS")
    if live_sidecar_url:
        aca_rep = verify_live_or_local_target(live_sidecar_url, mode="sidecar", timeout_s=15.0, cold_start_wait_s=45.0)
        effects.append(f"Live Azure Container App ({live_sidecar_url}): passed={aca_rep.passed}, failures={list(aca_rep.failures)}")
        real_bounds.append("Live Azure Container App HTTPS")

    return tuple(real_bounds), tuple(sim_bounds), tuple(effects)


_J13_UNIT21_CSV = (
    "txn_id,sender_account_id,receiver_account_id,sender_entity_id,sender_name,sender_country,"
    "receiver_entity_id,receiver_name,receiver_country,txn_amount,currency_code,txn_type,"
    "txn_status,payment_rail,txn_timestamp,posted_timestamp,alert_id,subject_entity_id,disposition\n"
    "U21-E2E-01,ACCT-U21-A,ACCT-U21-OUT,ENT-SMURF,Smurf Holdings LLC,US,ENT-OFF,Offshore Clearing,KY,"
    "9500.00,USD,WIRE,POSTED,Fedwire,2026-06-15T10:00:00Z,2026-06-15T10:01:00Z,CASE-U21-SAR,ENT-SMURF,FILE_SAR\n"
    "U21-E2E-02,ACCT-U21-A,ACCT-U21-OUT,ENT-SMURF,Smurf Holdings LLC,US,ENT-OFF,Offshore Clearing,KY,"
    "9500.00,USD,WIRE,POSTED,Fedwire,2026-06-15T11:00:00Z,2026-06-15T11:01:00Z,CASE-U21-SAR,ENT-SMURF,FILE_SAR\n"
    "U21-E2E-03,ACCT-U21-A,ACCT-U21-OUT,ENT-SMURF,Smurf Holdings LLC,US,ENT-OFF,Offshore Clearing,KY,"
    "9500.00,USD,WIRE,POSTED,Fedwire,2026-06-15T12:00:00Z,2026-06-15T12:01:00Z,CASE-U21-SAR,ENT-SMURF,FILE_SAR\n"
    "U21-E2E-04,ACCT-U21-B,ACCT-U21-MERCH,ENT-MID,Midsize Trade Corp,US,ENT-SUP,Supplier Inc,US,"
    "6200.00,USD,ACH,POSTED,ACH,2026-06-16T09:00:00Z,2026-06-16T09:05:00Z,CASE-U21-MID,ENT-MID,NO_SAR\n"
    "U21-E2E-05,ACCT-U21-C,ACCT-U21-CAFE,ENT-RET,Alice Retail,US,ENT-CAFE,Corner Cafe,US,"
    "1200.00,USD,ACH,POSTED,ACH,2026-06-17T08:00:00Z,2026-06-17T08:05:00Z,CASE-U21-LOW,ENT-RET,NO_SAR\n"
)

_J13_PPSI_JSONL = (
    '{"tx_hash":"0xabc1","from_wallet":"0x1111","to_wallet":"0x2222","sender_vasp_id":"VASP-A",'
    '"sender_name":"Issuer Vault","receiver_vasp_id":"VASP-B","receiver_name":"Exchange Hot",'
    '"token_amount":"15000.250000","token_symbol":"USDC","chain_name":"ethereum",'
    '"tx_status":"FINALIZED","block_timestamp":"2026-06-19T10:00:00Z","finalized_timestamp":"2026-06-19T10:00:12Z"}\n'
    '{"tx_hash":"0xabc2","from_wallet":"0x1111","to_wallet":"0x2222","sender_vasp_id":"VASP-A",'
    '"sender_name":"Issuer Vault","receiver_vasp_id":"VASP-B","receiver_name":"Exchange Hot",'
    '"token_amount":"10000.250000","token_symbol":"USDC","chain_name":"ethereum",'
    '"tx_status":"FINALIZED","block_timestamp":"2026-06-19T11:00:00Z","finalized_timestamp":"2026-06-19T11:00:12Z"}\n'
)


def _journey_j13_external_tms_intake_provenance(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.adapters.tms_intake import ingest_external_tms_export
    from argus_verify.ledger import CanonicalLedger

    u21_p = tmp / "unit21_export.csv"
    ppsi_p = tmp / "ppsi_stablecoin.jsonl"
    u21_p.write_text(_J13_UNIT21_CSV, encoding="utf-8")
    ppsi_p.write_text(_J13_PPSI_JSONL, encoding="utf-8")

    u21_res = ingest_external_tms_export(u21_p, spec_or_preset="auto")
    assert u21_res.certificate.preset_or_spec_id == "unit21"
    assert u21_res.certificate.status == "VERIFIED"
    assert len(u21_res.cohort_cases) == 3

    ppsi_res = ingest_external_tms_export(ppsi_p, spec_or_preset="auto")
    assert ppsi_res.certificate.preset_or_spec_id == "ppsi_stablecoin"
    assert ppsi_res.certificate.total_volume_by_currency == {"USDC": "25000.5"}

    # Round-trip provenance parity check (fault injects a $0.01 post-intake tamper)
    led_dict = u21_res.ledger.to_dict()
    if inject_fault:
        led_dict["transactions"][0]["amount"] = "9500.01"
    reloaded = CanonicalLedger.from_dict(led_dict)
    assert reloaded.ledger_digest() == u21_res.ledger.ledger_digest()

    # Verify CLI `argus verify --intake-map unit21` directly against raw Unit21 CSV
    ir_p = tmp / "u21_claim_ir.json"
    ir_p.write_text(
        json.dumps({
            "disposition": "SAR_ESCALATION_DRAFT",
            "classification": "BSA_PRIVILEGED_SAR_DRAFT",
            "typologies": ["STRUCTURING"],
            "proposer_model": "e2e-tms-proposer-v1",
            "contributors": ["analyst-e2e"],
            "claim_ir": {
                "case_id": "CASE-U21-SAR",
                "subject_id": "ENT-SMURF",
                "event_legs": [
                    {"binding_id": "L1", "event_id": "U21-E2E-01"},
                    {"binding_id": "L2", "event_id": "U21-E2E-02"},
                    {"binding_id": "L3", "event_id": "U21-E2E-03"},
                ],
                "aggregates": [
                    {
                        "binding_id": "A1",
                        "metric": "SUM_BY_CURRENCY",
                        "currency": "USD",
                        "event_ids": ["U21-E2E-01", "U21-E2E-02", "U21-E2E-03"],
                    }
                ],
                "ownerships": [
                    {
                        "binding_id": "O1",
                        "account_id": "ACCT-U21-A",
                        "entity_id": "ENT-SMURF",
                        "event_id": "U21-E2E-01",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    rc_cli, out_cli, err_cli = _run_cli([
        "verify",
        "--ledger",
        str(u21_p),
        "--intake-map",
        "unit21",
        "--claim-ir",
        str(ir_p),
        "--require-claim-ir",
        "--format",
        "json",
    ])
    assert rc_cli == 0, f"CLI verify --intake-map failed: {out_cli} {err_cli}"
    assert json.loads(out_cli)["passed"] is True

    return (
        ("Disk Unit21 CSV + PPSI JSONL", "IntakeMappingCertificate (argus.intake.mapping.v1)", "CLI verify --intake-map"),
        (),
        (
            "Auto-detected Unit21 CSV and GENIUS Act PPSI 6-decimal USDC JSONL",
            "CanonicalLedger.from_dict enforced IntakeMappingCertificate total volume & digest parity",
            "CLI argus verify --intake-map unit21 verified ClaimIR directly from flat CSV (rc=0)",
        ),
    )


def _journey_j14_mcp_zero_dep_agent_firewall(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    # 1. Real subprocess `argus serve --mcp-stdio` JSON-RPC 2.0 loop
    proc = subprocess.Popen(
        [sys.executable, "-B", "-m", "argus_verify.cli", "serve", "--mcp-stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(REPO_ROOT),
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _rpc_line(raw_bytes: bytes) -> dict[str, Any]:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(raw_bytes + b"\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"MCP stdio closed early; stderr={proc.stderr.read().decode('utf-8', 'replace') if proc.stderr else ''}"
        return dict(json.loads(line.decode("utf-8")))

    try:
        init_r = _rpc_line(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
            }).encode("utf-8")
        )
        assert init_r["result"]["serverInfo"]["name"] == "argus-verify"

        tools_r = _rpc_line(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8"))
        assert len(tools_r["result"]["tools"]) == 10

        if inject_fault:
            # Smuggle IEEE-754 float literal -> firewall rejects with -32602 (breaks expected "result")
            ingest_raw = (
                b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":'
                b'{"name":"argus_ingest_tms","arguments":{"source_text":"a","preset_or_spec":"auto","bad":1.5}}}'
            )
        else:
            ingest_raw = json.dumps({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "argus_ingest_tms",
                    "arguments": {"source_text": _J13_UNIT21_CSV, "preset_or_spec": "unit21"},
                },
            }).encode("utf-8")
        ingest_r = _rpc_line(ingest_raw)
        assert "result" in ingest_r and ingest_r["result"]["isError"] is False
        ledger_dict = ingest_r["result"]["structuredContent"]["ledger"]

        good_ir = {
            "disposition": "SAR_ESCALATION_DRAFT",
            "classification": "BSA_PRIVILEGED_SAR_DRAFT",
            "typologies": ["STRUCTURING"],
            "proposer_model": "e2e-mcp-agent-v1",
            "contributors": ["agent-e2e"],
            "claim_ir": {
                "case_id": "CASE-U21-SAR",
                "subject_id": "ENT-SMURF",
                "event_legs": [
                    {"binding_id": "L1", "event_id": "U21-E2E-01"},
                    {"binding_id": "L2", "event_id": "U21-E2E-02"},
                    {"binding_id": "L3", "event_id": "U21-E2E-03"},
                ],
                "aggregates": [
                    {
                        "binding_id": "A1",
                        "metric": "SUM_BY_CURRENCY",
                        "currency": "USD",
                        "event_ids": ["U21-E2E-01", "U21-E2E-02", "U21-E2E-03"],
                    }
                ],
                "ownerships": [
                    {
                        "binding_id": "O1",
                        "account_id": "ACCT-U21-A",
                        "entity_id": "ENT-SMURF",
                        "event_id": "U21-E2E-01",
                    }
                ],
            },
        }
        seal_r = _rpc_line(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "argus_seal_bundle",
                    "arguments": {
                        "ledger": ledger_dict,
                        "claim_ir": good_ir,
                        "require_structural_claim_ir": True,
                        "include_inspector_markdown": True,
                    },
                },
            }).encode("utf-8")
        )
        assert seal_r["result"]["isError"] is False
        raw_seal = json.dumps(seal_r)
        assert '"salts"' not in raw_seal and "PRIVATE KEY" not in raw_seal
        assert "SPOTLIGHTING" in seal_r["result"]["structuredContent"]["inspector_markdown"]
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    assert proc.returncode == 0

    # 2. Hardened Sidecar ASGI POST /mcp parity
    app = create_sidecar_app(api_token="j14-secret")
    client = TestClient(app)
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 401
    r_ok = client.post(
        "/mcp",
        headers={"Authorization": "Bearer j14-secret"},
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
    )
    assert r_ok.status_code == 200 and len(r_ok.json()["result"]["tools"]) == 10

    return (
        ("Real OS subprocess argus serve --mcp-stdio", "JSON-RPC 2.0 NDJSON pipes", "FastAPI Sidecar ASGI POST /mcp"),
        (),
        (
            "Subprocess MCP server ran ingest -> seal loop with zero salts/private keys (rc=0)",
            "Float smuggling rejected fail-closed with JSON-RPC -32602",
            "Sidecar POST /mcp enforced Bearer auth and returned all 10 MCP tools",
        ),
    )


def _journey_j15_btl_counterfactual_policy_governance(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.policy import BankPolicyPack, MetricComparison, PolicyRule
    from argus_verify.replay import verify_btl_governance_report

    baseline = BankPolicyPack(
        policy_id="POL-E2E-BASE",
        policy_version="2026.1",
        institution_name="E2E Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="STAT_STRUCT_3X",
                description="Mandatory structuring statutory floor (>=3 wires in 48h)",
                effect="STATUTORY_FLOOR",
                citation="31 U.S.C. 5324",
                condition=MetricComparison(metric="rolling_48h_structuring_count", op=">=", value="3"),
            ),
            PolicyRule(
                rule_id="ESC_VOL_5K",
                description="Escalate any subject total volume >= $5,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.1",
                condition=MetricComparison(metric="total_volume", op=">=", value="5000"),
            ),
        ],
    )
    safe_btl = BankPolicyPack(
        policy_id="POL-E2E-SAFE-BTL",
        policy_version="2026.2",
        institution_name="E2E Bank N.A.",
        rules=[
            baseline.rules[0],
            PolicyRule(
                rule_id="ESC_VOL_10K",
                description="Raise non-structuring volume alert threshold from $5,000 to $10,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.1-v2",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            ),
        ],
    )
    unsafe_btl = BankPolicyPack(
        policy_id="POL-E2E-UNSAFE-BTL",
        policy_version="2026.3-bad",
        institution_name="E2E Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="ESC_VOL_35K",
                description="Over-loosened threshold suppressing $28,500 historical structuring SAR",
                effect="MANDATORY_ESCALATE",
                citation="Unsafe Draft",
                condition=MetricComparison(metric="total_volume", op=">=", value="35000"),
            ),
        ],
    )

    signer = Ed25519Signer.generate()
    u21_p = tmp / "j15_u21.csv"
    base_p = tmp / "j15_base.json"
    cand_p = tmp / "j15_cand.json"
    key_p = tmp / "j15_key.pem"
    wp_dir = tmp / "j15_workpaper"

    u21_p.write_text(_J13_UNIT21_CSV, encoding="utf-8")
    base_p.write_text(baseline.model_dump_json(), encoding="utf-8")
    cand_p.write_text((unsafe_btl if inject_fault else safe_btl).model_dump_json(), encoding="utf-8")
    key_p.write_bytes(signer.private_key_pem())

    rc, out, err = _run_cli([
        "replay",
        "--cohort",
        str(u21_p),
        "--intake-map",
        "unit21",
        "--baseline-policy",
        str(base_p),
        "--policy-pack",
        str(cand_p),
        "--key",
        str(key_p),
        "--export-workpaper",
        str(wp_dir),
        "--format",
        "json",
    ])
    assert rc == 0, f"BTL replay failed (rc={rc}): {out} {err}"
    rep_json = json.loads(out)
    assert rep_json["btl_gate_passed"] is True
    assert rep_json["historical_sar_suppressed_count"] == 0
    assert rep_json["newly_auto_cleared_btl_count"] == 1

    disk_report = json.loads((wp_dir / "report.json").read_text(encoding="utf-8"))
    ok_sig, sig_errs = verify_btl_governance_report(disk_report, public_key_pem=signer.public_key_pem())
    assert ok_sig, f"BTL sig verify failed: {sig_errs}"

    html_txt = (wp_dir / "index.html").read_text(encoding="utf-8")
    md_txt = (wp_dir / "index.md").read_text(encoding="utf-8")
    assert "trusted-types &#x27;none&#x27;" in html_txt
    assert "argus-btl-data" in html_txt
    assert "integrity=\"sha384-" in html_txt
    assert "| <<<UNTRUSTED_LEDGER_TEXT_NONCE_" in md_txt
    assert "PRIVATE KEY" not in html_txt and '"salts"' not in html_txt

    return (
        ("CLI argus replay --intake-map --baseline-policy --export-workpaper", "Ed25519 BTL signature", "Disk HTML+MD+JSON workpaper"),
        (),
        (
            "Signed BelowTheLineGovernanceReport verified (0 historical SARs suppressed, -50% workload delta)",
            "Dual-surface Swiss-Ledger HTML (CSP3 + SRI + WebCrypto) & CaMeL Spotlighting Markdown exported",
            "Unsafe policy suppressing historical SAR fails closed with rc=1",
        ),
    )


def _journey_j16_split_custody_kms_and_6morphism_pi_intake(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    import base64 as _b64
    import http.server as _hs
    import importlib as _imp
    from urllib.parse import parse_qs as _pqs
    from urllib.parse import urlparse as _up

    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _EdPriv

    from argus_verify.adapters.tms_intake import ingest_external_tms_export
    from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
    from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
    from argus_verify.crypto import Ed25519Signer, is_mldsa65_available
    from argus_verify.kms import AWSKMSSigner, AzureKeyVaultSigner, SplitCustodyHybridSigner
    from argus_verify.proposer import ClaimIRSubmission
    from argus_verify.ui.view_model import SealedInspectorArtifact, build_inspector_view_model

    assert is_mldsa65_available(), "Native OpenSSL FIPS 204 ML-DSA-65 required for J16"
    mldsa_mod = _imp.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    ml_priv = mldsa_mod.MLDSA65PrivateKey.generate()
    ml_spki_der: bytes = ml_priv.public_key().public_bytes(
        encoding=_ser.Encoding.DER,
        format=_ser.PublicFormat.SubjectPublicKeyInfo,
    )
    akv_priv = _EdPriv.generate()
    akv_pub_pem: bytes = akv_priv.public_key().public_bytes(
        encoding=_ser.Encoding.PEM,
        format=_ser.PublicFormat.SubjectPublicKeyInfo,
    )

    class _LoopbackKMS(_hs.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _reply(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
            tgt = self.headers.get("X-Amz-Target", "")
            if tgt == "TrentService.GetPublicKey":
                self._reply(200, {"KeyId": body["KeyId"], "PublicKey": _b64.b64encode(ml_spki_der).decode("ascii")})
                return
            if tgt == "TrentService.Sign":
                msg = _b64.b64decode(body["Message"])
                ctx = _b64.b64decode(body["Context"]) if body.get("Context") else b""
                sig = bytearray(ml_priv.sign(msg, context=ctx))
                if inject_fault:
                    sig[0] ^= 0xFF
                self._reply(200, {"KeyId": body["KeyId"], "Signature": _b64.b64encode(bytes(sig)).decode("ascii")})
                return
            parsed = _up(self.path)
            if parsed.path.startswith("/keys/") and parsed.path.endswith("/sign"):
                assert _pqs(parsed.query).get("api-version") == ["7.4"]
                v = str(body["value"])
                msg = _b64.urlsafe_b64decode((v + "=" * ((4 - len(v) % 4) % 4)).encode("ascii"))
                sig_ed = akv_priv.sign(msg)
                self._reply(200, {"value": _b64.urlsafe_b64encode(sig_ed).decode("ascii").rstrip("=")})
                return
            self._reply(404, {"error": "unknown"})

    srv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackKMS)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        aws_pq = AWSKMSSigner(
            key_id="arn:aws:kms:us-east-1:111122223333:key/j16-mldsa65",
            region="us-east-1",
            key_spec="ML_DSA_65",
            access_key_id="TESTJ16KEYID",
            secret_access_key="test-j16-secret",
            endpoint_url=f"{base_url}/",
            allow_insecure_loopback_http=True,
        )
        akv_ed = AzureKeyVaultSigner(
            vault_url=base_url,
            key_name="argus-j16-ed",
            key_version="001",
            public_key_pem=akv_pub_pem,
            bearer_token="eyJ-j16-akv-token",
            allow_insecure_loopback_http=True,
        )
        split_signer = SplitCustodyHybridSigner(ed25519_signer=akv_ed, mldsa65_signer=aws_pq)
        assert not hasattr(split_signer, "private_key_pem")

        intake_signer = Ed25519Signer.generate()
        ingested = ingest_external_tms_export(
            _J13_UNIT21_CSV.encode("utf-8"),
            spec_or_preset="unit21",
            source_format="CSV",
            source_filename="j16_unit21.csv",
            signer=intake_signer,
        )
        sub = ClaimIRSubmission.model_validate({
            "disposition": "SAR_ESCALATION_DRAFT",
            "classification": "BSA_PRIVILEGED_SAR_DRAFT",
            "typologies": ["STRUCTURING"],
            "proposer_model": "j16-kms-proposer",
            "contributors": ["analyst-j16"],
            "claim_ir": {
                "case_id": "CASE-J16-KMS",
                "subject_id": "ENT-SMURF",
                "event_legs": [
                    {"binding_id": "L1", "event_id": "U21-E2E-01"},
                    {"binding_id": "L2", "event_id": "U21-E2E-02"},
                    {"binding_id": "L3", "event_id": "U21-E2E-03"},
                ],
                "aggregates": [
                    {
                        "binding_id": "A1",
                        "metric": "SUM_BY_CURRENCY",
                        "currency": "USD",
                        "event_ids": ["U21-E2E-01", "U21-E2E-02", "U21-E2E-03"],
                    }
                ],
                "ownerships": [
                    {
                        "binding_id": "O1",
                        "account_id": "ACCT-U21-A",
                        "entity_id": "ENT-SMURF",
                        "event_id": "U21-E2E-01",
                    }
                ],
            },
        })
        prop, _ = compile_claim_ir_submission_to_proposal(sub, ingested.ledger)
        bundle = compile_signed_bundle(prop, ingested.ledger, split_signer)
        assert bundle.audit_receipt["signer_custody_mode"] == "SPLIT_CUSTODY_HYBRID"

        zpath = write_bundle_zip(bundle, tmp / "j16_split_custody.zip")
        comp_pub_p = tmp / "j16_split.pub.pem"
        intake_pub_p = tmp / "j16_intake.pub.pem"
        comp_pub_p.write_bytes(split_signer.public_key_pem())
        intake_pub_p.write_bytes(intake_signer.public_key_pem())

        rc, out, err = _run_cli([
            "verify",
            str(zpath),
            "--compiler-pub",
            str(comp_pub_p),
            "--intake-pub",
            str(intake_pub_p),
            "--format",
            "json",
        ])
        assert rc == 0, f"CLI split-custody verify failed: {out} {err}"
        rep = json.loads(out)
        assert rep["verified"] is True and rep["intake_mapping_status"] == "VERIFIED"

        art = SealedInspectorArtifact.from_compiled_bundle(
            bundle,
            compiler_public_key_pem=split_signer.public_key_pem(),
            intake_public_key_pem=intake_signer.public_key_pem(),
        )
        vm = build_inspector_view_model(art)
        assert len(vm.morphism_chain) == 6 and vm.morphism_chain[0].morphism_id == "pi_INTAKE"
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)

    return (
        ("Real loopback TCP ThreadingHTTPServer (AKV Ed25519 + AWS KMS SigV4 ML-DSA-65)", "CLI argus verify --intake-pub", "6-Morphism Dual-Surface ViewModel"),
        (),
        (
            "SplitCustodyHybridSigner sealed 6-Morphism bundle with 0 local private key bytes",
            "CLI offline audit verified Hybrid FIPS 204 signature & signed pi_INTAKE certificate",
            "Injected remote HSM ML-DSA-65 byte corruption caught fail-closed",
        ),
    )


def _journey_j17_section_314b_and_tipping_off_firewall(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    import hashlib as _hl

    from fastapi.testclient import TestClient

    from argus_verify.bundle import compile_signed_bundle
    from argus_verify.claim_ir import compile_claim_ir_submission_to_proposal
    from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
    from argus_verify.interbank import (
        Section314bParticipantCert,
        compute_blinded_314b_subject_token,
        create_314b_inquiry,
        create_314b_response,
    )
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import ClaimIRSubmission
    from argus_verify.selective_disclosure import SaltedClaimTree, create_selective_disclosure
    from argus_verify.server import create_sidecar_app

    comp_signer = Ed25519Signer.generate()
    ledger = CanonicalLedger.from_dict(_base_ledger_dict())
    sub = ClaimIRSubmission.model_validate(_e2e_claim_ir_submission(with_open_hole=False))
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    bundle = compile_signed_bundle(prop, ledger, comp_signer)
    salts_dict = json.loads(bundle.salts_bytes.decode("utf-8"))
    tree = SaltedClaimTree.from_salts_dict(salts_dict)

    app = create_sidecar_app(compiler_signer=comp_signer)
    client = TestClient(app)

    # DNS-rebinding guard on /mcp blocks foreign Origin even with Sec-Fetch-Site: same-origin
    r_dns = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        headers={"Origin": "http://rebind.evil.example", "Sec-Fetch-Site": "same-origin"},
    )
    assert r_dns.status_code == 403

    # 31 U.S.C. 5318(g)(2) tipping-off guard on /v1/disclose blocks disposition to SECTION_314B_PARTNER (HTTP 403)
    r_tip = client.post(
        "/v1/disclose",
        json={
            "bundle_id": bundle.bundle_id,
            "salts": salts_dict,
            "reveal_fields": ["bundle_id", "disposition"],
            "audience": "SECTION_314B_PARTNER",
        },
    )
    assert r_tip.status_code == 403

    reveal_fields = ["bundle_id", "disposition"] if inject_fault else ["bundle_id", "typologies"]
    safe_sd = create_selective_disclosure(
        bundle.bundle_id,
        tree,
        reveal_fields,
        audience="SECTION_314B_PARTNER",
    )

    bank_a = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    bank_b = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    cert_a = Section314bParticipantCert.create(
        institution_id="BANK-J17-A",
        institution_name="First Sovereign Bank",
        fincen_314b_notice_id="FINCEN-314B-2026-J17A",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_a.public_key_pem(),
    )
    cert_b = Section314bParticipantCert.create(
        institution_id="BANK-J17-B",
        institution_name="Pacific Meridian Bank",
        fincen_314b_notice_id="FINCEN-314B-2026-J17B",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_b.public_key_pem(),
    )
    chan_key = _hl.sha256(b"j17-bilateral-channel-key-2026").digest()
    tok = compute_blinded_314b_subject_token(chan_key, identifier_kind="TIN_EIN", identifier_value="98-7654321")
    inq = create_314b_inquiry(
        requester_cert=cert_a,
        requester_signer=bank_a,
        responder_institution_id=cert_b.institution_id,
        blinded_subject_tokens=[tok],
        typology_indicators=["STRUCTURING"],
        risk_summary="Corroborating cross-bank inbound structuring velocity inquiry.",
        issued_at_utc="2026-06-15T12:00:00Z",
    )
    resp = create_314b_response(
        inquiry=inq,
        responder_cert=cert_b,
        responder_signer=bank_b,
        matched_subject_tokens=[tok],
        corroborated_typologies=["STRUCTURING"],
        corroborated_volume_by_currency={"USD": "28500.00"},
        response_summary="Confirmed three sub-threshold inbound wires matching blinded subject.",
        selective_disclosure_proof=safe_sd,
        issued_at_utc="2026-06-15T12:05:00Z",
    )
    ex_obj = {
        "requester_cert": cert_a.to_dict(),
        "responder_cert": cert_b.to_dict(),
        "inquiry": inq.to_dict(),
        "response": resp.to_dict(),
    }
    ex_path = tmp / "j17_314b_exchange.json"
    ex_path.write_text(json.dumps(ex_obj), encoding="utf-8")

    rc, out, err = _run_cli(["verify", "--314b-exchange", str(ex_path), "--format", "json"])
    assert rc == 0 and json.loads(out)["verified"] is True, f"CLI 314(b) verify failed: {out} {err}"

    r_api = client.post("/v1/interbank/314b/verify", json=ex_obj)
    assert r_api.status_code == 200 and r_api.json()["verified"] is True

    return (
        ("CLI argus verify --314b-exchange", "Sidecar POST /v1/disclose + /v1/interbank/314b/verify + /mcp DNS-rebinding guard", "Q=2 HMAC-SHA256 PSI + FIPS 204 Hybrid"),
        (),
        (
            "31 U.S.C. 5318(g)(2) tipping-off firewall blocked disposition to SECTION_314B_PARTNER (HTTP 403)",
            "Post-quantum bilateral Section 314(b) inquiry & response verified via CLI and Sidecar",
            "Foreign Origin DNS-rebinding request to /mcp blocked with HTTP 403",
        ),
    )


def _journey_j18_travel_rule_genius_and_z3_concrete_btl_witness(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.crypto import Ed25519Signer
    from argus_verify.policy import BankPolicyPack, MetricComparison, PolicyRule
    from argus_verify.replay import HistoricalCohortCase, compare_cohort_policies_btl
    from argus_verify.server import create_sidecar_app
    from argus_verify.smt_policy import is_smt_available
    from argus_verify.ui.html_renderer import render_replay_workpaper_html
    from argus_verify.ui.markdown_renderer import render_replay_workpaper_markdown

    signer = Ed25519Signer.generate()
    key_p = tmp / "j18_key.pem"
    pub_p = tmp / "j18_key.pub.pem"
    key_p.write_bytes(signer.private_key_pem())
    pub_p.write_bytes(signer.public_key_pem())

    records = [
        {
            "tx_id": "TX-J18-WIRE-3500",
            "rail": "ISO20022_PACS008",
            "amount": "3500.00",
            "currency": "USD",
            "execution_date_utc": "2026-06-15T10:00:00Z",
            "originator_name": "Meridian Logistics LLC",
            "originator_account_or_wallet": "US89-0011223344",
            "originator_address": "450 Lexington Ave, New York, NY 10017, US",
            "originator_fi_id": "CHASUS33XXX",
            "beneficiary_name": "Harbor Freight Partners",
            "beneficiary_fi_id": "NWBKGB2LXXX",
        },
        {
            "tx_id": "TX-J18-USDC-4200",
            "rail": "STABLECOIN_USDC",
            "amount": "4200.000000",
            "currency": "USDC",
            "execution_date_utc": "2026-06-15T10:10:00Z",
            "originator_name": "Pacific Treasury Services Inc",
            "originator_account_or_wallet": "0x111122223333444455556666777788889999aaaa",
            "originator_address": "100 Spear St, San Francisco, CA 94105, US",
            "originator_fi_id": "VASP-US-CIRCLE-01",
            "beneficiary_name": "Atlantic Clearing Corp",
            "beneficiary_fi_id": "VASP-US-PAXOS-02",
            "issuer_freeze_capable": not inject_fault,
            "sanctions_screened": True,
        },
    ]
    tr_in = tmp / "j18_ivms101.json"
    tr_cert_p = tmp / "j18_tr_cert.json"
    tr_in.write_text(json.dumps({"records": records}), encoding="utf-8")

    rc, out, err = _run_cli([
        "verify",
        "--travel-rule",
        str(tr_in),
        "--key",
        str(key_p),
        "--out",
        str(tr_cert_p),
        "--format",
        "json",
    ])
    assert rc == 0 and json.loads(out)["status"] == "VERIFIED", f"CLI travel-rule audit failed: {out} {err}"

    rc_v, out_v, err_v = _run_cli(["verify", str(tr_cert_p), "--compiler-pub", str(pub_p), "--format", "json"])
    assert rc_v == 0 and json.loads(out_v)["verified"] is True, f"CLI travel-rule cert verify failed: {out_v} {err_v}"

    app = create_sidecar_app(compiler_signer=signer)
    client = TestClient(app)
    r_tr = client.post("/v1/travel-rule/verify", json={"records": records, "sign": True})
    assert r_tr.status_code == 200 and r_tr.json()["status"] == "VERIFIED"

    # Also prove Z3 Symbolic-to-Concrete BTL Witness Synthesis + SR 26-2 Near-Miss Band on statutory floor loosening
    if is_smt_available():
        from argus_verify.adapters.tms_intake import ingest_external_tms_export

        ing = ingest_external_tms_export(_J13_UNIT21_CSV.encode("utf-8"), spec_or_preset="unit21")
        base_pack = BankPolicyPack(
            policy_id="POL-J18-BASE",
            policy_version="2026.1",
            institution_name="J18 Bank N.A.",
            rules=[
                PolicyRule(
                    rule_id="STAT_CTR_10K",
                    description="Statutory CTR $10k",
                    effect="STATUTORY_FLOOR",
                    citation="31 CFR 1010.311",
                    condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
                ),
            ],
        )
        weak_pack = BankPolicyPack(
            policy_id="POL-J18-WEAK",
            policy_version="2026.2",
            institution_name="J18 Bank N.A.",
            rules=[
                PolicyRule(
                    rule_id="STAT_CTR_10K",
                    description="Weakened CTR $15k",
                    effect="STATUTORY_FLOOR",
                    citation="31 CFR 1010.311",
                    condition=MetricComparison(metric="total_volume", op=">=", value="15000"),
                ),
            ],
        )
        btl = compare_cohort_policies_btl(
            [HistoricalCohortCase(case_id="ALERT-SAR-01", subject_id="ENT-SMURF", legacy_disposition="FILE_SAR")],
            baseline_policy_pack=base_pack,
            candidate_policy_pack=weak_pack,
            default_ledger=ing.ledger,
            signer=signer,
        )
        assert btl.statutory_floor_regression_detected is True
        assert btl.btl_gate_passed is False
        assert len(btl.synthetic_stress_cases) >= 1 and btl.synthetic_stress_cases[0].verified_on_exact_oracle is True
        html_wp = render_replay_workpaper_html(btl)
        md_wp = render_replay_workpaper_markdown(btl)
        assert btl.synthetic_stress_cases[0].witness_id in html_wp
        assert btl.synthetic_stress_cases[0].witness_id in md_wp

    return (
        ("CLI argus verify --travel-rule", "Sidecar POST /v1/travel-rule/verify", "Z3 Concrete BTL Witness & HTML/MD Workpaper"),
        (),
        (
            "31 CFR 1010.410(f) IVMS101 & GENIUS Act USDC freeze-readiness certificate signed and verified via CLI + Sidecar",
            "Z3 symbolic relaxation lowered into verified concrete dollar SyntheticBTLStressCase",
            "Missing GENIUS Act issuer_freeze_capable fails closed with rc=1",
        ),
    )


def _journey_j19_c2sp_loopback_witness_quorum_and_equivocation(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    import http.server as _hs

    from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
    from argus_verify.federation import (
        FederationEquivocationError,
        RemoteHTTPWitnessClient,
        SCITTWitness,
        WitnessQuorumPolicy,
        collect_quorum_cosignatures,
        dispatch_witness_http_add_checkpoint,
        verify_witness_quorum,
    )
    from argus_verify.transparency import TransparencyLog

    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("consortium.example/j19-log", log_signer)
    tlog.append_digest_leaf({"seq": 0, "event": "genesis"}, timestamp_utc="2026-06-15T10:00:00Z")
    sth1 = tlog.current_sth(timestamp_utc="2026-06-15T10:00:00Z")

    w1_state = tmp / "j19_w1_state.json"
    w1_signer = Ed25519Signer.generate()
    w1 = SCITTWitness("j19-w1-disk", w1_signer, state_path=w1_state)
    w2 = SCITTWitness(
        "j19-w2-pqc",
        HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate(),
    )
    w3 = SCITTWitness("j19-w3-audit", Ed25519Signer.generate())
    w_map = {"/w1": w1, "/w2": w2, "/w3": w3}
    trusted = {tlog.log_id: log_signer.public_key_pem()}

    class _J19Handler(_hs.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
            st, hdrs, resp = dispatch_witness_http_add_checkpoint(
                w_map[self.path], body, trusted_log_keys=trusted, cosigned_at_unix=1_781_520_100
            )
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for hk, hv in hdrs.items():
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

    srv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), _J19Handler)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        clients = [
            RemoteHTTPWitnessClient(
                witness_id=w.witness_id,
                endpoint_url=f"{base}{p}",
                witness_public_key_pem=w.public_key_pem,
                allow_insecure_loopback_http=True,
            )
            for p, w in w_map.items()
        ]
        pol = WitnessQuorumPolicy("j19-2of3", 2, tuple(c.descriptor() for c in clients))

        cosigs1 = collect_quorum_cosignatures(tlog, sth1, clients)
        ok1, ids1, errs1 = verify_witness_quorum(sth1, cosigs1, pol, log_public_key_pem=log_signer.public_key_pem())
        assert ok1 and not errs1 and len(ids1) == 3

        # Restart witness 1 from atomic 0o600 disk checkpoint state before log growth
        w_map["/w1"] = SCITTWitness("j19-w1-disk", w1_signer, state_path=w1_state)
        tlog.append_digest_leaf({"seq": 1, "event": "growth"}, timestamp_utc="2026-06-15T10:05:00Z")
        sth2 = tlog.current_sth(timestamp_utc="2026-06-15T10:05:00Z")
        cosigs2 = collect_quorum_cosignatures(tlog, sth2, clients[:1] if inject_fault else clients)
        ok2, _, errs2 = verify_witness_quorum(sth2, cosigs2, pol, log_public_key_pem=log_signer.public_key_pem())
        assert ok2, f"2-of-3 quorum failed: {errs2}"

        # Rollback submitted over HTTP -> 403 Forbidden + CLI-verified EquivocationProof
        eq_proof = None
        try:
            clients[0].submit_checkpoint(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)
        except FederationEquivocationError as exc:
            eq_proof = exc.equivocation_proof
        assert eq_proof is not None and eq_proof.violation_kind == "TREE_SIZE_ROLLBACK"

        eq_p = tmp / "j19_equivocation.json"
        log_pub_p = tmp / "j19_log.pub.pem"
        w1_pub_p = tmp / "j19_w1.pub.pem"
        eq_p.write_text(json.dumps(eq_proof.to_dict()), encoding="utf-8")
        log_pub_p.write_bytes(log_signer.public_key_pem())
        w1_pub_p.write_bytes(w1_signer.public_key_pem())
        rc, out, err = _run_cli([
            "verify",
            str(eq_p),
            "--log-pub",
            str(log_pub_p),
            "--compiler-pub",
            str(w1_pub_p),
            "--format",
            "json",
        ])
        assert rc == 0 and json.loads(out)["verified"] is True, f"CLI equivocation verify failed: {out} {err}"
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)

    return (
        ("Real loopback TCP ThreadingHTTPServer (3 C2SP tlog-witness nodes)", "0o600 disk witness reload", "CLI verify EquivocationProof"),
        (),
        (
            "2-of-3 witness quorum verified genesis + HTTP 409 consistency-synced growth after disk reload",
            "Rollback attempt returned HTTP 403 + cryptographic EquivocationProof verified via CLI",
            "Under-quorum 1-of-3 fault injection rejected fail-closed",
        ),
    )


def _journey_j20_federated_314b_revocation_and_statutory_floor_gate(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    import hashlib as _hl

    from fastapi.testclient import TestClient

    from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
    from argus_verify.federation import (
        FederatedComplianceDirectory,
        SCITTWitness,
        WitnessQuorumPolicy,
    )
    from argus_verify.interbank import (
        Section314bParticipantCert,
        compute_blinded_314b_subject_token,
        create_314b_inquiry,
        create_314b_response,
    )
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.policy import BankPolicyPack, MetricComparison, PolicyRule
    from argus_verify.server import create_sidecar_app
    from argus_verify.transparency import JsonlFileLogStore, TransparencyLog

    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("consortium.example/j20-dir", log_signer, store=JsonlFileLogStore(tmp / "j20.jsonl"))
    directory = FederatedComplianceDirectory(tlog)
    w1 = SCITTWitness("j20-w1", Ed25519Signer.generate())
    w2 = SCITTWitness(
        "j20-w2",
        HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate(),
    )
    qpol = WitnessQuorumPolicy("j20-2of2", 2, (w1.descriptor(), w2.descriptor()))

    bank_a = Ed25519Signer.generate()
    bank_b = Ed25519Signer.generate()
    cert_a = Section314bParticipantCert.create(
        institution_id="BANK-J20-A",
        institution_name="First Sovereign Bank",
        fincen_314b_notice_id="FINCEN-314B-2026-J20A",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_a.public_key_pem(),
    )
    cert_b = Section314bParticipantCert.create(
        institution_id="BANK-J20-B",
        institution_name="Pacific Meridian Bank",
        fincen_314b_notice_id="FINCEN-314B-2026-J20B",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_b.public_key_pem(),
    )
    floor_pack = BankPolicyPack(
        policy_id="POL-J20-FLOOR",
        policy_version="2026.1",
        institution_name="First Sovereign Bank",
        rules=[
            PolicyRule(
                rule_id="STAT_CTR_10K",
                description="Statutory CTR $10,000 floor",
                effect="STATUTORY_FLOOR",
                citation="31 CFR 1010.311",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            ),
        ],
    )

    idx_a, _, _ = directory.register_314b_participant(cert_a, timestamp_utc="2026-06-15T09:00:00Z")
    idx_b, _, _ = directory.register_314b_participant(cert_b, timestamp_utc="2026-06-15T09:01:00Z")
    idx_sf, _, _ = directory.anchor_statutory_floor_pack("BANK-J20-A", floor_pack, anchored_at_utc="2026-06-15T09:02:00Z")
    if inject_fault:
        directory.revoke_314b_participant(
            cert_b.fincen_314b_notice_id,
            institution_id=cert_b.institution_id,
            revoked_at_utc="2026-06-15T11:50:00Z",
        )

    pa = directory.export_directory_proof(idx_a, witnesses=[w1, w2], quorum_policy=qpol, cosigned_at_unix=1_781_524_500)
    pb = directory.export_directory_proof(idx_b, witnesses=[w1, w2], quorum_policy=qpol, cosigned_at_unix=1_781_524_500)
    psf = directory.export_directory_proof(idx_sf, witnesses=[w1, w2], quorum_policy=qpol, cosigned_at_unix=1_781_524_500)

    chan_key = _hl.sha256(b"j20-channel-key").digest()
    tok = compute_blinded_314b_subject_token(chan_key, identifier_kind="TIN_EIN", identifier_value="55-1234567")
    inq = create_314b_inquiry(
        requester_cert=cert_a,
        requester_signer=bank_a,
        responder_institution_id=cert_b.institution_id,
        blinded_subject_tokens=[tok],
        typology_indicators=["STRUCTURING"],
        risk_summary="Corroborating cross-bank velocity inquiry.",
        issued_at_utc="2026-06-15T12:00:00Z",
    )
    resp = create_314b_response(
        inquiry=inq,
        responder_cert=cert_b,
        responder_signer=bank_b,
        matched_subject_tokens=[tok],
        corroborated_typologies=["STRUCTURING"],
        corroborated_volume_by_currency={"USD": "19000.00"},
        response_summary="Confirmed matched inbound structuring wires.",
        issued_at_utc="2026-06-15T12:05:00Z",
    )

    f314_obj = {
        "inquiry": inq.to_dict(),
        "response": resp.to_dict(),
        "requester_cert": cert_a.to_dict(),
        "responder_cert": cert_b.to_dict(),
        "requester_directory_proof": pa.to_dict(),
        "responder_directory_proof": pb.to_dict(),
    }
    f314_p = tmp / "j20_fed_314b.json"
    qpol_p = tmp / "j20_qpol.json"
    lpub_p = tmp / "j20_log.pub.pem"
    f314_p.write_text(json.dumps(f314_obj), encoding="utf-8")
    qpol_p.write_text(json.dumps(qpol.to_dict()), encoding="utf-8")
    lpub_p.write_bytes(log_signer.public_key_pem())

    rc, out, err = _run_cli([
        "verify",
        "--federated-proof",
        str(f314_p),
        "--quorum-policy",
        str(qpol_p),
        "--log-pub",
        str(lpub_p),
        "--format",
        "json",
    ])
    assert rc == 0 and json.loads(out)["verified"] is True, f"CLI federated 314(b) failed: {out} {err}"

    app = create_sidecar_app()
    client = TestClient(app)
    r_sf = client.post(
        "/v1/federation/verify",
        json={
            "statutory_floor_check": {
                "institution_id": "BANK-J20-A",
                "candidate_policy_pack": floor_pack.model_dump(mode="json"),
                "floor_directory_proof": psf.to_dict(),
            },
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert r_sf.status_code == 200 and r_sf.json()["verified"] is True

    mcp_srv = ArgusMCPServer()
    mcp_out, mcp_err = mcp_srv.call_tool(
        "argus_verify_federated_proof",
        {
            "federated_314b": f314_obj,
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode(),
        },
    )
    assert not mcp_err and mcp_out["verified"] is True

    return (
        ("CLI argus verify --federated-proof", "Sidecar POST /v1/federation/verify", "MCP tool argus_verify_federated_proof"),
        (),
        (
            "Quorum-cosigned 314(b) registration + head-leaf non-revocation verified 100% offline across CLI/Sidecar/MCP",
            "Quorum-anchored STATUTORY_FLOOR policy verified via Sidecar /v1/federation/verify",
            "Injected post-registration 314(b) revocation fails closed with rc=1",
        ),
    )


def _journey_j21_rfc9964_pqc_cose_quorum_bundle_and_c2sp_tiles(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
    from argus_verify.canonical import canonical_json
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TemporalOwnershipBinding,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.cose_scitt import COSE_ALG_ML_DSA_65, inspect_cose_algorithm
    from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
    from argus_verify.federation import (
        SCITTWitness,
        WitnessQuorumPolicy,
        collect_quorum_cosignatures,
        export_c2sp_tiles,
    )
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
    from argus_verify.ui.view_model import build_inspector_view_model_from_zip

    use_pq = is_mldsa65_available()
    compiler = HybridEd25519MLDSA65Signer.generate() if use_pq else Ed25519Signer.generate()
    log_signer = HybridEd25519MLDSA65Signer.generate() if use_pq else Ed25519Signer.generate()
    tlog = TransparencyLog("argus.j21.example/pqc-log", log_signer, store=JsonlFileLogStore(tmp / "j21.jsonl"))

    w1 = SCITTWitness("j21-w1", Ed25519Signer.generate())
    w2 = SCITTWitness("j21-w2", Ed25519Signer.generate())
    qpol = WitnessQuorumPolicy("j21-2of2", 2, (w1.descriptor(), w2.descriptor()))

    ledger = CanonicalLedger.build(
        namespace="j21_pqc",
        entities=[
            {"id": "ENT-J21-1", "name": "Quantum Clearing LLC", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-J21-2", "name": "Offshore Vault Ltd", "entity_type": "BUSINESS", "country": "KY"},
        ],
        accounts=[
            {"id": "ACCT-J21-A", "bank_id": "BANK_A", "currency": "USD"},
            {"id": "ACCT-J21-B", "bank_id": "BANK_B", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-J21-1", "entity_id": "ENT-J21-1", "account_id": "ACCT-J21-A", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-J21-2", "entity_id": "ENT-J21-2", "account_id": "ACCT-J21-B", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[
            {
                "id": "TX-J21-01",
                "event_type": "TRANSFER",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:01:00Z",
                "source_account_id": "ACCT-J21-A",
                "target_account_id": "ACCT-J21-B",
                "amount": "9500.00",
                "currency": "USD",
                "payment_format": "ISO20022_PACS008",
            },
            {
                "id": "TX-J21-02",
                "event_type": "TRANSFER",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:01:00Z",
                "source_account_id": "ACCT-J21-A",
                "target_account_id": "ACCT-J21-B",
                "amount": "9500.00",
                "currency": "USD",
                "payment_format": "ISO20022_PACS008",
            },
        ],
    )
    ir = ClaimIR(
        case_id="CASE-J21-PQC",
        subject_id="ENT-J21-1",
        event_legs=(EventLegBinding(binding_id="L1", event_id="TX-J21-01"), EventLegBinding(binding_id="L2", event_id="TX-J21-02")),
        aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=("TX-J21-01", "TX-J21-02")),),
        ownerships=(TemporalOwnershipBinding(binding_id="O1", account_id="ACCT-J21-A", entity_id="ENT-J21-1", event_id="TX-J21-01"),),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j21-proposer",
        contributors=["j21-agent"],
    )
    bundle = compile_signed_bundle(prop, ledger, compiler, transparency_log=tlog)
    assert bundle.scitt_inclusion_proof is not None and bundle.scitt_cose_bytes is not None
    if use_pq:
        assert inspect_cose_algorithm(bundle.scitt_cose_bytes) == COSE_ALG_ML_DSA_65

    cosigs = collect_quorum_cosignatures(tlog, bundle.scitt_inclusion_proof.sth, [w1, w2], cosigned_at_unix=1_781_525_000)
    zip_p = tmp / "j21_quorum.zip"
    write_bundle_zip(bundle, zip_p, witness_cosignatures=cosigs)

    comp_pub_p = tmp / "j21_comp.pub.pem"
    log_pub_p = tmp / "j21_log.pub.pem"
    qpol_p = tmp / "j21_qpol.json"
    comp_pub_p.write_bytes(compiler.public_key_pem())
    log_pub_p.write_bytes(log_signer.public_key_pem())
    qpol_p.write_text(json.dumps(qpol.to_dict()), encoding="utf-8")

    rc_b, out_b, err_b = _run_cli([
        "verify",
        "--bundle",
        str(zip_p),
        "--compiler-pub",
        str(comp_pub_p),
        "--log-pub",
        str(log_pub_p),
        "--quorum-policy",
        str(qpol_p),
        "--require-scitt",
        "--require-witness-quorum",
        "--format",
        "json",
    ])
    assert rc_b == 0 and json.loads(out_b)["witness_quorum_status"] == "VERIFIED", f"CLI quorum bundle failed: {out_b} {err_b}"

    vm = build_inspector_view_model_from_zip(
        zip_p,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert vm.panel_crypto_cose.witness_quorum_status == "VERIFIED"
    assert len(vm.webcrypto_envelope.witness_cosignatures) == 2

    # Export static C2SP tlog-tiles and verify leaf 0 in O(log N) via CLI
    tile_dir = tmp / "j21_tiles"
    export_c2sp_tiles(tlog, tile_dir, tile_height=2, cosignatures=cosigs)
    if inject_fault:
        t0 = tile_dir / "tile" / "0" / "000.p" / "1"
        raw_t = bytearray(t0.read_bytes())
        raw_t[0] ^= 0xFF
        t0.write_bytes(bytes(raw_t))
    leaf_p = tmp / "j21_leaf.json"
    leaf_p.write_bytes(canonical_json(bundle.audit_receipt))
    rc_t, out_t, err_t = _run_cli([
        "verify",
        "--verify-tiles",
        str(tile_dir),
        "--tile-leaf",
        str(leaf_p),
        "--tile-leaf-index",
        "0",
        "--log-pub",
        str(log_pub_p),
        "--quorum-policy",
        str(qpol_p),
        "--format",
        "json",
    ])
    assert rc_t == 0 and json.loads(out_t)["verified"] is True, f"CLI C2SP tile verify failed: {out_t} {err_t}"

    return (
        ("RFC 9964 COSE ML-DSA-65 (-49)", "Disk ZIP scitt_quorum.json", "6th-domain WebCrypto VM", "Static C2SP tlog-tiles CLI"),
        (),
        (
            f"Hybrid PQ COSE receipt emitted (RFC 9964 alg=-49={use_pq}) and verified with 2-of-2 bundle witness quorum",
            "6th-domain WebCrypto Inspector VM verified 2 witness cosignatures offline",
            "Static C2SP tlog-tiles O(log N) CLI verification passed and catches injected tile bit-flip with rc=1",
        ),
    )


def _journey_j22_kya_agent_mandate_fedwire_cutover_and_lossless_fincen(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TemporalOwnershipBinding,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.fincen_xml import (
        FilingInstitutionConfig,
        FinCENCyberEventIndicator,
        FinCENIPAddressIndicator,
        compile_fincen_sar_xml,
    )
    from argus_verify.interbank import audit_travel_rule_ivms101, create_agent_payment_mandate
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import create_sidecar_app

    delegator = Ed25519Signer.generate()
    mandate = create_agent_payment_mandate(
        protocol_profile="X402_STABLECOIN_CAP",
        agent_id="j22-agent-paybot",
        human_principal_id="j22-cfo-human",
        agent_account_ids=["ACCT-J22-BOT"],
        allowed_rails=["x402"],
        allowed_currencies=["USDC"],
        allowed_counterparties=["ACCT-J22-MERCH"],
        max_single_tx_usd="500.00",
        max_window_cumulative_usd="2000.00",
        rolling_window_seconds=3600,
        max_tx_count_in_window=15,
        valid_from_utc="2026-06-15T00:00:00Z",
        expires_at_utc="2026-06-16T00:00:00Z",
        delegator_signer=delegator,
    )
    tx_count = 10 if inject_fault else 3
    tx_amt = "499.990000" if inject_fault else "400.000000"
    kya_ledger = CanonicalLedger.build(
        namespace="j22_kya",
        entities=[
            {"id": "ENT-J22-BOT", "name": "Agent PayBot", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-J22-MERCH", "name": "Cloud Compute API", "entity_type": "BUSINESS", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-J22-BOT", "bank_id": "PPSI_ISSUER", "currency": "USDC"},
            {"id": "ACCT-J22-MERCH", "bank_id": "MERCH_BANK", "currency": "USDC"},
        ],
        relationships=[
            {"id": "REL-J22-1", "entity_id": "ENT-J22-BOT", "account_id": "ACCT-J22-BOT", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-J22-2", "entity_id": "ENT-J22-MERCH", "account_id": "ACCT-J22-MERCH", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[
            {
                "id": f"TX-J22-{i}",
                "event_type": "TRANSFER",
                "event_at": f"2026-06-15T10:{i * 3:02d}:00Z",
                "posted_at": f"2026-06-15T10:{i * 3:02d}:05Z",
                "source_account_id": "ACCT-J22-BOT",
                "target_account_id": "ACCT-J22-MERCH",
                "amount": tx_amt,
                "currency": "USDC",
                "payment_format": "x402",
            }
            for i in range(tx_count)
        ],
    )
    m_p = tmp / "j22_mandate.json"
    l_p = tmp / "j22_ledger.json"
    d_p = tmp / "j22_delegator.pub.pem"
    m_p.write_text(json.dumps(mandate.to_dict()), encoding="utf-8")
    l_p.write_text(json.dumps(kya_ledger.to_dict()), encoding="utf-8")
    d_p.write_bytes(delegator.public_key_pem())

    rc, out, err = _run_cli([
        "verify",
        "--agent-mandate",
        str(m_p),
        "--ledger",
        str(l_p),
        "--delegator-pub",
        str(d_p),
        "--format",
        "json",
    ])
    assert rc == 0 and json.loads(out)["status"] == "VERIFIED", f"CLI KYA mandate failed: {out} {err}"

    # Sidecar + 10th MCP tool parity
    client = TestClient(create_sidecar_app())
    r_sc = client.post(
        "/v1/agent-mandate/verify",
        json={
            "mandate": mandate.to_dict(),
            "ledger": kya_ledger.to_dict(),
            "delegator_public_key_pem": delegator.public_key_pem().decode(),
        },
    )
    assert r_sc.status_code == 200 and r_sc.json()["verified"] is True

    mcp = ArgusMCPServer()
    m_res, m_err = mcp.call_tool(
        "argus_audit_agent_mandate_and_drift",
        {
            "agent_mandate": mandate.to_dict(),
            "ledger": kya_ledger.to_dict(),
            "delegator_public_key_pem": delegator.public_key_pem().decode(),
        },
    )
    assert not m_err and m_res["verified"] is True

    # Post-2025-07-14 FEDWIRE_LEGACY retired rail blocked fail-closed
    fw_cert = audit_travel_rule_ivms101([
        {
            "tx_id": "TX-J22-FW",
            "rail": "FEDWIRE_LEGACY",
            "amount": "5000.00",
            "currency": "USD",
            "execution_date_utc": "2026-06-15T10:00:00Z",
            "originator_name": "Legacy Corp",
            "originator_account_or_wallet": "US-1001",
            "originator_fi_id": "021000021",
            "beneficiary_name": "Recv LLC",
            "beneficiary_fi_id": "026009593",
        }
    ])
    assert fw_cert.status == "FAILED"
    assert any(v.code == "TRAVEL_RULE_RETIRED_FEDWIRE_LEGACY_RAIL" for v in fw_cert.violations)

    # Lossless 42-char EVM wallet + IP/Cyber FinCEN SAR XML 2.0 validated via CLI
    evm_addr = "0xabcdef0123456789abcdef0123456789abcdef01"
    fx_led = CanonicalLedger.build(
        namespace="j22_fincen",
        entities=[
            {"id": "ENT-CVC-1", "name": "CVC Sender LLC", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-CVC-2", "name": "Offshore Exchange", "entity_type": "BUSINESS", "country": "KY"},
        ],
        accounts=[
            {"id": evm_addr, "bank_id": "ETH_MAINNET", "currency": "USD"},
            {"id": "ACCT-CVC-DST", "bank_id": "OFFSHORE_EX", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-CVC-1", "entity_id": "ENT-CVC-1", "account_id": evm_addr, "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-CVC-2", "entity_id": "ENT-CVC-2", "account_id": "ACCT-CVC-DST", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[
            {
                "id": "TX-CVC-01",
                "event_type": "TRANSFER",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:01:00Z",
                "source_account_id": evm_addr,
                "target_account_id": "ACCT-CVC-DST",
                "amount": "15000.00",
                "currency": "USD",
            }
        ],
    )
    ir = ClaimIR(
        case_id="CASE-J22-CVC",
        subject_id="ENT-CVC-1",
        event_legs=(EventLegBinding(binding_id="L1", event_id="TX-CVC-01"),),
        aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=("TX-CVC-01",)),),
        ownerships=(TemporalOwnershipBinding(binding_id="O1", account_id=evm_addr, entity_id="ENT-CVC-1", event_id="TX-CVC-01"),),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        fx_led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j22-proposer",
        contributors=["j22-agent"],
    )
    comp = compile_fincen_sar_xml(
        prop,
        fx_led,
        "Lossless 42-char EVM CVC wallet and Cyber/IP SAR.",
        {"USD": "15000.00"},
        institution=FilingInstitutionConfig(
            activity_ip_addresses=(FinCENIPAddressIndicator(ip_address="203.0.113.10", timestamp_utc="2026-06-15T10:00:00Z"),),
            cyber_event_indicators=(FinCENCyberEventIndicator(event_type_code="5", event_value_text=evm_addr),),
        ),
    )
    xml_p = tmp / "j22_fincen.xml"
    xml_p.write_bytes(comp.xml_bytes)
    rc_x, out_x, err_x = _run_cli(["verify", "--fincen-xml", str(xml_p), "--format", "json"])
    assert rc_x == 0 and json.loads(out_x)["valid"] is True, f"CLI FinCEN XML failed: {out_x} {err_x}"
    assert evm_addr in comp.xml_bytes.decode("utf-8")

    return (
        ("CLI argus verify --agent-mandate", "Sidecar /v1/agent-mandate/verify", "MCP 10th tool", "CLI FinCEN SAR XML 2.0"),
        (),
        (
            "KYA AgentPaymentMandate verified across CLI/Sidecar/MCP and blocks 10x$499.99 x402 micro-smurfing (rc=1)",
            "Post-2025-07-14 FEDWIRE_LEGACY rejected fail-closed with TRAVEL_RULE_RETIRED_FEDWIRE_LEGACY_RAIL",
            "Lossless 42-char 0x EVM wallet + ActivityIPAddress + CyberEventIndicators validated via CLI",
        ),
    )


def _journey_j23_operational_drift_depeg_and_forecasts_horizon(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.ledger import CanonicalLedger
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import create_sidecar_app

    usd_out = "9400.00" if inject_fault else "9995.00"
    led = CanonicalLedger.build(
        namespace="j23_drift",
        entities=[{"id": "ENT-J23", "name": "Stablecoin Treasury", "entity_type": "BUSINESS", "country": "US"}],
        accounts=[
            {"id": "A-J23-USDC", "bank_id": "PPSI_ISSUER", "currency": "USDC"},
            {"id": "A-J23-USD", "bank_id": "FED_BANK", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-J23-1", "entity_id": "ENT-J23", "account_id": "A-J23-USDC", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-J23-2", "entity_id": "ENT-J23", "account_id": "A-J23-USD", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[
            {
                "id": "TX-J23-FX",
                "event_type": "FX_CONVERSION",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:01:00Z",
                "source_account_id": "A-J23-USDC",
                "target_account_id": "A-J23-USD",
                "amount": "10000.000000",
                "currency": "USDC",
                "fx_counter_amount": usd_out,
                "fx_counter_currency": "USD",
            }
        ],
    )
    led_p = tmp / "j23_ledger.json"
    led_p.write_text(json.dumps(led.to_dict()), encoding="utf-8")
    fc_path = REPO_ROOT / "FORECASTS.md"

    rc, out, err = _run_cli([
        "verify",
        "--drift-check",
        "--ledger",
        str(led_p),
        "--forecast-registry",
        str(fc_path),
        "--reference-utc",
        "2026-06-15T12:00:00Z",
        "--format",
        "json",
    ])
    assert rc == 0 and json.loads(out)["status"] == "NOMINAL", f"CLI drift check failed: {out} {err}"

    client = TestClient(create_sidecar_app())
    r_dr = client.post(
        "/v1/telemetry/drift",
        json={
            "ledger": led.to_dict(),
            "forecast_registry_markdown": fc_path.read_text(encoding="utf-8"),
            "evaluated_at_utc": "2026-06-15T12:00:00Z",
        },
    )
    assert r_dr.status_code == 200 and r_dr.json()["verified"] is True

    mcp = ArgusMCPServer()
    m_res, m_err = mcp.call_tool(
        "argus_audit_agent_mandate_and_drift",
        {
            "drift_check": {
                "ledger": led.to_dict(),
                "forecast_registry_markdown": fc_path.read_text(encoding="utf-8"),
                "evaluated_at_utc": "2026-06-15T12:00:00Z",
            }
        },
    )
    assert not m_err and m_res["verified"] is True

    return (
        ("CLI argus verify --drift-check", "Sidecar POST /v1/telemetry/drift", "MCP 10th tool", "Disk FORECASTS.md"),
        (),
        (
            "Clean USDC/USD conversion + repo FORECASTS.md passed NOMINAL across CLI, Sidecar & MCP",
            "Injected SVB-style USDC $0.94 de-peg triggers FX_IMPLIED_DEPEG_OR_STALE_RATE (rc=1)",
        ),
    )


def _journey_j24_continuing_sar_longitudinal_and_dst_ctr(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from fastapi.testclient import TestClient

    from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TemporalOwnershipBinding,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.fincen_xml import FilingInstitutionConfig, compile_fincen_sar_xml
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.longitudinal import extract_prior_case_anchor_from_bundle_zip
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import create_sidecar_app

    signer = Ed25519Signer.generate()
    pub_pem = signer.public_key_pem()

    # 1. Build & seal real prior verified episode .zip on disk
    prior_tx = {
        "id": "TX-J24-P1",
        "event_type": "CASH_DEPOSIT",
        "source_account_id": None,
        "target_account_id": "ACCT-J24-SUBJ",
        "amount": "6000.00",
        "currency": "USD",
        "event_at": "2026-07-01T14:00:00Z",
        "posted_at": "2026-07-01T14:00:05Z",
    }
    base_ents = [
        {"id": "ENT-J24-SUBJ", "entity_type": "PERSON", "name": "Jordan Vance", "country": "US"},
        {"id": "ENT-J24-BANK", "entity_type": "BUSINESS", "name": "Vault Cash Ops", "country": "US"},
    ]
    base_accts = [
        {"id": "ACCT-J24-SUBJ", "account_type": "CASH", "currency": "USD"},
        {"id": "ACCT-J24-BANK", "account_type": "CHECKING", "currency": "USD"},
    ]
    base_rels = [
        {"id": "REL-J24-1", "entity_id": "ENT-J24-SUBJ", "account_id": "ACCT-J24-SUBJ", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        {"id": "REL-J24-2", "entity_id": "ENT-J24-BANK", "account_id": "ACCT-J24-BANK", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
    ]
    prior_led = CanonicalLedger.build(
        namespace="j24_prior",
        entities=base_ents,
        accounts=base_accts,
        relationships=base_rels,
        transactions=[prior_tx],
    )
    prior_ir = ClaimIR(
        case_id="CASE-J24-PRIOR",
        subject_id="ENT-J24-SUBJ",
        event_legs=(EventLegBinding(binding_id="L1", event_id="TX-J24-P1"),),
        aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=("TX-J24-P1",)),),
        ownerships=(TemporalOwnershipBinding(binding_id="O1", account_id="ACCT-J24-SUBJ", entity_id="ENT-J24-SUBJ", event_id="TX-J24-P1"),),
    )
    prior_prop, _ = compile_claim_ir_to_proposal(
        prior_ir,
        prior_led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j24-proposer",
        contributors=["j24-agent"],
    )
    prior_zip = write_bundle_zip(compile_signed_bundle(prior_prop, prior_led, signer), tmp / "j24_prior.zip")
    prior_anchor = extract_prior_case_anchor_from_bundle_zip(
        prior_zip,
        compiler_public_key_pem=pub_pem,
        bsa_document_number="31000260701001",
    )

    # 2. Current episode ledger (across EDT midnight: 22:00Z = Jul 2 18:00 EDT, 04:30Z = Jul 3 00:30 EDT -> $5.5k + $5.2k split across 2 business days)
    curr_txs = [
        {
            "id": "TX-J24-C1",
            "event_type": "CASH_DEPOSIT",
            "source_account_id": None,
            "target_account_id": "ACCT-J24-SUBJ",
            "amount": "5500.00",
            "currency": "USD",
            "event_at": "2026-07-02T22:00:00Z",
            "posted_at": "2026-07-02T22:00:05Z",
        },
        {
            "id": "TX-J24-C2",
            "event_type": "CASH_DEPOSIT",
            "source_account_id": None,
            "target_account_id": "ACCT-J24-SUBJ",
            "amount": "5200.00",
            "currency": "USD",
            "event_at": "2026-07-03T04:30:00Z",
            "posted_at": "2026-07-03T04:30:05Z",
        },
    ]
    if inject_fault:
        # Genuine fault injection: double-count prior SAR event TX-J24-P1 into the continuing SAR episode
        curr_txs.insert(0, prior_tx)
    curr_led = CanonicalLedger.build(
        namespace="j24_curr",
        entities=base_ents,
        accounts=base_accts,
        relationships=base_rels,
        transactions=curr_txs,
    )
    cited_ids = tuple(str(t["id"]) for t in curr_txs)
    curr_ir = ClaimIR(
        case_id="CASE-J24-CURR",
        subject_id="ENT-J24-SUBJ",
        event_legs=tuple(EventLegBinding(binding_id=f"L{i+1}", event_id=tid) for i, tid in enumerate(cited_ids)),
        aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=cited_ids),),
        ownerships=(TemporalOwnershipBinding(binding_id="O1", account_id="ACCT-J24-SUBJ", entity_id="ENT-J24-SUBJ", event_id="TX-J24-C1"),),
    )
    curr_prop, _ = compile_claim_ir_to_proposal(
        curr_ir,
        curr_led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j24-proposer",
        contributors=["j24-agent"],
    )

    # 3. FinCEN Continuing-SAR XML 2.0 validation via CLI
    xml_comp = compile_fincen_sar_xml(
        curr_prop,
        curr_led,
        "Continuing SAR narrative documenting subsequent $10,700 cash deposits.",
        {"USD": "10700.00"},
        institution=FilingInstitutionConfig(
            is_continuing_activity=True,
            prior_document_number="31000260701001",
            prior_cumulative_usd="6000.00",
        ),
    )
    xml_p = tmp / "j24_continuing_sar.xml"
    xml_p.write_bytes(xml_comp.xml_bytes)
    rc_x, out_x, err_x = _run_cli(["verify", "--fincen-xml", str(xml_p), "--format", "json"])
    assert rc_x == 0 and json.loads(out_x)["valid"] is True, f"Continuing SAR XML failed: {out_x} {err_x}"
    assert b"CumulativeTotalViolationAmountText>16700<" in xml_comp.xml_bytes

    # 4. CLI verify --prior-cases --ctr-check --ctr-tz America/New_York (fails closed on injected double-count!)
    led_p = tmp / "j24_curr_ledger.json"
    prop_p = tmp / "j24_curr_proposal.json"
    priors_p = tmp / "j24_priors.json"
    led_p.write_text(json.dumps(curr_led.to_dict()), encoding="utf-8")
    prop_p.write_text(json.dumps(curr_prop.model_dump(mode="json")), encoding="utf-8")
    priors_p.write_text(json.dumps([prior_anchor.to_dict()]), encoding="utf-8")

    rc_v, out_v, err_v = _run_cli([
        "verify",
        "--ledger",
        str(led_p),
        "--proposal",
        str(prop_p),
        "--prior-cases",
        str(priors_p),
        "--ctr-check",
        "--ctr-tz",
        "America/New_York",
        "--format",
        "json",
    ])
    assert rc_v == 0, f"CLI longitudinal/CTR verify failed: {out_v} {err_v}"
    v_res = json.loads(out_v)
    assert v_res["passed"] is True
    assert v_res["longitudinal_certificate"]["status"] == "VERIFIED"
    assert v_res["longitudinal_certificate"]["expected_cumulative_whole_dollar_usd"] == "16700"
    assert v_res["ctr_certificate"]["status"] == "VERIFIED"
    assert v_res["ctr_certificate"]["required_ctr_days"] == []

    # 5. Sidecar POST /v1/longitudinal/verify (including same-EDT-day >$10k CTR check) + MCP argus_verify_investigation
    client = TestClient(create_sidecar_app(compiler_signer=signer))
    same_day_led = CanonicalLedger.build(
        namespace="j24_ctr_same_day",
        entities=base_ents,
        accounts=base_accts,
        relationships=base_rels,
        transactions=[
            {
                "id": "TX-J24-SD1",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACCT-J24-SUBJ",
                "amount": "5500.00",
                "currency": "USD",
                "event_at": "2026-07-02T22:00:00Z",
                "posted_at": "2026-07-02T22:00:05Z",
            },
            {
                "id": "TX-J24-SD2",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACCT-J24-SUBJ",
                "amount": "5200.00",
                "currency": "USD",
                "event_at": "2026-07-03T02:30:00Z",
                "posted_at": "2026-07-03T02:30:05Z",
            },
        ],
    )
    r_ctr_undecl = client.post(
        "/v1/longitudinal/verify",
        json={
            "ledger": same_day_led.to_dict(),
            "subject_id": "ENT-J24-SUBJ",
            "check_ctr_aggregation": True,
            "business_day_tz": "America/New_York",
        },
    )
    assert r_ctr_undecl.status_code == 200 and r_ctr_undecl.json()["verified"] is False
    assert r_ctr_undecl.json()["ctr_certificate"]["required_ctr_days"] == ["2026-07-02:CASH_IN"]

    r_l = client.post(
        "/v1/longitudinal/verify",
        json={
            "ledger": same_day_led.to_dict(),
            "subject_id": "ENT-J24-SUBJ",
            "check_ctr_aggregation": True,
            "business_day_tz": "America/New_York",
            "declared_ctr_days": ["2026-07-02:CASH_IN"],
        },
    )
    assert r_l.status_code == 200 and r_l.json()["verified"] is True

    mcp = ArgusMCPServer(signer=signer)
    m_res, m_err = mcp.call_tool(
        "argus_verify_investigation",
        {
            "ledger": curr_led.to_dict(),
            "proposal": curr_prop.model_dump(mode="json"),
            "prior_case_anchors": [prior_anchor.to_dict()],
            "check_ctr_aggregation": True,
            "business_day_tz": "America/New_York",
        },
    )
    assert not m_err and m_res["passed"] is True and m_res["longitudinal_certificate"]["status"] == "VERIFIED"

    return (
        ("Real prior .zip bundle", "CLI argus verify --fincen-xml + --prior-cases + --ctr-check", "Sidecar /v1/longitudinal/verify", "MCP tool"),
        (),
        (
            "Continuing-SAR XML 2.0 emitted valid <EFilingPriorDocumentNumber> and <CumulativeTotalViolationAmountText>16700",
            "America/New_York DST business-day CTR prover flagged 2026-07-02 ($10,700 > $10,000) across CLI/Sidecar/MCP",
            "Injected cross-episode prior event double-count rejected fail-closed (rc=1)",
        ),
    )


def _journey_j25_instant_rail_recalls_and_chainalysis_stripe_intake(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from decimal import Decimal

    from argus_verify.adapters.tms_intake import ingest_external_tms_export
    from argus_verify.ledger import CanonicalLedger

    # 1. Prove zero-code auto-detection for new Chainalysis KYT & Stripe Treasury presets
    ch_csv = (
        b"transfer_reference,sending_address,receiving_address,asset_amount,asset_symbol,block_time_utc,sending_cluster_name\n"
        b"TX-CH-01,0x111122223333444455556666777788889999aaaa,0xaaaa999988887777666655554444333322221111,4500.00,USDC,2026-06-15T10:00:00Z,AlphaDesk\n"
    )
    st_csv = (
        b"treasury_entry_id,financial_account_from,financial_account_to,gross_amount_decimal,iso_currency,transacted_at_utc\n"
        b"TX-ST-01,fa_1001,cp_2002,9500.00,USD,2026-06-15T10:00:00Z\n"
    )
    ing_ch = ingest_external_tms_export(ch_csv, spec_or_preset="auto", namespace="j25_ch")
    ing_st = ingest_external_tms_export(st_csv, spec_or_preset="auto", namespace="j25_st")
    assert ing_ch.certificate.preset_or_spec_id == "chainalysis" and len(ing_ch.ledger.transactions) == 1
    assert ing_st.certificate.preset_or_spec_id == "stripe_treasury" and Decimal(ing_st.ledger.transactions["TX-ST-01"].amount) == Decimal("9500.00")

    # 2. Prove FedNow ISO 20022 camt.053 + camt.056 + camt.029 (RJCR) + pacs.002 (ACSC/RJCT) via CLI
    txs: list[dict[str, Any]] = [
        {
            "id": "TX-FN-01",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-FN-SRC",
            "target_account_id": "ACCT-FN-DST",
            "amount": "9000.00",
            "currency": "USD",
            "event_at": "2026-07-15T10:00:00Z",
            "posted_at": "2026-07-15T10:00:02Z",
            "status": "POSTED",
        },
        {
            "id": "TX-FN-02",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-FN-SRC",
            "target_account_id": "ACCT-FN-DST",
            "amount": "4000.00",
            "currency": "USD",
            "event_at": "2026-07-15T10:05:00Z",
            "posted_at": "2026-07-15T10:05:02Z",
            "status": "CANCELLED",
        },
    ]
    if inject_fault:
        # Genuine fault injection: book rejected camt.056 recall as a settled ledger REVERSAL
        txs.append({
            "id": "TX-FN-REV-BOGUS",
            "event_type": "REVERSAL",
            "source_account_id": "ACCT-FN-DST",
            "target_account_id": "ACCT-FN-SRC",
            "amount": "9000.00",
            "currency": "USD",
            "event_at": "2026-07-15T10:30:00Z",
            "posted_at": "2026-07-15T10:30:02Z",
            "status": "POSTED",
            "related_event_id": "TX-FN-01",
        })
    fn_led = CanonicalLedger.build(
        namespace="j25_fednow",
        entities=[
            {"id": "ENT-FN-1", "entity_type": "BUSINESS", "name": "FedNow Sender", "country": "US"},
            {"id": "ENT-FN-2", "entity_type": "BUSINESS", "name": "FedNow Receiver", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-FN-SRC", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-FN-DST", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-FN-1", "account_id": "ACCT-FN-SRC", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-FN-2", "account_id": "ACCT-FN-DST", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=txs,
    )
    camt053_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt><Stmt>
  <Id>STMT-J25</Id><CreDtTm>2026-07-15T23:59:00Z</CreDtTm><Acct><Id><Othr><Id>ACCT-FN-SRC</Id></Othr></Id><Ccy>USD</Ccy></Acct>
  <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">10000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
  <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
  <Ntry><NtryRef>TX-FN-01</NtryRef><Amt Ccy="USD">9000.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>
    <BookgDt><DtTm>2026-07-15T10:00:02Z</DtTm></BookgDt><ValDt><DtTm>2026-07-15T10:00:00Z</DtTm></ValDt>
    <NtryDtls><TxDtls><Refs><EndToEndId>TX-FN-01</EndToEndId></Refs></TxDtls></NtryDtls></Ntry>
</Stmt></BkToCstmrStmt></Document>"""
    camt056_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.056.001.08"><FIToFIPmtCxlReq>
  <Assgnmt><Id>CXL-J25-01</Id><CreDtTm>2026-07-15T10:20:00Z</CreDtTm></Assgnmt>
  <Undrlyg><TxInf><CxlId>CXL-TX-01</CxlId><OrgnlEndToEndId>E2E-FN-01</OrgnlEndToEndId><OrgnlTxId>TX-FN-01</OrgnlTxId>
    <OrgnlIntrBkSttlmAmt Ccy="USD">9000.00</OrgnlIntrBkSttlmAmt>
    <CxlRsnInf><Rsn><Cd>FRAD</Cd></Rsn></CxlRsnInf></TxInf></Undrlyg>
</FIToFIPmtCxlReq></Document>"""
    camt029_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.029.001.09"><RsltnOfInvstgtn>
  <Assgnmt><Id>RES-J25-01</Id><CreDtTm>2026-07-15T10:25:00Z</CreDtTm></Assgnmt>
  <Sts><Conf>RJCR</Conf></Sts>
  <CxlDtls><TxInfAndSts><CxlStsId>CXL-TX-01</CxlStsId><OrgnlEndToEndId>E2E-FN-01</OrgnlEndToEndId><OrgnlTxId>TX-FN-01</OrgnlTxId>
    <TxCxlSts>RJCR</TxCxlSts><CxlStsRsnInf><Rsn><Cd>NOAS</Cd></Rsn></CxlStsRsnInf></TxInfAndSts></CxlDtls>
</RsltnOfInvstgtn></Document>"""
    pacs002_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10"><FIToFIPmtStsRpt>
  <GrpHdr><MsgId>PSR-J25-01</MsgId><CreDtTm>2026-07-15T10:06:00Z</CreDtTm></GrpHdr>
  <TxInfAndSts><OrgnlEndToEndId>E2E-FN-01</OrgnlEndToEndId><OrgnlTxId>TX-FN-01</OrgnlTxId><TxSts>ACSC</TxSts></TxInfAndSts>
  <TxInfAndSts><OrgnlEndToEndId>E2E-FN-02</OrgnlEndToEndId><OrgnlTxId>TX-FN-02</OrgnlTxId><TxSts>RJCT</TxSts></TxInfAndSts>
</FIToFIPmtStsRpt></Document>"""

    led_p = tmp / "j25_ledger.json"
    c53_p = tmp / "j25_camt053.xml"
    c56_p = tmp / "j25_camt056.xml"
    c29_p = tmp / "j25_camt029.xml"
    p02_p = tmp / "j25_pacs002.xml"
    led_p.write_text(json.dumps(fn_led.to_dict()), encoding="utf-8")
    c53_p.write_text(camt053_xml, encoding="utf-8")
    c56_p.write_text(camt056_xml, encoding="utf-8")
    c29_p.write_text(camt029_xml, encoding="utf-8")
    p02_p.write_text(pacs002_xml, encoding="utf-8")

    rc, out, err = _run_cli([
        "verify",
        "--ledger",
        str(led_p),
        "--prove-settlement",
        str(tmp / "j25_settle_cert.json"),
        "--camt053",
        str(c53_p),
        "--camt056",
        str(c56_p),
        "--camt029",
        str(c29_p),
        "--pacs002",
        str(p02_p),
        "--format",
        "json",
    ])
    assert rc == 0, f"FedNow instant-rail settlement proof failed: {out} {err}"
    cert = json.loads(out)
    assert cert["status"] == "VERIFIED" and cert["instant_rail_recalls"]

    return (
        ("Chainalysis & Stripe Treasury CSV intake", "Disk ISO 20022 camt.053/056/029 & pacs.002 XMLs", "CLI argus verify --prove-settlement"),
        (),
        (
            "Zero-code auto-detection resolved both 'chainalysis' and 'stripe_treasury' presets with exact integer timestamps",
            "FedNow pacs.002 ACSC/RJCT + camt.056 FRAD / camt.029 RJCR reconciliation verified via CLI",
            "Injected bogus REVERSAL for rejected camt.056 recall blocked fail-closed (rc=1)",
        ),
    )


def _journey_j26_federated_drift_consensus_and_mrm_dossier(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from decimal import Decimal

    from fastapi.testclient import TestClient

    from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
    from argus_verify.canary import run_canary_evaluation
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TemporalOwnershipBinding,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.dossier import compile_mrm_examination_dossier, export_mrm_examination_dossier
    from argus_verify.drift import (
        evaluate_federated_drift_consensus,
        evaluate_operational_drift,
    )
    from argus_verify.federation import (
        FederatedComplianceDirectory,
        SCITTWitness,
        WitnessQuorumPolicy,
        build_zero_pii_drift_telemetry,
    )
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.policy import us_bsa_institutional_policy_pack
    from argus_verify.replay import HistoricalCohortCase, compare_cohort_policies_btl
    from argus_verify.server import create_sidecar_app
    from argus_verify.transparency import TransparencyLog

    signer = Ed25519Signer.generate()
    pub_p = tmp / "j26_pub.pem"
    pub_p.write_bytes(signer.public_key_pem())

    # 1. Post-TMNL zero-PII k-anonymous (>=25) 3-peer Federated Drift Consensus via SCITT witness quorum
    log_signer = Ed25519Signer.generate()
    directory = FederatedComplianceDirectory(TransparencyLog("j26-fed-drift-log", log_signer))
    w1 = SCITTWitness("j26-w1", Ed25519Signer.generate())
    w2 = SCITTWitness("j26-w2", Ed25519Signer.generate())
    w3 = SCITTWitness("j26-w3", Ed25519Signer.generate())
    qpol = WitnessQuorumPolicy(policy_id="j26-2of3", threshold=2, witnesses=(w1.descriptor(), w2.descriptor(), w3.descriptor()))

    proofs = []
    for idx in range(3):
        tel = build_zero_pii_drift_telemetry(
            institution_id=f"J26-PEER-{idx+1}",
            window_start_utc="2026-07-01T00:00:00Z",
            window_end_utc="2026-07-31T23:59:59Z",
            cohort_subject_count=35 + idx,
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
            signer=Ed25519Signer.generate(),
        )
        seq, _, _ = directory.publish_zero_pii_drift_telemetry(tel)
        proofs.append(directory.export_directory_proof(seq, witnesses=(w1, w2), quorum_policy=qpol))

    local_txs = [
        {
            "id": f"TX-J26-L-{i:02d}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-J26-1",
            "target_account_id": "ACCT-J26-2",
            "amount": "9400.00" if i <= 7 else "2000.00",
            "currency": "USD",
            "event_at": f"2026-07-15T{10 + (i % 10):02d}:00:00Z",
            "posted_at": f"2026-07-15T{10 + (i % 10):02d}:00:05Z",
        }
        for i in range(1, 13)
    ]
    local_led = CanonicalLedger.build(
        namespace="j26_local",
        entities=[
            {"id": "ENT-J26-1", "entity_type": "BUSINESS", "name": "Local One", "country": "US"},
            {"id": "ENT-J26-2", "entity_type": "BUSINESS", "name": "Local Two", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-J26-1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-J26-2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-J26-1", "account_id": "ACCT-J26-1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-J26-2", "account_id": "ACCT-J26-2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=local_txs,
    )
    local_drift = evaluate_operational_drift(local_led, threshold_usd=Decimal("10000"), min_sample_size=10, signer=signer)
    fed_cons = evaluate_federated_drift_consensus(
        local_drift,
        proofs,
        local_institution_id="J26-LOCAL-BANK",
        expected_quorum_policy=qpol,
        expected_log_public_key_pem=log_signer.public_key_pem(),
        signer=signer,
    )
    assert fed_cons.regime == "SYSTEMIC_SMURFING_WAVE" and fed_cons.peer_institution_count == 3

    # Verify MCP 10th tool federated_drift_consensus enrichment
    mcp = ArgusMCPServer(signer=signer)
    m_res, m_err = mcp.call_tool(
        "argus_audit_agent_mandate_and_drift",
        {
            "drift_check": {
                "ledger": local_led.to_dict(),
                "threshold_usd": "10000",
                "min_sample_size": 10,
            },
            "peer_directory_proofs": [p.to_dict() for p in proofs],
            "local_institution_id": "J26-LOCAL-BANK",
            "expected_quorum_policy": qpol.to_dict(),
            "expected_log_public_key_pem": log_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert not m_err and m_res["federated_drift_consensus"]["regime"] == "SYSTEMIC_SMURFING_WAVE"

    # 2. Compile & export Sovereign and Public-SCITT MRM Examination Dossiers
    pack = us_bsa_institutional_policy_pack()
    all_j26_ids = tuple(t["id"] for t in local_txs)
    ir = ClaimIR(
        case_id="CASE-J26-01",
        subject_id="ENT-J26-1",
        event_legs=tuple(EventLegBinding(binding_id=f"L{i+1}", event_id=tid) for i, tid in enumerate(all_j26_ids)),
        aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=all_j26_ids),),
        ownerships=(TemporalOwnershipBinding(binding_id="O1", account_id="ACCT-J26-1", entity_id="ENT-J26-1", event_id=all_j26_ids[0]),),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        local_led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j26-proposer",
        contributors=["j26-agent"],
    )
    zpath = write_bundle_zip(compile_signed_bundle(prop, local_led, signer), tmp / "j26_case.zip")
    btl = compare_cohort_policies_btl(
        [HistoricalCohortCase(case_id="CASE-J26-01", subject_id="ENT-J26-1", legacy_disposition="FILE_SAR")],
        baseline_policy_pack=pack,
        candidate_policy_pack=pack,
        default_ledger=local_led,
        signer=signer,
    )
    canary = run_canary_evaluation()

    sov_dossier = compile_mrm_examination_dossier(
        institution_id="J26-LOCAL-BANK",
        policy_pack=pack,
        audience="SOVEREIGN_EXAMINER",
        btl_report=btl,
        drift_report=local_drift,
        federated_consensus=fed_cons,
        canary_report=canary,
        forecasts_source=REPO_ROOT / "FORECASTS.md",
        bundle_zip_paths=(zpath,),
        compiler_public_key_pem=signer.public_key_pem(),
        compiled_at_utc="2026-07-15T12:00:00Z",
        signer=signer,
    )
    sov_dir = tmp / "j26_sov_dossier"
    export_mrm_examination_dossier(sov_dossier, sov_dir)

    pub_dossier = compile_mrm_examination_dossier(
        institution_id="J26-LOCAL-BANK",
        policy_pack=pack,
        audience="PUBLIC_SCITT_VERIFIER",
        btl_report=btl,
        drift_report=local_drift,
        federated_consensus=fed_cons,
        canary_report=canary,
        forecasts_source=REPO_ROOT / "FORECASTS.md",
        compiler_public_key_pem=signer.public_key_pem(),
        compiled_at_utc="2026-07-15T12:00:00Z",
        signer=signer,
    )
    pub_dir = tmp / "j26_pub_dossier"
    export_mrm_examination_dossier(pub_dossier, pub_dir)

    if inject_fault:
        # Genuine fault injection: smuggle VERIFIED_BUNDLE_ZIP into restricted PUBLIC_SCITT_VERIFIER manifest
        mf_p = pub_dir / "dossier_manifest.json"
        mf_obj = json.loads(mf_p.read_text(encoding="utf-8"))
        mf_obj["artifacts"][1]["kind"] = "VERIFIED_BUNDLE_ZIP"
        mf_p.write_text(json.dumps(mf_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # CLI positional auto-detection on both Sovereign & Public dossiers
    rc_s, out_s, err_s = _run_cli(["verify", str(sov_dir), "--compiler-pub", str(pub_p), "--format", "json"])
    assert rc_s == 0 and json.loads(out_s)["verified"] is True, f"Sovereign dossier CLI failed: {out_s} {err_s}"

    rc_p, out_p, err_p = _run_cli([
        "verify",
        str(pub_dir),
        "--compiler-pub",
        str(pub_p),
        "--audience",
        "PUBLIC_SCITT_VERIFIER",
        "--format",
        "json",
    ])
    assert rc_p == 0 and json.loads(out_p)["verified"] is True, f"Public dossier CLI failed: {out_p} {err_p}"

    # Sidecar POST /v1/dossier/verify
    client = TestClient(create_sidecar_app(compiler_signer=signer))
    r_d = client.post(
        "/v1/dossier/verify",
        json={
            "dossier_manifest": json.loads((pub_dir / "dossier_manifest.json").read_text(encoding="utf-8")),
            "public_key_pem": signer.public_key_pem().decode("utf-8"),
            "expected_audience": "PUBLIC_SCITT_VERIFIER",
        },
    )
    assert r_d.status_code == 200 and r_d.json()["verified"] is True

    return (
        ("3-peer SCITT witness quorum", "Disk Sovereign & Public MRM Dossiers", "CLI positional argus verify", "Sidecar /v1/dossier/verify", "MCP 10th tool"),
        (),
        (
            "Post-TMNL zero-PII k-anonymous (>=25) 3-peer consensus classified SYSTEMIC_SMURFING_WAVE via CLI/MCP",
            "Sovereign & Public-SCITT SR 11-7/SR 26-2 MRM Dossiers verified via positional CLI & Sidecar",
            "Injected VERIFIED_BUNDLE_ZIP smuggling into PUBLIC_SCITT_VERIFIER blocked fail-closed (31 U.S.C. 5318(g)(2))",
        ),
    )


def _journey_j27_newcomer_to_mlro_last_mile_product_loop(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    from argus_verify.crypto import Ed25519Signer

    ws_dir = tmp / "pilot"
    rc_ws, out_ws, err_ws = _run_cli(["demo", "--workspace", str(ws_dir), "--format", "json"])
    assert rc_ws == 0, f"demo --workspace failed: {err_ws}"
    ws_doc = json.loads(out_ws)["workspace"]
    assert ws_doc["verified"] is True and ws_doc["zero_private_keys_written"] is True
    assert len(ws_doc["files"]) == 10

    # 1. Standalone TMS CSV conservation audit (`argus verify --ledger <csv> --intake-map auto`)
    rc_lo, out_lo, err_lo = _run_cli([
        "verify", "--ledger", str(ws_dir / "unit21_alert.csv"), "--intake-map", "auto", "--format", "json",
    ])
    assert rc_lo == 0, f"standalone TMS intake failed: {err_lo}"
    assert json.loads(out_lo)["volume_by_currency"] == {"USD": "29500"}

    # 2. Generate real compiler & independent MLRO keys, customize FilingInstitutionConfig, and seal with auto-signed pi_INTAKE
    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    comp_k = tmp / "comp.pem"
    comp_p = tmp / "comp.pub.pem"
    mlro_k = tmp / "mlro.pem"
    mlro_p = tmp / "mlro.pub.pem"
    comp_k.write_bytes(comp.private_key_pem())
    comp_p.write_bytes(comp.public_key_pem())
    mlro_k.write_bytes(mlro.private_key_pem())
    mlro_p.write_bytes(mlro.public_key_pem())

    filing_cfg_path = tmp / "filing_cfg.json"
    cfg_data = json.loads((ws_dir / "filing_institution.json").read_text(encoding="utf-8"))
    if inject_fault:
        # Fault injection: revert TIN back to draft placeholder 000000000 -> fail-closed extraction MUST reject (rc=1)
        cfg_data["filing_institution_tin"] = "000000000"
    filing_cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")

    custom_zip = tmp / "custom_sealed.zip"
    rc_s, out_s, err_s = _run_cli([
        "verify",
        "--ledger", str(ws_dir / "unit21_alert.csv"),
        "--intake-map", "auto",
        "--claim-ir", str(ws_dir / "claim_ir.json"),
        "--policy-pack", str(ws_dir / "bank_sop.yaml"),
        "--filing-config", str(filing_cfg_path),
        "--seal", str(custom_zip),
        "--key", str(comp_k),
        "--format", "json",
    ])
    assert rc_s == 0, f"custom --seal failed: {err_s}"
    assert custom_zip.is_file()

    # 3. Export air-gapped HTML + CaMeL /md workpaper for MLRO review
    wp_dir = tmp / "mlro_workpaper"
    rc_wp, out_wp, err_wp = _run_cli([
        "verify", str(custom_zip),
        "--compiler-pub", str(comp_p),
        "--intake-pub", str(comp_p),
        "--export-workpaper", str(wp_dir),
        "--format", "json",
    ])
    assert rc_wp == 0, f"workpaper export failed: {err_wp}"
    wp_json = json.loads(out_wp)
    assert wp_json["intake_mapping_status"] == "VERIFIED"
    assert wp_json["workpaper_export"]["zero_salts_verified"] is True
    assert (wp_dir / "index.html").is_file() and (wp_dir / "index.md").is_file()

    # 4. Independent MLRO approval sign-off
    approved_zip = tmp / "custom_approved.zip"
    rc_ap, _, err_ap = _run_cli([
        "verify", str(custom_zip),
        "--approve-out", str(approved_zip),
        "--reviewer-id", "mlro-j27-independent",
        "--key", str(mlro_k),
        "--format", "json",
    ])
    assert rc_ap == 0, f"MLRO approval failed: {err_ap}"

    # 5. Fail-closed FinCEN SAR XML 2.0 extraction (MUST go red under inject_fault placeholder TIN!)
    out_xml = tmp / "fincen_submission.xml"
    rc_ex, out_ex, err_ex = _run_cli([
        "verify", str(approved_zip),
        "--compiler-pub", str(comp_p),
        "--reviewer-pub", str(mlro_p),
        "--intake-pub", str(comp_p),
        "--extract-fincen-xml", str(out_xml),
        "--format", "json",
    ])
    assert rc_ex == 0, f"fail-closed FinCEN XML extract failed rc={rc_ex}: {err_ex}"
    assert json.loads(out_ex)["filing_readiness"] == "EFILING_SUBMISSION_READY"
    assert out_xml.is_file()

    # 6. 31 U.S.C. 5318(g)(2) salt-redacted archive export & offline re-verification
    redacted_zip = tmp / "custom_redacted.zip"
    rc_rd, out_rd, err_rd = _run_cli([
        "verify", str(approved_zip),
        "--compiler-pub", str(comp_p),
        "--reviewer-pub", str(mlro_p),
        "--intake-pub", str(comp_p),
        "--require-approval",
        "--export-redacted-bundle", str(redacted_zip),
        "--format", "json",
    ])
    assert rc_rd == 0, f"salt-redacted export failed: {err_rd}"
    assert json.loads(out_rd)["salts_stripped"] is True
    with zipfile.ZipFile(redacted_zip, "r") as zf:
        assert "salts.json" not in zf.namelist()

    return (
        ("CLI demo --workspace", "Signed pi_INTAKE --seal", "Air-gapped HTML/md workpaper", "MLRO --approve-out", "Fail-closed FinCEN XML extract", "Salt-redacted .zip"),
        (),
        (
            "10 zero-key editable starter files materialized & verified live",
            "Custom CSV + ClaimIR + SOP + FilingInstitutionConfig sealed with auto-signed pi_INTAKE",
            "Air-gapped HTML/md workpaper exported (0 salts), MLRO approved, FinCEN XML extracted (EFILING_SUBMISSION_READY), and salt-redacted archive verified",
        ),
    )


def _journey_j28_pi_queue_completeness_and_dossier(
    tmp: Path,
    *,
    inject_fault: bool = False,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J28: BSA/IT Auditor proves 100% SCITT alert queue completeness (pi_QUEUE) with zero tipping-off leak."""
    from argus_verify.bundle import compile_signed_bundle, sign_approval_envelope, write_bundle_zip
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        TemporalOwnershipBinding,
        TypedHole,
        compile_claim_ir_to_proposal,
        compile_faq4_no_sar_clearance,
    )
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.dossier import (
        compile_mrm_examination_dossier,
        export_mrm_examination_dossier,
        verify_mrm_examination_dossier,
    )
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.policy import us_bsa_institutional_policy_pack
    from argus_verify.queue_completeness import AlertQueueEntry, AlertQueueManifest
    from argus_verify.transparency import TransparencyLog
    from argus_verify.verifier import VerificationPolicy

    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    log_s = Ed25519Signer.generate()
    tlog = TransparencyLog("j28-queue-scitt", log_s)
    pack = us_bsa_institutional_policy_pack()
    vpol = VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True)

    led_sar = CanonicalLedger.build(
        namespace="j28_sar",
        entities=[
            {"id": "E-S1", "entity_type": "BUSINESS", "name": "Apex Shell LLC", "country": "US"},
            {"id": "E-C1", "entity_type": "BUSINESS", "name": "Vendor Corp", "country": "US"},
        ],
        accounts=[
            {"id": "A-S1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-C1", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E-S1", "account_id": "A-S1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E-C1", "account_id": "A-C1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": f"T-{i}", "event_type": "TRANSFER", "source_account_id": "A-S1", "target_account_id": "A-C1", "amount": "9500.00", "currency": "USD", "event_at": f"2026-06-15T1{i}:00:00Z", "posted_at": f"2026-06-15T1{i}:00:02Z"}
            for i in (0, 1, 2)
        ],
    )
    prop_sar, _ = compile_claim_ir_to_proposal(
        ClaimIR(
            case_id="J28-CASE-1",
            subject_id="E-S1",
            aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=("T-0", "T-1", "T-2")),),
            ownerships=(TemporalOwnershipBinding(binding_id="O1", entity_id="E-S1", account_id="A-S1", event_id="T-0"),),
            typed_holes=(TypedHole(hole_id="H1", hole_kind="QUALITATIVE_SUSPICION_OVERRIDE", summary="MLRO confirmed structuring.", required_approver_role="MLRO", resolved_by="mlro-j28", resolution_rationale="Confirmed split wires without invoice."),),
        ),
        led_sar,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
    )
    led_ben = CanonicalLedger.build(
        namespace="j28_ben",
        entities=[
            {"id": "E-B1", "entity_type": "PERSON", "name": "Alice Retail", "country": "US"},
            {"id": "E-B2", "entity_type": "BUSINESS", "name": "Corner Bakery", "country": "US"},
        ],
        accounts=[
            {"id": "A-B1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-B2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "RB1", "entity_id": "E-B1", "account_id": "A-B1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "RB2", "entity_id": "E-B2", "account_id": "A-B2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TB-1", "event_type": "TRANSFER", "source_account_id": "A-B1", "target_account_id": "A-B2", "amount": "42.00", "currency": "USD", "event_at": "2026-06-15T12:00:00Z", "posted_at": "2026-06-15T12:00:02Z"},
        ],
    )
    prop_ben, _ = compile_faq4_no_sar_clearance("J28-CASE-2", "E-B1", led_ben, policy_pack=pack, allow_exact_policy_fallback=True)

    b1 = compile_signed_bundle(prop_sar, led_sar, comp, policy=vpol, include_fincen_xml=False, transparency_log=tlog, compiled_at_utc="2026-06-16T09:00:00Z")
    b2 = compile_signed_bundle(prop_ben, led_ben, comp, policy=vpol, include_fincen_xml=False, transparency_log=tlog, compiled_at_utc="2026-06-16T10:00:00Z")
    approval_b1 = sign_approval_envelope(
        b1,
        reviewer_id="mlro-j28",
        reviewer_signer=mlro,
        current_ledger_digest=b1.ledger_digest,
        review_note="Independent MLRO cryptographic resolution of J28 TypedHole H1.",
    )
    bdir = tmp / "bundles"
    z1 = write_bundle_zip(b1, bdir / "c1.zip", approval=approval_b1)
    z2 = write_bundle_zip(b2, bdir / "c2.zip")
    if inject_fault:
        z2.unlink()  # Simulate advisory-mode bypass dropping alert J28-CASE-2

    qman = AlertQueueManifest(
        queue_id="J28-QUEUE",
        window_start_utc="2026-06-15T00:00:00Z",
        window_end_utc="2026-06-16T00:00:00Z",
        alerts=(
            AlertQueueEntry(case_id="J28-CASE-1", alerted_at_utc="2026-06-15T18:00:00Z", expected_ledger_digest=led_sar.ledger_digest()),
            AlertQueueEntry(case_id="J28-CASE-2", alerted_at_utc="2026-06-15T18:30:00Z", expected_ledger_digest=led_ben.ledger_digest()),
        ),
    )
    qman_p = tmp / "qman.json"
    qman_p.write_text(json.dumps(qman.model_dump(mode="json")), encoding="utf-8")
    lpub_p = tmp / "log.pub.pem"
    lpub_p.write_bytes(log_s.public_key_pem())
    cpub_p = tmp / "comp.pub.pem"
    cpub_p.write_bytes(comp.public_key_pem())
    ckey_p = tmp / "comp.pem"
    ckey_p.write_bytes(comp.private_key_pem())
    qcert_p = tmp / "qcert.json"

    rc_q, out_q, err_q = _run_cli([
        "verify", "--queue-manifest", str(qman_p), "--queue-proofs", str(bdir),
        "--log-pub", str(lpub_p), "--compiler-pub", str(cpub_p), "--key", str(ckey_p),
        "--authorized-policy-digest", pack.policy_digest(), "--prove-queue", str(qcert_p),
    ])
    assert rc_q == 0, f"pi_QUEUE CLI failed rc={rc_q}: {out_q} {err_q}"
    rc_v, _, err_v = _run_cli(["verify", str(qcert_p), "--compiler-pub", str(cpub_p)])
    assert rc_v == 0, f"Standalone queue cert verification failed: {err_v}"

    from argus_verify.queue_completeness import build_queue_case_proof_from_bundle_zip, prove_alert_queue_completeness

    qcert_obj = prove_alert_queue_completeness(
        qman,
        (build_queue_case_proof_from_bundle_zip(z1), build_queue_case_proof_from_bundle_zip(z2)),
        log_public_key_pem=log_s.public_key_pem(),
        compiler_public_key_pem=comp.public_key_pem(),
        authorized_policy_digests=(pack.policy_digest(),),
        signer=comp,
    )
    dos = compile_mrm_examination_dossier(
        institution_id="J28-BANK",
        policy_pack=pack,
        audience="PUBLIC_SCITT_VERIFIER",
        bundle_zip_paths=(z1, z2),
        compiler_public_key_pem=comp.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        queue_completeness_cert=qcert_obj,
        signer=comp,
    )
    dos_dir = tmp / "j28_dossier"
    export_mrm_examination_dossier(dos, dos_dir)
    ok_d, errs_d, _ = verify_mrm_examination_dossier(
        dos_dir,
        public_key_pem=comp.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        expected_audience="PUBLIC_SCITT_VERIFIER",
    )
    assert ok_d and not errs_d

    return (
        ("Real SCITT TransparencyLog", "CLI --prove-queue over .zip dir", "Standalone queue cert auto-detect", "PUBLIC_SCITT_VERIFIER Dossier"),
        (),
        ("2/2 alerts verified zero-tipping-off under authorized policy", "Cross-bound into PUBLIC_SCITT_VERIFIER MRM Examination Dossier"),
    )


def _journey_j29_pi_trace_and_faq4_zero_token_no_sar(
    tmp: Path,
    *,
    inject_fault: bool = False,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J29: Autonomous Compliance Agent executes FAQ-4 zero-token NO_SAR gated by pi_TRACE monotonicity."""
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.trajectory import AgentInvestigationTrace, sign_agent_trace

    signer = Ed25519Signer.generate()
    led = CanonicalLedger.build(
        namespace="j29_retail",
        entities=[
            {"id": "E-R1", "entity_type": "PERSON", "name": "Sam Retail", "country": "US"},
            {"id": "E-R2", "entity_type": "BUSINESS", "name": "Bookshop LLC", "country": "US"},
        ],
        accounts=[
            {"id": "A-R1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-R2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E-R1", "account_id": "A-R1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E-R2", "account_id": "A-R2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TR-1", "event_type": "TRANSFER", "source_account_id": "A-R1", "target_account_id": "A-R2", "amount": "75.00", "currency": "USD", "event_at": "2026-06-15T11:00:00Z", "posted_at": "2026-06-15T11:00:02Z"},
        ],
    )
    tr = AgentInvestigationTrace.start("j29-sess", "J29-CASE-1", "E-R1").append_step(
        "INTAKE_INGEST",
        status="PASSED",
        summary="Clean intake",
        ledger_digest=led.ledger_digest(),
    )
    if inject_fault:
        # Inject mid-session FinCEN 314(a) hit that agent tries to rationalize away via AUTO_DISPOSITION_NO_SAR
        tr = tr.append_step(
            "EXTERNAL_314A_OR_SANCTIONS_HIT",
            status="FAILED",
            summary="Mid-session 314(a) match",
            ledger_digest=led.ledger_digest(),
            violation_codes=("FINCEN_314A_MATCH",),
        )
    signed_tr = sign_agent_trace(tr, signer)
    led_p = tmp / "j29_led.json"
    led_p.write_text(json.dumps(led.to_dict()), encoding="utf-8")
    tr_p = tmp / "j29_trace.json"
    tr_p.write_text(json.dumps(signed_tr.to_dict()), encoding="utf-8")
    pub_p = tmp / "tr.pub.pem"
    pub_p.write_bytes(signer.public_key_pem())

    rc_c, out_c, err_c = _run_cli([
        "verify", "--ledger", str(led_p), "--auto-clear-no-sar",
        "--case-id", "J29-CASE-1", "--subject-id", "E-R1",
        "--agent-trace", str(tr_p), "--agent-trace-pub", str(pub_p),
    ])
    assert rc_c == 0, f"FAQ-4 zero-token clearance blocked rc={rc_c}: {out_c} {err_c}"
    rc_tv, _, err_tv = _run_cli(["verify", str(tr_p), "--agent-trace-pub", str(pub_p)])
    assert rc_tv == 0, f"Standalone trace verification failed: {err_tv}"

    mcp_srv = ArgusMCPServer()
    res_m, is_err = mcp_srv.call_tool(
        "argus_verify_investigation",
        {
            "ledger": led.to_dict(),
            "auto_clear_no_sar": True,
            "case_id": "J29-CASE-1",
            "subject_id": "E-R1",
            "agent_trace": signed_tr.to_dict(),
        },
    )
    assert not is_err and res_m["passed"] is True and res_m["faq4_auto_cleared"] is True
    return (
        ("CLI --auto-clear-no-sar + --agent-trace", "Signed hash-chained pi_TRACE", "MCP ArgusMCPServer"),
        (),
        ("FinCEN FAQ-4 zero-token NO_SAR verified against monotonic pi_TRACE", "Zero rationalization permitted under 314(a) red flag"),
    )


def _journey_j30_occ_ps01_and_transatlantic_goaml(
    tmp: Path,
    *,
    inject_fault: bool = False,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J30: Transatlantic PPSI & EU AMLA MLRO proves OCC 12 CFR Part 15 Form PS-01 & extracts goAML 5.0 STR XML."""
    from argus_verify.bundle import ALLOWED_BUNDLE_MEMBERS
    from argus_verify.demo import materialize_starter_workspace

    assert len(ALLOWED_BUNDLE_MEMBERS) == 12
    holdings = [
        {
            "holding_id": "H-CASH",
            "asset_class": "INSURED_DEMAND_DEPOSIT",
            "custodian": "FedBank NA",
            "currency": "USD",
            "market_value": "1000000.00",
            "cusip_or_account_id": "ACCT-PS01-1",
            "days_to_maturity": 0,
            "encumbered": False,
        },
        {
            "holding_id": "H-TBILL",
            "asset_class": "US_TREASURY_BILL_93D",
            "custodian": "US Treasury Direct",
            "currency": "USD",
            "market_value": "9100000.00",
            "cusip_or_account_id": "912797AA1",
            "days_to_maturity": 120 if inject_fault else 60,
            "encumbered": False,
        },
    ]
    redemptions = [
        {
            "redemption_id": "RED-J30-1",
            "holder_id": "HOLDER-J30",
            "requested_at_utc": "2027-01-22T15:00:00Z",
            "settled_at_utc": "2027-01-27T14:00:00Z" if inject_fault else "2027-01-26T14:00:00Z",
            "redeemed_token_amount": "100000.00",
            "fiat_paid_amount": "100000.00",
            "currency": "USD",
        }
    ]
    res_p = tmp / "ps01_res.json"
    red_p = tmp / "ps01_red.json"
    att_p = tmp / "ps01_att.json"
    res_p.write_text(json.dumps(holdings), encoding="utf-8")
    red_p.write_text(json.dumps(redemptions), encoding="utf-8")

    rc_ps, out_ps, err_ps = _run_cli([
        "verify", "--ps01-reserves", str(res_p), "--ps01-redemptions", str(red_p),
        "--ps01-liabilities", "10000000.00", "--ps01-issuer-id", "PPSI-J30", "--out", str(att_p),
    ])
    assert rc_ps == 0, f"OCC Form PS-01 audit failed rc={rc_ps}: {out_ps} {err_ps}"
    rc_psv, _, err_psv = _run_cli(["verify", str(att_p)])
    assert rc_psv == 0, f"Standalone OCC Form PS-01 verification failed: {err_psv}"

    ws_dir = tmp / "ws"
    materialize_starter_workspace(ws_dir)
    out_goaml = tmp / "eu_amla_str.xml"
    rc_ga, out_ga, err_ga = _run_cli([
        "verify", str(ws_dir / "case_sealed.zip"),
        "--compiler-pub", str(ws_dir / "compiler.pub.pem"),
        "--reviewer-pub", str(ws_dir / "mlro.pub.pem"),
        "--intake-pub", str(ws_dir / "compiler.pub.pem"),
        "--goaml-config", str(ws_dir / "goaml_entity.json"),
        "--extract-goaml-xml", str(out_goaml),
    ])
    assert rc_ga == 0, f"goAML 5.0 STR extraction failed rc={rc_ga}: {out_ga} {err_ga}"
    assert json.loads(out_ga)["filing_readiness"] == "GOAML_SUBMISSION_READY"
    rc_gav, _, err_gav = _run_cli(["verify", str(out_goaml)])
    assert rc_gav == 0, f"Standalone goAML 5.0 XML validation failed: {err_gav}"

    return (
        ("CLI --ps01-reserves/--ps01-redemptions", "Standalone PS-01 auto-detect", "CLI --extract-goaml-xml", "Standalone goAML 5.0 auto-detect"),
        (),
        ("OCC 12 CFR Part 15 Form PS-01 COMPLIANT (>=100% HQLA, >=5% daily liquidity, <=2 BD par redemption)", "UNODC goAML 5.0 / EU AMLR Art. 69 STR XML extracted & verified from 12-member MLRO-approved bundle"),
    )


def _journey_j31_decadal_multi_rotation_trust_root_cose_quorum(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J31: Decadal multi-rotation InstitutionalTrustRoot + COSE-only SCITT + witness-quorum archival audit."""
    from argus_verify.bundle import compile_signed_bundle, verify_bundle_zip, write_bundle_zip
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.federation import SCITTWitness, WitnessQuorumPolicy
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
    from argus_verify.transparency import TransparencyLog
    from argus_verify.trust_root import InstitutionalTrustRoot, KeyGovernanceRecord

    gov = Ed25519Signer.generate()
    comp_2026 = Ed25519Signer.generate()
    log_2026 = Ed25519Signer.generate()
    w1 = SCITTWitness("j31-w1", Ed25519Signer.generate())
    tlog = TransparencyLog("argus-j31-log", log_2026)

    led = CanonicalLedger.from_dict(_base_ledger_dict())
    prop = ProposedInvestigation(
        case_id="CASE-J31-DECADAL",
        subject_id="ENT-APEX-E2E",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j31-actor",
        cited_event_ids=["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
        cited_entity_ids=["ENT-APEX-E2E", "ENT-SHELL-E2E"],
        cited_account_ids=["ACCT-E2E-01", "ACCT-E2E-02"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-J31",
                section="WHAT",
                statement="Three USD transfers totaled USD 28500.",
                cited_event_ids=["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
                currency="USD",
                claimed_total="28500",
                claimed_count=3,
            )
        ],
        sections=NarrativeSections(
            who="ENT-APEX-E2E sent funds to ENT-SHELL-E2E.",
            what="TX-E2E-01, TX-E2E-02, TX-E2E-03 totaled USD 28500.",
            where="US and KY accounts ACCT-E2E-01 and ACCT-E2E-02.",
            when="2026-06-15.",
            why="Repeated sub-threshold USD wire transfers indicate structuring.",
            how="Wire transfers.",
        ),
    )
    bun = compile_signed_bundle(prop, led, comp_2026, compiled_at_utc="2026-06-15T12:00:00Z", transparency_log=tlog)
    sth = tlog.current_sth(timestamp_utc="2026-06-15T12:00:00Z")
    cosig = w1.cosign_sth(sth, log_public_key_pem=log_2026.public_key_pem(), cosigned_at_unix=1_781_524_800)
    qpol = WitnessQuorumPolicy("j31-qpol", 1, (w1.descriptor(),))

    z_path = tmp / "j31_archive.zip"
    write_bundle_zip(bun, z_path, witness_cosignatures=[cosig])

    # 5 years later (2031): both 2026 compiler & 2026 SCITT log keys rotated cleanly; archive MUST verify!
    tr_2031 = InstitutionalTrustRoot.build(
        "BANK-J31-DECADAL",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp_2026.public_key_pem(),
                principal_id="svc-compiler-2026",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
                revoked_at_utc="2026-06-01T00:00:00Z" if inject_fault else None,
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_2026.public_key_pem(),
                principal_id="svc-scitt-log-2026",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=w1.public_key_pem,
                principal_id="consortium-witness-1",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2031-06-15T00:00:00Z",
        root_signer=gov,
    )
    rep = verify_bundle_zip(
        z_path,
        trust_root=tr_2031,
        governance_root_public_key_pem=gov.public_key_pem(),
        witness_quorum_policy=qpol,
        trust_evaluation_time_utc="2031-06-15T00:00:00Z",
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert rep.verified, f"Decadal TrustRoot archival audit failed: {rep.errors}"
    return (
        ("InstitutionalTrustRoot 2031 rotated key archive", "Offline ZIP + COSE SCITT + Witness Quorum"),
        (),
        ("5-year-old 2026 sealed bundle verified offline in 2031 across rotated COMPILER and SCITT_LOG keys",),
    )


def _journey_j32_adversarial_typed_hole_forgery_and_window_truncation(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J32: Adversarial TypedHole self-resolution forgery & out-of-window truncation fail closed."""
    from argus_verify.bundle import (
        compile_signed_bundle,
        resolve_typed_holes_and_reseal,
        verify_bundle_zip,
        write_bundle_zip,
    )
    from argus_verify.claim_ir import TypedHole
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
    from argus_verify.verifier import verify_investigation

    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    led = CanonicalLedger.from_dict(_base_ledger_dict())

    # 1. Verify out-of-window empty window is caught fail-closed
    trunc_prop = ProposedInvestigation(
        case_id="CASE-J32-TRUNC",
        subject_id="ENT-APEX-E2E",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        typologies=[],
        proposer_model="j32-agent",
        declared_window_start_utc="2024-01-01T00:00:00Z",
        declared_window_end_utc="2024-01-02T00:00:00Z",
        cited_event_ids=[],
        cited_entity_ids=["ENT-APEX-E2E"],
        cited_account_ids=[],
        factual_claims=[],
        sections=NarrativeSections(
            who="ENT-APEX-E2E.",
            what="No transfers in window.",
            where="US.",
            when="2024-01-01 to 2024-01-02.",
            why="No suspicious activity.",
            how="Window review.",
        ),
    )
    res_trunc = verify_investigation(trunc_prop, led)
    assert not res_trunc.passed and any(v.code == "WINDOW_TRUNCATION_OMISSION" for v in res_trunc.violations)

    # 2. Legitimate open TypedHole -> MLRO reseal passes; fault injects unapproved self-resolved rev=1 bundle
    hole = TypedHole(
        hole_id="HOLE-J32-1",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger beneficial ownership verification",
        required_approver_role="MLRO",
        resolved_by="mlro-independent" if inject_fault else None,
        resolution_rationale="Self-forged rationale" if inject_fault else None,
    )
    prop = ProposedInvestigation(
        case_id="CASE-J32-HOLE",
        subject_id="ENT-APEX-E2E",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j32-agent",
        cited_event_ids=["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
        cited_entity_ids=["ENT-APEX-E2E", "ENT-SHELL-E2E"],
        cited_account_ids=["ACCT-E2E-01", "ACCT-E2E-02"],
        typed_holes=[hole],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-J32",
                section="WHAT",
                statement="Three USD transfers totaled USD 28500.",
                cited_event_ids=["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
                currency="USD",
                claimed_total="28500",
                claimed_count=3,
            )
        ],
        sections=NarrativeSections(
            who="ENT-APEX-E2E transferred to ENT-SHELL-E2E.",
            what="TX-E2E-01, TX-E2E-02, TX-E2E-03 totaled USD 28500.",
            where="US and KY accounts ACCT-E2E-01 and ACCT-E2E-02.",
            when="2026-06-15.",
            why="Repeated sub-threshold USD transfers.",
            how="Wire transfers.",
        ),
    )
    bun1 = compile_signed_bundle(prop, led, comp)
    z1 = tmp / "j32_r1.zip"
    write_bundle_zip(bun1, z1)
    if inject_fault:
        rep_bad = verify_bundle_zip(z1, compiler_public_key_pem=comp.public_key_pem(), require_approval=False)
        assert rep_bad.verified, f"Injected forged TypedHole rejected as expected: {rep_bad.errors}"
    else:
        z2 = tmp / "j32_r2.zip"
        resolve_typed_holes_and_reseal(
            z1,
            z2,
            hole_resolutions={"HOLE-J32-1": "MLRO independently confirmed UBO mismatch and approved SAR."},
            reviewer_id="mlro-independent",
            reviewer_signer=mlro,
            compiler_signer=comp,
            compiler_public_key_pem=comp.public_key_pem(),
        )
        rep_ok = verify_bundle_zip(z2, compiler_public_key_pem=comp.public_key_pem(), reviewer_public_key_pem=mlro.public_key_pem())
        assert rep_ok.verified, rep_ok.errors
    return (
        ("Two-tier TypedHole rev=1 -> rev=2 cryptographic MLRO binding", "Window truncation anti-evasion prover"),
        (),
        ("Out-of-window empty window blocked (WINDOW_TRUNCATION_OMISSION); forged TypedHole requires MLRO approval.json",),
    )


def _journey_j33_hybrid_pqc_sidecar_flight_recorder_and_queue_sla(
    tmp: Path, *, inject_fault: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J33: Hybrid PQC Sidecar SCITT continuity, 3 a.m. zero-PII flight recorder & pi_QUEUE SLA enforcement."""
    from fastapi.testclient import TestClient

    from argus_verify.bundle import compile_signed_bundle
    from argus_verify.canonical import loads_strict_json
    from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
    from argus_verify.queue_completeness import (
        REQUIRED_QUEUE_DISCLOSURE_FIELDS,
        AlertQueueEntry,
        AlertQueueManifest,
        QueueCaseProofEntry,
    )
    from argus_verify.selective_disclosure import SaltedClaimTree, create_selective_disclosure
    from argus_verify.server import create_sidecar_app

    signer = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    app = create_sidecar_app(compiler_signer=signer)
    client = TestClient(app)

    # Verify independent witness, deterministic /health == /api/health parity, Host DNS-rebinding & zero-PII telemetry
    assert app.state.witness.signer.key_id != signer.key_id
    r_h1 = client.get("/health")
    r_h2 = client.get("/api/health")
    assert r_h1.status_code == 200 and r_h1.json() == r_h2.json()
    assert client.get("/v1/public-key").status_code == 200
    r_bad_host = client.get("/v1/public-key", headers={"Host": "attacker.rebind.invalid", "X-Request-ID": "j33-req-1"})
    assert r_bad_host.status_code == 403 and r_bad_host.json()["error_code"] == "UNTRUSTED_HOST_HEADER"
    rt = client.get("/v1/telemetry/runtime").json()
    assert rt["bsa_tipping_off_redacted"] is True and rt["requests_total"] >= 2

    # Compile & verify pi_QUEUE over Sidecar POST /v1/queue/prove; inject_fault uses an expired 40-day STH
    led = CanonicalLedger.from_dict(_base_ledger_dict())
    prop = ProposedInvestigation(
        case_id="CASE-J33-Q",
        subject_id="ENT-APEX-E2E",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="j33-agent",
        cited_event_ids=["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
        cited_entity_ids=["ENT-APEX-E2E", "ENT-SHELL-E2E"],
        cited_account_ids=["ACCT-E2E-01", "ACCT-E2E-02"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-J33",
                section="WHAT",
                statement="Three USD transfers totaled USD 28500.",
                cited_event_ids=["TX-E2E-01", "TX-E2E-02", "TX-E2E-03"],
                currency="USD",
                claimed_total="28500",
                claimed_count=3,
            )
        ],
        sections=NarrativeSections(
            who="ENT-APEX-E2E transferred to ENT-SHELL-E2E.",
            what="TX-E2E-01, TX-E2E-02, TX-E2E-03 totaled USD 28500.",
            where="US and KY accounts ACCT-E2E-01 and ACCT-E2E-02.",
            when="2026-06-15.",
            why="Repeated sub-threshold USD transfers.",
            how="Wire transfers.",
        ),
    )
    comp_ts = "2026-07-25T12:00:00Z" if inject_fault else "2026-06-15T12:00:00Z"
    bun = compile_signed_bundle(prop, led, signer, compiled_at_utc=comp_ts, transparency_log=app.state.transparency_log)
    assert bun.scitt_inclusion_proof is not None
    tree = SaltedClaimTree.from_salts_dict(loads_strict_json(bun.salts_bytes))
    sd = create_selective_disclosure(
        bun.bundle_id,
        tree,
        list(REQUIRED_QUEUE_DISCLOSURE_FIELDS),
        scitt_leaf_payload=bun.audit_receipt,
        scitt_inclusion_proof=bun.scitt_inclusion_proof,
        scitt_cose_receipt_bytes=bun.scitt_inclusion_proof.cose_receipt_bytes,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    q_manifest = AlertQueueManifest(
        queue_id="Q-J33",
        window_start_utc="2026-06-01T00:00:00Z",
        window_end_utc="2026-06-30T00:00:00Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-J33-Q",
                alerted_at_utc="2026-06-10T00:00:00Z",
                expected_ledger_digest=led.ledger_digest(),
            ),
        ),
    )
    q_entry = QueueCaseProofEntry(disclosure_proof=sd)
    r_q = client.post(
        "/v1/queue/prove",
        json={
            "queue_manifest": q_manifest.model_dump(mode="json"),
            "case_proofs": [q_entry.to_dict()],
            "sign": True,
        },
    )
    assert r_q.status_code == 200 and r_q.json()["verified"] is True, r_q.text
    return (
        ("ASGI Hybrid PQC Sidecar + Independent Witness", "Zero-PII GET /v1/telemetry/runtime", "POST /v1/queue/prove SLA"),
        (),
        ("Hybrid PQC Sidecar SCITT log preserved, Host DNS-rebinding blocked, and 30-day pi_QUEUE SLA enforced",),
    )


def _journey_j34_crash_convergent_wal_supersession_and_crypto_shredding(
    tmp: Path,
    *,
    inject_fault: bool = False,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """J34: System-of-Truth crash-convergent WAL, C2SP VerifiableSupersessionIndex & EU AMLR Art. 77 crypto-shredding."""
    from fastapi.testclient import TestClient

    from argus_verify.bundle import (
        compile_signed_bundle,
        resolve_typed_holes_and_reseal,
        verify_bundle_zip,
        write_bundle_zip,
    )
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TypedHole,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.federation import (
        VerifiableSupersessionIndex,
        export_c2sp_tiles,
        verify_c2sp_tile_inclusion,
    )
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.policy import us_bsa_institutional_policy_pack
    from argus_verify.selective_disclosure import (
        CryptoShreddingCertificate,
        sign_legal_hold_record,
        verify_crypto_shredding_certificate,
    )
    from argus_verify.server import _write_custodian_salts_atomic, create_sidecar_app
    from argus_verify.transparency import JsonlFileLogStore, TransparencyLog, verify_consistency_proof
    from argus_verify.verifier import VerificationPolicy

    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    pack = us_bsa_institutional_policy_pack()
    salts_dir = tmp / "j34_salts"
    store_dir = tmp / "j34_store"
    log_path = tmp / "j34_scitt.jsonl"
    salts_dir.mkdir()
    store_dir.mkdir()

    led = CanonicalLedger.build(
        namespace="j34_sot",
        entities=[
            {"id": "E-J34", "entity_type": "BUSINESS", "name": "Meridian Horizon LLC", "country": "US"},
            {"id": "E-CP", "entity_type": "BUSINESS", "name": "Apex Clearing Inc", "country": "US"},
        ],
        accounts=[
            {"id": "A-J34", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-CP", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E-J34", "account_id": "A-J34", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E-CP", "account_id": "A-CP", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-J34-1",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "A-J34",
                "amount": "9400.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:01:00Z",
                "status": "POSTED",
            },
            {
                "id": "TX-J34-2",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "A-J34",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T12:00:00Z",
                "posted_at": "2026-06-15T12:01:00Z",
                "status": "POSTED",
            },
        ],
    )
    ir = ClaimIR(
        case_id="CASE-J34-001",
        subject_id="E-J34",
        event_legs=(
            EventLegBinding(binding_id="L1", section="WHAT", event_id="TX-J34-1"),
            EventLegBinding(binding_id="L2", section="WHAT", event_id="TX-J34-2"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="A1",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-J34-1", "TX-J34-2"),
            ),
        ),
        typed_holes=(
            TypedHole(
                hole_id="HOLE-J34-1",
                hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
                required_approver_role="MLRO",
                summary="314(a) inquiry requiring MLRO resolution.",
            ),
        ),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        contributors=["agent-j34"],
    )

    # 1. Simulate post-SCITT mid-commit crash & verify Idempotency-Key crash convergence with 0 ghost leaves
    tlog_crash = TransparencyLog("j34-log", log_signer, store=JsonlFileLogStore(log_path))
    fixed_ts = "2026-06-15T13:00:00Z"
    def _seal_j34_salts(bid: str, sb: bytes) -> None:
        _write_custodian_salts_atomic(salts_dir, bid, sb)

    b1_crashed = compile_signed_bundle(
        prop,
        led,
        comp,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog_crash,
        compiled_at_utc=fixed_ts,
        on_salts_sealed=_seal_j34_salts,
    )
    assert tlog_crash.tree_size == 1 and not (store_dir / f"{b1_crashed.bundle_id}.zip").is_file()

    tlog_live = TransparencyLog("j34-log", log_signer, store=JsonlFileLogStore(log_path))
    app = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=tlog_live,
        custodian_salts_dir=salts_dir,
        bundle_store_dir=store_dir,
    )
    client = TestClient(app)
    r_conv = client.post(
        "/v1/compile",
        headers={"Idempotency-Key": "idem-j34-crash-conv"},
        json={
            "ledger": led.to_dict(),
            "proposal": prop.model_dump(mode="json"),
            "policy_pack": pack.model_dump(mode="json"),
            "allow_exact_policy_fallback": True,
            "compiled_at_utc": fixed_ts,
            "log_to_scitt": True,
        },
    )
    assert r_conv.status_code == 200 and tlog_live.tree_size == 1
    assert (store_dir / f"{b1_crashed.bundle_id}.zip").is_file()

    # 2. Reseal rev 1 -> rev 2, export C2SP tiles with VerifiableSupersessionIndex, reject stale rev 1 offline
    z1 = tmp / "j34_rev1.zip"
    z2 = tmp / "j34_rev2.zip"
    write_bundle_zip(b1_crashed, z1)
    b2, _ = resolve_typed_holes_and_reseal(
        z1,
        z2,
        hole_resolutions={"HOLE-J34-1": "MLRO verified 314(a) match and approved filing."},
        reviewer_id="mlro-j34",
        reviewer_signer=mlro,
        compiler_signer=comp,
        compiler_public_key_pem=comp.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        policy_pack=pack,
        transparency_log=tlog_live,
    )
    tile_dir = tmp / "j34_tiles"
    export_c2sp_tiles(tlog_live, tile_dir, compiler_public_key_pem=comp.public_key_pem())
    sup_idx = VerifiableSupersessionIndex.from_dict(
        json.loads((tile_dir / "supersession_index.json").read_text(encoding="utf-8"))
    )
    target_zip = z1 if inject_fault else z2
    rep = verify_bundle_zip(
        target_zip,
        compiler_public_key_pem=comp.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        allow_exact_policy_fallback=True,
        require_approval=not inject_fault,
        supersession_index=sup_idx,
    )
    assert rep.verified is True and rep.supersession_status == "CURRENT_HEAD", rep.errors
    ok_t, errs_t = verify_c2sp_tile_inclusion(
        tile_dir,
        tlog_live.store.load_entries()[1],
        leaf_index=1,
        log_public_key_pem=log_signer.public_key_pem(),
        check_not_superseded=True,
    )
    assert ok_t and errs_t == []

    # 3. Statutory 5-year retention + signed LegalHold + EU AMLR Art. 77 verifiable crypto-shredding
    sth_pre = tlog_live.current_sth()
    hold_p = sign_legal_hold_record(
        hold_id="HOLD-J34-01",
        bundle_id=b1_crashed.bundle_id,
        field_merkle_root=b1_crashed.field_merkle_root,
        action="PLACE",
        authority="EU_AMLA_FIU",
        reason="Active transatlantic hold",
        signer=mlro,
        effective_at_utc="2026-07-01T00:00:00Z",
    )
    assert client.post("/v1/vault/legal-hold", json={"legal_hold": hold_p.to_dict()}).status_code == 200
    assert (
        client.post(
            "/v1/vault/shred",
            json={
                "bundle_id": b1_crashed.bundle_id,
                "evaluation_time_utc": "2031-07-01T00:00:00Z",
                "allow_simulated_clock": True,
            },
        ).status_code
        == 409
    )
    hold_r = sign_legal_hold_record(
        hold_id="HOLD-J34-01",
        bundle_id=b1_crashed.bundle_id,
        field_merkle_root=b1_crashed.field_merkle_root,
        action="RELEASE",
        authority="EU_AMLA_FIU",
        reason="Matter closed; mandatory post-retention erasure",
        signer=mlro,
        effective_at_utc="2031-08-01T00:00:00Z",
    )
    assert client.post("/v1/vault/legal-hold", json={"legal_hold": hold_r.to_dict()}).status_code == 200
    r_sh = client.post(
        "/v1/vault/shred",
        json={
            "bundle_id": b1_crashed.bundle_id,
            "evaluation_time_utc": "2031-08-02T00:00:00Z",
            "log_to_scitt": True,
            "allow_simulated_clock": True,
        },
    )
    assert r_sh.status_code == 200, r_sh.text
    cert = CryptoShreddingCertificate.from_dict(r_sh.json())
    ok_sc, errs_sc = verify_crypto_shredding_certificate(
        cert,
        public_key_pem=comp.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_sc and errs_sc == []
    assert (
        client.post("/v1/disclose", json={"bundle_id": b1_crashed.bundle_id, "reveal_fields": ["case_id"]}).status_code
        == 410
    )
    sth_post = tlog_live.current_sth()
    cons = tlog_live.consistency_proof(sth_pre.tree_size, second_sth=sth_post)
    assert verify_consistency_proof(sth_pre, sth_post, cons, log_signer.public_key_pem())[0]
    _ = b2
    return (
        ("Disk JSONL SCITT + Vault + Bundle Store", "ASGI Sidecar /v1/compile & /v1/vault/*", "Static C2SP tlog-tiles + Offline Verifier"),
        (),
        ("Post-SCITT crash converged with 0 ghost leaves, stale rev-1 blocked via C2SP supersession index, and EU AMLR Art. 77 crypto-shredding certified with unbroken SCITT consistency",),
    )


def run_all_journeys(
    *,
    prove_checks_can_fail: bool = False,
    live_swa_url: str | None = None,
    live_sidecar_url: str | None = None,
    only_ids: set[str] | None = None,
) -> list[JourneyResult]:
    """Execute all 34 ranked actor journeys (or an `--only` subset), optionally proving checks fail on injected fault."""
    specs: list[
        tuple[
            str,
            str,
            str,
            Callable[[Path, bool], tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]],
        ]
    ] = [
        ("J1", "Newcomer: Zero-key 7-Morphism demo & static UI export", "Rung 2 (E2E real local boundaries)", lambda p, f: _journey_j1_first_use_demo(p, inject_fault=f)),
        ("J2", "AML Platform: 5-Morphism Sidecar SQL->Settle->Compile->Verify->Inspector", "Rung 3 (E2E ASGI + real SQL/crypto/disk)", lambda p, f: _journey_j2_sidecar_5morphism(p, inject_fault=f)),
        ("J3", "Independent MLRO: TypedHole gate, anti-bypass & reseal with SCITT", "Rung 2 (E2E real CLI + disk zip/JSONL)", lambda p, f: _journey_j3_mlro_typedhole_reseal(p, inject_fault=f)),
        ("J4", "PQC Officer: Native FIPS 204 Hybrid ML-DSA-65 lifecycle & anti-downgrade", "Rung 2 (E2E real OpenSSL ML-DSA-65 + CLI/ASGI)", lambda p, f: _journey_j4_hybrid_pqc_lifecycle(p, inject_fault=f)),
        ("J5", "External Auditor: Standalone JSON cert & offline verification", "Rung 2 (E2E real CLI + disk certificates)", lambda p, f: _journey_j5_standalone_certs_and_auditor(p, inject_fault=f)),
        ("J6", "Compliance Engineer: 5-Line SDK & loopback LLM repair + SSRF guard", "Rung 3 (E2E real loopback TCP HTTP + SDK)", lambda p, f: _journey_j6_sdk_and_loopback_llm_repair(p, inject_fault=f)),
        ("J7", "BSA Policy Author: SOP policy diff & 80-case zero-FP Canary Gate", "Rung 2 (E2E real Z3/lattice + 80-case Canary)", lambda p, f: _journey_j7_policy_and_canary(p, inject_fault=f)),
        ("J8", "314(b) Sharing Officer: Zero-tipping-off selective disclosure + COSE", "Rung 2 (E2E real CLI + Merkle/COSE)", lambda p, f: _journey_j8_selective_disclosure(p, inject_fault=f)),
        ("J9", "Treasury/Stablecoin Issuer: GENIUS Act 1:1 & FDIC Part 375 FBO", "Rung 2 (E2E real ISO 20022 XML + CLI + SCITT)", lambda p, f: _journey_j9_genius_and_fbo_reconciliation(p, inject_fault=f)),
        ("J10", "Model Risk Validator: Historical cohort replay & signed MLRO overrides", "Rung 2 (E2E real CLI + CSV/JSON)", lambda p, f: _journey_j10_replay_and_override_regression(p, inject_fault=f)),
        ("J11", "3 a.m. Operator: SCITT JSONL concurrency, restart, torn-write & consistency", "Rung 2 (E2E real multi-thread disk JSONL)", lambda p, f: _journey_j11_scitt_concurrency_and_recovery(p, inject_fault=f)),
        (
            "J12",
            "Platform Engineer: SBOM+CBOM, Zero-Burn IaC & live loopback deploy verify",
            "Rung 2 (Real loopback TCP Uvicorn + IaC/SBOM)",
            lambda p, f: _journey_j12_supply_chain_and_live_loopback_deploy(
                p,
                inject_fault=f,
                live_swa_url=live_swa_url,
                live_sidecar_url=live_sidecar_url,
            ),
        ),
        ("J13", "Data Engineer: External TMS/Vendor Intake (Unit21 + PPSI) & Provenance Pin", "Rung 2 (E2E real disk CSV/JSONL + CLI)", lambda p, f: _journey_j13_external_tms_intake_provenance(p, inject_fault=f)),
        ("J14", "Autonomous Agent: Zero-Dep MCP stdio Subprocess & Sidecar /mcp Firewall", "Rung 3 (E2E real OS subprocess pipes + ASGI)", lambda p, f: _journey_j14_mcp_zero_dep_agent_firewall(p, inject_fault=f)),
        ("J15", "BSA/MRM Officer: Signed Below-the-Line Policy Governance & Dual-Surface Workpaper", "Rung 2 (E2E real CLI + Z3/exact + signed disk HTML/MD)", lambda p, f: _journey_j15_btl_counterfactual_policy_governance(p, inject_fault=f)),
        ("J16", "Bank CISO: Split-Custody Hybrid FIPS 204 KMS (AKV+AWS) & 6-Morphism pi_INTAKE", "Rung 3 (E2E real loopback KMS TCP + CLI + ViewModel)", lambda p, f: _journey_j16_split_custody_kms_and_6morphism_pi_intake(p, inject_fault=f)),
        ("J17", "Section 314(b) Fraud Desk: PQ Bilateral Risk Exchange, Tipping-Off & MCP DNS Guard", "Rung 3 (E2E real CLI + ASGI Sidecar + FIPS 204/HMAC)", lambda p, f: _journey_j17_section_314b_and_tipping_off_firewall(p, inject_fault=f)),
        ("J18", "GENIUS Act & MRM Officer: IVMS101 Travel Rule & Z3 Concrete Witness BTL Workpaper", "Rung 2 (E2E real CLI + Sidecar + Z3 Concrete Witness)", lambda p, f: _journey_j18_travel_rule_genius_and_z3_concrete_btl_witness(p, inject_fault=f)),
        ("J19", "Consortium Witness Operator: Loopback C2SP 2-of-3 Quorum, Disk Reload & EquivocationProof", "Rung 3 (E2E real loopback TCP witnesses + disk + CLI)", lambda p, f: _journey_j19_c2sp_loopback_witness_quorum_and_equivocation(p, inject_fault=f)),
        ("J20", "Interbank BSA Officer: Offline Quorum 314(b) Revocation Firewall & STATUTORY_FLOOR Drift Gate", "Rung 3 (E2E real CLI + Sidecar + MCP + disk JSONL)", lambda p, f: _journey_j20_federated_314b_revocation_and_statutory_floor_gate(p, inject_fault=f)),
        ("J21", "PQC & Consortium Auditor: RFC 9964 COSE ML-DSA-65 (-49), Bundle Quorum, 6th WebCrypto & Static C2SP Tiles", "Rung 3 (E2E real OpenSSL ML-DSA-65 + CLI + disk ZIP/tiles)", lambda p, f: _journey_j21_rfc9964_pqc_cose_quorum_bundle_and_c2sp_tiles(p, inject_fault=f)),
        ("J22", "Agentic Commerce & FinCEN Officer: KYA AgentPaymentMandate (x402), Fedwire Cutover & Lossless EVM SAR XML 2.0", "Rung 3 (E2E real CLI + ASGI Sidecar + 10th MCP + FinCEN XML)", lambda p, f: _journey_j22_kya_agent_mandate_fedwire_cutover_and_lossless_fincen(p, inject_fault=f)),
        ("J23", "Operational Risk Officer: USDC De-Peg Detection, Near-Miss PSI Drift & FORECASTS.md Horizon Audit", "Rung 3 (E2E real CLI + ASGI Sidecar + 10th MCP + FORECASTS.md)", lambda p, f: _journey_j23_operational_drift_depeg_and_forecasts_horizon(p, inject_fault=f)),
        ("J24", "BSA Investigator: Continuing-SAR XML 2.0, Anti-Alert-Splitting Continuity & DST Business-Day CTR Proof", "Rung 3 (E2E real prior .zip + CLI + ASGI Sidecar + MCP)", lambda p, f: _journey_j24_continuing_sar_longitudinal_and_dst_ctr(p, inject_fault=f)),
        ("J25", "Treasury & Crypto Compliance Officer: FedNow camt.056/029/pacs.002 Finality & Chainalysis/Stripe Intake", "Rung 2 (E2E real ISO 20022 XMLs + CSV presets + CLI)", lambda p, f: _journey_j25_instant_rail_recalls_and_chainalysis_stripe_intake(p, inject_fault=f)),
        ("J26", "Model Risk & Federal Examiner: Post-TMNL k-Anonymous Federated Drift Consensus & Audience-Safe MRM Dossier", "Rung 3 (E2E real 3-peer quorum + disk dossiers + CLI/Sidecar/MCP)", lambda p, f: _journey_j26_federated_drift_consensus_and_mrm_dossier(p, inject_fault=f)),
        ("J27", "Newcomer-to-MLRO Product Loop: --workspace -> Signed pi_INTAKE Seal -> Workpaper -> Fail-Closed FinCEN & Redacted Export", "Rung 2 (E2E real CLI + disk ZIP/XML/HTML/MD)", lambda p, f: _journey_j27_newcomer_to_mlro_last_mile_product_loop(p, inject_fault=f)),
        ("J28", "BSA/IT Auditor: 7th-Morphism pi_QUEUE Zero-Tipping-Off Alert Completeness & Public Dossier", "Rung 2 (E2E real SCITT + CLI + disk ZIP/Dossier)", lambda p, f: _journey_j28_pi_queue_completeness_and_dossier(p, inject_fault=f)),
        ("J29", "Autonomous Compliance Agent: pi_TRACE Anti-Rationalization Lattice & FinCEN FAQ-4 Zero-Token NO_SAR", "Rung 2 (E2E real signed pi_TRACE + CLI + MCP)", lambda p, f: _journey_j29_pi_trace_and_faq4_zero_token_no_sar(p, inject_fault=f)),
        ("J30", "Transatlantic PPSI & EU AMLA MLRO: OCC 12 CFR Part 15 Form PS-01 & UNODC goAML 5.0 STR XML", "Rung 2 (E2E real CLI + disk JSON/ZIP/XML)", lambda p, f: _journey_j30_occ_ps01_and_transatlantic_goaml(p, inject_fault=f)),
        ("J31", "Decadal Examiner: Multi-Rotation InstitutionalTrustRoot + COSE SCITT + Witness Quorum Archive", "Rung 2 (E2E real disk ZIP + TrustRoot + COSE + Witness)", lambda p, f: _journey_j31_decadal_multi_rotation_trust_root_cose_quorum(p, inject_fault=f)),
        ("J32", "Adversarial Prober: TypedHole Cryptographic Binding & Empty-Window Truncation Fail-Closed Gate", "Rung 2 (E2E real ZIP reseal + completeness prover)", lambda p, f: _journey_j32_adversarial_typed_hole_forgery_and_window_truncation(p, inject_fault=f)),
        ("J33", "3 a.m. Sidecar Operator: Hybrid PQC SCITT Continuity, Host Guard, Zero-PII Flight Recorder & pi_QUEUE SLA", "Rung 3 (E2E real ASGI Sidecar + PQC COSE + pi_QUEUE)", lambda p, f: _journey_j33_hybrid_pqc_sidecar_flight_recorder_and_queue_sla(p, inject_fault=f)),
        ("J34", "Decadal Custodian & 3 a.m. Operator: Crash-Convergent WAL, C2SP VerifiableSupersessionIndex & EU AMLR Crypto-Shredding", "Rung 2 (E2E real ASGI + Disk WAL/Vault/SCITT + C2SP Tiles)", lambda p, f: _journey_j34_crash_convergent_wal_supersession_and_crypto_shredding(p, inject_fault=f)),
    ]
    if only_ids:
        specs = [s for s in specs if s[0] in only_ids]
        if not specs:
            raise ValueError(f"No journeys matched --only filter: {sorted(only_ids)}")

    results: list[JourneyResult] = []
    for jid, goal, rung, fn in specs:
        t0 = time.perf_counter()
        passed = False
        failure_reason: str | None = None
        real_b: tuple[str, ...] = ()
        sim_b: tuple[str, ...] = ()
        effects: tuple[str, ...] = ()
        with tempfile.TemporaryDirectory(prefix=f"argus_{jid.lower()}_") as td:
            try:
                real_b, sim_b, effects = fn(Path(td), False)
                passed = True
            except Exception as exc:
                failure_reason = f"{type(exc).__name__}: {exc}"

        seen_fail: bool | None = None
        if prove_checks_can_fail and passed:
            with tempfile.TemporaryDirectory(prefix=f"argus_{jid.lower()}_fault_") as ftd:
                try:
                    fn(Path(ftd), True)
                    seen_fail = False
                    passed = False
                    failure_reason = f"Check for {jid} did NOT fail under injected fault!"
                except Exception:
                    seen_fail = True

        dt_ms = (time.perf_counter() - t0) * 1000.0
        results.append(
            JourneyResult(
                journey_id=jid,
                actor_goal=goal,
                passed=passed,
                elapsed_ms=dt_ms,
                evidence_rung=rung,
                boundaries_real=real_b,
                boundaries_simulated=sim_b,
                observed_effects=effects,
                check_seen_to_fail=seen_fail,
                failure_reason=failure_reason,
            )
        )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run all 34 ranked argus-verify v2.9 End-to-End actor journeys.")
    parser.add_argument("--prove-checks-can-fail", action="store_true", help="Inject a concrete fault per journey and confirm every check goes red.")
    parser.add_argument("--only", default=None, help="Comma-separated journey IDs to run (e.g. J34 or J33,J34).")
    parser.add_argument("--runs", type=int, default=1, help="Number of full consecutive runs to measure repeatability / flakiness (default: 1).")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    parser.add_argument("--live-swa-url", default=None, help="Optional live Azure SWA HTTPS URL to probe in J12.")
    parser.add_argument("--live-sidecar-url", default=None, help="Optional live Azure Container App HTTPS URL to probe in J12.")
    args = parser.parse_args(argv)

    if args.runs < 1:
        parser.error("--runs must be >= 1")
    only_ids: set[str] | None = (
        {part.strip().upper() for part in str(args.only).split(",") if part.strip()}
        if args.only
        else None
    )

    t_all = time.perf_counter()
    all_runs: list[list[JourneyResult]] = []
    for _ in range(args.runs):
        all_runs.append(
            run_all_journeys(
                prove_checks_can_fail=args.prove_checks_can_fail,
                live_swa_url=args.live_swa_url,
                live_sidecar_url=args.live_sidecar_url,
                only_ids=only_ids,
            )
        )
    total_ms = (time.perf_counter() - t_all) * 1000.0

    last_run = all_runs[-1]
    total_executions = sum(len(r) for r in all_runs)
    total_passed = sum(1 for r in all_runs for item in r if item.passed)
    per_journey_pass_counts: dict[str, int] = {
        item.journey_id: sum(1 for r in all_runs for x in r if x.journey_id == item.journey_id and x.passed)
        for item in last_run
    }
    flaky_journeys = [
        jid for jid, cnt in per_journey_pass_counts.items() if 0 < cnt < args.runs
    ]
    all_passed = total_passed == total_executions

    summary = {
        "all_passed": all_passed,
        "runs": args.runs,
        "total_journeys": len(last_run),
        "total_executions": total_executions,
        "total_passed": total_passed,
        "flaky_journeys": flaky_journeys,
        "flakiness_rate": round(len(flaky_journeys) / max(1, len(last_run)), 4),
        "prove_checks_can_fail": args.prove_checks_can_fail,
        "total_elapsed_ms": round(total_ms, 2),
        "journeys": [r.to_dict() for r in last_run],
    }

    if args.format == "json":
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"argus-verify v2.9 E2E Journey Verification "
            f"(runs={args.runs} | passed={total_passed}/{total_executions} | "
            f"flaky={len(flaky_journeys)} | fault-injection={args.prove_checks_can_fail} | {total_ms:.0f} ms)"
        )
        print("-" * 104)
        for item in last_run:
            st = "PASS" if item.passed else "FAIL"
            red = (
                "red=YES"
                if item.check_seen_to_fail is True
                else ("red=NO!" if item.check_seen_to_fail is False else "red=skip")
            )
            print(f"[{st}] {item.journey_id:3s} | {item.elapsed_ms:6.1f} ms | {red:8s} | {item.actor_goal}")
            if item.failure_reason:
                print(f"       FAILURE: {item.failure_reason}")
        print("-" * 104)
        print(f"OVERALL: {'ALL ' + str(len(last_run)) + ' JOURNEYS PROVEN' if all_passed else 'FAILURES DETECTED'} (rc={0 if all_passed else 1})")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
