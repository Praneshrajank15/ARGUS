"""v2.5 Forward-Thinking Frontier Tests — RFC 9964 ML-DSA-65 COSE (-49), C2SP tlog-tiles,
Bundle Witness Quorum + 6th-Domain WebCrypto, Lossless FinCEN CVC/IP/Cyber XML 2.0,
Post-2025-07-14 Fedwire Cutover, Signed AgentDelegation, KYA AgentPaymentMandate,
Deterministic Operational Drift Sensor, FORECASTS.md Horizon Registry & SECURITY.md Parity.

Zero unittest.mock: uses real OpenSSL FIPS 204 ML-DSA-65, real loopback ThreadingHTTPServer
AWS KMS emulator, real disk ZIP/tile files, real FastAPI TestClient, real CLI, and real MCP.
"""
from __future__ import annotations

import base64
import http.server
import json
import threading
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

import argus_verify
from argus_verify.bundle import (
    ALLOWED_BUNDLE_MEMBERS,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    read_hardened_bundle_zip,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import canonical_json
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    compile_claim_ir_to_proposal,
)
from argus_verify.cli import VISIBLE_VERBS, _build_cli_schema
from argus_verify.cli import main as cli_main
from argus_verify.cose_scitt import (
    COSE_ALG_EDDSA,
    COSE_ALG_ML_DSA_65,
    encode_cose_sign1,
    encode_scitt_transparent_statement,
    inspect_cose_algorithm,
    verify_cose_inclusion_receipt,
    verify_cose_sign1,
    verify_scitt_transparent_statement,
)
from argus_verify.crypto import (
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    is_mldsa65_available,
)
from argus_verify.drift import (
    DRIFT_REPORT_VERSION,
    audit_forecast_registry,
    compute_psi_and_jsd,
    evaluate_operational_drift,
    validate_forecasts_markdown_text,
    verify_operational_drift_report,
)
from argus_verify.federation import (
    C2SP_TILES_MANIFEST_DOMAIN,
    SCITTWitness,
    WitnessQuorumPolicy,
    collect_quorum_cosignatures,
    export_c2sp_tiles,
    verify_c2sp_tile_inclusion,
)
from argus_verify.fincen_xml import (
    FilingInstitutionConfig,
    FinCENCyberEventIndicator,
    FinCENIPAddressIndicator,
    compile_fincen_sar_xml,
    is_digital_wallet_address,
    validate_fincen_ip_address,
    validate_fincen_sar_xml,
)
from argus_verify.interbank import (
    AGENT_MANDATE_VERSION,
    FEDWIRE_ISO20022_CUTOVER_UTC,
    audit_agent_payment_mandate,
    audit_travel_rule_ivms101,
    create_agent_payment_mandate,
    verify_agent_mandate_certificate,
)
from argus_verify.kms import AWSKMSSigner
from argus_verify.ledger import CanonicalLedger
from argus_verify.mcp_server import ArgusMCPServer, export_agent_tool_schemas
from argus_verify.proposer import (
    AgentDelegation,
    sign_agent_delegation,
    verify_agent_delegation_signature,
)
from argus_verify.server import create_sidecar_app
from argus_verify.transparency import (
    TransparencyLog,
    verify_signed_tree_head,
)
from argus_verify.ui.html_renderer import render_inspector_html
from argus_verify.ui.markdown_renderer import render_inspector_markdown
from argus_verify.ui.view_model import (
    SealedInspectorArtifact,
    build_inspector_view_model,
    build_inspector_view_model_from_zip,
    derive_verdict_lattice,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_structuring_ledger_and_proposal(
    *,
    wallet_account_id: str = "ACCT-V25-SRC",
    agent_delegation: AgentDelegation | None = None,
) -> tuple[CanonicalLedger, Any]:
    ledger = CanonicalLedger.build(
        namespace="v25_test",
        entities=[
            {"id": "ENT-SUBJ", "name": "Apex Clearing LLC", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-OFF", "name": "Cayman Offshore Holdings", "entity_type": "BUSINESS", "country": "KY"},
        ],
        accounts=[
            {"id": wallet_account_id, "bank_id": "FIRST_BANK", "currency": "USD"},
            {"id": "ACCT-V25-DST", "bank_id": "OFFSHORE_BANK", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-V25-1",
                "entity_id": "ENT-SUBJ",
                "account_id": wallet_account_id,
                "role": "OWNER",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": None,
            },
            {
                "id": "REL-V25-2",
                "entity_id": "ENT-OFF",
                "account_id": "ACCT-V25-DST",
                "role": "OWNER",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": None,
            },
        ],
        transactions=[
            {
                "id": "TX-V25-01",
                "event_type": "TRANSFER",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:01:00Z",
                "source_account_id": wallet_account_id,
                "target_account_id": "ACCT-V25-DST",
                "amount": "9500.00",
                "currency": "USD",
                "payment_format": "ISO20022_PACS008",
            },
            {
                "id": "TX-V25-02",
                "event_type": "TRANSFER",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:01:00Z",
                "source_account_id": wallet_account_id,
                "target_account_id": "ACCT-V25-DST",
                "amount": "9500.00",
                "currency": "USD",
                "payment_format": "ISO20022_PACS008",
            },
        ],
    )
    ir = ClaimIR(
        case_id="CASE-V25-001",
        subject_id="ENT-SUBJ",
        event_legs=(
            EventLegBinding(binding_id="L1", event_id="TX-V25-01"),
            EventLegBinding(binding_id="L2", event_id="TX-V25-02"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="A1",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-V25-01", "TX-V25-02"),
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="O1",
                account_id=wallet_account_id,
                entity_id="ENT-SUBJ",
                event_id="TX-V25-01",
            ),
        ),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="v25-test-proposer",
        contributors=["agent-v25"],
        agent_delegation=agent_delegation,
    )
    return ledger, prop


# ── Test 1 (Kills M241, M242): RFC 9964 COSE ML-DSA-65 (-49) & AnySigner STH ─


@pytest.mark.skipif(not is_mldsa65_available(), reason="OpenSSL FIPS 204 ML-DSA-65 required")
def test_v25_rfc9964_cose_mldsa65_and_anysigner_sth_antidowngrade() -> None:
    """Prove RFC 9964 COSE ML-DSA-65 (alg=-49), pure AWS KMS ML_DSA_65 COSE, Hybrid STH & anti-downgrade (M241-M242)."""
    hybrid = HybridEd25519MLDSA65Signer.generate()
    payload = b"argus-rfc9964-cose-statement-payload"

    # 1. Hybrid signer emits RFC 9964 alg=-49 COSE_Sign1 and verifies against full hybrid PEM
    cose_pq = encode_cose_sign1({1: COSE_ALG_ML_DSA_65, 4: hybrid.mldsa65_key_id.encode("utf-8")}, {}, payload, hybrid)
    assert inspect_cose_algorithm(cose_pq) == COSE_ALG_ML_DSA_65 == -49
    ok_pq, prot_pq, _, wire_p, err_pq = verify_cose_sign1(cose_pq, hybrid.public_key_pem())
    assert ok_pq is True and err_pq is None and wire_p == payload
    assert prot_pq[1] == COSE_ALG_ML_DSA_65

    # 2. Fail-closed PQC anti-downgrade on COSE_Sign1 (M241): Ed25519-only alg=-8 rejected under ML-DSA-65 key
    cose_ed = encode_cose_sign1(
        {1: COSE_ALG_EDDSA, 4: hybrid.ed25519_signer.key_id.encode("utf-8")},
        {},
        payload,
        hybrid.ed25519_signer,
    )
    assert inspect_cose_algorithm(cose_ed) == COSE_ALG_EDDSA == -8
    ok_down, _, _, _, err_down = verify_cose_sign1(cose_ed, hybrid.public_key_pem())
    assert ok_down is False and err_down is not None and "downgrade" in err_down.lower()

    # 3. Pure AWS KMS ML_DSA_65 via real loopback ThreadingHTTPServer emits RFC 9964 alg=-49 COSE_Sign1
    kms_priv = mldsa.MLDSA65PrivateKey.generate()
    kms_pub_der = kms_priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    class _KmsHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            target = self.headers.get("X-Amz-Target", "")
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            if target.endswith("GetPublicKey"):
                resp = {
                    "KeyId": body.get("KeyId", "alias/argus-pq"),
                    "KeySpec": "ML_DSA_65",
                    "PublicKey": base64.b64encode(kms_pub_der).decode("ascii"),
                }
            elif target.endswith("Sign"):
                msg = base64.b64decode(body["Message"])
                sig = kms_priv.sign(msg)
                resp = {
                    "KeyId": body.get("KeyId", "alias/argus-pq"),
                    "SigningAlgorithm": "ML_DSA_SHAKE_256",
                    "Signature": base64.b64encode(sig).decode("ascii"),
                }
            else:
                self.send_response(400)
                self.end_headers()
                return
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-amz-json-1.1")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KmsHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        kms_signer = AWSKMSSigner(
            key_id="alias/argus-pq",
            region="us-east-1",
            key_spec="ML_DSA_65",
            endpoint_url=f"http://127.0.0.1:{srv.server_port}",
            access_key_id="AKIAARGUSTEST",
            secret_access_key="argus-secret-test-key",
            allow_insecure_loopback_http=True,
        )
        cose_kms = encode_cose_sign1(
            {1: COSE_ALG_ML_DSA_65, 4: kms_signer.key_id.encode("utf-8")},
            {},
            b"kms-pure-mldsa65-payload",
            kms_signer,
        )
        assert inspect_cose_algorithm(cose_kms) == COSE_ALG_ML_DSA_65
        ok_k, _, _, _, err_k = verify_cose_sign1(cose_kms, kms_signer.public_key_pem())
        assert ok_k is True and err_k is None
    finally:
        srv.shutdown()
        srv.server_close()

    # 4. TransparencyLog with HybridEd25519MLDSA65Signer emits PQ STH + RFC 9964 COSE receipt (M242)
    tlog = TransparencyLog("argus.pqc.example/log-v25", hybrid)
    leaf_doc = {"bundle_id": "b-pq-01", "event": "SEALED"}
    _, proof = tlog.append_digest_leaf(leaf_doc)
    leaf_bytes = canonical_json(leaf_doc)
    assert proof.sth.signature_envelope is not None
    assert proof.sth.signature_envelope["algorithm"] == "Hybrid-Ed25519-ML-DSA-65"
    assert proof.cose_receipt_bytes is not None
    assert inspect_cose_algorithm(proof.cose_receipt_bytes) == COSE_ALG_ML_DSA_65

    ok_sth, err_sth = verify_signed_tree_head(proof.sth, hybrid.public_key_pem())
    assert ok_sth is True and err_sth is None
    ok_rcpt, err_rcpt = verify_cose_inclusion_receipt(
        leaf_bytes,
        proof.cose_receipt_bytes,
        hybrid.public_key_pem(),
        expected_log_id="argus.pqc.example/log-v25",
    )
    assert ok_rcpt is True and err_rcpt is None

    stmt_pq = encode_scitt_transparent_statement(
        hybrid,
        leaf_bytes,
        issuer="bank.pqc.example",
        subject="case-pq-01",
        cose_receipts=[proof.cose_receipt_bytes],
    )
    assert inspect_cose_algorithm(stmt_pq) == COSE_ALG_ML_DSA_65
    ok_st, _, err_st = verify_scitt_transparent_statement(
        stmt_pq,
        hybrid.public_key_pem(),
        hybrid.public_key_pem(),
        expected_subject="case-pq-01",
        expected_log_id="argus.pqc.example/log-v25",
    )
    assert ok_st is True and err_st is None

    # 5. Fail-closed STH anti-downgrade (M242): stripping signature_envelope under hybrid PEM rejected
    downgraded_sth = replace(proof.sth, signature_envelope=None)
    ok_sd, err_sd = verify_signed_tree_head(downgraded_sth, hybrid.public_key_pem())
    assert ok_sd is False and err_sd is not None and "downgrade" in err_sd.lower()


# ── Test 2 (Kills M243, M244, M245): Sealed scitt_quorum.json, 6th WebCrypto & C2SP Tiles ─


def test_v25_bundle_witness_quorum_6domain_webcrypto_and_c2sp_tiles(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Prove bundle scitt_quorum.json split-brain check, 6th-domain WebCrypto & O(log N) static C2SP tiles (M243-M245)."""
    assert "scitt_quorum.json" in ALLOWED_BUNDLE_MEMBERS and len(ALLOWED_BUNDLE_MEMBERS) == 12

    ledger, prop = _build_structuring_ledger_and_proposal()
    compiler = Ed25519Signer.generate()
    reviewer = Ed25519Signer.generate()
    log_signer = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    tlog = TransparencyLog("argus.quorum.example/log", log_signer)

    w1 = SCITTWitness("v25-w1", Ed25519Signer.generate())
    w2 = SCITTWitness("v25-w2", Ed25519Signer.generate())
    qpol = WitnessQuorumPolicy("v25-2of2", 2, (w1.descriptor(), w2.descriptor()))

    bundle = compile_signed_bundle(prop, ledger, compiler, transparency_log=tlog)
    assert bundle.scitt_inclusion_proof is not None
    cosigs = collect_quorum_cosignatures(
        tlog,
        bundle.scitt_inclusion_proof.sth,
        [w1, w2],
        cosigned_at_unix=1_781_524_500,
    )

    zip_p = tmp_path / "v25_quorum_bundle.zip"
    write_bundle_zip(bundle, zip_p, witness_cosignatures=cosigs)
    members = read_hardened_bundle_zip(zip_p)
    assert "scitt_quorum.json" in members

    # 1. Offline verification with witness quorum policy succeeds
    rep = verify_bundle_zip(
        zip_p,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert rep.verified is True
    assert rep.witness_quorum_status == "VERIFIED"
    assert rep.witness_cosignature_count == 2

    # 2. Independent MLRO approval preserves scitt_quorum.json verbatim
    approved_p = tmp_path / "v25_quorum_approved.zip"
    add_approval_to_bundle_zip(
        zip_p,
        approved_p,
        reviewer_id="mlro-independent-v25",
        reviewer_signer=reviewer,
        decision="APPROVED",
        review_note="Independent MLRO quorum review passed.",
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    rep_app = verify_bundle_zip(
        approved_p,
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=reviewer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=qpol,
        require_approval=True,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert rep_app.verified is True and rep_app.witness_quorum_status == "VERIFIED"

    # 3. Dual-Surface Inspector VM + 6th-domain WebCrypto + HTML/MD rendering
    vm = build_inspector_view_model_from_zip(
        approved_p,
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=reviewer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=qpol,
        require_approval=True,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert vm.verdict == "VERIFIED_MLRO_APPROVED"
    assert vm.panel_crypto_cose.witness_quorum_status == "VERIFIED"
    assert vm.panel_crypto_cose.witness_cosignature_count == 2
    assert len(vm.webcrypto_envelope.witness_cosignatures) == 2
    assert all(w["witness_public_key_pem"] for w in vm.webcrypto_envelope.witness_cosignatures)
    html_out = render_inspector_html(vm)
    md_out = render_inspector_markdown(vm)
    assert "6-Domain WebCrypto" in html_out and "QUORUM:VERIFIED" in html_out
    assert "witness_quorum_status" in md_out

    # 4. Split-brain STH tamper in scitt_quorum.json caught fail-closed (M244) + Verdict Lattice fails closed (M245)
    tlog_evil = TransparencyLog("argus.quorum.example/log", log_signer)
    _, evil_proof = tlog_evil.append_digest_leaf({"bundle_id": "different-split-brain-leaf"})
    evil_w1 = SCITTWitness("v25-w1", Ed25519Signer.generate())
    evil_w2 = SCITTWitness("v25-w2", Ed25519Signer.generate())
    evil_qpol = WitnessQuorumPolicy("v25-evil-2of2", 2, (evil_w1.descriptor(), evil_w2.descriptor()))
    evil_cosigs = collect_quorum_cosignatures(
        tlog_evil,
        evil_proof.sth,
        [evil_w1, evil_w2],
        cosigned_at_unix=1_781_524_500,
    )
    from argus_verify.bundle import build_bundle_quorum_bytes

    split_quorum_bytes = build_bundle_quorum_bytes(
        bundle.bundle_id,
        bundle.payload_digest,
        evil_proof.sth,
        evil_cosigs,
    )
    rep_split = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members.get("audit_receipt.json"),
        salts_bytes=members.get("salts.json"),
        scitt_receipt_bytes=members.get("scitt_receipt.json"),
        scitt_cose_bytes=members.get("scitt_receipt.cose"),
        scitt_statement_bytes=members.get("scitt_statement.cose"),
        scitt_quorum_bytes=split_quorum_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=evil_qpol,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert rep_split.verified is False
    assert rep_split.witness_quorum_status == "FAILED"
    assert any("split-brain" in e.lower() and "scitt_receipt.json" in e for e in rep_split.errors)

    # JSON-receipt-only split-brain (no scitt_receipt.cose) MUST also fail closed via verified_scitt_sth parity (M244)
    rep_split_json_only = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members.get("audit_receipt.json"),
        salts_bytes=members.get("salts.json"),
        scitt_receipt_bytes=members.get("scitt_receipt.json"),
        scitt_quorum_bytes=split_quorum_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=evil_qpol,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert rep_split_json_only.verified is False
    assert rep_split_json_only.witness_quorum_status == "FAILED"
    assert any("split-brain" in e.lower() and "scitt_receipt.json" in e for e in rep_split_json_only.errors)

    # Direct verdict lattice test (kills M245 even if audit.verified is spoofed True with FAILED quorum)
    rep_spoofed = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        audit_receipt_bytes=members.get("audit_receipt.json"),
        salts_bytes=members.get("salts.json"),
        scitt_receipt_bytes=members.get("scitt_receipt.json"),
        scitt_cose_bytes=members.get("scitt_receipt.cose"),
        scitt_statement_bytes=members.get("scitt_statement.cose"),
        scitt_quorum_bytes=members.get("scitt_quorum.json"),
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
    )
    rep_spoofed = replace(rep_spoofed, witness_quorum_status="FAILED")
    assert derive_verdict_lattice(rep_spoofed, unresolved_typed_hole_count=0) == "TAMPERED_OR_FAILED"

    bad_art = SealedInspectorArtifact.from_compiled_bundle(
        bundle,
        compiler_public_key_pem=compiler.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
    )
    assert build_inspector_view_model(bad_art).verdict == "TAMPERED_OR_FAILED"

    # 5. Static C2SP tlog-tiles export & O(log N) offline inclusion proof + tamper detection (M243)
    tile_log = TransparencyLog("argus.tiles.example/log", log_signer)
    leaves = [{"seq": i, "bundle_id": f"b-tile-{i}"} for i in range(6)]
    for lv in leaves:
        tile_log.append_digest_leaf(lv)
    t_w1 = SCITTWitness("tile-w1", Ed25519Signer.generate())
    t_w2 = SCITTWitness("tile-w2", Ed25519Signer.generate())
    t_qpol = WitnessQuorumPolicy("tile-2of2", 2, (t_w1.descriptor(), t_w2.descriptor()))
    t_cosigs = collect_quorum_cosignatures(
        tile_log,
        tile_log.current_sth(),
        [t_w1, t_w2],
        cosigned_at_unix=1_781_524_600,
    )
    tile_dir = tmp_path / "c2sp_tiles"
    manifest = export_c2sp_tiles(tile_log, tile_dir, tile_height=2, cosignatures=t_cosigs)
    assert manifest.tree_size == 6 and manifest.tile_height == 2

    target_leaf_bytes = canonical_json(leaves[3])
    ok_tile, errs_tile = verify_c2sp_tile_inclusion(
        tile_dir,
        target_leaf_bytes,
        leaf_index=3,
        log_public_key_pem=log_signer.public_key_pem(),
        quorum_policy=t_qpol,
    )
    assert ok_tile is True and errs_tile == []

    # Verify via CLI `--verify-tiles`
    leaf_file = tmp_path / "leaf3.json"
    qpol_file = tmp_path / "tile_qpol.json"
    lpub_file = tmp_path / "tile_log.pub.pem"
    leaf_file.write_bytes(target_leaf_bytes)
    qpol_file.write_text(json.dumps(t_qpol.to_dict()), encoding="utf-8")
    lpub_file.write_bytes(log_signer.public_key_pem())
    rc_t = cli_main([
        "verify",
        "--verify-tiles",
        str(tile_dir),
        "--tile-leaf",
        str(leaf_file),
        "--tile-leaf-index",
        "3",
        "--log-pub",
        str(lpub_file),
        "--quorum-policy",
        str(qpol_file),
        "--format",
        "json",
    ])
    assert rc_t == 0 and json.loads(capsys.readouterr().out)["verified"] is True

    # Tampering a non-target sibling hash tile must break O(log N) root reconstruction (kills M243)
    tampered_dir = tmp_path / "c2sp_tiles_tampered"
    export_c2sp_tiles(tile_log, tampered_dir, tile_height=2, cosignatures=t_cosigs)
    # Tamper a hash tile AND update tile_file_digests so only Merkle root reconstruction catches it!
    m_path = tampered_dir / "tile_manifest.json"
    m_obj = json.loads(m_path.read_text(encoding="utf-8"))
    sib_rel = "tile/0/000"
    sib_file = tampered_dir / sib_rel
    orig_sib = bytearray(sib_file.read_bytes())
    orig_sib[0] ^= 0xFF  # Corrupt leaf 0 hash inside tile 0/000 while verifying leaf 3
    sib_file.write_bytes(bytes(orig_sib))
    from argus_verify.canonical import canonical_digest, sha256_hex

    m_obj["tile_file_digests"][sib_rel] = sha256_hex(bytes(orig_sib))
    m_body = {k: v for k, v in m_obj.items() if k != "manifest_digest"}
    m_obj["manifest_digest"] = canonical_digest(m_body, domain=C2SP_TILES_MANIFEST_DOMAIN)
    m_path.write_bytes(canonical_json(m_obj))
    ok_bad_t, errs_bad_t = verify_c2sp_tile_inclusion(
        tampered_dir,
        target_leaf_bytes,
        leaf_index=3,
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_bad_t is False and any("root" in e.lower() for e in errs_bad_t)


# ── Test 3 (Kills M246, M247): Lossless FinCEN 42-char EVM Wallet, IP & Cyber Indicators ─


def test_v25_fincen_xml_lossless_cvc_wallet_ip_and_cyber_indicators() -> None:
    """Prove lossless 42-char EVM wallet routing (<ElectronicAddress>), IPv4/IPv6 & CyberEventIndicators (M246-M247)."""
    evm_wallet = "0x111122223333444455556666777788889999abcd"
    assert len(evm_wallet) == 42 and is_digital_wallet_address(evm_wallet)
    assert not is_digital_wallet_address("US-ACCT-12345")

    # IPv4 first-octet 0 rejected per FinCEN SAR XML 2.0 XSD (M247)
    assert validate_fincen_ip_address("203.0.113.42") == "203.0.113.42"
    assert validate_fincen_ip_address("2001:db8::1") == "2001:db8::1"
    with pytest.raises(ValueError, match="1..255"):
        validate_fincen_ip_address("0.10.20.30")

    ledger, prop = _build_structuring_ledger_and_proposal(wallet_account_id=evm_wallet)
    inst = FilingInstitutionConfig(
        activity_ip_addresses=(
            FinCENIPAddressIndicator(ip_address="203.0.113.42", timestamp_utc="2026-06-15T10:00:00Z"),
            FinCENIPAddressIndicator(ip_address="2001:db8::1", timestamp_utc="2026-06-15T11:00:00Z"),
        ),
        cyber_event_indicators=(
            FinCENCyberEventIndicator(
                event_type_code="5",
                event_value_text=evm_wallet,
                event_timestamp_utc="2026-06-15T10:00:00Z",
            ),
        ),
    )
    comp = compile_fincen_sar_xml(
        prop,
        ledger,
        "Suspicious CVC structuring via 42-char EVM wallet.",
        {"USD": "19000.00"},
        institution=inst,
    )
    xml_text = comp.xml_bytes.decode("utf-8")
    assert evm_wallet in xml_text
    assert "<fc2:ElectronicAddressTypeCode>U</fc2:ElectronicAddressTypeCode>" in xml_text
    assert f"<fc2:ElectronicAddressText>{evm_wallet}</fc2:ElectronicAddressText>" in xml_text
    assert "<fc2:ActivityIPAddress" in xml_text
    assert "<fc2:CyberEventIndicators" in xml_text
    assert comp.digital_wallet_addresses == [evm_wallet]
    assert comp.ip_indicator_count == 2 and comp.cyber_indicator_count == 1

    val = validate_fincen_sar_xml(comp.xml_bytes, expected_exact_usd_total=Decimal("19000.00"))
    assert val.valid is True and val.errors == []

    # Truncated 40-char EVM wallet inside <AccountNumberText> must fail validation (kills M246)
    truncated_xml = xml_text.replace(
        "<fc2:AccountNumberText>ACCT-V25-DST</fc2:AccountNumberText>",
        f"<fc2:AccountNumberText>{evm_wallet[:40]}</fc2:AccountNumberText>",
    ).encode("utf-8")
    val_trunc = validate_fincen_sar_xml(truncated_xml, expected_exact_usd_total=Decimal("19000.00"))
    assert val_trunc.valid is False
    assert any("TRUNCATED_EVM_WALLET_ADDRESS" in e for e in val_trunc.errors)

    # Traditional non-wallet account > 40 chars fails closed instead of silent truncation
    long_trad_acct = "TRAD-BANK-ACCOUNT-NUMBER-EXCEEDING-FORTY-CHARS-9999"
    long_ledger, long_prop = _build_structuring_ledger_and_proposal(wallet_account_id=long_trad_acct)
    with pytest.raises(ValueError, match="exceeds FinCEN"):
        compile_fincen_sar_xml(long_prop, long_ledger, "Narrative", {"USD": "19000.00"})


# ── Test 4 (Kills M248, M249, M250): Fedwire Cutover, Signed Delegation & KYA Mandate ─


def test_v25_fedwire_cutover_signed_delegation_and_kya_x402_mandate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Prove post-2025-07-14 Fedwire cutover, signed AgentDelegation & KYA x402 micro-smurfing gate (M248-M250)."""
    assert FEDWIRE_ISO20022_CUTOVER_UTC.year == 2025 and FEDWIRE_ISO20022_CUTOVER_UTC.month == 7
    assert AGENT_MANDATE_VERSION == "argus-kya-mandate-v1"

    # 1. Post-2025-07-14 FEDWIRE_LEGACY rejected fail-closed (M248); pre-cutover historical replay passes
    post_cutover_rec = {
        "tx_id": "TX-FW-POST-2025",
        "rail": "FEDWIRE_LEGACY",
        "amount": "5000.00",
        "currency": "USD",
        "execution_date_utc": "2025-07-14T00:00:01Z",
        "originator_name": "Legacy Wire Corp",
        "originator_account_or_wallet": "US-FW-1001",
        "originator_fi_id": "021000021",
        "beneficiary_name": "Recipient LLC",
        "beneficiary_fi_id": "026009593",
    }
    cert_post = audit_travel_rule_ivms101([post_cutover_rec])
    assert cert_post.status == "FAILED"
    assert any(v.code == "TRAVEL_RULE_RETIRED_FEDWIRE_LEGACY_RAIL" for v in cert_post.violations)

    pre_cutover_rec = {**post_cutover_rec, "tx_id": "TX-FW-PRE-2025", "execution_date_utc": "2025-07-13T23:59:59Z"}
    cert_pre = audit_travel_rule_ivms101([pre_cutover_rec])
    assert cert_pre.status == "VERIFIED"

    # 2. Signed & Expiring AgentDelegation enforced inside verify_investigation (M249)
    delegator = Ed25519Signer.generate()
    unsigned_deleg = AgentDelegation(
        agent_id="agent-kya-v25",
        delegator_principal_id="mlro-delegator-01",
        allowed_scopes=["READ_LEDGER", "DRAFT_NARRATIVE"],
        expires_at_utc="2026-06-20T00:00:00Z",
        allowed_case_ids=["CASE-V25-001"],
        max_cited_events=5,
    )
    signed_deleg = sign_agent_delegation(unsigned_deleg, delegator)
    ok_d, err_d = verify_agent_delegation_signature(signed_deleg, delegator.public_key_pem())
    assert ok_d is True and err_d is None

    ledger, prop = _build_structuring_ledger_and_proposal(agent_delegation=signed_deleg)
    pol_ok = VerificationPolicy(
        delegator_public_key_pem=delegator.public_key_pem(),
        require_signed_agent_delegation=True,
        verification_reference_utc="2026-06-15T12:00:00Z",
    )
    res_ok = verify_investigation(prop, ledger, policy=pol_ok)
    assert res_ok.passed is True

    # Expired reference timestamp must fail with AGENT_DELEGATION_EXPIRED (kills M249)
    pol_exp = VerificationPolicy(
        delegator_public_key_pem=delegator.public_key_pem(),
        require_signed_agent_delegation=True,
        verification_reference_utc="2026-06-25T00:00:00Z",
    )
    res_exp = verify_investigation(prop, ledger, policy=pol_exp)
    assert res_exp.passed is False
    assert any(v.code == "AGENT_DELEGATION_EXPIRED" for v in res_exp.violations)

    # 3. KYA AgentPaymentMandate catches x402 micro-smurfing (10 x $499.99 < $500 cap, > $2000 rolling cap) (M250)
    mandate = create_agent_payment_mandate(
        protocol_profile="X402_STABLECOIN_CAP",
        agent_id="agent-treasury-bot",
        human_principal_id="cfo-human-principal",
        agent_account_ids=["ACCT-AGENT-BOT"],
        allowed_rails=["x402"],
        allowed_currencies=["USDC"],
        allowed_counterparties=["ACCT-MERCH-OK"],
        max_single_tx_usd="500.00",
        max_window_cumulative_usd="2000.00",
        rolling_window_seconds=3600,
        max_tx_count_in_window=15,
        valid_from_utc="2026-06-15T00:00:00Z",
        expires_at_utc="2026-06-16T00:00:00Z",
        delegator_signer=delegator,
    )

    clean_txs = [
        {
            "id": f"TX-CLEAN-{i}",
            "event_type": "TRANSFER",
            "event_at": f"2026-06-15T10:{i:02d}:00Z",
            "posted_at": f"2026-06-15T10:{i:02d}:05Z",
            "source_account_id": "ACCT-AGENT-BOT",
            "target_account_id": "ACCT-MERCH-OK",
            "amount": "400.000000",
            "currency": "USDC",
            "payment_format": "x402",
        }
        for i in range(3)
    ]
    clean_led = CanonicalLedger.build(
        namespace="kya_clean",
        entities=[
            {"id": "ENT-AGENT", "name": "Treasury Bot", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-MERCH", "name": "Verified API Vendor", "entity_type": "BUSINESS", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-AGENT-BOT", "bank_id": "PPSI_ISSUER", "currency": "USDC"},
            {"id": "ACCT-MERCH-OK", "bank_id": "MERCH_BANK", "currency": "USDC"},
        ],
        relationships=[
            {"id": "REL-AG-1", "entity_id": "ENT-AGENT", "account_id": "ACCT-AGENT-BOT", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-AG-2", "entity_id": "ENT-MERCH", "account_id": "ACCT-MERCH-OK", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=clean_txs,
    )
    auditor = Ed25519Signer.generate()
    cert_clean = audit_agent_payment_mandate(
        mandate,
        clean_led,
        delegator_public_key_pem=delegator.public_key_pem(),
        auditor_signer=auditor,
        audited_at_utc="2026-06-15T12:00:00Z",
    )
    assert cert_clean.status == "VERIFIED" and cert_clean.total_outbound_usd == "1200"
    ok_mc, errs_mc = verify_agent_mandate_certificate(cert_clean, public_key_pem=auditor.public_key_pem())
    assert ok_mc is True and errs_mc == []

    # Micro-smurfing ledger: 10 x $499.99 = $4,999.90 within 30 min (each < $500 cap, breaches $2,000 cumulative cap)
    smurf_txs = [
        {
            "id": f"TX-SMURF-{i}",
            "event_type": "TRANSFER",
            "event_at": f"2026-06-15T10:{i * 3:02d}:00Z",
            "posted_at": f"2026-06-15T10:{i * 3:02d}:05Z",
            "source_account_id": "ACCT-AGENT-BOT",
            "target_account_id": "ACCT-MERCH-OK",
            "amount": "499.990000",
            "currency": "USDC",
            "payment_format": "x402",
        }
        for i in range(10)
    ]
    smurf_led = CanonicalLedger.build(
        namespace="kya_smurf",
        entities=list(clean_led.entities.values()),
        accounts=list(clean_led.accounts.values()),
        relationships=list(clean_led.relationships),
        transactions=smurf_txs,
    )
    cert_smurf = audit_agent_payment_mandate(
        mandate,
        smurf_led,
        delegator_public_key_pem=delegator.public_key_pem(),
        auditor_signer=auditor,
    )
    assert cert_smurf.status == "FAILED"
    assert any(v.code == "AGENT_MANDATE_ROLLING_WINDOW_CAP_EXCEEDED" for v in cert_smurf.violations)

    # Round-trip across CLI, Sidecar & 10th MCP tool
    m_file = tmp_path / "mandate.json"
    l_file = tmp_path / "clean_led.json"
    d_pub = tmp_path / "delegator.pub.pem"
    m_file.write_text(json.dumps(mandate.to_dict()), encoding="utf-8")
    l_file.write_text(json.dumps(clean_led.to_dict()), encoding="utf-8")
    d_pub.write_bytes(delegator.public_key_pem())
    rc_am = cli_main(["verify", "--agent-mandate", str(m_file), "--ledger", str(l_file), "--delegator-pub", str(d_pub)])
    assert rc_am == 0 and json.loads(capsys.readouterr().out)["status"] == "VERIFIED"

    client = TestClient(create_sidecar_app())
    r_sc = client.post(
        "/v1/agent-mandate/verify",
        json={
            "mandate": mandate.to_dict(),
            "ledger": smurf_led.to_dict(),
            "delegator_public_key_pem": delegator.public_key_pem().decode(),
        },
    )
    assert r_sc.status_code == 200 and r_sc.json()["verified"] is False

    mcp = ArgusMCPServer()
    assert len(export_agent_tool_schemas("mcp")) == 10
    mcp_res, mcp_err = mcp.call_tool(
        "argus_audit_agent_mandate_and_drift",
        {
            "agent_mandate": mandate.to_dict(),
            "ledger": clean_led.to_dict(),
            "delegator_public_key_pem": delegator.public_key_pem().decode(),
        },
    )
    assert not mcp_err and mcp_res["verified"] is True


# ── Test 5 (Kills M251, M252): Drift Sensor, De-Peg, PSI, FORECASTS.md & SECURITY.md Parity ─


def test_v25_drift_depeg_near_miss_psi_forecasts_and_security_md_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Prove SVB-style USDC de-peg detection, near-miss/PSI drift, FORECASTS.md audit & SECURITY.md parity (M251-M252)."""
    assert len(argus_verify.__all__) == 18
    assert VISIBLE_VERBS == ("demo", "verify", "audit-sql", "replay", "serve")
    assert _build_cli_schema("verify")["drift_report_version"] == DRIFT_REPORT_VERSION

    # 1. USDC $0.94 SVB-style de-peg triggers FX_IMPLIED_DEPEG_OR_STALE_RATE (kills M251)
    depeg_led = CanonicalLedger.build(
        namespace="drift_depeg",
        entities=[{"id": "ENT-1", "name": "Treasury", "entity_type": "BUSINESS", "country": "US"}],
        accounts=[
            {"id": "A-USDC", "bank_id": "ISSUER", "currency": "USDC"},
            {"id": "A-USD", "bank_id": "BANK", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-DP-1", "entity_id": "ENT-1", "account_id": "A-USDC", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            {"id": "REL-DP-2", "entity_id": "ENT-1", "account_id": "A-USD", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
        ],
        transactions=[
            {
                "id": "TX-DEPEG-01",
                "event_type": "FX_CONVERSION",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:01:00Z",
                "source_account_id": "A-USDC",
                "target_account_id": "A-USD",
                "amount": "10000.000000",
                "currency": "USDC",
                "fx_counter_amount": "9400.00",
                "fx_counter_currency": "USD",
            }
        ],
    )
    signer = Ed25519Signer.generate()
    rep_depeg = evaluate_operational_drift(depeg_led, evaluated_at_utc="2026-06-15T12:00:00Z", signer=signer)
    assert rep_depeg.status == "DRIFT_DETECTED"
    assert any(s.code == "FX_IMPLIED_DEPEG_OR_STALE_RATE" for s in rep_depeg.signals)
    ok_vr, errs_vr = verify_operational_drift_report(rep_depeg, public_key_pem=signer.public_key_pem())
    assert ok_vr is True and errs_vr == []

    # 2. Baseline vs adversarial near-miss [80%, 100%) clustering triggers both near-miss & PSI + Wilson override
    def _make_cohort_ledger(ns: str, amounts: list[str]) -> CanonicalLedger:
        return CanonicalLedger.build(
            namespace=ns,
            entities=[{"id": "E1", "name": "C1", "entity_type": "BUSINESS", "country": "US"}],
            accounts=[
                {"id": "A1", "bank_id": "B1", "currency": "USD"},
                {"id": "A2", "bank_id": "B2", "currency": "USD"},
            ],
            relationships=[
                {"id": f"REL-{ns}-1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None},
            ],
            transactions=[
                {
                    "id": f"TX-{ns}-{i}",
                    "event_type": "TRANSFER",
                    "event_at": f"2026-06-15T10:{i:02d}:00Z",
                    "posted_at": f"2026-06-15T10:{i:02d}:05Z",
                    "source_account_id": "A1",
                    "target_account_id": "A2",
                    "amount": amt,
                    "currency": "USD",
                }
                for i, amt in enumerate(amounts)
            ],
        )

    base_led = _make_cohort_ledger("base", ["1500.00"] * 12)
    adv_led = _make_cohort_ledger("adv", ["9600.00"] * 10 + ["1500.00"] * 2)
    small_led = _make_cohort_ledger("small", ["9600.00"] * 4)

    rep_small = evaluate_operational_drift(small_led, evaluated_at_utc="2026-06-15T12:00:00Z")
    assert rep_small.status == "NOMINAL"  # n=4 < min_sample_size=10 avoids false alarm

    rep_adv = evaluate_operational_drift(
        adv_led,
        baseline_ledger=base_led,
        mlro_override_count=8,
        total_reviewed_cases=20,
        forecasts_source=REPO_ROOT / "FORECASTS.md",
        evaluated_at_utc="2027-08-01T00:00:00Z",
    )
    codes = {s.code for s in rep_adv.signals}
    assert "NEAR_MISS_SMURFING_CONCENTRATION_SPIKE" in codes
    assert "POPULATION_DISTRIBUTION_DRIFT_PSI" in codes
    assert "MLRO_OVERRIDE_DISAGREEMENT_SPIKE" in codes
    assert "FORECAST_REVIEW_DUE" in codes
    psi_s, jsd_s = compute_psi_and_jsd(base_counts := {"under_50pct": 12}, {"near_miss_95_to_100pct": 12})
    assert Decimal(psi_s) > Decimal("1.0") and Decimal(jsd_s) > Decimal("0.5") and base_counts["under_50pct"] == 12

    # 3. Repo FORECASTS.md schema & horizon audit (NOMINAL in mid-2026, due in mid-2027)
    fc_now = audit_forecast_registry(REPO_ROOT / "FORECASTS.md", as_of_utc="2026-06-15T00:00:00Z")
    assert fc_now.valid is True and fc_now.total_forecasts >= 5 and fc_now.due_forecast_ids == ()
    assert validate_forecasts_markdown_text("# Broken without JSON block") != []

    # 4. CLI, Sidecar & MCP drift surfaces
    depeg_path = tmp_path / "depeg_led.json"
    depeg_path.write_text(json.dumps(depeg_led.to_dict()), encoding="utf-8")
    rc_d = cli_main(["verify", "--drift-check", "--ledger", str(depeg_path), "--reference-utc", "2026-06-15T12:00:00Z"])
    assert rc_d == 1 and json.loads(capsys.readouterr().out)["status"] == "DRIFT_DETECTED"

    client = TestClient(create_sidecar_app())
    r_dr = client.post("/v1/telemetry/drift", json={"ledger": depeg_led.to_dict(), "evaluated_at_utc": "2026-06-15T12:00:00Z"})
    assert r_dr.status_code == 200 and r_dr.json()["verified"] is False

    mcp = ArgusMCPServer()
    mcp_fc, mcp_err = mcp.call_tool(
        "argus_audit_agent_mandate_and_drift",
        {
            "forecast_registry_markdown": (REPO_ROOT / "FORECASTS.md").read_text(encoding="utf-8"),
            "reference_utc": "2026-06-15T00:00:00Z",
        },
    )
    assert not mcp_err and mcp_fc["verified"] is True

    # 5. SECURITY.md <-> live AST domain count parity guard inside generate_sbom.py (kills M252)
    from scripts.generate_sbom import generate_cyclonedx_sbom, validate_cyclonedx_sbom

    live_bom = generate_cyclonedx_sbom(repo_root=REPO_ROOT)
    assert validate_cyclonedx_sbom(live_bom, repo_root=REPO_ROOT) == []

    fake_repo = tmp_path / "stale_sec_repo"
    (fake_repo / "argus_verify").mkdir(parents=True)
    for pyf in (REPO_ROOT / "argus_verify").rglob("*.py"):
        rel = pyf.relative_to(REPO_ROOT)
        dst = fake_repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(pyf.read_bytes())
    (fake_repo / "SECURITY.md").write_text("# Security\nHas `41` AST-locked domain constants.\n", encoding="utf-8")
    stale_errs = validate_cyclonedx_sbom(live_bom, repo_root=fake_repo)
    assert any("SECURITY.md" in e for e in stale_errs)
