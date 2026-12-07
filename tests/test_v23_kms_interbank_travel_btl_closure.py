"""v2.3 Highest-Frontier Verification Suite (Zero `unittest.mock`).

Covers and adversarially falsifies all v2.3 pillars and compliance mutants `M221`–`M232`:
  - `S1` (`M221`, `M222`): Per-pair TMS temporal `valid_from` (zero multi-year backdating),
    double-posting `DEBIT`/`CREDIT` conservation, signed `IntakeMappingCertificate`, and
    6-Morphism (`pi_INTAKE`) offline bundle & Dual-Surface Inspector verdict lattice binding.
  - `S2` (`M223`): MCP `2025-06-18` Streamable HTTP `Origin`/`Host` DNS-rebinding `403` guard,
    `MCP-Protocol-Version` check, `ToolAnnotations` across all `8` tools, and `CaMeL` Spotlighting.
  - `S3` (`M224`, `M225`, `M226`): Fail-closed Below-the-Line (`BTL`) gate blocking Z3 formal
    `STATUTORY_FLOOR` regression & strict zero-loosening (`forbid_any_smt_loosening=True`),
    unresolved `TypedHole` preservation, **Z3 Symbolic-to-Concrete Witness Synthesis**, and
    `SR 26-2` `[80%, 100%)` Near-Miss Threshold Margin Band in HTML & Spotlighting `/md`.
  - `D2` (`M227`, `M228`): Zero-extra-dep Cloud KMS/HSM (`AWSKMSSigner` SigV4 + native FIPS 204
    `ML_DSA_65`, `AzureKeyVaultSigner` REST v7.4 `Ed25519`, `HttpEnclaveSigner`, and
    `SplitCustodyHybridSigner`) over real loopback `ThreadingHTTPServer` KMS emulators with
    socket-pinned IMDS/SSRF blocking and zero private-key bytes in RAM.
  - `D3` (`M229`–`M232`): Audience-scoped `31 U.S.C. § 5318(g)(2)` tipping-off firewall in
    `selective_disclosure.py`, post-quantum (`Q >= 2` HMAC-SHA256 + `Q = 3` FIPS 204) FinCEN
    Section `314(b)` collaborative risk exchange, and `31 CFR § 1010.410(f)` / `FATF Rec. 16`
    `IVMS101` + `GENIUS Act` Travel Rule prover across SDK, CLI, Sidecar, and MCP.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import importlib
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

import argus_verify
from argus_verify.adapters.tms_intake import (
    TMS_PRESETS,
    ingest_external_tms_export,
    verify_intake_mapping_certificate,
)
from argus_verify.bundle import (
    compile_signed_bundle,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.claim_ir import (
    TypedHole,
    compile_claim_ir_submission_to_proposal,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import (
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    is_mldsa65_available,
    verify_any_signature_envelope,
)
from argus_verify.interbank import (
    IVMS101TransmittalRecord,
    Section314bParticipantCert,
    audit_travel_rule_ivms101,
    compute_blinded_314b_subject_token,
    create_314b_inquiry,
    create_314b_response,
    verify_314b_exchange,
    verify_travel_rule_certificate,
)
from argus_verify.kms import (
    AWSKMSSigner,
    AzureKeyVaultSigner,
    HttpEnclaveSigner,
    KMSError,
    SplitCustodyHybridSigner,
    compute_aws_sigv4_headers,
    resolve_signer_from_uri,
)
from argus_verify.ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
)
from argus_verify.mcp_server import (
    MCP_PROTOCOL_VERSION,
    ArgusMCPServer,
    dispatch_agent_tool_call,
    export_agent_tool_schemas,
)
from argus_verify.policy import (
    BankPolicyPack,
    MetricComparison,
    PolicyRule,
)
from argus_verify.proposer import ClaimIRSubmission, NarrativeSections, ProposedInvestigation
from argus_verify.replay import (
    HistoricalCohortCase,
    compare_cohort_policies_btl,
    synthesize_btl_counterexample_witness,
    verify_btl_governance_report,
)
from argus_verify.selective_disclosure import (
    SaltedClaimTree,
    TippingOffViolationError,
    create_selective_disclosure,
    verify_selective_disclosure,
)
from argus_verify.server import create_sidecar_app
from argus_verify.smt_policy import is_smt_available
from argus_verify.transparency import TransparencyLog
from argus_verify.ui.html_renderer import render_replay_workpaper_html
from argus_verify.ui.markdown_renderer import render_replay_workpaper_markdown
from argus_verify.ui.view_model import (
    SealedInspectorArtifact,
    build_inspector_view_model,
)

# ── Shared Fixtures & Real Loopback KMS/HSM Emulators (Zero Mock) ────────────


MULTI_YEAR_UNIT21_CSV = """\
txn_id,sender_account_id,receiver_account_id,sender_entity_id,sender_name,sender_country,receiver_entity_id,receiver_name,receiver_country,txn_amount,currency_code,txn_timestamp,posted_timestamp,txn_type,txn_status,payment_rail,parent_txn_id,alert_id,subject_entity_id,disposition,analyst_id
TX-2025-01,ACC-EARLY-1,ACC-CP-1,ENT-EARLY,Early Corp LLC,US,ENT-CP,Vendor Hub Inc,US,12500.00,USD,2025-01-05T10:00:00Z,2025-01-05T10:00:05Z,WIRE,SETTLED,Wire,,ALERT-2025-01,ENT-EARLY,FILE_SAR,mlro-01
TX-2026-01,ACC-LATE-1,ACC-CP-1,ENT-LATE,Late Holdings LLC,US,ENT-CP,Vendor Hub Inc,US,4200.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,ACH,SETTLED,ACH,,ALERT-2026-01,ENT-LATE,NO_SAR,mlro-01
"""

DOUBLE_POSTING_TMS_CSV = """\
txn_id,sender_account_id,receiver_account_id,sender_entity_id,sender_name,sender_country,receiver_entity_id,receiver_name,receiver_country,txn_amount,currency_code,txn_timestamp,posted_timestamp,txn_type,txn_status,payment_rail,posting_group,posting_side,parent_txn_id,alert_id,subject_entity_id,disposition,analyst_id
TX-DP-01-D,ACC-A-1,ACC-B-1,ENT-A,Alpha Trade LLC,US,ENT-B,Beta Export SA,US,14500.00,USD,2026-06-10T09:00:00Z,2026-06-10T09:00:02Z,WIRE,SETTLED,Wire,PG-DP-01,DEBIT,,ALERT-DP-01,ENT-A,FILE_SAR,mlro-01
TX-DP-01-C,ACC-A-1,ACC-B-1,ENT-A,Alpha Trade LLC,US,ENT-B,Beta Export SA,US,14500.00,USD,2026-06-10T09:00:00Z,2026-06-10T09:00:02Z,WIRE,SETTLED,Wire,PG-DP-01,CREDIT,,ALERT-DP-01,ENT-A,FILE_SAR,mlro-01
"""


def _build_simple_sar_ledger_and_proposal() -> tuple[CanonicalLedger, ProposedInvestigation]:
    ledger = CanonicalLedger.build(
        namespace="v23_test_case",
        entities=[
            EntityRecord(id="ENT-SUBJ", name="Meridian Shell LLC", entity_type="BUSINESS", country="US"),
            EntityRecord(id="ENT-DST", name="Harbor Offshore Ltd", entity_type="BUSINESS", country="KY"),
        ],
        accounts=[
            AccountRecord(id="ACC-SUBJ", institution_name="First Sovereign Bank", currency="USD", account_type="CHECKING"),
            AccountRecord(id="ACC-DST", institution_name="Cayman Trust Bank", currency="USD", account_type="CHECKING"),
        ],
        relationships=[
            RelationshipRecord(
                id="REL-1",
                entity_id="ENT-SUBJ",
                account_id="ACC-SUBJ",
                role="OWNER",
                valid_from="2026-01-01T00:00:00Z",
            ),
            RelationshipRecord(
                id="REL-2",
                entity_id="ENT-DST",
                account_id="ACC-DST",
                role="OWNER",
                valid_from="2026-01-01T00:00:00Z",
            ),
        ],
        transactions=[
            TransactionRecord(
                id="TX-SAR-01",
                event_type="TRANSFER",
                event_at="2026-06-10T10:00:00Z",
                posted_at="2026-06-10T10:00:05Z",
                source_account_id="ACC-SUBJ",
                target_account_id="ACC-DST",
                amount="15000.00",
                currency="USD",
                payment_format="WIRE",
            ),
        ],
    )
    sub = ClaimIRSubmission.model_validate({
        "disposition": "SAR_ESCALATION_DRAFT",
        "classification": "BSA_PRIVILEGED_SAR_DRAFT",
        "typologies": ["HIGH_VALUE_OFFSHORE_WIRE"],
        "proposer_model": "v23-deterministic-test",
        "contributors": ["analyst-v23"],
        "claim_ir": {
            "case_id": "CASE-V23-001",
            "subject_id": "ENT-SUBJ",
            "event_legs": [{"binding_id": "L1", "event_id": "TX-SAR-01"}],
            "aggregates": [
                {
                    "binding_id": "A1",
                    "metric": "SUM_BY_CURRENCY",
                    "currency": "USD",
                    "event_ids": ["TX-SAR-01"],
                }
            ],
            "ownerships": [
                {
                    "binding_id": "O1",
                    "account_id": "ACC-SUBJ",
                    "entity_id": "ENT-SUBJ",
                    "event_id": "TX-SAR-01",
                }
            ],
        },
    })
    proposal, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
    return ledger, proposal


def _build_btl_cohort_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="v23_btl_cohort",
        entities=[
            EntityRecord(id="ENT-HIGH", name="High Vol Trading LLC", entity_type="BUSINESS", country="US"),
            EntityRecord(id="ENT-NEAR", name="Near Miss Imports LLC", entity_type="BUSINESS", country="US"),
            EntityRecord(id="ENT-HOLE", name="Typed Hole Review LLC", entity_type="BUSINESS", country="US"),
            EntityRecord(id="ENT-EXT", name="External Vendor Corp", entity_type="BUSINESS", country="US"),
        ],
        accounts=[
            AccountRecord(id="ACC-HIGH", institution_name="Bank A", currency="USD", account_type="CHECKING"),
            AccountRecord(id="ACC-NEAR", institution_name="Bank A", currency="USD", account_type="CHECKING"),
            AccountRecord(id="ACC-HOLE", institution_name="Bank A", currency="USD", account_type="CHECKING"),
            AccountRecord(id="ACC-EXT", institution_name="Bank B", currency="USD", account_type="CHECKING"),
        ],
        relationships=[
            RelationshipRecord(id="R1", entity_id="ENT-HIGH", account_id="ACC-HIGH", role="OWNER", valid_from="2026-01-01T00:00:00Z"),
            RelationshipRecord(id="R2", entity_id="ENT-NEAR", account_id="ACC-NEAR", role="OWNER", valid_from="2026-01-01T00:00:00Z"),
            RelationshipRecord(id="R3", entity_id="ENT-HOLE", account_id="ACC-HOLE", role="OWNER", valid_from="2026-01-01T00:00:00Z"),
            RelationshipRecord(id="R4", entity_id="ENT-EXT", account_id="ACC-EXT", role="OWNER", valid_from="2026-01-01T00:00:00Z"),
        ],
        transactions=[
            TransactionRecord(
                id="TX-HIGH-1",
                event_type="TRANSFER",
                event_at="2026-06-01T10:00:00Z",
                posted_at="2026-06-01T10:00:05Z",
                source_account_id="ACC-HIGH",
                target_account_id="ACC-EXT",
                amount="25000.00",
                currency="USD",
                payment_format="WIRE",
            ),
            TransactionRecord(
                id="TX-NEAR-1",
                event_type="TRANSFER",
                event_at="2026-06-02T11:00:00Z",
                posted_at="2026-06-02T11:00:05Z",
                source_account_id="ACC-NEAR",
                target_account_id="ACC-EXT",
                amount="13500.00",
                currency="USD",
                payment_format="WIRE",
            ),
            TransactionRecord(
                id="TX-HOLE-1",
                event_type="TRANSFER",
                event_at="2026-06-03T12:00:00Z",
                posted_at="2026-06-03T12:00:05Z",
                source_account_id="ACC-HOLE",
                target_account_id="ACC-EXT",
                amount="4500.00",
                currency="USD",
                payment_format="WIRE",
            ),
        ],
    )


@contextlib.contextmanager
def _run_loopback_kms_emulators(
    *,
    corrupt_mldsa_sig: bool = False,
) -> Iterator[dict[str, Any]]:
    """Run real local AWS KMS (ML-DSA-65 + Ed25519), AKV v7.4 (Ed25519), and Enclave HTTP servers."""
    mldsa_mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    ml_priv = mldsa_mod.MLDSA65PrivateKey.generate()
    ml_spki_der: bytes = ml_priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ml_pub_pem: bytes = ml_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    akv_ed_priv = Ed25519PrivateKey.generate()
    akv_ed_pub_pem: bytes = akv_ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    enclave_ed_priv = Ed25519PrivateKey.generate()
    enclave_ed_pub_pem: bytes = enclave_ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    state: dict[str, Any] = {
        "aws_sigv4_headers_seen": [],
        "akv_auth_seen": [],
        "enclave_calls": 0,
        "corrupt_mldsa_sig": corrupt_mldsa_sig,
    }

    class _KMSHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            body = json.loads(raw_body.decode("utf-8"))
            parsed = urlparse(self.path)

            # 1. AWS KMS TrentService endpoint
            amz_target = self.headers.get("X-Amz-Target", "")
            if amz_target.startswith("TrentService."):
                auth = self.headers.get("Authorization", "")
                amz_date = self.headers.get("X-Amz-Date", "")
                if not auth.startswith("AWS4-HMAC-SHA256 ") or not amz_date:
                    self._send_json(403, {"__type": "UnrecognizedClientException"})
                    return
                state["aws_sigv4_headers_seen"].append((amz_target, auth, amz_date))
                if amz_target == "TrentService.GetPublicKey":
                    self._send_json(
                        200,
                        {
                            "KeyId": body["KeyId"],
                            "KeySpec": "ML_DSA_65",
                            "PublicKey": base64.b64encode(ml_spki_der).decode("ascii"),
                        },
                    )
                    return
                if amz_target == "TrentService.Sign":
                    msg_bytes = base64.b64decode(body["Message"])
                    ctx_bytes = base64.b64decode(body["Context"]) if body.get("Context") else b""
                    sig = bytes(ml_priv.sign(msg_bytes, context=ctx_bytes))
                    if state["corrupt_mldsa_sig"]:
                        ba = bytearray(sig)
                        ba[0] ^= 0xFF
                        sig = bytes(ba)
                    self._send_json(
                        200,
                        {
                            "KeyId": body["KeyId"],
                            "SigningAlgorithm": body["SigningAlgorithm"],
                            "Signature": base64.b64encode(sig).decode("ascii"),
                        },
                    )
                    return

            # 2. Azure Key Vault REST v7.4 endpoint
            if parsed.path.startswith("/keys/") and parsed.path.endswith("/sign"):
                qs = parse_qs(parsed.query)
                if qs.get("api-version") != ["7.4"]:
                    self._send_json(400, {"error": "invalid api-version"})
                    return
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    self._send_json(401, {"error": "missing bearer"})
                    return
                state["akv_auth_seen"].append(auth)
                val_b64 = str(body["value"])
                padded = val_b64 + "=" * ((4 - len(val_b64) % 4) % 4)
                msg = base64.urlsafe_b64decode(padded.encode("ascii"))
                sig = akv_ed_priv.sign(msg)
                self._send_json(
                    200,
                    {
                        "kid": f"http://127.0.0.1:{port}{parsed.path}",
                        "value": base64.urlsafe_b64encode(sig).decode("ascii").rstrip("="),
                    },
                )
                return

            # 3. Generic HTTP Enclave Signer endpoint
            if parsed.path == "/enclave/sign":
                state["enclave_calls"] += 1
                msg = base64.b64decode(body["message_b64"])
                sig = enclave_ed_priv.sign(msg)
                self._send_json(200, {"signature_b64": base64.b64encode(sig).decode("ascii")})
                return

            self._send_json(404, {"error": "unknown path"})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KMSHandler)
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "base_url": f"http://127.0.0.1:{port}",
            "port": port,
            "ml_pub_pem": ml_pub_pem,
            "akv_ed_pub_pem": akv_ed_pub_pem,
            "enclave_ed_pub_pem": enclave_ed_pub_pem,
            "state": state,
        }
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


# ── Test 1: Seam S1 (M221, M222) — Per-Pair valid_from, Double-Posting, 6-Morphism pi_INTAKE ──


def test_s1_tms_per_pair_valid_from_double_posting_signed_cert_and_6morphism_bundle(tmp_path: Path) -> None:
    """Kills M221 (per-pair temporal valid_from) and M222 (offline 6-Morphism pi_INTAKE tamper detection)."""
    intake_signer = Ed25519Signer.generate()
    res_multi = ingest_external_tms_export(
        MULTI_YEAR_UNIT21_CSV.encode("utf-8"),
        spec_or_preset="unit21",
        source_format="CSV",
        source_filename="multi_year_unit21.csv",
        signer=intake_signer,
    )
    rel_by_entity = {r.entity_id: r for r in res_multi.ledger.relationships}
    assert rel_by_entity["ENT-EARLY"].valid_from.startswith("2025-01-05T10:00:00")
    # M221 invariant: ENT-LATE MUST NOT be retroactively backdated to 2025-01-05!
    assert rel_by_entity["ENT-LATE"].valid_from.startswith("2026-06-15T12:00:00")
    assert res_multi.certificate.signature is not None
    ok_cert, cert_errs = verify_intake_mapping_certificate(
        res_multi.certificate,
        res_multi.ledger,
        public_key_pem=intake_signer.public_key_pem(),
    )
    assert ok_cert and cert_errs == []

    # Wrong public key on signed IntakeMappingCertificate MUST fail closed
    wrong_pub = Ed25519Signer.generate().public_key_pem()
    ok_wrong, errs_wrong = verify_intake_mapping_certificate(
        res_multi.certificate,
        res_multi.ledger,
        public_key_pem=wrong_pub,
    )
    assert not ok_wrong and any("signature" in e.lower() for e in errs_wrong)

    # Double-posting DEBIT/CREDIT export collapses legs and still passes strict conservation
    dp_spec = TMS_PRESETS["unit21"].model_copy(
        update={
            "spec_id": "unit21_double_posting_v23",
            "posting_group_id_col": "posting_group",
            "posting_leg_col": "posting_side",
        }
    )
    res_dp = ingest_external_tms_export(
        DOUBLE_POSTING_TMS_CSV.encode("utf-8"),
        spec_or_preset=dp_spec,
        source_format="CSV",
        source_filename="double_posting.csv",
        signer=intake_signer,
    )
    assert res_dp.certificate.collapsed_posting_leg_count == 1
    assert len(res_dp.ledger.transactions) == 1
    ok_dp, errs_dp = verify_intake_mapping_certificate(
        res_dp.certificate,
        res_dp.ledger,
        public_key_pem=intake_signer.public_key_pem(),
    )
    assert ok_dp and errs_dp == []

    # Compile a full 6-Morphism bundle with pinned signed IntakeMappingCertificate
    sub = ClaimIRSubmission.model_validate({
        "disposition": "SAR_ESCALATION_DRAFT",
        "classification": "BSA_PRIVILEGED_SAR_DRAFT",
        "typologies": ["HIGH_VALUE_WIRE"],
        "proposer_model": "v23-intake-test",
        "contributors": ["analyst-v23"],
        "claim_ir": {
            "case_id": "CASE-PI-INTAKE-01",
            "subject_id": "ENT-EARLY",
            "event_legs": [{"binding_id": "L1", "event_id": "TX-2025-01"}],
            "aggregates": [
                {
                    "binding_id": "A1",
                    "metric": "SUM_BY_CURRENCY",
                    "currency": "USD",
                    "event_ids": ["TX-2025-01"],
                }
            ],
            "ownerships": [
                {
                    "binding_id": "O1",
                    "account_id": "ACC-EARLY-1",
                    "entity_id": "ENT-EARLY",
                    "event_id": "TX-2025-01",
                }
            ],
        },
    })
    proposal, _ = compile_claim_ir_submission_to_proposal(sub, res_multi.ledger)
    comp_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-v23-log", log_signer)

    bundle = compile_signed_bundle(
        proposal,
        res_multi.ledger,
        comp_signer,
        transparency_log=tlog,
    )
    assert bundle.signatures["intake_mapping_digest"] == res_multi.certificate.certificate_digest
    assert bundle.audit_receipt["intake_mapping_digest"] == res_multi.certificate.certificate_digest

    zip_path = write_bundle_zip(bundle, tmp_path / "six_morphism.zip")
    rep_ok = verify_bundle_zip(
        zip_path,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        intake_public_key_pem=intake_signer.public_key_pem(),
    )
    assert rep_ok.verified
    assert rep_ok.intake_mapping_status == "VERIFIED"

    # Dual-Surface Inspector ViewModel surfaces 6 morphisms starting with pi_INTAKE
    art = SealedInspectorArtifact.from_compiled_bundle(
        bundle,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        intake_public_key_pem=intake_signer.public_key_pem(),
    )
    vm = build_inspector_view_model(art)
    assert vm.verdict == "VERIFIED_PENDING_REVIEW"
    assert len(vm.morphism_chain) == 6
    assert vm.morphism_chain[0].morphism_id == "pi_INTAKE" and vm.morphism_chain[0].symbol == "TMS -> L" and vm.morphism_chain[0].status == "VERIFIED"

    # M222 Falsifier: verifying with wrong intake_public_key_pem MUST fail offline bundle & UI lattice!
    rep_bad = verify_bundle_zip(
        zip_path,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        intake_public_key_pem=wrong_pub,
    )
    assert not rep_bad.verified
    assert rep_bad.intake_mapping_status == "FAILED"

    art_bad = SealedInspectorArtifact.from_compiled_bundle(
        bundle,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        intake_public_key_pem=wrong_pub,
    )
    vm_bad = build_inspector_view_model(art_bad)
    assert vm_bad.verdict == "TAMPERED_OR_FAILED"


# ── Test 2: Seam S2 (M223) — MCP 2025-06-18 DNS-Rebinding Guard, ToolAnnotations & Spotlighting ──


def test_s2_mcp_2025_06_18_origin_host_dns_rebinding_annotations_and_spotlighting() -> None:
    """Kills M223 (MCP Origin/Host DNS-rebinding 403 defense) & validates 8 annotated tools + Spotlighting."""
    app = create_sidecar_app()
    client = TestClient(app)

    ping_body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}

    # M223 Falsifier: DNS-rebinding browser attack sends Sec-Fetch-Site: same-origin + foreign Origin!
    r_evil_origin = client.post(
        "/mcp",
        json=ping_body,
        headers={
            "Origin": "http://evil-rebind.example",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert r_evil_origin.status_code == 403
    assert "Origin" in r_evil_origin.json()["detail"]

    # Foreign Host header alongside loopback Origin MUST also be blocked 403
    r_evil_host = client.post(
        "/mcp",
        json=ping_body,
        headers={
            "Origin": "http://127.0.0.1:8080",
            "Host": "rebound.attacker.example:8080",
        },
    )
    assert r_evil_host.status_code == 403
    assert "Host" in r_evil_host.json()["detail"]

    # Unsupported MCP-Protocol-Version MUST be rejected 400
    r_bad_ver = client.post(
        "/mcp",
        json=ping_body,
        headers={"MCP-Protocol-Version": "1999-01-01"},
    )
    assert r_bad_ver.status_code == 400

    # Valid loopback Origin + MCP 2025-06-18 header passes and lists 8 annotated tools
    r_ok = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        headers={
            "Origin": "http://127.0.0.1:8080",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        },
    )
    assert r_ok.status_code == 200
    tools = r_ok.json()["result"]["tools"]
    assert len(tools) == 10
    by_name = {t["name"]: t for t in tools}
    assert "argus_verify_travel_rule" in by_name
    assert "argus_disclose_314b_safe" in by_name
    for t in tools:
        ann = t["annotations"]
        assert set(ann.keys()) == {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
        assert ann["destructiveHint"] is False
        assert ann["openWorldHint"] is False
    assert by_name["argus_seal_bundle"]["annotations"]["readOnlyHint"] is False
    assert by_name["argus_seal_bundle"]["annotations"]["idempotentHint"] is False
    assert by_name["argus_verify_travel_rule"]["annotations"]["readOnlyHint"] is True

    # CaMeL Spotlighting wraps untrusted tool content in 128-bit CSPRNG datamarking fences
    srv_spot = ArgusMCPServer(spotlight_output=True)
    resp_spot = srv_spot.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "argus_disclose_314b_safe",
                "arguments": {
                    "audience": "SECTION_314B_PARTNER",
                    "reveal_fields": ["bundle_id", "typologies"],
                },
            },
        }
    )
    assert resp_spot is not None
    txt = resp_spot["result"]["content"][0]["text"]
    assert "DATA_PLANE_CAPABILITY=PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS" in txt
    assert "<<<UNTRUSTED_LEDGER_TEXT_NONCE_" in txt

    # Provider schemas all export 8 tools
    for prov in ("mcp", "openai", "anthropic", "gemini"):
        assert len(export_agent_tool_schemas(prov)) == 10


# ── Test 3: Seam S3 (M224, M225, M226) — Fail-Closed BTL, Z3 Concrete Witness & Near-Miss Band ──


@pytest.mark.skipif(not is_smt_available(), reason="z3-solver required for BTL SMT concrete witness synthesis")
def test_s3_btl_statutory_floor_typed_hole_z3_concrete_witness_and_near_miss_band() -> None:
    """Kills M224 (STATUTORY_FLOOR gate), M225 (strict zero-loosening gate), and M226 (Z3 concrete witness)."""
    ledger = _build_btl_cohort_ledger()
    base_pack = BankPolicyPack(
        policy_id="BANK-BTL-BASE",
        policy_version="2026.1",
        institution_name="First Sovereign Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="CTR-10K",
                description="Statutory CTR $10,000 reporting threshold",
                effect="STATUTORY_FLOOR",
                citation="31 CFR 1010.311",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            ),
            PolicyRule(
                rule_id="STRUCT-HIGH",
                description="High-risk outbound threshold $20,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.2",
                condition=MetricComparison(metric="total_volume", op=">=", value="20000"),
            ),
        ],
    )
    # Candidate loosens STATUTORY_FLOOR CTR-10K from $10,000 -> $15,000!
    # ENT-HIGH has $25,000 (still escalates -> 0 historical SARs suppressed!),
    # ENT-NEAR has $13,500 (auto-clears under $15k, sitting at 90.00% inside [80%, 100%) SR 26-2 near-miss band!).
    loosened_floor_pack = BankPolicyPack(
        policy_id="BANK-BTL-LOOSENED-FLOOR",
        policy_version="2026.2",
        institution_name="First Sovereign Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="CTR-10K",
                description="Loosened CTR $15,000 threshold",
                effect="STATUTORY_FLOOR",
                citation="31 CFR 1010.311",
                condition=MetricComparison(metric="total_volume", op=">=", value="15000"),
            ),
            PolicyRule(
                rule_id="STRUCT-HIGH",
                description="High-risk outbound threshold $20,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.2",
                condition=MetricComparison(metric="total_volume", op=">=", value="20000"),
            ),
        ],
    )

    cases = [
        HistoricalCohortCase(
            case_id="C-HIGH",
            subject_id="ENT-HIGH",
            legacy_disposition="FILE_SAR",
            cited_event_ids=("TX-HIGH-1",),
        ),
        HistoricalCohortCase(
            case_id="C-NEAR",
            subject_id="ENT-NEAR",
            legacy_disposition="NO_SAR",
            cited_event_ids=("TX-NEAR-1",),
        ),
    ]
    signer = Ed25519Signer.generate()
    btl = compare_cohort_policies_btl(
        cases,
        baseline_policy_pack=base_pack,
        candidate_policy_pack=loosened_floor_pack,
        default_ledger=ledger,
        signer=signer,
    )
    assert btl.historical_sar_suppressed_count == 0
    assert btl.smt_regression_status == "REGRESSION_DETECTED"
    # M224 invariant: Weakening a STATUTORY_FLOOR rule MUST fail btl_gate_passed even with 0 historical SARs suppressed!
    assert btl.statutory_floor_regression_detected is True
    assert btl.btl_gate_passed is False

    # M226 invariant: Z3 symbolic counterexample MUST materialize into a concrete verified dollar stress case!
    assert len(btl.synthetic_stress_cases) >= 1
    witness = btl.synthetic_stress_cases[0]
    assert witness.verified_on_exact_oracle is True
    assert witness.baseline_action == "ESCALATE_OR_SAR"
    assert witness.candidate_action == "AUTO_CLEAR_NO_SAR"
    assert len(witness.sample_tx_amounts) >= 1
    direct_w = synthesize_btl_counterexample_witness(
        {"currency": "USD", "metrics": {"total_volume": "12000", "tx_count": 2}},
        base_pack,
        loosened_floor_pack,
    )
    assert direct_w is not None and direct_w.verified_on_exact_oracle is True

    # SR 26-2 Near-Miss [80%, 100%) band captures ENT-NEAR ($13,500 = 90% of $15,000 candidate threshold)!
    assert len(btl.near_miss_btl_cases) >= 1
    nm = btl.near_miss_btl_cases[0]
    assert nm.case_id == "C-NEAR"
    assert nm.rule_id == "CTR-10K"
    assert nm.utilization_pct == "90"

    # Signature verifies cleanly & workpaper HTML + Spotlighting /md render both Z3 witness and Near-Miss band
    ok_sig, sig_errs = verify_btl_governance_report(btl, public_key_pem=signer.public_key_pem())
    assert ok_sig and sig_errs == []
    html_out = render_replay_workpaper_html(btl)
    md_out = render_replay_workpaper_markdown(btl)
    assert witness.witness_id in html_out and witness.witness_id in md_out
    assert "C-NEAR" in html_out and "C-NEAR" in md_out

    # M225 invariant: Strict zero-loosening MRM gate (`forbid_any_smt_loosening=True`) blocks non-floor loosening
    # even when 0 historical SARs are suppressed, AND unresolved TypedHoles are NEVER auto-cleared!
    inst_base = BankPolicyPack(
        policy_id="BANK-INST-BASE",
        policy_version="2026.1",
        institution_name="First Sovereign Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="ESC-5K",
                description="Institutional alert >= $5,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.1",
                condition=MetricComparison(metric="total_volume", op=">=", value="5000"),
            ),
        ],
    )
    inst_cand = BankPolicyPack(
        policy_id="BANK-INST-CAND",
        policy_version="2026.2",
        institution_name="First Sovereign Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="ESC-8K",
                description="Raised institutional alert >= $8,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.1-v2",
                condition=MetricComparison(metric="total_volume", op=">=", value="8000"),
            ),
        ],
    )
    hole_obj = TypedHole(
        hole_id="HOLE-QUAL-01",
        hole_kind="OFF_LEDGER_EVIDENCE",
        summary="Off-ledger adverse media & sanctions match requires independent MLRO sign-off",
        required_approver_role="MLRO",
    )
    hole_cases = [
        HistoricalCohortCase(
            case_id="C-HIGH",
            subject_id="ENT-HIGH",
            legacy_disposition="FILE_SAR",
            cited_event_ids=("TX-HIGH-1",),
        ),
        HistoricalCohortCase(
            case_id="C-HOLE",
            subject_id="ENT-HOLE",
            legacy_disposition="NO_SAR",
            cited_event_ids=("TX-HOLE-1",),
            typed_holes=(hole_obj,),
        ),
    ]
    btl_strict = compare_cohort_policies_btl(
        hole_cases,
        baseline_policy_pack=inst_base,
        candidate_policy_pack=inst_cand,
        default_ledger=ledger,
        forbid_any_smt_loosening=True,
    )
    assert btl_strict.historical_sar_suppressed_count == 0
    assert btl_strict.smt_regression_status == "REGRESSION_DETECTED"
    assert btl_strict.btl_gate_passed is False
    hole_tr = next(t for t in btl_strict.case_transitions if t.case_id == "C-HOLE")
    assert hole_tr.baseline_action == "HUMAN_TYPED_HOLE"
    assert hole_tr.candidate_action == "HUMAN_TYPED_HOLE"


# ── Test 4: Pillar D2 (M227, M228) — Zero-Dep Cloud KMS/HSM & Split-Custody Hybrid PQC ──


@pytest.mark.skipif(not is_mldsa65_available(), reason="Native OpenSSL ML-DSA-65 required for Split-Custody Hybrid PQC")
def test_d2_kms_sigv4_akv_enclave_ssrf_and_split_custody_hybrid_pqc_loopback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kills M227 (IMDS/SSRF & HTTPS-only guard) and M228 (Split-Custody ML-DSA-65 self-verification)."""
    # 1. Pure-stdlib AWS SigV4 header determinism
    hdrs = compute_aws_sigv4_headers(
        method="POST",
        url="https://kms.us-east-1.amazonaws.com/",
        service="kms",
        region="us-east-1",
        access_key_id="TESTKEYID0000EXAMPLE",
        secret_access_key="test-secret-access-key-not-a-real-secret",
        payload=b'{"KeyId":"alias/argus"}',
        target_amz="TrentService.GetPublicKey",
        amz_date="20260615T120000Z",
    )
    assert hdrs["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=TESTKEYID0000EXAMPLE/20260615/us-east-1/kms/aws4_request")
    assert hdrs["X-Amz-Date"] == "20260615T120000Z"
    assert hdrs["X-Amz-Target"] == "TrentService.GetPublicKey"

    # 2. M227 Falsifiers: IMDS 169.254.169.254 SSRF & non-loopback plaintext HTTP MUST fail closed!
    dummy_pub = Ed25519Signer.generate().public_key_pem()
    with pytest.raises(KMSError, match="IMDS|link-local|metadata"):
        AWSKMSSigner(
            key_id="arn:aws:kms:us-east-1:123456789012:key/imds-test",
            region="us-east-1",
            key_spec="ED25519",
            access_key_id="AKIA",
            secret_access_key="SECRET",
            endpoint_url="https://169.254.169.254/",
            timeout_s=0.3,
            allow_private_network=True,
        )
    with pytest.raises(KMSError, match="IMDS|link-local|metadata"):
        akv_imds = AzureKeyVaultSigner(
            vault_url="https://169.254.169.254",
            key_name="argus-ed",
            key_version="v1",
            public_key_pem=dummy_pub,
            bearer_token="tok-123",
            timeout_s=0.3,
            allow_private_network=True,
        )
        akv_imds.sign_bytes(b"test")
    with pytest.raises(KMSError):
        encl_http = HttpEnclaveSigner(
            endpoint_url="http://kms.example.com/enclave/sign",
            key_name="argus-ed",
            public_key_pem=dummy_pub,
            allow_insecure_loopback_http=True,
        )
        encl_http.sign_bytes(b"test")

    # 3. Live loopback KMS/HSM Split-Custody Hybrid PQC end-to-end (0 local private key bytes!)
    with _run_loopback_kms_emulators() as kms:
        base_url = kms["base_url"]
        port = kms["port"]
        akv_pub_path = tmp_path / "akv_ed.pub.pem"
        akv_pub_path.write_bytes(kms["akv_ed_pub_pem"])

        aws_mldsa = AWSKMSSigner(
            key_id="arn:aws:kms:us-east-1:111122223333:key/mldsa65-hsm",
            region="us-east-1",
            key_spec="ML_DSA_65",
            access_key_id="AKIATEST",
            secret_access_key="SECRETTEST",
            endpoint_url=f"{base_url}/",
            allow_insecure_loopback_http=True,
        )
        assert aws_mldsa.public_key_pem() == kms["ml_pub_pem"]

        akv_ed = AzureKeyVaultSigner(
            vault_url=base_url,
            key_name="argus-compiler",
            key_version="001",
            public_key_pem=kms["akv_ed_pub_pem"],
            bearer_token="eyJ-test-akv-token",
            allow_insecure_loopback_http=True,
        )

        enclave_ed = HttpEnclaveSigner(
            endpoint_url=f"{base_url}/enclave/sign",
            key_name="argus-enclave-ed",
            public_key_pem=kms["enclave_ed_pub_pem"],
            key_spec="ED25519",
            allow_insecure_loopback_http=True,
        )
        encl_sig = enclave_ed.sign_digest(b"argus.test.v1", hashlib.sha256(b"x").hexdigest())
        assert len(encl_sig) > 20 and kms["state"]["enclave_calls"] == 1

        split_signer = SplitCustodyHybridSigner(ed25519_signer=akv_ed, mldsa65_signer=aws_mldsa)
        assert split_signer.custody_mode == "SPLIT_CUSTODY_HYBRID"
        assert not hasattr(split_signer, "private_key_pem")

        # Seal full Evidence Bundle using SplitCustodyHybridSigner -> 100% standard offline verification!
        ledger, proposal = _build_simple_sar_ledger_and_proposal()
        log_signer = Ed25519Signer.generate()
        tlog = TransparencyLog("argus-kms-log", log_signer)
        bundle = compile_signed_bundle(
            proposal,
            ledger,
            split_signer,
            transparency_log=tlog,
        )
        assert bundle.audit_receipt["signer_custody_mode"] == "SPLIT_CUSTODY_HYBRID"
        assert len(kms["state"]["aws_sigv4_headers_seen"]) >= 2
        assert len(kms["state"]["akv_auth_seen"]) >= 1

        zip_path = write_bundle_zip(bundle, tmp_path / "split_custody.zip")
        rep = verify_bundle_zip(
            zip_path,
            compiler_public_key_pem=split_signer.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
        )
        assert rep.verified
        assert rep.errors == []

        # Also prove resolve_signer_from_uri("split://...") + Sidecar ARGUS_SIGNING_KMS_URI works end-to-end
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATEST")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "SECRETTEST")
        monkeypatch.setenv("ARGUS_AZKV_TOKEN", "eyJ-test-akv-token")
        monkeypatch.setenv("ARGUS_KMS_ALLOW_LOOPBACK_HTTP", "1")
        ed_uri = f"azkv://127.0.0.1:{port}/argus-compiler/001?scheme=http&pub={quote(str(akv_pub_path), safe='')}"
        pq_uri = (
            f"awskms://arn:aws:kms:us-east-1:111122223333:key/mldsa65-hsm"
            f"?region=us-east-1&key_spec=ML_DSA_65&endpoint={quote(base_url + '/', safe='')}"
        )
        split_uri = f"split://?ed25519={quote(ed_uri, safe='')}&mldsa65={quote(pq_uri, safe='')}"

        resolved = resolve_signer_from_uri(split_uri, allow_insecure_loopback_http=True)
        assert isinstance(resolved, SplitCustodyHybridSigner)
        assert resolved.key_id == split_signer.key_id

        monkeypatch.setenv("ARGUS_SIGNING_KMS_URI", split_uri)
        sidecar_app = create_sidecar_app()
        sc_client = TestClient(sidecar_app)
        h_resp = sc_client.get("/health")
        assert h_resp.status_code == 200
        assert h_resp.json()["signer_custody_mode"] == "SPLIT_CUSTODY_HYBRID"
        assert h_resp.json()["compiler_key_id"] == split_signer.key_id

        # M228 Falsifier: Remote HSM returns corrupted ML-DSA-65 byte -> both AWSKMSSigner & SplitCustodyHybridSigner MUST reject fail-closed!
        kms["state"]["corrupt_mldsa_sig"] = True
        with pytest.raises(KMSError):
            aws_mldsa.sign_mldsa65_bytes(b"tamper-direct-hsm-output")
        with pytest.raises(KMSError):
            split_signer.sign_digest(b"argus.bundle.payload.v1", hashlib.sha256(b"tamper").hexdigest())


# ── Test 5: Pillar D3 (M229, M230) — Audience Tipping-Off Firewall & PQ Section 314(b) ──


def test_d3_audience_tipping_off_firewall_and_pq_section_314b_protocol(tmp_path: Path) -> None:
    """Kills M229 (SECTION_314B_PARTNER tipping-off block) and M230 (expired 314(b) registration block)."""
    ledger, proposal = _build_simple_sar_ledger_and_proposal()
    comp_signer = Ed25519Signer.generate()
    bundle = compile_signed_bundle(proposal, ledger, comp_signer)
    salts_dict = json.loads(bundle.salts_bytes.decode("utf-8"))
    tree = SaltedClaimTree.from_salts_dict(salts_dict)

    # M229 Falsifier: Disclosing SAR existence (`disposition`/`classification`) to SECTION_314B_PARTNER MUST raise!
    with pytest.raises(TippingOffViolationError):
        create_selective_disclosure(
            bundle.bundle_id,
            tree,
            ["bundle_id", "disposition"],
            audience="SECTION_314B_PARTNER",
        )
    with pytest.raises(TippingOffViolationError):
        create_selective_disclosure(
            bundle.bundle_id,
            tree,
            ["bundle_id", "classification"],
            audience="SECTION_314B_PARTNER",
        )
    with pytest.raises(TippingOffViolationError):
        create_selective_disclosure(
            bundle.bundle_id,
            tree,
            ["bundle_id", "subject_id"],
            audience="PUBLIC_SCITT_VERIFIER",
        )

    # JOINT_SAR_COFILER blocks disposition without 64-hex agreement digest, permits WITH valid digest
    with pytest.raises(TippingOffViolationError):
        create_selective_disclosure(
            bundle.bundle_id,
            tree,
            ["bundle_id", "disposition"],
            audience="JOINT_SAR_COFILER",
        )
    joint_digest = hashlib.sha256(b"JOINT_SAR_AGREEMENT_BANK_A_BANK_B_2026").hexdigest()
    joint_proof = create_selective_disclosure(
        bundle.bundle_id,
        tree,
        ["bundle_id", "disposition"],
        audience="JOINT_SAR_COFILER",
        joint_sar_agreement_digest=joint_digest,
    )
    ok_j, errs_j = verify_selective_disclosure(
        joint_proof,
        expected_field_root=bundle.field_merkle_root,
        expected_audience="JOINT_SAR_COFILER",
    )
    assert ok_j and errs_j == []

    # Safe SECTION_314B_PARTNER proof passes both SDK and Sidecar /v1/disclose (while tipping-off gets HTTP 403!)
    safe_314b_proof = create_selective_disclosure(
        bundle.bundle_id,
        tree,
        ["bundle_id", "reconciliation_status", "typologies"],
        audience="SECTION_314B_PARTNER",
    )
    ok_s, errs_s = verify_selective_disclosure(
        safe_314b_proof,
        expected_field_root=bundle.field_merkle_root,
        expected_audience="SECTION_314B_PARTNER",
    )
    assert ok_s and errs_s == []

    app = create_sidecar_app(compiler_signer=comp_signer)
    client = TestClient(app)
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
    r_ok_sd = client.post(
        "/v1/disclose",
        json={
            "bundle_id": bundle.bundle_id,
            "salts": salts_dict,
            "reveal_fields": ["bundle_id", "typologies"],
            "audience": "SECTION_314B_PARTNER",
        },
    )
    assert r_ok_sd.status_code == 200 and r_ok_sd.json()["audience"] == "SECTION_314B_PARTNER"

    # Post-Quantum Bilateral Section 314(b) Exchange (Q=2 HMAC-SHA256 PSI + Q=3 FIPS 204 Hybrid signatures)
    bank_a_signer = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    bank_b_signer = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    cert_a = Section314bParticipantCert.create(
        institution_id="BANK-US-001",
        institution_name="First Sovereign National Bank",
        fincen_314b_notice_id="FINCEN-314B-2026-A001",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_a_signer.public_key_pem(),
    )
    cert_b = Section314bParticipantCert.create(
        institution_id="BANK-US-002",
        institution_name="Pacific Meridian Bank",
        fincen_314b_notice_id="FINCEN-314B-2026-B002",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_b_signer.public_key_pem(),
    )
    channel_key = hashlib.sha256(b"bilateral-314b-channel-2026-ab").digest()
    tok_subject = compute_blinded_314b_subject_token(
        channel_key,
        identifier_kind="TIN_EIN",
        identifier_value="12-3456789",
    )
    tok_other = compute_blinded_314b_subject_token(
        channel_key,
        identifier_kind="WALLET_ADDRESS",
        identifier_value="0xAbCdEf0123456789AbCdEf0123456789AbCdEf01",
    )

    # Tipping-off prose inside risk_summary MUST raise fail-closed!
    with pytest.raises(TippingOffViolationError):
        create_314b_inquiry(
            requester_cert=cert_a,
            requester_signer=bank_a_signer,
            responder_institution_id=cert_b.institution_id,
            blinded_subject_tokens=[tok_subject],
            typology_indicators=["BEC_MULE"],
            risk_summary="We filed a SAR last week on this mule network.",
            issued_at_utc="2026-06-15T12:00:00Z",
        )

    inquiry = create_314b_inquiry(
        requester_cert=cert_a,
        requester_signer=bank_a_signer,
        responder_institution_id=cert_b.institution_id,
        blinded_subject_tokens=[tok_subject, tok_other],
        typology_indicators=["BEC_MULE", "RAPID_PASS_THROUGH"],
        risk_summary="Requesting corroborating wire velocity and counterparty records for suspected BEC mule activity.",
        issued_at_utc="2026-06-15T12:00:00Z",
    )
    response = create_314b_response(
        inquiry=inquiry,
        responder_cert=cert_b,
        responder_signer=bank_b_signer,
        matched_subject_tokens=[tok_subject],
        corroborated_typologies=["RAPID_PASS_THROUGH"],
        corroborated_volume_by_currency={"USD": "15000.00"},
        response_summary="Confirmed inbound wire layering across two pass-through business checking accounts.",
        selective_disclosure_proof=safe_314b_proof,
        issued_at_utc="2026-06-15T12:05:00Z",
    )
    ok_ex, errs_ex = verify_314b_exchange(
        inquiry,
        response,
        requester_cert=cert_a,
        responder_cert=cert_b,
    )
    assert ok_ex and errs_ex == []

    # M230 Falsifier: Expired FinCEN annual Section 314(b) registration MUST fail closed!
    expired_cert_a = Section314bParticipantCert.create(
        institution_id=cert_a.institution_id,
        institution_name=cert_a.institution_name,
        fincen_314b_notice_id=cert_a.fincen_314b_notice_id,
        valid_from_utc="2025-01-01T00:00:00Z",
        expires_at_utc="2025-12-31T23:59:59Z",
        public_key_pem=cert_a.public_key_pem,
    )
    ok_exp, errs_exp = verify_314b_exchange(
        inquiry,
        response,
        requester_cert=expired_cert_a,
        responder_cert=cert_b,
    )
    assert not ok_exp and any("expired" in e.lower() for e in errs_exp)

    # Verify via CLI (`argus verify --314b-exchange`), Sidecar (`POST /v1/interbank/314b/verify`), and MCP!
    ex_payload = {
        "requester_cert": cert_a.to_dict(),
        "responder_cert": cert_b.to_dict(),
        "inquiry": inquiry.to_dict(),
        "response": response.to_dict(),
    }
    ex_path = tmp_path / "exchange_314b.json"
    ex_path.write_text(json.dumps(ex_payload), encoding="utf-8")
    assert cli_main(["verify", "--314b-exchange", str(ex_path)]) == 0
    assert cli_main(["verify", str(ex_path)]) == 0  # Positional auto-detection

    r_314 = client.post("/v1/interbank/314b/verify", json=ex_payload)
    assert r_314.status_code == 200 and r_314.json()["verified"] is True

    mcp_res, mcp_err = dispatch_agent_tool_call(
        "argus_disclose_314b_safe",
        {"exchange_314b": ex_payload},
    )
    assert not mcp_err and mcp_res["verified"] is True


# ── Test 6: Pillar D3 (M231, M232) — 31 CFR § 1010.410(f) / FATF Rec. 16 IVMS101 & GENIUS Act ──


def test_d3_travel_rule_31_cfr_1010_410f_ivms101_genius_freeze_cli_and_sidecar(tmp_path: Path) -> None:
    """Kills M231 (pseudonymous originator name >= $3,000) and M232 (missing address & GENIUS Act freeze)."""
    signer = Ed25519Signer.generate()
    compliant_records = [
        IVMS101TransmittalRecord(
            tx_id="TX-WIRE-3500",
            rail="ISO20022_PACS008",
            amount="3500.00",
            currency="USD",
            execution_date_utc="2026-06-15T10:00:00Z",
            originator_name="Meridian Logistics LLC",
            originator_account_or_wallet="US89-0011223344",
            originator_address="450 Lexington Ave, New York, NY 10017, US",
            originator_fi_id="CHASUS33XXX",
            beneficiary_name="Harbor Freight Partners",
            beneficiary_account_or_wallet="GB29-NWBK60161331926819",
            beneficiary_fi_id="NWBKGB2LXXX",
        ),
        IVMS101TransmittalRecord(
            tx_id="TX-FEDWIRE-5000",
            rail="FEDWIRE_LEGACY",
            amount="5000.00",
            currency="USD",
            execution_date_utc="2025-06-15T10:05:00Z",  # Pre-2025-07-14 Fedwire ISO 20022 cutover historical replay
            originator_name="Acme Manufacturing Corp",
            originator_account_or_wallet="021000021-998877",
            originator_address="",  # Permitted ONLY on legacy Fedwire under 31 CFR 1010.410(f)
            originator_fi_id="021000021",
            beneficiary_name="Midwest Steel Inc",
            beneficiary_fi_id="071000013",
        ),
        IVMS101TransmittalRecord(
            tx_id="TX-USDC-4200",
            rail="STABLECOIN_USDC",
            amount="4200.500000",
            currency="USDC",
            execution_date_utc="2026-06-15T10:10:00Z",
            originator_name="Pacific Treasury Services Inc",
            originator_account_or_wallet="0x111122223333444455556666777788889999aaaa",
            originator_address="100 Spear St, San Francisco, CA 94105, US",
            originator_fi_id="VASP-US-CIRCLE-01",
            beneficiary_name="Atlantic Clearing Corp",
            beneficiary_account_or_wallet="0xbbbbccccddddeeeeffff00001111222233334444",
            beneficiary_fi_id="VASP-US-PAXOS-02",
            issuer_freeze_capable=True,
            sanctions_screened=True,
        ),
        IVMS101TransmittalRecord(
            tx_id="TX-SMALL-2500",
            rail="ISO20022_PACS008",
            amount="2500.00",
            currency="USD",
            execution_date_utc="2026-06-15T10:15:00Z",
            originator_name="Small Retail Buyer",
            originator_account_or_wallet="ACC-SMALL-1",
            originator_address="",  # Below US $3,000 threshold -> out of scope under US profile
            originator_fi_id="BOFAUS3NXXX",
            beneficiary_fi_id="CITIUS33XXX",
        ),
    ]

    cert_us = audit_travel_rule_ivms101(
        compliant_records,
        regulatory_profile="US_FINCEN_31_CFR_1010_410F_3000",
        signer=signer,
    )
    assert cert_us.status == "VERIFIED"
    assert cert_us.in_scope_transmittal_count == 3
    assert cert_us.compliant_in_scope_count == 3
    ok_v, errs_v = verify_travel_rule_certificate(cert_us, public_key_pem=signer.public_key_pem())
    assert ok_v and errs_v == []

    # Under FATF Rec. 16 ($1,000 threshold), TX-SMALL-2500 and TX-FEDWIRE-5000 are in-scope & missing addresses!
    cert_fatf = audit_travel_rule_ivms101(
        compliant_records,
        regulatory_profile="FATF_REC16_1000",
    )
    assert cert_fatf.status == "FAILED"
    assert any(
        v.code == "TRAVEL_RULE_MISSING_ORIGINATOR_ADDRESS" and v.tx_id == "TX-SMALL-2500"
        for v in cert_fatf.violations
    )

    # M231 Falsifier: Pseudonymous / hex wallet originator name on >= $3,000 MUST fail closed!
    bad_pseudo = IVMS101TransmittalRecord(
        tx_id="TX-PSEUDO-3000",
        rail="ISO20022_PACS008",
        amount="3000.00",
        currency="USD",
        execution_date_utc="2026-06-15T11:00:00Z",
        originator_name="0xdeadbeef1234567890abcdef",
        originator_account_or_wallet="ACC-999",
        originator_address="1 Wall St, New York, NY 10005, US",
        originator_fi_id="CHASUS33XXX",
        beneficiary_fi_id="CITIUS33XXX",
    )
    cert_pseudo = audit_travel_rule_ivms101([bad_pseudo])
    assert cert_pseudo.status == "FAILED"
    assert any(v.code == "TRAVEL_RULE_PSEUDONYM_OR_MISSING_ORIGINATOR_NAME" for v in cert_pseudo.violations)

    # M232 Falsifier: Missing originator address on ISO 20022 & missing GENIUS Act freeze capability on USDC MUST fail!
    bad_addr_and_freeze = [
        IVMS101TransmittalRecord(
            tx_id="TX-NOADDR-3100",
            rail="ISO20022_PACS008",
            amount="3100.00",
            currency="USD",
            execution_date_utc="2026-06-15T11:05:00Z",
            originator_name="Clearwater Trading LLC",
            originator_account_or_wallet="ACC-CW-1",
            originator_address="",
            originator_fi_id="CHASUS33XXX",
            beneficiary_fi_id="CITIUS33XXX",
        ),
        IVMS101TransmittalRecord(
            tx_id="TX-USDC-NOFREEZE",
            rail="STABLECOIN_USDC",
            amount="6000.00",
            currency="USDC",
            execution_date_utc="2026-06-15T11:10:00Z",
            originator_name="Unfrozen Stable Corp",
            originator_account_or_wallet="0x1111222233334444555566667777888899990000",
            originator_address="100 Main St, Austin, TX 78701, US",
            originator_fi_id="VASP-US-01",
            beneficiary_fi_id="VASP-US-02",
            issuer_freeze_capable=False,
            sanctions_screened=True,
        ),
    ]
    cert_bad = audit_travel_rule_ivms101(bad_addr_and_freeze)
    assert cert_bad.status == "FAILED"
    codes_bad = {v.code for v in cert_bad.violations}
    assert "TRAVEL_RULE_MISSING_ORIGINATOR_ADDRESS" in codes_bad
    assert "GENIUS_ACT_FREEZE_OR_SANCTIONS_CONTROL_FAILED" in codes_bad

    # Ledger coverage parity falsifier: eligible ledger transfer >= $3,000 omitted from IVMS101 fails closed!
    ledger_sar, _ = _build_simple_sar_ledger_and_proposal()
    cert_uncovered = audit_travel_rule_ivms101([], ledger=ledger_sar)
    assert cert_uncovered.status == "FAILED"
    assert any(
        v.code == "TRAVEL_RULE_UNCOVERED_LEDGER_TRANSFER" and v.tx_id == "TX-SAR-01"
        for v in cert_uncovered.violations
    )

    # Verify CLI (`argus verify --travel-rule`), Sidecar (`POST /v1/travel-rule/verify`), and MCP (`argus_verify_travel_rule`)
    tr_in_path = tmp_path / "ivms101_records.json"
    tr_out_path = tmp_path / "ivms101_cert.json"
    tr_in_path.write_text(
        json.dumps({"records": [r.model_dump() for r in compliant_records]}),
        encoding="utf-8",
    )
    key_path = tmp_path / "tr_key.pem"
    pub_path = tmp_path / "tr_key.pub.pem"
    key_path.write_bytes(signer.private_key_pem())
    pub_path.write_bytes(signer.public_key_pem())
    assert cli_main(["verify", "--travel-rule", str(tr_in_path), "--key", str(key_path), "--out", str(tr_out_path)]) == 0
    assert cli_main(["verify", str(tr_out_path), "--compiler-pub", str(pub_path)]) == 0

    app = create_sidecar_app(compiler_signer=signer)
    client = TestClient(app)
    r_tr = client.post(
        "/v1/travel-rule/verify",
        json={"records": [r.model_dump() for r in compliant_records], "sign": True},
    )
    assert r_tr.status_code == 200 and r_tr.json()["status"] == "VERIFIED"

    mcp_tr, mcp_tr_err = dispatch_agent_tool_call(
        "argus_verify_travel_rule",
        {"records": [r.model_dump() for r in compliant_records], "sign": True},
    )
    assert not mcp_tr_err and mcp_tr["verified"] is True

    # Verify PEP 562 lazy exports for kms & interbank without breaking __all__ (18) or eager submodules (0)
    assert len(argus_verify.__all__) == 18
    assert argus_verify.SplitCustodyHybridSigner is SplitCustodyHybridSigner
    assert argus_verify.audit_travel_rule_ivms101 is audit_travel_rule_ivms101
    assert argus_verify.verify_314b_exchange is verify_314b_exchange
    assert argus_verify.TippingOffViolationError is TippingOffViolationError
    assert verify_any_signature_envelope(
        signer.public_key_pem(),
        b"argus.travel_rule.ivms101.sig.v1",
        cert_us.certificate_digest,
        cert_us.signature or {},
    )[0] is True


def test_v22_v23_comprehensive_mcp_kms_tms_interbank_and_4dep_btl_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Zero-mock branch coverage & Cedar-DRT 4-dep parity across replay, MCP, KMS, TMS intake, and interbank."""
    import io
    import ipaddress

    from argus_verify.adapters.tms_intake import (
        TMSIntakeError,
        TMSMappingSpec,
        detect_tms_preset,
        load_tms_mapping_spec,
    )
    from argus_verify.interbank import InterbankProtocolError
    from argus_verify.kms import _is_forbidden_kms_ip, _resolve_pinned_kms_ip
    from argus_verify.mcp_server import (
        MCPProtocolError,
        list_mcp_tool_names,
        parse_mcp_json_strict,
        run_mcp_stdio_server,
    )
    from argus_verify.replay import _evaluate_effective_policy_action

    # ── 1. Pure 4-dep vs Z3 BTL differential parity (Cedar-DRT isomorphic fallback) ──
    btl_ledger = _build_btl_cohort_ledger()
    pack_10k = BankPolicyPack(
        policy_id="BTL-PARITY-10K",
        policy_version="2026.1",
        institution_name="Parity Bank",
        rules=[
            PolicyRule(
                rule_id="PARITY-FLOOR-10K",
                description="Escalate >= $10,000",
                effect="STATUTORY_FLOOR",
                citation="31 CFR 1020.320",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            ),
        ],
    )
    for subj, tx_id, expected_act in (
        ("ENT-HIGH", "TX-HIGH-1", "ESCALATE_OR_SAR"),
        ("ENT-HOLE", "TX-HOLE-1", "AUTO_CLEAR_NO_SAR"),
    ):
        probe_p = ProposedInvestigation(
            case_id=f"CASE-{subj}",
            subject_id=subj,
            disposition="AUTO_DISPOSITION_NO_SAR",
            classification="PRE_SAR_INVESTIGATION",
            cited_event_ids=[tx_id],
            sections=NarrativeSections(
                who=subj,
                what="Audit",
                where="US",
                when="2026-06",
                why="Audit",
                how="WIRE",
            ),
        )
        act_4dep, trig_4dep = _evaluate_effective_policy_action(
            probe_p, btl_ledger, pack_10k, smt_config=None, use_smt=False
        )
        assert act_4dep == expected_act
        if is_smt_available():
            act_z3, trig_z3 = _evaluate_effective_policy_action(
                probe_p, btl_ledger, pack_10k, smt_config=None, use_smt=True
            )
            assert act_4dep == act_z3
            assert trig_4dep == trig_z3

    # ── 2. Full MCP 8-tool, 4-resource, 4-provider, JSON-RPC error & Content-Length framing coverage ──
    for prov in ("mcp", "openai", "anthropic", "gemini"):
        schemas = export_agent_tool_schemas(prov)
        assert len(schemas) == len(list_mcp_tool_names())
    with pytest.raises(ValueError, match="Unsupported tool provider"):
        export_agent_tool_schemas("invalid_provider")  # type: ignore[arg-type]

    for bad_raw in (b"", b"\x00{}", b"\xff\xfe", b'{"a":1,"a":2}', b'{"amt":12.34}'):
        with pytest.raises(MCPProtocolError):
            parse_mcp_json_strict(bad_raw)

    signer = Ed25519Signer.generate()
    mcp_srv = ArgusMCPServer(signer=signer, spotlight_output=False)
    assert mcp_srv.signer is signer
    assert mcp_srv.transparency_log.log_id == "argus-mcp-scitt-log"

    # Resources list & read all 5 URIs (including signed MCP03:2025 tool manifest) + unknown URI error
    res_list = mcp_srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
    assert res_list is not None and len(res_list["result"]["resources"]) == 5
    assert any(r["uri"] == "argus://manifest/tools" for r in res_list["result"]["resources"])
    for r_item in res_list["result"]["resources"]:
        read_res = mcp_srv.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": r_item["uri"]}}
        )
        assert read_res is not None and len(read_res["result"]["contents"]) == 1
    bad_uri = mcp_srv.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "argus://unknown"}}
    )
    assert bad_uri is not None and bad_uri["error"]["code"] == -32602

    # Initialize, ping, notification, and malformed JSON-RPC protocol envelopes
    init_res = mcp_srv.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": "i1", "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}}
    )
    assert init_res is not None and init_res["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert mcp_srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": "p1", "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": "p1",
        "result": {},
    }
    assert mcp_srv.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    for bad_msg in (
        "[]",
        {"jsonrpc": "1.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": True, "method": "ping"},
        {"jsonrpc": "2.0", "id": 1, "method": ""},
        {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": "bad"},
        {"jsonrpc": "2.0", "id": 1, "method": "unknown/method"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ""}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": "bad"}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "argus_unknown_tool", "arguments": {}}},
    ):
        err_resp = mcp_srv.handle_jsonrpc_message(bad_msg)
        assert err_resp is not None and "error" in err_resp

    # Tool: argus_audit_sql (inline CSV + sandboxed warehouse_path block + empty SQL error)
    sql_csv = "id,amount,currency,event_at\nT1,9500.00,USD,2026-06-01T10:00:00Z\n"
    sql_ok, sql_err = mcp_srv.call_tool(
        "argus_audit_sql",
        {"sql": "SELECT id, amount, currency, event_at FROM txns", "csv_tables": {"txns": sql_csv}, "base_table": "txns"},
    )
    assert not sql_err and sql_ok["passed"] is True
    _, sql_fs_err = mcp_srv.call_tool("argus_audit_sql", {"sql": "SELECT * FROM txns", "warehouse_path": "/etc/passwd"})
    assert sql_fs_err is True
    _, sql_empty_err = mcp_srv.call_tool("argus_audit_sql", {"sql": "  ", "csv_tables": {"txns": sql_csv}})
    assert sql_empty_err is True

    # Tool: argus_compile_policy (policy_pack JSON + error on both provided)
    pol_ok, pol_err = mcp_srv.call_tool("argus_compile_policy", {"policy_pack": pack_10k.model_dump(mode="json")})
    assert not pol_err and pol_ok["policy_digest"] == pack_10k.policy_digest()
    _, pol_both_err = mcp_srv.call_tool(
        "argus_compile_policy",
        {"policy_pack": pack_10k.model_dump(mode="json"), "sop_source": "{}"},
    )
    assert pol_both_err is True

    # Tool: argus_ingest_tms (inline records + both-provided error)
    tms_recs = [
        {
            "txn_id": "TX-REC-1",
            "sender_account_id": "ACC-R1",
            "receiver_account_id": "ACC-R2",
            "sender_entity_id": "ENT-R1",
            "sender_name": "Rec Alpha",
            "sender_country": "US",
            "receiver_entity_id": "ENT-R2",
            "receiver_name": "Rec Beta",
            "receiver_country": "US",
            "txn_amount": "5500.00",
            "currency_code": "USD",
            "txn_timestamp": "2026-06-01T10:00:00Z",
            "posted_timestamp": "2026-06-01T10:00:05Z",
            "txn_type": "WIRE",
            "txn_status": "SETTLED",
            "payment_rail": "Wire",
            "parent_txn_id": "",
            "alert_id": "AL-R1",
            "subject_entity_id": "ENT-R1",
            "disposition": "FILE_SAR",
            "analyst_id": "mlro-1",
        }
    ]
    tms_ok, tms_err = mcp_srv.call_tool("argus_ingest_tms", {"records": tms_recs, "preset_or_spec": "unit21"})
    assert not tms_err and tms_ok["cohort_case_count"] == 1
    _, tms_both_err = mcp_srv.call_tool("argus_ingest_tms", {"records": tms_recs, "source_text": MULTI_YEAR_UNIT21_CSV})
    assert tms_both_err is True

    # Tools: argus_verify_investigation (pass + repair feedback) & argus_seal_bundle (with markdown + failure)
    sar_led, sar_prop = _build_simple_sar_ledger_and_proposal()
    ver_ok, ver_err = mcp_srv.call_tool(
        "argus_verify_investigation",
        {"ledger": sar_led.to_dict(), "proposal": sar_prop.model_dump(mode="json")},
    )
    assert not ver_err and ver_ok["passed"] is True
    bad_prop = sar_prop.model_copy(update={"cited_event_ids": ["TX-HALLUCINATED"]})
    ver_bad, ver_bad_err = mcp_srv.call_tool(
        "argus_verify_investigation",
        {"ledger": sar_led.to_dict(), "proposal": bad_prop.model_dump(mode="json")},
    )
    assert not ver_bad_err and ver_bad["passed"] is False and ver_bad["repair_feedback"]["violation_count"] >= 1
    seal_ok, seal_err = mcp_srv.call_tool(
        "argus_seal_bundle",
        {
            "ledger": sar_led.to_dict(),
            "proposal": sar_prop.model_dump(mode="json"),
            "include_inspector_markdown": True,
        },
    )
    assert not seal_err and "inspector_markdown" in seal_ok
    seal_bad, seal_bad_err = mcp_srv.call_tool(
        "argus_seal_bundle",
        {"ledger": sar_led.to_dict(), "proposal": bad_prop.model_dump(mode="json")},
    )
    assert seal_bad_err is True and seal_bad["error"] == "VERIFICATION_FAILED"

    # Tool: argus_replay_cohort (shadow replay + BTL diff + workpaper markdown)
    rep_ok, rep_err = mcp_srv.call_tool(
        "argus_replay_cohort",
        {"tms_source_text": MULTI_YEAR_UNIT21_CSV, "include_workpaper_markdown": True},
    )
    assert not rep_err and rep_ok["mode"] == "COHORT_SHADOW_REPLAY" and "workpaper_markdown" in rep_ok
    btl_mcp, btl_mcp_err = mcp_srv.call_tool(
        "argus_replay_cohort",
        {
            "ledger": btl_ledger.to_dict(),
            "cases": [{"case_id": "C-M1", "subject_id": "ENT-HIGH", "legacy_disposition": "FILE_SAR", "cited_event_ids": ["TX-HIGH-1"]}],
            "baseline_policy_pack": pack_10k.model_dump(mode="json"),
            "policy_pack": pack_10k.model_dump(mode="json"),
            "include_workpaper_markdown": True,
        },
    )
    assert not btl_mcp_err and btl_mcp["mode"] == "BELOW_THE_LINE_POLICY_DIFF" and "workpaper_markdown" in btl_mcp
    _, rep_no_in_err = mcp_srv.call_tool("argus_replay_cohort", {})
    assert rep_no_in_err is True

    # Tool: argus_verify_travel_rule (VERIFY_CERTIFICATE + errors)
    tr_rec = IVMS101TransmittalRecord(
        tx_id="TX-MCP-TR-1",
        rail="ISO20022_PACS008",
        amount="3500.00",
        currency="USD",
        execution_date_utc="2026-06-15T11:00:00Z",
        originator_name="Northwind Logistics LLC",
        originator_account_or_wallet="ACC-NW-1",
        originator_address="100 Harbor Way, Boston, MA 02110, US",
        originator_fi_id="BOFAUS3NXXX",
        beneficiary_fi_id="CITIUS33XXX",
    )
    tr_cert = audit_travel_rule_ivms101([tr_rec], signer=signer)
    tr_v_ok, tr_v_err = mcp_srv.call_tool(
        "argus_verify_travel_rule",
        {"certificate": tr_cert.to_dict(), "public_key_pem": signer.public_key_pem().decode("utf-8")},
    )
    assert not tr_v_err and tr_v_ok["verified"] is True
    _, tr_bad_err = mcp_srv.call_tool("argus_verify_travel_rule", {})
    assert tr_bad_err is True

    # Tool: argus_disclose_314b_safe (all 3 modes + tipping-off violation + mode error)
    aud_ok, aud_err = mcp_srv.call_tool(
        "argus_disclose_314b_safe",
        {"reveal_fields": ["bundle_id", "typologies"], "audience": "SECTION_314B_PARTNER"},
    )
    assert not aud_err and aud_ok["allowed"] is True
    sd_tree = SaltedClaimTree.build({"bundle_id": "B-MCP-1", "typologies": ["STRUCTURING"], "disposition": "FILE_SAR"})
    sd_proof = create_selective_disclosure(
        "B-MCP-1",
        sd_tree,
        ["bundle_id", "typologies"],
        audience="SECTION_314B_PARTNER",
    )
    sd_mcp, sd_mcp_err = mcp_srv.call_tool(
        "argus_disclose_314b_safe",
        {
            "disclosure_proof": sd_proof.to_dict(),
            "expected_field_root": sd_proof.field_merkle_root,
            "audience": "SECTION_314B_PARTNER",
        },
    )
    assert not sd_mcp_err and sd_mcp["verified"] is True
    aud_blk, aud_blk_err = mcp_srv.call_tool(
        "argus_disclose_314b_safe",
        {"reveal_fields": ["disposition"], "audience": "SECTION_314B_PARTNER"},
    )
    assert not aud_blk_err and aud_blk["allowed"] is False and aud_blk["violation"] is not None
    _, aud_bad_err = mcp_srv.call_tool("argus_disclose_314b_safe", {})
    assert aud_bad_err is True

    # Content-Length LSP framing over run_mcp_stdio_server
    ping_bytes = b'{"jsonrpc":"2.0","id":99,"method":"ping"}'
    framed_in = io.BytesIO(f"Content-Length: {len(ping_bytes)}\r\n\r\n".encode("ascii") + ping_bytes + b"\nnot-json\n")
    framed_out = io.BytesIO()
    assert run_mcp_stdio_server(mcp_srv, in_stream=framed_in, out_stream=framed_out) == 0
    assert b"Content-Length:" in framed_out.getvalue() and b"-32700" in framed_out.getvalue()

    # ── 3. KMS / Enclave SSRF & URI Resolver Branch Coverage ──
    assert _is_forbidden_kms_ip(ipaddress.ip_address("::ffff:169.254.169.254"), allow_private_or_loopback=True)[0]
    assert _is_forbidden_kms_ip(ipaddress.ip_address("0.0.0.0"), allow_private_or_loopback=True)[0]
    assert _is_forbidden_kms_ip(ipaddress.ip_address("fe80::1"), allow_private_or_loopback=True)[0]
    assert _is_forbidden_kms_ip(ipaddress.ip_address("10.0.0.5"), allow_private_or_loopback=False)[0]
    with pytest.raises(KMSError):
        _resolve_pinned_kms_ip("bad\nhost", 443, scheme="https", allow_private_network=False, allow_insecure_loopback_http=False)
    pem_file = tmp_path / "local_ed.pem"
    pem_file.write_bytes(signer.private_key_pem())
    assert resolve_signer_from_uri(pem_file).key_id == signer.key_id
    assert resolve_signer_from_uri(f"file://{pem_file}").key_id == signer.key_id
    with pytest.raises(KMSError):
        resolve_signer_from_uri("azkv://vault.azure.net/onlyone")
    with pytest.raises(KMSError):
        resolve_signer_from_uri("azkv://vault.azure.net/k/v")
    with pytest.raises(KMSError):
        resolve_signer_from_uri("enclave+https://enclave.local/sign")
    with pytest.raises(KMSError):
        resolve_signer_from_uri("split://local?ed25519=onlyone")

    # ── 4. TMS Intake YAML/JSON/Epoch/Tamper Branch Coverage ──
    spec_inline = load_tms_mapping_spec(TMS_PRESETS["unit21"].model_dump(mode="json"))
    assert spec_inline.spec_id == TMS_PRESETS["unit21"].spec_id
    spec_json_path = tmp_path / "unit21_spec.json"
    spec_json_path.write_text(json.dumps(TMS_PRESETS["unit21"].model_dump(mode="json")), encoding="utf-8")
    assert load_tms_mapping_spec(spec_json_path).spec_id == TMS_PRESETS["unit21"].spec_id
    spec_yaml_path = tmp_path / "custom_tms.yaml"
    spec_yaml_path.write_text(
        "# Custom Bank TMS Spec\n"
        "spec_id: custom-bank-yaml-v1\n"
        "vendor: 'CustomCore'\n"
        "tx_id_col: id\n"
        "source_account_col: src_acct\n"
        "target_account_col: dst_acct\n"
        "amount_col: amt\n"
        "currency_col: ccy\n"
        "event_at_col: ts\n"
        "timestamp_mode: EPOCH_SECONDS\n"
        "allow_signed_amounts: false\n"
        "assume_naive_utc: true\n"
        "posted_at_col: null\n",
        encoding="utf-8",
    )
    loaded_yaml = load_tms_mapping_spec(spec_yaml_path)
    assert isinstance(loaded_yaml, TMSMappingSpec) and loaded_yaml.allow_signed_amounts is False
    epoch_csv = "id,src_acct,dst_acct,amt,ccy,ts\nE1,A1,A2,1200.50,USD,1780272000\n"
    epoch_res = ingest_external_tms_export(epoch_csv.encode("utf-8"), spec_or_preset=loaded_yaml)
    assert epoch_res.certificate.input_row_count == 1
    bad_cert = dict(epoch_res.certificate.to_dict())
    bad_cert["input_row_count"] = 999
    ok_bc, errs_bc = verify_intake_mapping_certificate(bad_cert, epoch_res.ledger)
    assert not ok_bc and errs_bc

    for bad_yaml in (
        "spec_id:\tbad",
        "---",
        "no_colon_line",
        "spec_id: a\nspec_id: b",
        "spec_id: &anchor val",
        "spec_id: 12.34",
        "allow_signed_amounts: maybe",
    ):
        p_bad = tmp_path / "bad_spec.yaml"
        p_bad.write_text(bad_yaml, encoding="utf-8")
        with pytest.raises(TMSIntakeError):
            load_tms_mapping_spec(p_bad)
    with pytest.raises(TMSIntakeError):
        load_tms_mapping_spec(tmp_path / "does_not_exist.yaml")
    with pytest.raises(TMSIntakeError):
        detect_tms_preset(["unrecognized_col"])
    with pytest.raises(TMSIntakeError):
        detect_tms_preset(list(TMS_PRESETS["unit21"].required_columns()) + list(TMS_PRESETS["sardine"].required_columns()))

    # ── 5. Interbank 314(b) & Travel Rule Fail-Closed Edge Branch Coverage ──
    with pytest.raises(InterbankProtocolError):
        compute_blinded_314b_subject_token(b"short", identifier_kind="TIN_EIN", identifier_value="12-3456789")
    with pytest.raises(InterbankProtocolError):
        compute_blinded_314b_subject_token(b"k" * 32, identifier_kind="TIN_EIN", identifier_value="   ")
    bank_a = Ed25519Signer.generate()
    bank_b = Ed25519Signer.generate()
    cert_a = Section314bParticipantCert.create(
        institution_id="BANK-A",
        institution_name="Bank A",
        fincen_314b_notice_id="314B-A",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_a.public_key_pem(),
    )
    cert_b = Section314bParticipantCert.create(
        institution_id="BANK-B",
        institution_name="Bank B",
        fincen_314b_notice_id="314B-B",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=bank_b.public_key_pem(),
    )
    tok = compute_blinded_314b_subject_token(b"s" * 32, identifier_kind="WALLET_ADDRESS", identifier_value="0xAbCd1234")
    inq = create_314b_inquiry(
        requester_cert=cert_a,
        requester_signer=bank_a,
        responder_institution_id="BANK-B",
        blinded_subject_tokens=[tok],
        typology_indicators=["RAPID_PASS_THROUGH"],
        risk_summary="Bilateral velocity corroboration inquiry.",
        issued_at_utc="2026-06-15T10:00:00Z",
    )
    resp = create_314b_response(
        inquiry=inq,
        responder_cert=cert_b,
        responder_signer=bank_b,
        matched_subject_tokens=[tok],
        corroborated_typologies=["RAPID_PASS_THROUGH"],
        corroborated_volume_by_currency={"USD": "12000.00"},
        response_summary="Corroborated high-velocity counterparty flow.",
        issued_at_utc="2026-06-15T10:05:00Z",
    )
    # Verify MCP 314(b) exchange verification mode
    ex_mcp, ex_mcp_err = mcp_srv.call_tool(
        "argus_disclose_314b_safe",
        {
            "exchange_314b": {
                "requester_cert": cert_a.to_dict(),
                "responder_cert": cert_b.to_dict(),
                "inquiry": inq.to_dict(),
                "response": resp.to_dict(),
            }
        },
    )
    assert not ex_mcp_err and ex_mcp["verified"] is True

    # Tampered inquiry digest, wrong protocol_version, extra matched token, and tipping-off in response
    bad_inq = dict(inq.to_dict())
    bad_inq["protocol_version"] = "bad-ver"
    bad_inq["risk_summary"] = "We have filed a SAR on this customer"
    bad_resp = dict(resp.to_dict())
    bad_resp["matched_subject_tokens"] = ["0" * 64]
    bad_resp["response_summary"] = "SAR_ESCALATION_DRAFT pending"
    ok_tamp, errs_tamp = verify_314b_exchange(bad_inq, bad_resp, requester_cert=cert_a, responder_cert=cert_b)
    assert not ok_tamp and len(errs_tamp) >= 4

    # FATF Rec 16 ($1,000) threshold & Travel Rule certificate tamper verification
    fatf_rec = tr_rec.model_copy(update={"tx_id": "TX-FATF-1200", "amount": "1200.00", "originator_name": "UNKNOWN"})
    cert_fatf = audit_travel_rule_ivms101([fatf_rec], regulatory_profile="FATF_REC16_1000")
    assert cert_fatf.status == "FAILED" and cert_fatf.in_scope_transmittal_count == 1
    bad_tr = dict(tr_cert.to_dict())
    bad_tr["in_scope_transmittal_count"] = 99
    ok_btr, errs_btr = verify_travel_rule_certificate(bad_tr, public_key_pem=signer.public_key_pem())
    assert not ok_btr and errs_btr
    monkeypatch.setenv("ARGUS_ENCLAVE_TOKEN", "tok-encl")
    encl_pub = tmp_path / "encl.pub.pem"
    encl_pub.write_bytes(signer.public_key_pem())
    encl_res = resolve_signer_from_uri(
        f"enclave+http://127.0.0.1:9999/sign?key=encl1&pub={encl_pub}",
        allow_insecure_loopback_http=True,
    )
    assert isinstance(encl_res, HttpEnclaveSigner)
    assert encl_res.key_id == signer.key_id and encl_res.algorithm == "Ed25519"
    assert encl_res.public_key_pem() == signer.public_key_pem()
    with pytest.raises(KMSError):
        encl_res.sign_mldsa65_bytes(b"wrong-spec")
    with pytest.raises(KMSError):
        HttpEnclaveSigner(endpoint_url="", key_name="k", public_key_pem=signer.public_key_pem())
    with pytest.raises(KMSError):
        AzureKeyVaultSigner(vault_url="", key_name="k", key_version="v1", public_key_pem=signer.public_key_pem(), bearer_token="t")
    with pytest.raises(KMSError):
        AWSKMSSigner(key_id="", region="us-east-1", access_key_id="A", secret_access_key="B", public_key_pem=signer.public_key_pem())
    aws_ed_stub = AWSKMSSigner(
        key_id="arn:aws:kms:us-east-1:111122223333:key/ed-test",
        region="us-east-1",
        key_spec="ED25519",
        access_key_id="A",
        secret_access_key="B",
        endpoint_url="https://kms.us-east-1.amazonaws.com/",
        public_key_pem=signer.public_key_pem(),
    )
    assert aws_ed_stub.key_id == signer.key_id and aws_ed_stub.algorithm == "Ed25519"
    assert aws_ed_stub.kms_key_arn.endswith("ed-test")
    with pytest.raises(KMSError):
        aws_ed_stub.sign_mldsa65_bytes(b"wrong-spec")

    # Travel Rule ledger parity mismatch (amount mismatch + below-threshold + missing FI)
    mismatch_tr = tr_rec.model_copy(
        update={
            "tx_id": "TX-SAR-01",
            "amount": "9999.00",
            "originator_fi_id": "",
            "beneficiary_fi_id": "",
        }
    )
    below_tr = tr_rec.model_copy(update={"tx_id": "TX-BELOW-100", "amount": "100.00"})
    cert_mm = audit_travel_rule_ivms101([mismatch_tr, below_tr], ledger=sar_led)
    assert cert_mm.status == "FAILED"
    mm_codes = {v.code for v in cert_mm.violations}
    assert "TRAVEL_RULE_LEDGER_AMOUNT_MISMATCH" in mm_codes or "TRAVEL_RULE_MISSING_FI_IDENTITY" in mm_codes

    # Additional TMS JSONL/epoch-ms/negative-amount & AzureKeyVaultSigner callback + PEP 562 branches
    ms_spec = loaded_yaml.model_copy(update={"timestamp_mode": "EPOCH_MILLISECONDS", "allow_signed_amounts": True})
    jsonl_payload = (
        '{"id":"J1","src_acct":"A1","dst_acct":"A2","amt":"-2500.00","ccy":"USD","ts":"1780272000000"}\n'
        '{"id":"J2","src_acct":"A2","dst_acct":"A3","amt":"2500.00","ccy":"USD","ts":"1780272060000"}\n'
    )
    res_jsonl = ingest_external_tms_export(jsonl_payload.encode("utf-8"), spec_or_preset=ms_spec, source_format="JSONL")
    assert res_jsonl.certificate.input_row_count == 2
    with pytest.raises(TMSIntakeError):
        ingest_external_tms_export(b"id,src_acct\n1,A1\n", spec_or_preset=loaded_yaml, source_format="CSV")
    with pytest.raises(TMSIntakeError):
        ingest_external_tms_export(b'{"id":"J1","src_acct":"A1","dst_acct":"A2","amt":"-10.00","ccy":"USD","ts":"1780272000"}\n', spec_or_preset=loaded_yaml, source_format="JSONL")
    with pytest.raises(TMSIntakeError):
        ingest_external_tms_export(b"not-valid-json\n", spec_or_preset=loaded_yaml, source_format="JSONL")
    bad_json_spec = tmp_path / "list_spec.json"
    bad_json_spec.write_text("[]", encoding="utf-8")
    with pytest.raises(TMSIntakeError):
        load_tms_mapping_spec(bad_json_spec)
    with pytest.raises(TMSIntakeError):
        load_tms_mapping_spec({"spec_id": "bad", "unknown_field": 1})

    # AzureKeyVaultSigner token_provider callback & sign_digest + Enclave sign_digest on real loopback
    if is_mldsa65_available():
        with _run_loopback_kms_emulators() as kms_cov:
            akv_cb = AzureKeyVaultSigner(
                vault_url=kms_cov["base_url"],
                key_name="akv-cb",
                key_version="v1",
                public_key_pem=kms_cov["akv_ed_pub_pem"],
                token_provider=lambda: "dynamic-tok-123",
                allow_insecure_loopback_http=True,
            )
            sig_akv = akv_cb.sign_digest(b"argus.bundle.payload.v1", "a" * 64)
            assert isinstance(sig_akv, str) and len(sig_akv) > 20
            encl_cov = HttpEnclaveSigner(
                endpoint_url=f"{kms_cov['base_url']}/enclave/sign",
                key_name="encl-cb",
                public_key_pem=kms_cov["enclave_ed_pub_pem"],
                auth_header_value="Bearer encl-tok",
                allow_insecure_loopback_http=True,
            )
            sig_encl = encl_cov.sign_digest(b"argus.bundle.payload.v1", "b" * 64)
            assert isinstance(sig_encl, str) and len(sig_encl) > 20

    # PEP 562 __dir__ and AttributeError branch on argus_verify
    assert "verify" in dir(argus_verify)
    missing_attr = "NON_EXISTENT_SYMBOL_XYZ"
    with pytest.raises(AttributeError):
        getattr(argus_verify, missing_attr)



