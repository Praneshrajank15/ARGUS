"""Zero-mock fail-closed edge and tamper coverage suite (Part 3: KMS, TMS Intake, Interbank).

Uses a real stdlib loopback `ThreadingHTTPServer` for KMS transport fail-closed checks
(redirect blocking, HTTP 500, oversized body, malformed JSON, missing signature fields),
real vendor TMS CSV/JSONL/JSON validation checks, and real IVMS101 / KYA mandate audits.
Zero `unittest.mock` usage.
"""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from argus_verify import CanonicalLedger, Ed25519Signer
from argus_verify.adapters.tms_intake import (
    MAX_TMS_CELL_CHARS,
    TMSIntakeError,
    TMSMappingSpec,
    _cell_str,
    _infer_account_type,
    ingest_external_tms_export,
    load_tms_mapping_spec,
)
from argus_verify.canonical import sha256_hex
from argus_verify.crypto import HybridEd25519MLDSA65Signer, is_mldsa65_available
from argus_verify.interbank import (
    AgentPaymentMandate,
    InterbankProtocolError,
    audit_agent_payment_mandate,
    create_agent_payment_mandate,
    verify_agent_mandate_certificate,
    verify_travel_rule_certificate,
)
from argus_verify.kms import (
    MAX_KMS_RESPONSE_BYTES,
    AWSKMSSigner,
    AzureKeyVaultSigner,
    HttpEnclaveSigner,
    KMSError,
    SplitCustodyHybridSigner,
    _kms_post_json,
    _resolve_pinned_kms_ip,
    _verify_ed25519_component_bytes,
    _verify_mldsa65_component_bytes,
    compute_aws_sigv4_headers,
)

# ── 1. Real Loopback HTTP Server KMS / HSM Fail-Closed Coverage ─────────────


class _KMSFaultHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/")
            self.end_headers()
        elif self.path == "/http500":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"internal error")
        elif self.path == "/oversize":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"A" * (MAX_KMS_RESPONSE_BYTES + 1024))
        elif self.path == "/badjson":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{not-json")
        elif self.path == "/arrayjson":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[]")
        elif self.path == "/emptyobj":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")
        elif self.path == "/badsig":
            self.send_response(200)
            self.end_headers()
            bad_b64 = base64.b64encode(b"\x00" * 64).decode("ascii")
            self.wfile.write(json.dumps({"Signature": bad_b64, "signature_b64": bad_b64, "value": bad_b64}).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()


def test_kms_transport_sigv4_and_signer_fail_closed_edges() -> None:
    """Exercise every SSRF, transport, SigV4, self-verification, and custody guard in kms.py."""
    ed = Ed25519Signer.generate()
    ed_pub = ed.public_key_pem()

    # SSRF / hostname / plaintext HTTP guards
    with pytest.raises(KMSError):
        _resolve_pinned_kms_ip(
            "bad host",
            443,
            scheme="https",
            allow_private_network=False,
            allow_insecure_loopback_http=False,
        )
    with pytest.raises(KMSError):
        _resolve_pinned_kms_ip("127.0.0.1", 80, scheme="http", allow_private_network=True, allow_insecure_loopback_http=False)
    with pytest.raises(KMSError):
        _kms_post_json("ftp://127.0.0.1/", b"{}", {})
    with pytest.raises(KMSError, match="Control character"):
        _kms_post_json(
            "http://127.0.0.1:1/",
            b"{}",
            {"X-Bad": "val\r\nInjected: 1"},
            allow_insecure_loopback_http=True,
        )

    # Self-verification helper guards
    with pytest.raises(KMSError, match="length"):
        _verify_ed25519_component_bytes(ed_pub, b"short", b"msg")
    ec_pub = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with pytest.raises(KMSError, match="not an Ed25519"):
        _verify_ed25519_component_bytes(ec_pub, b"\x00" * 64, b"msg")
    with pytest.raises(KMSError, match="self-verification failed"):
        _verify_ed25519_component_bytes(ed_pub, b"\x00" * 64, b"msg")
    with pytest.raises(KMSError, match="length"):
        _verify_mldsa65_component_bytes(ed_pub, b"short", b"msg")

    # AWS SigV4 with query params, session_token & missing creds
    with pytest.raises(KMSError, match="non-empty"):
        compute_aws_sigv4_headers(
            method="POST",
            url="https://kms.us-east-1.amazonaws.com/",
            service="kms",
            region="us-east-1",
            access_key_id="",
            secret_access_key="sec",
            payload=b"{}",
            target_amz="TrentService.Sign",
        )
    sigv4 = compute_aws_sigv4_headers(
        method="POST",
        url="https://kms.us-east-1.amazonaws.com/?b=2&a=1",
        service="kms",
        region="us-east-1",
        access_key_id="AKIA_TEST",
        secret_access_key="SECRET_TEST",
        payload=b"{}",
        target_amz="TrentService.Sign",
        session_token="TOK-1",
        amz_date="20260715T120000Z",
    )
    assert sigv4["X-Amz-Security-Token"] == "TOK-1" and "AWS4-HMAC-SHA256" in sigv4["Authorization"]

    # Real loopback server for HTTP error & signer failure paths
    server = ThreadingHTTPServer(("127.0.0.1", 0), _KMSFaultHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        for path, match_str in (
            ("/redirect", "redirect"),
            ("/http500", "HTTP 500"),
            ("/oversize", "MAX_KMS_RESPONSE_BYTES"),
            ("/badjson", "Malformed JSON"),
            ("/arrayjson", "must be an object"),
        ):
            with pytest.raises(KMSError, match=match_str):
                _kms_post_json(f"{base}{path}", b"{}", {}, allow_insecure_loopback_http=True)

        # AWSKMSSigner failure paths (missing PublicKey / Signature / wrong key_spec)
        with pytest.raises(KMSError, match="PublicKey"):
            AWSKMSSigner(
                key_id="k1",
                region="us-east-1",
                access_key_id="AK",
                secret_access_key="SK",
                endpoint_url=f"{base}/emptyobj",
                allow_insecure_loopback_http=True,
            )
        aws_ed = AWSKMSSigner(
            key_id="k1",
            region="us-east-1",
            access_key_id="AK",
            secret_access_key="SK",
            key_spec="ED25519",
            public_key_pem=ed_pub,
            endpoint_url=f"{base}/emptyobj",
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(KMSError, match="missing 'Signature'"):
            aws_ed.sign_bytes(b"hello")
        with pytest.raises(KMSError, match="key_spec='ML_DSA_65'"):
            aws_ed.sign_mldsa65_bytes(b"hello")

        # AzureKeyVaultSigner validation & missing 'value' / empty token
        with pytest.raises(KMSError):
            AzureKeyVaultSigner(vault_url="", key_name="k", key_version="1", public_key_pem=ed_pub, bearer_token="t")
        with pytest.raises(KMSError):
            AzureKeyVaultSigner(vault_url=base, key_name="k", key_version="1", public_key_pem=ed_pub)
        az_empty_tok = AzureKeyVaultSigner(
            vault_url=base,
            key_name="k",
            key_version="1",
            public_key_pem=ed_pub,
            token_provider=lambda: "   ",
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(KMSError, match="empty bearer token"):
            az_empty_tok.sign_bytes(b"data")
        az_bad = AzureKeyVaultSigner(
            vault_url=f"{base}/emptyobj",
            key_name="k",
            key_version="1",
            public_key_pem=ed_pub,
            bearer_token="tok",
            allow_insecure_loopback_http=True,
        )
        assert az_bad.key_id == ed.key_id and az_bad.public_key_pem() == ed_pub

        # HttpEnclaveSigner validation & wrong key_spec
        with pytest.raises(KMSError):
            HttpEnclaveSigner(endpoint_url="", key_name="k", public_key_pem=ed_pub)
        enc_ed = HttpEnclaveSigner(
            endpoint_url=f"{base}/emptyobj",
            key_name="k-enc",
            public_key_pem=ed_pub,
            key_spec="ED25519",
            allow_insecure_loopback_http=True,
        )
        with pytest.raises(KMSError, match="missing 'signature_b64'"):
            enc_ed.sign_bytes(b"hi")
        with pytest.raises(KMSError, match="key_spec='ML_DSA_65'"):
            enc_ed.sign_mldsa65_bytes(b"hi")

        # SplitCustodyHybridSigner constructor guards & ML-DSA-65 wrong-spec paths
        with pytest.raises(KMSError, match="ed25519_signer"):
            SplitCustodyHybridSigner(object(), enc_ed)  # type: ignore[arg-type]
        with pytest.raises(KMSError, match="mldsa65_signer"):
            SplitCustodyHybridSigner(ed, object())  # type: ignore[arg-type]

        if is_mldsa65_available():
            hyb = HybridEd25519MLDSA65Signer.generate()
            _, ml_pub = hyb.ed25519_public_key_pem(), hyb.mldsa65_public_key_pem()
            aws_ml = AWSKMSSigner(
                key_id="k-ml",
                region="us-east-1",
                access_key_id="AK",
                secret_access_key="SK",
                key_spec="ML_DSA_65",
                public_key_pem=ml_pub,
                endpoint_url=f"{base}/emptyobj",
                allow_insecure_loopback_http=True,
            )
            with pytest.raises(KMSError, match="ED25519"):
                aws_ml.sign_bytes(b"hi")
            with pytest.raises(KMSError, match="SplitCustodyHybridSigner"):
                aws_ml.sign_digest(b"argus.t.v1", sha256_hex(b"x"))
            with pytest.raises(KMSError, match="missing 'Signature'"):
                aws_ml.sign_mldsa65_bytes(b"hi")

            enc_ml = HttpEnclaveSigner(
                endpoint_url=f"{base}/emptyobj",
                key_name="k-ml",
                public_key_pem=ml_pub,
                key_spec="ML_DSA_65",
                allow_insecure_loopback_http=True,
            )
            with pytest.raises(KMSError, match="ED25519"):
                enc_ml.sign_bytes(b"hi")
            with pytest.raises(KMSError, match="SplitCustodyHybridSigner"):
                enc_ml.sign_digest(b"argus.t.v1", sha256_hex(b"x"))
            with pytest.raises(KMSError, match="missing 'signature_b64'"):
                enc_ml.sign_mldsa65_bytes(b"hi")
    finally:
        server.shutdown()
        server.server_close()


# ── 2. External TMS Intake Fail-Closed Coverage ─────────────────────────────


def test_tms_intake_all_format_direction_and_validation_edges(tmp_path: Path) -> None:
    """Exercise CSV/JSONL/JSON parsing errors, direction inversion, FX columns, and validation guards in tms_intake.py."""
    assert _infer_account_type("BTC", None) == "CRYPTO"
    assert _infer_account_type("USDC", None) == "STABLECOIN"
    with pytest.raises(TMSIntakeError, match="scalar"):
        _cell_str({"c": ["nested"]}, "c")

    with pytest.raises(TMSIntakeError, match="does not exist"):
        ingest_external_tms_export(tmp_path / "missing.csv")
    with pytest.raises(TMSIntakeError, match="Unknown TMS preset"):
        load_tms_mapping_spec("x" * 300)

    spec = TMSMappingSpec(
        spec_id="spec-cov",
        vendor="TestTMS",
        tx_id_col="id",
        amount_col="amt",
        event_at_col="ts",
        source_account_col="src",
        target_account_col="dst",
        currency_col="ccy",
        direction_col="dir",
        event_type_col="etype",
        status_col="st",
        fx_counter_amount_col="fx_amt",
        fx_counter_currency_col="fx_ccy",
        allow_signed_amounts=True,
    )

    # CSV format errors: duplicate headers, column count mismatch, cell overflow, 0 records
    for bad_csv in (
        "id,id,amt,ts,src,dst\n1,1,10,2026-07-15T10:00:00Z,A,B\n",
        "id,amt,ts,src,dst\n1,10,2026-07-15T10:00:00Z,A,B,EXTRA\n",
        f"id,amt,ts,src,dst\n1,10,2026-07-15T10:00:00Z,{'A' * (MAX_TMS_CELL_CHARS + 5)},B\n",
        "id,amt,ts,src,dst\n,,,,\n",
    ):
        with pytest.raises(TMSIntakeError):
            ingest_external_tms_export(bad_csv, spec_or_preset=spec, source_format="CSV")

    # JSONL errors: non-dict line & cell overflow
    with pytest.raises(TMSIntakeError, match="JSON object"):
        ingest_external_tms_export("[1, 2]\n", spec_or_preset=spec, source_format="JSONL")
    with pytest.raises(TMSIntakeError, match="MAX_TMS_CELL_CHARS"):
        ingest_external_tms_export(
            json.dumps({"id": "1", "amt": "10", "ts": "2026-07-15T10:00:00Z", "src": "A" * (MAX_TMS_CELL_CHARS + 5), "dst": "B"}) + "\n",
            spec_or_preset=spec,
            source_format="JSONL",
        )

    # JSON errors: non-dict item, cell overflow, and valid 'transactions' wrapper + list
    with pytest.raises(TMSIntakeError, match="JSON object"):
        ingest_external_tms_export(json.dumps(["bad"]), spec_or_preset=spec, source_format="JSON")
    with pytest.raises(TMSIntakeError, match="MAX_TMS_CELL_CHARS"):
        ingest_external_tms_export(
            json.dumps({"transactions": [{"id": "1", "src": "X" * (MAX_TMS_CELL_CHARS + 5)}]}),
            spec_or_preset=spec,
            source_format="JSON",
        )

    # Row-level semantic rejections
    base_row: dict[str, Any] = {
        "id": "TX-1",
        "amt": "100.00",
        "ts": "2026-07-15T10:00:00Z",
        "src": "A1",
        "dst": "A2",
        "ccy": "USD",
        "dir": "OUTBOUND",
        "etype": "TRANSFER",
        "st": "POSTED",
    }
    for bad_rows in (
        [{**base_row, "id": ""}],
        [base_row, base_row],
        [{**base_row, "ccy": "123456"}],
        [{**base_row, "src": ""}],
        [{**base_row, "dir": "SIDEWAYS"}],
        [{**base_row, "etype": "BOGUS_EVENT"}],
        [{**base_row, "st": "BOGUS_STATUS"}],
        [{**base_row, "fx_amt": "110.00", "fx_ccy": "99"}],
    ):
        with pytest.raises(TMSIntakeError):
            ingest_external_tms_export(json.dumps({"transactions": bad_rows}), spec_or_preset=spec, source_format="JSON")

    # Valid INBOUND direction inversion + FX counter amount/currency + JSONL blank line skipping
    good_jsonl = (
        "\n"
        + json.dumps({
            "id": "TX-FX-IN",
            "amt": "100.00",
            "ts": "2026-07-15T10:00:00Z",
            "src": "A1",
            "dst": "A2",
            "ccy": "EUR",
            "dir": "INBOUND",
            "etype": "FX_CONVERSION",
            "st": "POSTED",
            "fx_amt": "108.00",
            "fx_ccy": "USD",
        })
        + "\n"
    )
    res_in = ingest_external_tms_export(good_jsonl, spec_or_preset=spec, source_format="JSONL")
    tx_in = res_in.ledger.transactions["TX-FX-IN"]
    assert tx_in.source_account_id == "A2" and tx_in.target_account_id == "A1" and tx_in.fx_counter_currency == "USD"

    # Negative signed amount inversion (spec without direction_col)
    spec_signed = TMSMappingSpec(
        spec_id="spec-signed",
        vendor="TestTMS",
        tx_id_col="id",
        amount_col="amt",
        event_at_col="ts",
        source_account_col="src",
        target_account_col="dst",
        allow_signed_amounts=True,
    )
    res_neg = ingest_external_tms_export(
        json.dumps([{"id": "TX-NEG", "amt": "-250.00", "ts": "2026-07-15T10:00:00Z", "src": "A1", "dst": "A2"}]),
        spec_or_preset=spec_signed,
        source_format="JSON",
    )
    assert res_neg.ledger.transactions["TX-NEG"].source_account_id == "A2"


# ── 3. Interbank Travel Rule & KYA Agent Mandate Coverage ───────────────────


def test_interbank_travel_rule_and_kya_mandate_all_violation_and_tamper_paths() -> None:
    """Exercise Travel Rule & KYA AgentPaymentMandate validation, violation, and tamper checks in interbank.py."""
    delegator = Ed25519Signer.generate()
    auditor = Ed25519Signer.generate()
    other = Ed25519Signer.generate()

    # verify_travel_rule_certificate fail-closed tamper paths
    assert verify_travel_rule_certificate("not-a-cert")[0] is False  # type: ignore[arg-type]
    ok_tr1, errs_tr1 = verify_travel_rule_certificate(
        {"certificate_version": "0.0", "certificate_digest": "0" * 64, "status": "VERIFIED", "violations": [{"code": "X"}]},
        public_key_pem=delegator.public_key_pem(),
    )
    assert not ok_tr1 and len(errs_tr1) >= 4
    ok_tr2, errs_tr2 = verify_travel_rule_certificate(
        {"certificate_version": "0.0", "certificate_digest": "0" * 64, "signature": {"algorithm": "Ed25519"}},
        public_key_pem=None,
    )
    assert not ok_tr2 and any("public_key_pem required" in e for e in errs_tr2)
    ok_tr3, errs_tr3 = verify_travel_rule_certificate(
        {"certificate_version": "0.0", "certificate_digest": "0" * 64, "signature": {"algorithm": "Ed25519"}},
        public_key_pem=delegator.public_key_pem(),
    )
    assert not ok_tr3 and any("signature invalid" in e for e in errs_tr3)

    # create_agent_payment_mandate guards
    base_m: dict[str, Any] = {
        "protocol_profile": "X402_STABLECOIN_CAP",
        "agent_id": "AGENT-1",
        "human_principal_id": "TREASURER-1",
        "agent_account_ids": ("ACCT-AG-1",),
        "allowed_rails": ("x402",),
        "allowed_currencies": ("USD", "USDC"),
        "max_single_tx_usd": "500.00",
        "max_window_cumulative_usd": "1000.00",
        "rolling_window_seconds": 3600,
        "max_tx_count_in_window": 2,
        "valid_from_utc": "2026-07-15T00:00:00Z",
        "expires_at_utc": "2026-07-16T00:00:00Z",
        "delegator_signer": delegator,
        "allowed_counterparties": ("ACCT-OK",),
    }
    for bad_m in (
        {"agent_id": "TREASURER-1"},
        {"agent_account_ids": ()},
        {"protocol_profile": "BAD_PROFILE"},
        {"max_single_tx_usd": 50.0},
        {"max_window_cumulative_usd": "100.00"},
        {"rolling_window_seconds": 0},
        {"max_tx_count_in_window": 0},
        {"expires_at_utc": "2026-07-14T00:00:00Z"},
    ):
        with pytest.raises(InterbankProtocolError):
            create_agent_payment_mandate(**{**base_m, **bad_m})

    mandate = create_agent_payment_mandate(**base_m)
    m_dict = mandate.to_dict()

    # AgentPaymentMandate.from_dict guards & all 4 profiles
    for prof in ("AP2_INTENT_MANDATE", "X402_STABLECOIN_CAP", "CARD_AGENTIC_TOKEN", "GENIUS_PPSI_AGENT"):
        assert AgentPaymentMandate.from_dict({**m_dict, "protocol_profile": prof}).protocol_profile == prof
    for bad_fd in (
        {"delegator_signature": None},
        {"max_single_tx_usd": 12.5},
        {"rolling_window_seconds": True},
        {"max_tx_count_in_window": 0},
        {"expires_at_utc": "2026-07-14T00:00:00Z"},
        {"protocol_profile": "BOGUS"},
    ):
        with pytest.raises(InterbankProtocolError):
            AgentPaymentMandate.from_dict({**m_dict, **bad_fd})

    # Ledger triggering EVERY KYA mandate violation (outside window, bad currency, bad rail,
    # bad counterparty, missing FX rate, single-tx cap, rolling-window cap, velocity count, + self-sweep skip)
    kya_led = CanonicalLedger.build(
        namespace="ns_kya_cov",
        entities=[
            {"id": "ENT-AG", "entity_type": "BUSINESS", "name": "Agent Wallet LLC", "country": "US"},
            {"id": "ENT-CP", "entity_type": "BUSINESS", "name": "Vendor Corp", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-AG-1", "account_type": "STABLECOIN", "currency": "USD"},
            {"id": "ACCT-OK", "account_type": "STABLECOIN", "currency": "USD"},
            {"id": "ACCT-ROGUE", "account_type": "STABLECOIN", "currency": "USD"},
            {"id": "ACCT-ZZZ", "account_type": "CHECKING", "currency": "ZZZ"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-AG", "account_id": "ACCT-AG-1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-CP", "account_id": "ACCT-OK", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-SWEEP",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-AG-1",
                "target_account_id": "ACCT-AG-1",
                "amount": "100.00",
                "currency": "USD",
                "payment_format": "x402",
                "event_at": "2026-07-15T10:00:00Z",
                "posted_at": "2026-07-15T10:00:01Z",
            },
            {
                "id": "TX-ROGUE-ALL",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-AG-1",
                "target_account_id": "ACCT-ROGUE",
                "amount": "600.00",
                "currency": "ZZZ",
                "payment_format": "WIRE",
                "event_at": "2026-07-20T10:00:00Z",
                "posted_at": "2026-07-20T10:00:01Z",
            },
            {
                "id": "TX-CAP-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-AG-1",
                "target_account_id": "ACCT-OK",
                "amount": "600.00",
                "currency": "USD",
                "payment_format": "x402",
                "event_at": "2026-07-15T10:00:00Z",
                "posted_at": "2026-07-15T10:00:01Z",
            },
            {
                "id": "TX-CAP-2",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-AG-1",
                "target_account_id": "ACCT-OK",
                "amount": "450.00",
                "currency": "USD",
                "payment_format": "x402",
                "event_at": "2026-07-15T10:10:00Z",
                "posted_at": "2026-07-15T10:10:01Z",
            },
            {
                "id": "TX-VEL-3",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-AG-1",
                "target_account_id": "ACCT-OK",
                "amount": "10.00",
                "currency": "USD",
                "payment_format": "x402",
                "event_at": "2026-07-15T10:20:00Z",
                "posted_at": "2026-07-15T10:20:01Z",
            },
            {
                "id": "TX-LATER",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-AG-1",
                "target_account_id": "ACCT-OK",
                "amount": "10.00",
                "currency": "USD",
                "payment_format": "x402",
                "event_at": "2026-07-15T14:00:00Z",
                "posted_at": "2026-07-15T14:00:01Z",
            },
        ],
    )
    tampered_mandate = {**m_dict, "mandate_version": "0.0", "mandate_digest": "0" * 64}
    kya_cert = audit_agent_payment_mandate(
        tampered_mandate,
        kya_led,
        delegator_public_key_pem=other.public_key_pem(),
        auditor_signer=auditor,
        audited_at_utc="2026-07-15T18:00:00Z",
    )
    k_codes = {v.code for v in kya_cert.violations}
    assert {
        "AGENT_MANDATE_SIGNATURE_INVALID",
        "AGENT_MANDATE_OUTSIDE_VALIDITY_WINDOW",
        "AGENT_MANDATE_UNAUTHORIZED_CURRENCY",
        "AGENT_MANDATE_UNAUTHORIZED_RAIL",
        "AGENT_MANDATE_UNAUTHORIZED_COUNTERPARTY",
        "AGENT_MANDATE_MISSING_FX_RATE",
        "AGENT_MANDATE_SINGLE_TX_CAP_EXCEEDED",
        "AGENT_MANDATE_ROLLING_WINDOW_CAP_EXCEEDED",
        "AGENT_MANDATE_VELOCITY_COUNT_EXCEEDED",
    }.issubset(k_codes)

    # verify_agent_mandate_certificate tamper checks
    assert verify_agent_mandate_certificate("bad")[0] is False  # type: ignore[arg-type]
    ok_kc1, errs_kc1 = verify_agent_mandate_certificate(
        {**kya_cert.to_dict(), "certificate_version": "0.0", "status": "VERIFIED"},
        public_key_pem=None,
    )
    assert not ok_kc1 and len(errs_kc1) >= 4
    ok_kc2, errs_kc2 = verify_agent_mandate_certificate(kya_cert, public_key_pem=other.public_key_pem())
    assert not ok_kc2 and any("signature invalid" in e for e in errs_kc2)
    ok_kc3, errs_kc3 = verify_agent_mandate_certificate(
        {k: v for k, v in kya_cert.to_dict().items() if k != "signature"},
        public_key_pem=auditor.public_key_pem(),
    )
    assert not ok_kc3 and any("unsigned" in e for e in errs_kc3)
