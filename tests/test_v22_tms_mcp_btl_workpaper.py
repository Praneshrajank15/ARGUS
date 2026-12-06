"""Zero-Mock v2.2 Verification Suite: External TMS Intake, Zero-Dep MCP Firewall & Signed BTL Workpapers.

Strictly zero `unittest.mock`: exercises real subprocess stdin/stdout pipes, real FastAPI ASGI HTTP,
real Ed25519 & FIPS 204 Hybrid cryptography, real Z3 / exact policy evaluation, and real SHA-384 SRI.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import argus_verify
from argus_verify.adapters.tms_intake import (
    INTAKE_MAPPING_DIGEST_DOMAIN,
    TMS_PRESET_NAMES,
    IntakeMappingCertificate,
    TMSIntakeError,
    detect_tms_preset,
    ingest_external_tms_export,
    verify_intake_mapping_certificate,
)
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    compile_claim_ir_to_proposal,
)
from argus_verify.cli import VISIBLE_VERBS
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.llm_adapter import dispatch_agent_tool_call, export_agent_tool_schemas
from argus_verify.mcp_server import (
    MCP_PROTOCOL_VERSION,
    ArgusMCPServer,
    MCPProtocolError,
    parse_mcp_json_strict,
    run_mcp_stdio_server,
)
from argus_verify.policy import BankPolicyPack, MetricComparison, PolicyRule
from argus_verify.replay import (
    BTL_REPORT_VERSION,
    HistoricalCohortCase,
    compare_cohort_policies_btl,
    verify_btl_governance_report,
)
from argus_verify.smt_policy import is_smt_available
from argus_verify.ui import (
    compute_sri_sha384,
    export_replay_workpaper_bundle,
    load_inspector_asset_text,
    render_replay_workpaper_html,
    render_replay_workpaper_markdown,
)

UNIT21_SAMPLE_CSV = """txn_id,sender_account_id,receiver_account_id,sender_entity_id,sender_name,sender_country,receiver_entity_id,receiver_name,receiver_country,txn_amount,currency_code,txn_timestamp,posted_timestamp,txn_type,txn_status,payment_rail,parent_txn_id,alert_id,subject_entity_id,disposition,analyst_id
U21-TX-01,ACCT-U21-A,ACCT-U21-OUT,ENT-SMURF,Smurf Holdings LLC,US,ENT-OFFSHORE,Cayman Clearing Ltd,KY,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z,WIRE,SETTLED,Wire,,ALERT-SAR-01,ENT-SMURF,FILE_SAR,analyst-1
U21-TX-02,ACCT-U21-A,ACCT-U21-OUT,ENT-SMURF,Smurf Holdings LLC,US,ENT-OFFSHORE,Cayman Clearing Ltd,KY,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z,WIRE,SETTLED,Wire,,ALERT-SAR-01,ENT-SMURF,FILE_SAR,analyst-1
U21-TX-03,ACCT-U21-A,ACCT-U21-OUT,ENT-SMURF,Smurf Holdings LLC,US,ENT-OFFSHORE,Cayman Clearing Ltd,KY,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,WIRE,SETTLED,Wire,,ALERT-SAR-01,ENT-SMURF,FILE_SAR,analyst-1
U21-TX-04,ACCT-U21-B,ACCT-U21-MERCH,ENT-MID,Midsize Trade Corp,US,ENT-MERCH,Domestic Supply Inc,US,6200.00,USD,2026-06-15T13:00:00Z,2026-06-15T13:00:05Z,WIRE,SETTLED,Wire,,ALERT-MID-02,ENT-MID,NO_SAR,analyst-1
U21-TX-05,ACCT-U21-C,ACCT-U21-CAFE,ENT-RETAIL,Alice Retail,US,ENT-CAFE,Corner Cafe LLC,US,15.00,USD,2026-06-15T14:00:00Z,2026-06-15T14:00:05Z,ACH,SETTLED,ACH,,ALERT-LOW-03,ENT-RETAIL,NO_SAR,analyst-1
"""

SARDINE_SAMPLE_CSV = """transaction_id,account_id,counterparty_account_id,direction,customer_id,customer_name,customer_country,counterparty_id,counterparty_name,counterparty_country,amount,currency,created_at,settled_at,payment_method,event_type,status,reversal_of_id,case_id,ai_disposition,reviewer_id
SRD-01,ACCT-SRD-1,ACCT-SRD-EXT,OUTBOUND,CUST-SRD-1,Apex Import LLC,US,CP-SRD-1,External Desk,US,9400.00,USD,2026-06-16 09:00:00,2026-06-16 09:00:10,Wire,TRANSFER,COMPLETED,,CASE-SRD-1,NO_SAR,sonar-ai
SRD-02,ACCT-SRD-1,ACCT-SRD-EXT,INBOUND,CUST-SRD-1,Apex Import LLC,US,CP-SRD-1,External Desk,US,500.00,USD,2026-06-16 10:00:00,2026-06-16 10:00:10,ACH,TRANSFER,COMPLETED,,CASE-SRD-1,NO_SAR,sonar-ai
"""

HUMMINGBIRD_SAMPLE_CSV = """event_id,originator_account,beneficiary_account,originator_id,originator_name,originator_country,beneficiary_id,beneficiary_name,beneficiary_country,amount_str,currency,occurred_at,booked_at,channel,event_category,state,reversed_event_id,investigation_id,primary_subject_id,sar_decision,investigator
HMB-01,ACCT-HB-1,ACCT-HB-2,ENT-HB-1,Northstar Goods,US,ENT-HB-2,Harbor Clearing,US,8500.00,USD,2026-06-17T08:00:00Z,2026-06-17T08:01:00Z,Wire,TRANSFER,BOOKED,,INV-HB-1,ENT-HB-1,FILE_SAR,inv-bob
"""

ACTIMIZE_SAMPLE_CSV = """TXN_REF_ID,ORIG_ACCT_NUM,BENE_ACCT_NUM,ORIG_PARTY_ID,ORIG_PARTY_NAME,ORIG_COUNTRY_CD,BENE_PARTY_ID,BENE_PARTY_NAME,BENE_COUNTRY_CD,TXN_AMT,TXN_CCY_CD,TXN_EXEC_TS,TXN_POST_TS,TXN_TYPE_CD,TXN_STATUS_CD,PAYMENT_CHANNEL,ORIG_TXN_REF_ID,ALERT_KEY,SUBJECT_PARTY_ID,ALERT_DISPOSITION,ANALYST_USER_ID
ACT-01,A-ORIG-1,A-BENE-1,P-ORIG-1,Metro Trading,US,P-BENE-1,Pacific Remit,US,9800.00,USD,2026-06-18T12:00:00Z,2026-06-18T12:00:02Z,WIRE,POSTED,Fedwire,,ALR-ACT-1,P-ORIG-1,ESCALATE,u-alice
"""

PPSI_STABLECOIN_JSONL = "\n".join([
    json.dumps({
        "tx_hash": "0xusdc01",
        "from_wallet": "0xwallet_src",
        "to_wallet": "0xwallet_dst",
        "from_entity_id": "ENT-PPSI-1",
        "from_entity_name": "Agentic Treasury LLC",
        "from_jurisdiction": "US",
        "to_entity_id": "ENT-PPSI-2",
        "to_entity_name": "Offshore Liquidity Pool",
        "to_jurisdiction": "KY",
        "token_amount": "9500.123456",
        "token_symbol": "USDC",
        "block_timestamp": "2026-06-19T10:00:00Z",
        "finalized_timestamp": "2026-06-19T10:00:12Z",
        "rail_protocol": "x402",
        "tx_kind": "ERC20_TRANSFER",
        "finality_status": "FINALIZED",
        "case_id": "CASE-USDC-1",
        "subject_id": "ENT-PPSI-1",
        "triage_disposition": "FILE_SAR",
        "reviewer_id": "ppsi-bot",
    }),
    json.dumps({
        "tx_hash": "0xusdc02",
        "from_wallet": "0xwallet_src",
        "to_wallet": "0xwallet_dst",
        "from_entity_id": "ENT-PPSI-1",
        "from_entity_name": "Agentic Treasury LLC",
        "from_jurisdiction": "US",
        "to_entity_id": "ENT-PPSI-2",
        "to_entity_name": "Offshore Liquidity Pool",
        "to_jurisdiction": "KY",
        "token_amount": "9500.123456",
        "token_symbol": "USDC",
        "block_timestamp": "2026-06-19T11:00:00Z",
        "finalized_timestamp": "2026-06-19T11:00:12Z",
        "rail_protocol": "x402",
        "tx_kind": "ERC20_TRANSFER",
        "finality_status": "FINALIZED",
        "case_id": "CASE-USDC-1",
        "subject_id": "ENT-PPSI-1",
        "triage_disposition": "FILE_SAR",
        "reviewer_id": "ppsi-bot",
    }),
])


def _make_btl_policy_packs() -> tuple[BankPolicyPack, BankPolicyPack, BankPolicyPack]:
    """Return (baseline_strict_5k, candidate_safe_10k_btl, candidate_unsafe_35k_suppresses_sar)."""
    baseline = BankPolicyPack(
        policy_id="btl-baseline-5k",
        policy_version="1.0.0",
        institution_name="Test Bank N.A.",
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
        policy_id="btl-candidate-safe-10k",
        policy_version="1.1.0",
        institution_name="Test Bank N.A.",
        rules=[
            PolicyRule(
                rule_id="STAT_STRUCT_3X",
                description="Mandatory structuring statutory floor (>=3 wires in 48h)",
                effect="STATUTORY_FLOOR",
                citation="31 U.S.C. 5324",
                condition=MetricComparison(metric="rolling_48h_structuring_count", op=">=", value="3"),
            ),
            PolicyRule(
                rule_id="ESC_VOL_10K",
                description="Raise non-structuring volume alert threshold from $5,000 to $10,000",
                effect="MANDATORY_ESCALATE",
                citation="Bank SOP 4.1-v2",
                condition=MetricComparison(metric="total_volume", op=">=", value="10000"),
            ),
        ],
    )
    unsafe_loosened = BankPolicyPack(
        policy_id="btl-candidate-unsafe-35k",
        policy_version="1.2.0",
        institution_name="Test Bank N.A.",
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
    return baseline, safe_btl, unsafe_loosened


def test_tms_intake_all_5_vendor_presets_auto_detect_and_custom_yaml(tmp_path: Path) -> None:
    """Verify all 5 built-in presets, unambiguous auto detection, custom YAML spec, and exact conservation."""
    assert set(TMS_PRESET_NAMES) == {
        "actimize",
        "chainalysis",
        "hummingbird",
        "ppsi_stablecoin",
        "sardine",
        "stripe_treasury",
        "unit21",
    }

    # 1. Unit21 auto-detect + cohort extraction + dynamic valid_from
    u21 = ingest_external_tms_export(UNIT21_SAMPLE_CSV, spec_or_preset="auto", source_filename="u21.csv")
    assert u21.certificate.preset_or_spec_id == "unit21"
    assert u21.certificate.input_row_count == 5
    assert u21.certificate.emitted_transaction_count == 5
    assert u21.certificate.total_volume_by_currency == {"USD": "34715"}
    assert len(u21.cohort_cases) == 3
    rel_by_ent = {r.entity_id: r.valid_from for r in u21.ledger.relationships}
    assert rel_by_ent["ENT-SMURF"].startswith("2026-06-15T10:00:00")
    assert rel_by_ent["ENT-MID"].startswith("2026-06-15T13:00:00")
    assert rel_by_ent["ENT-RETAIL"].startswith("2026-06-15T14:00:00")
    ok_cert, cert_errs = verify_intake_mapping_certificate(u21.certificate, u21.ledger)
    assert ok_cert and cert_errs == []
    assert "intake_mapping" in u21.ledger.reconciliation

    # 2. Sardine inbound/outbound direction inversion
    srd = ingest_external_tms_export(SARDINE_SAMPLE_CSV, spec_or_preset="auto", source_filename="sardine.csv")
    assert srd.certificate.preset_or_spec_id == "sardine"
    assert srd.ledger.transactions["SRD-01"].source_account_id == "ACCT-SRD-1"
    assert srd.ledger.transactions["SRD-01"].target_account_id == "ACCT-SRD-EXT"
    assert srd.ledger.transactions["SRD-02"].source_account_id == "ACCT-SRD-EXT"
    assert srd.ledger.transactions["SRD-02"].target_account_id == "ACCT-SRD-1"

    # 3. Hummingbird & Actimize auto-detect
    hmb = ingest_external_tms_export(HUMMINGBIRD_SAMPLE_CSV, spec_or_preset="auto")
    assert hmb.certificate.preset_or_spec_id == "hummingbird"
    assert hmb.certificate.total_volume_by_currency == {"USD": "8500"}
    act = ingest_external_tms_export(ACTIMIZE_SAMPLE_CSV, spec_or_preset="auto")
    assert act.certificate.preset_or_spec_id == "actimize"
    assert act.certificate.total_volume_by_currency == {"USD": "9800"}

    # 4. PPSI 6-decimal USDC stablecoin JSONL
    ppsi = ingest_external_tms_export(
        PPSI_STABLECOIN_JSONL, spec_or_preset="auto", source_filename="ppsi.jsonl"
    )
    assert ppsi.certificate.preset_or_spec_id == "ppsi_stablecoin"
    assert ppsi.certificate.source_format == "JSONL"
    assert ppsi.certificate.total_volume_by_currency == {"USDC": "19000.246912"}
    assert ppsi.ledger.accounts["0xwallet_src"].account_type == "STABLECOIN"

    # 5. Custom bounded YAML TMSMappingSpec with signed amounts & epoch milliseconds
    yaml_spec = tmp_path / "custom_bank.yaml"
    yaml_spec.write_text(
        "\n".join([
            "spec_id: custom-core-v1",
            "vendor: CoreBank",
            "tx_id_col: ref",
            "amount_col: signed_amt",
            "currency_col: ccy",
            "event_at_col: ts_ms",
            "source_account_col: acct",
            "target_account_col: cp_acct",
            "allow_signed_amounts: true",
            "timestamp_mode: EPOCH_MILLISECONDS",
        ]) + "\n",
        encoding="utf-8",
    )
    custom_csv = "ref,signed_amt,ccy,ts_ms,acct,cp_acct\nCB-1,-250.50,EUR,1781517600000,A1,A2\n"
    custom_res = ingest_external_tms_export(custom_csv, spec_or_preset=yaml_spec)
    assert custom_res.certificate.total_volume_by_currency == {"EUR": "250.5"}
    # Negative signed amount flips source <-> target
    assert custom_res.ledger.transactions["CB-1"].source_account_id == "A2"
    assert custom_res.ledger.transactions["CB-1"].target_account_id == "A1"

    # 6. 1-line SDK verify() & replay() directly from flat Unit21 CSV
    u21_path = tmp_path / "u21.csv"
    u21_path.write_text(UNIT21_SAMPLE_CSV, encoding="utf-8")
    sdk_rep = argus_verify.replay(u21_path, intake_map="unit21")
    assert sdk_rep.total_cases == 3
    assert INTAKE_MAPPING_DIGEST_DOMAIN == b"argus.intake.mapping.v1"


def test_tms_intake_fail_closed_floats_dups_tamper_and_ledger_parity(tmp_path: Path) -> None:
    """Falsifies silent row/amount drops, JSON floats, duplicate IDs, and post-intake tampering (M213, M214)."""
    # Binary IEEE-754 float in JSONL rejected fail-closed (M213)
    float_jsonl = '{"tx_hash":"0xf1","from_wallet":"W1","to_wallet":"W2","token_amount":9500.5,"token_symbol":"USDC","block_timestamp":"2026-06-19T10:00:00Z"}'
    with pytest.raises(TMSIntakeError, match="float"):
        ingest_external_tms_export(float_jsonl, spec_or_preset="ppsi_stablecoin", source_format="JSONL")

    # Duplicate JSON key rejected fail-closed
    dup_json = '[{"tx_hash":"0xd1","tx_hash":"0xd2","from_wallet":"W1","to_wallet":"W2","token_amount":"10.00","block_timestamp":"2026-06-19T10:00:00Z"}]'
    with pytest.raises(TMSIntakeError, match="Duplicate JSON key"):
        ingest_external_tms_export(dup_json, spec_or_preset="ppsi_stablecoin", source_format="JSON")

    # Negative amount rejected when allow_signed_amounts=False
    neg_csv = UNIT21_SAMPLE_CSV.replace("9500.00", "-9500.00", 1)
    with pytest.raises(TMSIntakeError, match="negative amount"):
        ingest_external_tms_export(neg_csv, spec_or_preset="unit21")

    # Unknown header auto-detect fails closed
    with pytest.raises(TMSIntakeError, match="Could not match headers"):
        detect_tms_preset(["foo", "bar", "baz"])

    # Post-intake 1-cent tamper or dropped row caught by CanonicalLedger.from_dict() (M214)
    u21 = ingest_external_tms_export(UNIT21_SAMPLE_CSV, spec_or_preset="unit21")
    raw_dict = u21.ledger.to_dict()
    rebuilt = CanonicalLedger.from_dict(raw_dict)
    assert rebuilt.ledger_digest() == u21.ledger.ledger_digest()

    tampered_cent = json.loads(json.dumps(raw_dict))
    tampered_cent["transactions"][0]["amount"] = "9500.01"
    with pytest.raises(LedgerIntegrityError, match="IntakeMappingCertificate"):
        CanonicalLedger.from_dict(tampered_cent)

    tampered_drop = json.loads(json.dumps(raw_dict))
    tampered_drop["transactions"].pop()
    with pytest.raises(LedgerIntegrityError, match="IntakeMappingCertificate"):
        CanonicalLedger.from_dict(tampered_drop)

    tampered_digest = json.loads(json.dumps(raw_dict))
    tampered_digest["reconciliation"]["intake_mapping"]["certificate_digest"] = "0" * 64
    with pytest.raises(LedgerIntegrityError, match="IntakeMappingCertificate"):
        CanonicalLedger.from_dict(tampered_digest)

    # Also verify direct certificate parser rejects non-VERIFIED status
    bad_cert = dict(u21.certificate.to_dict(), status="FAILED")
    with pytest.raises(TMSIntakeError, match="VERIFIED"):
        IntakeMappingCertificate.from_dict(bad_cert)


def test_mcp_stdio_subprocess_full_agent_loop_and_float_salt_defenses() -> None:
    """Prove real subprocess `argus serve --mcp-stdio` full ingest->verify->repair->seal loop & M215/M216."""
    # Strict parser rejects floats and duplicate keys (M215)
    with pytest.raises(MCPProtocolError, match="float"):
        parse_mcp_json_strict('{"jsonrpc":"2.0","id":1,"method":"ping","params":{"amt":10.5}}')
    with pytest.raises(MCPProtocolError, match="Duplicate JSON key"):
        parse_mcp_json_strict('{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}')

    # Provider tool schema exports for all 4 ecosystems
    for provider in ("mcp", "openai", "anthropic", "gemini"):
        schemas = export_agent_tool_schemas(provider)
        assert len(schemas) == 10
    res_inproc, is_err = dispatch_agent_tool_call(
        "argus_ingest_tms", {"source_text": UNIT21_SAMPLE_CSV, "preset_or_spec": "unit21"}
    )
    assert not is_err and res_inproc["certificate"]["emitted_transaction_count"] == 5

    # Real subprocess stdio MCP session
    proc = subprocess.Popen(
        [sys.executable, "-B", "-m", "argus_verify.cli", "serve", "--mcp-stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _rpc(msg: dict[str, Any]) -> dict[str, Any]:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"Subprocess closed stdout unexpectedly; stderr={proc.stderr.read().decode() if proc.stderr else ''}"
        return dict(json.loads(line.decode("utf-8")))

    try:
        # 1. Initialize + notification (zero response) + ping + tools/list + resources/read
        init_resp = _rpc({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": MCP_PROTOCOL_VERSION},
        })
        assert init_resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"))
        proc.stdin.flush()

        ping_resp = _rpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping_resp["id"] == 2 and ping_resp["result"] == {}

        tools_resp = _rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        assert len(tool_names) == 10 and "argus_seal_bundle" in tool_names

        res_read = _rpc({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "argus://llms.txt"},
        })
        assert "POST /mcp" in res_read["result"]["contents"][0]["text"]

        # 2. Float smuggling rejected over stdio wire (M215)
        proc.stdin.write(b'{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"argus_ingest_tms","arguments":{"amt":9.5}}}\n')
        proc.stdin.flush()
        float_resp = json.loads(proc.stdout.readline().decode("utf-8"))
        assert float_resp["error"]["code"] == -32602

        # 3. Ingest Unit21 CSV via MCP tool
        ing_resp = _rpc({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "argus_ingest_tms",
                "arguments": {"source_text": UNIT21_SAMPLE_CSV, "preset_or_spec": "auto"},
            },
        })
        assert ing_resp["result"]["isError"] is False
        ledger_dict = ing_resp["result"]["structuredContent"]["ledger"]

        # 4. SQL audit catches LIMIT 1 AND blocks raw warehouse_path in sandboxed mode
        sql_fail = _rpc({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "argus_audit_sql",
                "arguments": {
                    "sql": "SELECT id, amount, currency, event_at FROM txs ORDER BY id LIMIT 1",
                    "csv_tables": {
                        "txs": "id,amount,currency,event_at\nT1,9500.00,USD,2026-06-15T10:00:00Z\nT2,9500.00,USD,2026-06-15T11:00:00Z\n"
                    },
                },
            },
        })
        assert sql_fail["result"]["structuredContent"]["passed"] is False
        sql_fs_blocked = _rpc({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "argus_audit_sql",
                "arguments": {"sql": "SELECT * FROM txs", "warehouse_path": "/etc/passwd"},
            },
        })
        assert sql_fs_blocked["result"]["isError"] is True
        assert "disabled" in sql_fs_blocked["result"]["structuredContent"]["detail"]

        # 5. Verify false NO_SAR fails with actionable repair_feedback, then ClaimIR SAR passes & seals with ZERO SALTS (M216)
        bad_ir = {
            "disposition": "AUTO_DISPOSITION_NO_SAR",
            "classification": "PRE_SAR_INVESTIGATION",
            "typologies": [],
            "proposer_model": "mcp-agent-v1",
            "contributors": ["agent-mcp-1"],
            "claim_ir": {
                "case_id": "CASE-MCP-1",
                "subject_id": "ENT-SMURF",
                "event_legs": [
                    {"binding_id": "L1", "event_id": "U21-TX-01"},
                    {"binding_id": "L2", "event_id": "U21-TX-02"},
                    {"binding_id": "L3", "event_id": "U21-TX-03"},
                ],
                "aggregates": [
                    {
                        "binding_id": "A1",
                        "metric": "SUM_BY_CURRENCY",
                        "currency": "USD",
                        "event_ids": ["U21-TX-01", "U21-TX-02", "U21-TX-03"],
                    }
                ],
                "ownerships": [
                    {
                        "binding_id": "O1",
                        "account_id": "ACCT-U21-A",
                        "entity_id": "ENT-SMURF",
                        "event_id": "U21-TX-01",
                    }
                ],
            },
        }
        ver_bad = _rpc({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "argus_verify_investigation",
                "arguments": {"ledger": ledger_dict, "claim_ir": bad_ir, "require_structural_claim_ir": True},
            },
        })
        assert ver_bad["result"]["structuredContent"]["passed"] is False
        assert ver_bad["result"]["structuredContent"]["repair_feedback"]["violation_count"] >= 1

        good_ir = dict(
            bad_ir,
            disposition="SAR_ESCALATION_DRAFT",
            classification="BSA_PRIVILEGED_SAR_DRAFT",
            typologies=["STRUCTURING"],
        )
        seal_resp = _rpc({
            "jsonrpc": "2.0",
            "id": 10,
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
        })
        assert seal_resp["result"]["isError"] is False
        sealed_sc = seal_resp["result"]["structuredContent"]
        assert sealed_sc["bundle_id"] and sealed_sc["fincen_xml_present"] is True
        assert "SPOTLIGHTING" in sealed_sc["inspector_markdown"]
        raw_seal_json = json.dumps(seal_resp)
        assert '"salts"' not in raw_seal_json
        assert "PRIVATE KEY" not in raw_seal_json
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    assert proc.returncode == 0

    # Also test Content-Length framing in-process cleanly
    import io

    req_bytes = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    in_buf = io.BytesIO(f"Content-Length: {len(req_bytes)}\r\n\r\n".encode("ascii") + req_bytes)
    out_buf = io.BytesIO()
    assert run_mcp_stdio_server(ArgusMCPServer(), in_stream=in_buf, out_stream=out_buf) == 0
    assert out_buf.getvalue().startswith(b"Content-Length:")

    # In-process firewall checks for float smuggling & 31 U.S.C. § 5318(g)(2) salt guard (M215, M216)
    from argus_verify.mcp_server import _assert_zero_salts_and_keys

    inproc_srv = ArgusMCPServer()
    inproc_float = inproc_srv.handle_jsonrpc_message(
        b'{"jsonrpc":"2.0","id":100,"method":"ping","params":{"v":1.25}}'
    )
    assert inproc_float is not None and inproc_float["error"]["code"] == -32602
    with pytest.raises(MCPProtocolError, match="5318"):
        _assert_zero_salts_and_keys({"bundle": {"salts": {"tx": "leak"}}})


def test_btl_policy_diff_gate_signatures_and_swiss_ledger_workpaper(tmp_path: Path) -> None:
    """Prove Below-the-Line policy counterfactual diff, fail-closed SAR suppression gate, signatures & UI (M217-M220)."""
    u21 = ingest_external_tms_export(UNIT21_SAMPLE_CSV, spec_or_preset="unit21")
    baseline, safe_btl, unsafe_loosened = _make_btl_policy_packs()
    signer = Ed25519Signer.generate()

    # 1. Safe BTL tuning: $5k -> $10k auto-clears ALERT-MID-02 ($6,200 NO_SAR) while keeping ALERT-SAR-01 ($28,500 structuring)
    safe_rep = compare_cohort_policies_btl(
        u21.cohort_cases,
        baseline_policy_pack=baseline,
        candidate_policy_pack=safe_btl,
        default_ledger=u21.ledger,
        signer=signer,
        generated_at_utc="2026-06-20T00:00:00Z",
    )
    assert safe_rep.report_version == BTL_REPORT_VERSION
    assert safe_rep.btl_gate_passed is True
    assert safe_rep.alert_volume_baseline == 2
    assert safe_rep.alert_volume_candidate == 1
    assert safe_rep.workload_delta_pct == "-50"
    assert safe_rep.newly_auto_cleared_btl_count == 1
    assert safe_rep.historical_sar_suppressed_count == 0
    assert safe_rep.defensive_sar_reduced_count == 1
    assert safe_rep.transition_matrix["ESCALATE_OR_SAR"]["AUTO_CLEAR_NO_SAR"] == 1
    assert safe_rep.transition_matrix["ESCALATE_OR_SAR"]["ESCALATE_OR_SAR"] == 1
    assert safe_rep.transition_matrix["AUTO_CLEAR_NO_SAR"]["AUTO_CLEAR_NO_SAR"] == 1

    ok_sig, sig_errs = verify_btl_governance_report(safe_rep, public_key_pem=signer.public_key_pem())
    assert ok_sig and sig_errs == []

    # Hybrid FIPS 204 ML-DSA-65 signing parity when available
    if is_mldsa65_available():
        h_signer = HybridEd25519MLDSA65Signer.generate()
        h_rep = compare_cohort_policies_btl(
            u21.cohort_cases,
            baseline_policy_pack=baseline,
            candidate_policy_pack=safe_btl,
            default_ledger=u21.ledger,
            signer=h_signer,
        )
        ok_h, h_errs = verify_btl_governance_report(h_rep, public_key_pem=h_signer.public_key_pem())
        assert ok_h and h_errs == []

    # 2. Tamper detection fails closed (M218)
    tampered_btl = dict(safe_rep.to_dict(), workload_delta_pct="-99")
    ok_t, t_errs = verify_btl_governance_report(tampered_btl, public_key_pem=signer.public_key_pem())
    assert not ok_t and any("mismatch" in e for e in t_errs)

    tampered_gate = dict(safe_rep.to_dict(), historical_sar_suppressed_count=1, btl_gate_passed=True)
    ok_g, g_errs = verify_btl_governance_report(tampered_gate, public_key_pem=signer.public_key_pem())
    assert not ok_g and any("contradicts" in e for e in g_errs)

    wrong_signer = Ed25519Signer.generate()
    ok_wrong_key, wrong_errs = verify_btl_governance_report(
        safe_rep, public_key_pem=wrong_signer.public_key_pem()
    )
    assert not ok_wrong_key and any("signature invalid" in e for e in wrong_errs)

    # 3. Unsafe loosening suppresses historical FILE_SAR -> fail-closed btl_gate_passed == False (M217)
    # Also test a non-statutory-floor loosening that suppresses a historical FILE_SAR so M217 is orthogonal to floor checks
    mid_as_sar_cases = [
        (
            c
            if c.case_id != "ALERT-MID-02"
            else HistoricalCohortCase(
                case_id=c.case_id,
                subject_id=c.subject_id,
                legacy_disposition="FILE_SAR",
                cited_event_ids=c.cited_event_ids,
                legacy_analyst_id=c.legacy_analyst_id,
                legacy_notes=c.legacy_notes,
            )
        )
        for c in u21.cohort_cases
    ]
    non_floor_sar_suppressed = compare_cohort_policies_btl(
        mid_as_sar_cases,
        baseline_policy_pack=baseline,
        candidate_policy_pack=safe_btl,
        default_ledger=u21.ledger,
        signer=signer,
    )
    assert non_floor_sar_suppressed.statutory_floor_regression_detected is False
    assert non_floor_sar_suppressed.historical_sar_suppressed_count == 1
    assert non_floor_sar_suppressed.btl_gate_passed is False

    unsafe_rep = compare_cohort_policies_btl(
        u21.cohort_cases,
        baseline_policy_pack=baseline,
        candidate_policy_pack=unsafe_loosened,
        default_ledger=u21.ledger,
        signer=signer,
    )
    assert unsafe_rep.btl_gate_passed is False
    assert unsafe_rep.statutory_floor_regression_detected is True
    assert unsafe_rep.historical_sar_suppressed_count == 1
    assert any(t.risk_flag == "HISTORICAL_SAR_SUPPRESSED_CRITICAL" for t in unsafe_rep.case_transitions)
    if is_smt_available():
        assert unsafe_rep.smt_regression_status == "REGRESSION_DETECTED"

    # 4. Self-verifying Swiss-Ledger HTML + CaMeL Spotlighting /md + SRI + WebCrypto hooks (M219, M220)
    wp_dir = tmp_path / "btl_workpaper"
    export_meta = export_replay_workpaper_bundle(
        safe_rep, wp_dir, signer_public_key_pem=signer.public_key_pem()
    )
    assert export_meta["zero_salts_verified"] is True
    html_text = (wp_dir / "index.html").read_text(encoding="utf-8")
    md_text = (wp_dir / "index.md").read_text(encoding="utf-8")
    js_text = load_inspector_asset_text("inspector.js")
    js_sri = compute_sri_sha384(js_text)
    css_sri = compute_sri_sha384(load_inspector_asset_text("inspector.css"))

    assert f'integrity="{js_sri}"' in html_text
    assert f'integrity="{css_sri}"' in html_text
    assert "trusted-types &#x27;none&#x27;" in html_text
    assert "linear-gradient" not in html_text
    assert "argus-btl-data" in html_text
    assert "btl-webcrypto-status" in html_text
    assert "PRIVATE KEY" not in html_text and '"salts"' not in html_text
    assert "PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS" in md_text
    assert "| <<<UNTRUSTED_LEDGER_TEXT_NONCE_" in md_text
    assert "CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT" in js_text
    assert "argus.replay.btl.sig.v1" in js_text

    # Also verify single-policy shadow replay HTML/MD rendering (works in both Z3 and pure 4-dep modes)
    shadow_rep = argus_verify.replay(u21.cohort_cases, ledger=u21.ledger, policy=baseline)
    shadow_html = render_replay_workpaper_html(shadow_rep)
    shadow_md = render_replay_workpaper_markdown(shadow_rep)
    assert "HISTORICAL COHORT SHADOW-AUDIT WORKPAPER" in shadow_html
    assert "<<<UNTRUSTED_LEDGER_TEXT_NONCE_" in shadow_md

    # Cedar-DRT differential parity: pure-Python _evaluate_proposal_with_policy_exact matches Z3 on all cases
    from argus_verify.proposer import ProposedInvestigation
    from argus_verify.verifier import _evaluate_proposal_with_policy_exact

    for outcome in shadow_rep.case_outcomes:
        prop_obj = ProposedInvestigation.model_validate(outcome.proposal_dict)
        ex_status, ex_rules, _ex_core, _ex_wit, ex_viols = _evaluate_proposal_with_policy_exact(
            prop_obj, u21.ledger, baseline
        )
        assert sorted(ex_rules) == sorted(outcome.smt_triggered_rule_ids)
        assert ex_status in ("EXACT_4DEP_SAT", "EXACT_4DEP_UNSAT", "UNGROUNDED_DEFENSIVE_SAR")
        ex_codes = {v.code for v in ex_viols}
        if outcome.legacy_disposition == "NO_SAR" and "SMT_POLICY_VIOLATION" in outcome.violation_codes:
            assert "SMT_POLICY_VIOLATION" in ex_codes
    # Also exercise bidirectional defensive-SAR rejection on clean low-volume case
    low_case = next(o for o in shadow_rep.case_outcomes if o.case_id == "ALERT-LOW-03")
    low_sar_prop = ProposedInvestigation.model_validate(low_case.proposal_dict).model_copy(
        update={"disposition": "SAR_ESCALATION_DRAFT", "classification": "BSA_PRIVILEGED_SAR_DRAFT"}
    )
    def_status, def_rules, _, _, def_viols = _evaluate_proposal_with_policy_exact(
        low_sar_prop, u21.ledger, baseline
    )
    assert def_status == "UNGROUNDED_DEFENSIVE_SAR"
    assert def_rules == []
    assert any(v.code == "UNGROUNDED_DEFENSIVE_SAR" for v in def_viols)

    # 5. CLI `argus replay --intake-map unit21 --baseline-policy ... --export-workpaper`
    u21_csv_path = tmp_path / "u21_cohort.csv"
    base_pol_path = tmp_path / "baseline.json"
    safe_pol_path = tmp_path / "safe.json"
    unsafe_pol_path = tmp_path / "unsafe.json"
    key_path = tmp_path / "btl_signer.pem"
    u21_csv_path.write_text(UNIT21_SAMPLE_CSV, encoding="utf-8")
    base_pol_path.write_text(baseline.model_dump_json(), encoding="utf-8")
    safe_pol_path.write_text(safe_btl.model_dump_json(), encoding="utf-8")
    unsafe_pol_path.write_text(unsafe_loosened.model_dump_json(), encoding="utf-8")
    key_path.write_bytes(signer.private_key_pem())

    rc_safe = cli_main([
        "replay",
        "--cohort",
        str(u21_csv_path),
        "--intake-map",
        "unit21",
        "--baseline-policy",
        str(base_pol_path),
        "--policy-pack",
        str(safe_pol_path),
        "--key",
        str(key_path),
        "--export-workpaper",
        str(tmp_path / "cli_btl_safe"),
        "--format",
        "json",
    ])
    assert rc_safe == 0
    assert (tmp_path / "cli_btl_safe" / "index.html").is_file()

    rc_unsafe = cli_main([
        "replay",
        "--cohort",
        str(u21_csv_path),
        "--intake-map",
        "unit21",
        "--baseline-policy",
        str(base_pol_path),
        "--policy-pack",
        str(unsafe_pol_path),
        "--format",
        "json",
    ])
    assert rc_unsafe == 1


def test_sidecar_mcp_http_tms_intake_and_btl_workpaper_endpoints() -> None:
    """Prove hardened Sidecar POST /mcp, POST /v1/intake/tms, POST /v1/replay BTL & /inspector/replay/{id}."""
    from fastapi.testclient import TestClient

    from argus_verify.server import create_sidecar_app

    app = create_sidecar_app(api_token="secret-v22-token")
    client = TestClient(app)
    auth = {"Authorization": "Bearer secret-v22-token"}

    # Bearer auth enforced on /mcp and /v1/intake/tms
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 401
    assert client.post(
        "/mcp",
        headers={**auth, "Sec-Fetch-Site": "cross-origin"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    ).status_code == 403

    # POST /mcp rejects float smuggling fail-closed
    r_float = client.post(
        "/mcp",
        headers={**auth, "Content-Type": "application/json"},
        content=b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1.5}}',
    )
    assert r_float.status_code == 200 and r_float.json()["error"]["code"] == -32602

    # POST /mcp tools/list + notification 204
    r_tools = client.post(
        "/mcp", headers=auth, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
    )
    assert r_tools.status_code == 200 and len(r_tools.json()["result"]["tools"]) == 10
    r_notif = client.post(
        "/mcp", headers=auth, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    assert r_notif.status_code == 204

    # POST /v1/intake/tms
    r_intake = client.post(
        "/v1/intake/tms",
        headers=auth,
        json={"source_text": UNIT21_SAMPLE_CSV, "preset_or_spec": "auto"},
    )
    assert r_intake.status_code == 200
    assert r_intake.json()["certificate"]["preset_or_spec_id"] == "unit21"

    # POST /v1/replay with raw Unit21 TMS CSV + baseline vs candidate BTL diff -> Dual-Surface workpaper
    baseline, safe_btl, _ = _make_btl_policy_packs()
    r_btl = client.post(
        "/v1/replay",
        headers=auth,
        json={
            "tms_source_text": UNIT21_SAMPLE_CSV,
            "tms_preset_or_spec": "unit21",
            "baseline_policy_pack": baseline.model_dump(mode="json"),
            "policy_pack": safe_btl.model_dump(mode="json"),
            "sign_btl": True,
        },
    )
    assert r_btl.status_code == 200
    btl_json = r_btl.json()
    assert btl_json["btl_gate_passed"] is True
    assert btl_json["newly_auto_cleared_btl_count"] == 1
    wp_url = btl_json["workpaper_url"]
    wp_md_url = btl_json["workpaper_md_url"]

    r_html = client.get(wp_url, headers=auth)
    assert r_html.status_code == 200 and "BELOW-THE-LINE (BTL) POLICY GOVERNANCE WORKPAPER" in r_html.text
    assert "no-store" in r_html.headers.get("cache-control", "")
    r_md = client.get(wp_md_url, headers=auth)
    assert r_md.status_code == 200 and "<<<UNTRUSTED_LEDGER_TEXT_NONCE_" in r_md.text
    r_neg_md = client.get(wp_url, headers={**auth, "Accept": "text/markdown"})
    assert r_neg_md.status_code == 200 and "PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS" in r_neg_md.text


def test_cli_v22_schema_5_mece_verbs_and_4dep_mcp_stdio_purity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Confirm strictly 5 visible MECE CLI verbs, enriched --schema, and 4-dep zero-FastAPI MCP stdio."""
    assert VISIBLE_VERBS == ("demo", "verify", "audit-sql", "replay", "serve")
    assert cli_main(["--schema"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert schema["visible_verbs"] == list(VISIBLE_VERBS)
    assert len(schema["mcp_tools"]) == 10
    assert "unit21" in schema["intake_presets"]
    assert schema["btl_report_version"] == BTL_REPORT_VERSION

    # Verify CLI `argus verify --ledger <u21.csv> --intake-map unit21 --claim-ir ...`
    u21_path = tmp_path / "u21.csv"
    u21_path.write_text(UNIT21_SAMPLE_CSV, encoding="utf-8")
    ing = ingest_external_tms_export(u21_path, spec_or_preset="unit21")
    ir = ClaimIR(
        case_id="CASE-CLI-U21",
        subject_id="ENT-SMURF",
        event_legs=(
            EventLegBinding(binding_id="L1", event_id="U21-TX-01"),
            EventLegBinding(binding_id="L2", event_id="U21-TX-02"),
            EventLegBinding(binding_id="L3", event_id="U21-TX-03"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="A1",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("U21-TX-01", "U21-TX-02", "U21-TX-03"),
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="O1",
                account_id="ACCT-U21-A",
                entity_id="ENT-SMURF",
                event_id="U21-TX-01",
            ),
        ),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ing.ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="cli-test",
        contributors=["agent-1"],
    )
    prop_path = tmp_path / "prop.json"
    prop_path.write_text(prop.model_dump_json(), encoding="utf-8")
    rc = cli_main(["verify", "--ledger", str(u21_path), "--intake-map", "unit21", "--proposal", str(prop_path)])
    assert rc == 0
    _ = capsys.readouterr()

    # Subprocess with fastapi/uvicorn blocked proves `argus serve --mcp-stdio` is strictly 4-dep pure
    probe = r"""
import io, json, sys
class _BlockSidecar:
    def find_spec(self, fullname, path, target=None):
        if fullname.split(".")[0] in ("fastapi", "uvicorn", "starlette"):
            raise ModuleNotFoundError("blocked for 4-dep MCP purity test")
        return None
sys.meta_path.insert(0, _BlockSidecar())
from argus_verify.mcp_server import ArgusMCPServer, run_mcp_stdio_server
in_b = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n')
out_b = io.BytesIO()
rc = run_mcp_stdio_server(ArgusMCPServer(), in_stream=in_b, out_stream=out_b)
resp = json.loads(out_b.getvalue().decode("utf-8"))
assert rc == 0 and len(resp["result"]["tools"]) == 10
assert "fastapi" not in sys.modules and "uvicorn" not in sys.modules
print("OK_4DEP_MCP")
"""
    proc = subprocess.run([sys.executable, "-B", "-c", probe], capture_output=True, text=True, check=True)
    assert "OK_4DEP_MCP" in proc.stdout
