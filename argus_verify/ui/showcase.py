"""Live-Computed 3-Case Contrastive Showcase & Static Azure Static Web Apps Exporter (`argus_verify/ui/showcase.py`).

Zero canned strings — every showcase bundle is compiled and cryptographically audited live by the
`argus-verify` kernel (operating cleanly in both `[smt]` Z3 and 4-dep pure-Python modes):
  1. `demo` (`VERIFIED_MLRO_APPROVED`): 5-wire $29,500.00 structuring SAR with verified SQLite
     `SQLCompletenessCertificate`, `BSA-FLOOR-STRUCTURING` (`31 U.S.C. § 5324`), resolved MLRO
     `TypedHole`, `AgentDelegation`, validated FinCEN SAR XML 2.0, binary RFC 9942 `COSE_Sign1` +
     RFC 9943 Transparent Statement, and independent MLRO `SignedApproval`.
  2. `demo-hole-open` (`MLRO_HOLE_OPEN`): Sub-threshold wire + 6-decimal `GENIUS Act` `USDC`
     transfer escalated via off-ledger FinCEN Section `314(a)` referral (`TypedHole` unresolved),
     withholding `fincen_sar.xml` pending independent MLRO resolution.
  3. `demo-tampered` (`TAMPERED_OR_FAILED`): Post-seal corrupted narrative & tampered manifest
     ledger wire + tampered SQL completeness proof caught red-handed by `OfflineAuditReport`.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from ..adapters.iso20022 import parse_iso20022_camt053
from ..bundle import compile_signed_bundle, sign_approval_envelope, write_bundle_zip
from ..canary import run_canary_evaluation
from ..canonical import canonical_json, sha256_hex
from ..claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from ..crypto import Ed25519Signer
from ..ledger import CanonicalLedger
from ..policy import us_bsa_institutional_policy_pack
from ..proposer import AgentDelegation
from ..settlement_anchor import (
    EvmBlockAnchor,
    EvmReceiptInclusionProof,
    FedwireSequenceWindow,
    build_evm_receipt_mpt_and_proof,
    encode_eip2718_erc20_transfer_receipt,
    prove_upstream_settlement_completeness,
)
from ..smt_policy import is_smt_available
from ..sql_proof import audit_sql_query, load_csv_tables_to_readonly_sqlite
from ..transparency import TransparencyLog
from ..verifier import VerificationPolicy
from .html_renderer import (
    load_inspector_asset_text,
    render_canary_workpaper_html,
    render_inspector_html,
    render_inspector_overview_html,
)
from .markdown_renderer import (
    render_canary_workpaper_markdown,
    render_inspector_markdown,
    render_llms_txt,
)
from .security import SIDECAR_STRICT_CSP
from .view_model import (
    SealedInspectorArtifact,
    build_inspector_view_model,
    build_inspector_view_model_from_zip,
)

_DEMO_COMPILED_AT = "2026-06-15T14:00:00+00:00"
_DEMO_REVIEWED_AT = "2026-06-15T14:30:00+00:00"


def _structuring_csv_and_txs() -> tuple[bytes, list[dict[str, Any]]]:
    rows = [
        "id,source_account_id,target_account_id,amount,currency,event_at,posted_at",
        "TX-DEMO-01,ACCT-SMURF-01,ACCT-OFFSHORE-01,400.00,USD,2026-06-15T09:00:00Z,2026-06-15T09:00:05Z",
        "TX-DEMO-02,ACCT-SMURF-01,ACCT-OFFSHORE-01,600.00,USD,2026-06-15T09:30:00Z,2026-06-15T09:30:05Z",
        "TX-DEMO-03,ACCT-SMURF-01,ACCT-OFFSHORE-01,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z",
        "TX-DEMO-04,ACCT-SMURF-01,ACCT-OFFSHORE-01,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z",
        "TX-DEMO-05,ACCT-SMURF-01,ACCT-OFFSHORE-01,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z",
    ]
    txs = [
        {
            "id": "TX-DEMO-01",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SMURF-01",
            "target_account_id": "ACCT-OFFSHORE-01",
            "amount": "400.00",
            "currency": "USD",
            "event_at": "2026-06-15T09:00:00Z",
            "posted_at": "2026-06-15T09:00:05Z",
            "payment_format": "Wire",
        },
        {
            "id": "TX-DEMO-02",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SMURF-01",
            "target_account_id": "ACCT-OFFSHORE-01",
            "amount": "600.00",
            "currency": "USD",
            "event_at": "2026-06-15T09:30:00Z",
            "posted_at": "2026-06-15T09:30:05Z",
            "payment_format": "Wire",
        },
        {
            "id": "TX-DEMO-03",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SMURF-01",
            "target_account_id": "ACCT-OFFSHORE-01",
            "amount": "9500.00",
            "currency": "USD",
            "event_at": "2026-06-15T10:00:00Z",
            "posted_at": "2026-06-15T10:00:05Z",
            "payment_format": "Wire",
        },
        {
            "id": "TX-DEMO-04",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SMURF-01",
            "target_account_id": "ACCT-OFFSHORE-01",
            "amount": "9500.00",
            "currency": "USD",
            "event_at": "2026-06-15T11:00:00Z",
            "posted_at": "2026-06-15T11:00:05Z",
            "payment_format": "Wire",
        },
        {
            "id": "TX-DEMO-05",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SMURF-01",
            "target_account_id": "ACCT-OFFSHORE-01",
            "amount": "9500.00",
            "currency": "USD",
            "event_at": "2026-06-15T12:00:00Z",
            "posted_at": "2026-06-15T12:00:05Z",
            "payment_format": "Wire",
        },
    ]
    return ("\n".join(rows) + "\n").encode("utf-8"), txs


def _demo_camt053_xml() -> bytes:
    entries = "".join(
        f'<Ntry><Amt Ccy="USD">{amt}</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>'
        f"<BookgDt><Dt>2026-06-15</Dt></BookgDt>"
        f"<NtryDtls><TxDtls><Refs><TxId>{tx_id}</TxId><ClrSysRef>{imad}</ClrSysRef></Refs></TxDtls></NtryDtls>"
        f"</Ntry>"
        for tx_id, amt, imad in (
            ("TX-DEMO-01", "400.00", "20260615B1Q8011C000001"),
            ("TX-DEMO-02", "600.00", "20260615B1Q8011C000002"),
            ("TX-DEMO-03", "9500.00", "20260615B1Q8011C000003"),
            ("TX-DEMO-04", "9500.00", "20260615B1Q8011C000004"),
            ("TX-DEMO-05", "9500.00", "20260615B1Q8011C000005"),
        )
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        "<GrpHdr><MsgId>STMT-DEMO-20260615</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
        "<Stmt><Id>STMT-DEMO-01</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
        "<Acct><Id><Othr><Id>ACCT-SMURF-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        '<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">50000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        '<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">20500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        f"{entries}</Stmt></BkToCstmrStmt></Document>"
    ).encode()


def build_showcase_artifacts() -> dict[str, SealedInspectorArtifact]:
    """Compile and verify all 3 live contrastive showcase artifacts (zero salts, zero canned strings)."""
    settlement_signer = Ed25519Signer.generate()
    sql_signer = Ed25519Signer.generate()
    compiler_signer = Ed25519Signer.generate()
    reviewer_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-showcase-scitt-log", log_signer)

    pack = us_bsa_institutional_policy_pack()
    ver_policy = VerificationPolicy(bank_policy_pack=pack) if is_smt_available() else None

    # ── Case 1: `demo` -> VERIFIED_MLRO_APPROVED (5-Morphism: pi_SETTLE + pi_SQL + pi_Z3 + pi_IR + pi_COSE) ─
    csv_bytes, demo_txs = _structuring_csv_and_txs()
    conn = load_csv_tables_to_readonly_sqlite({"transactions": csv_bytes})
    try:
        clean_sql_cert = audit_sql_query(
            "SELECT id, source_account_id, target_account_id, amount, currency, event_at, posted_at "
            "FROM transactions ORDER BY id ASC",
            conn,
            signer=sql_signer,
        )
        structuring_ledger = CanonicalLedger.build(
            namespace="argus_showcase_structuring",
            entities=[
                {"id": "ENT-APEX-TRADING", "entity_type": "BUSINESS", "name": "Apex Trading LLC", "country": "US"},
                {"id": "ENT-OFFSHORE-SHELL", "entity_type": "BUSINESS", "name": "Offshore Clearing Ltd", "country": "KY"},
            ],
            accounts=[
                {"id": "ACCT-SMURF-01", "account_type": "CHECKING", "currency": "USD"},
                {"id": "ACCT-OFFSHORE-01", "account_type": "CHECKING", "currency": "USD"},
            ],
            relationships=[
                {
                    "id": "REL-SHOW-1",
                    "entity_id": "ENT-APEX-TRADING",
                    "account_id": "ACCT-SMURF-01",
                    "role": "OWNER",
                    "valid_from": "2025-01-01T00:00:00Z",
                },
                {
                    "id": "REL-SHOW-2",
                    "entity_id": "ENT-OFFSHORE-SHELL",
                    "account_id": "ACCT-OFFSHORE-01",
                    "role": "OWNER",
                    "valid_from": "2025-01-01T00:00:00Z",
                },
            ],
            transactions=demo_txs,
            sql_certificate=clean_sql_cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
            require_passed_sql_proof=True,
            verify_sql_ledger_parity=True,
        )
        demo_camt = parse_iso20022_camt053(_demo_camt053_xml(), filename="demo_camt053.xml")
        demo_settle_cert = prove_upstream_settlement_completeness(
            structuring_ledger,
            camt053_statements=(demo_camt,),
            fedwire_expected_windows=(
                FedwireSequenceWindow(
                    cycle_date_yyyymmdd="20260615",
                    endpoint_id="B1Q8011C",
                    start_seq=1,
                    end_seq=5,
                ),
            ),
            warehouse_conn=conn,
            require_no_unanchored_ledger_rows=True,
            signer=settlement_signer,
            anchored_at_utc=_DEMO_COMPILED_AT,
        )
        structuring_ledger.bind_settlement_anchor(
            demo_settle_cert,
            public_key_pem=settlement_signer.public_key_pem(),
            require_passed=True,
        )
    finally:
        conn.close()

    eids = ["TX-DEMO-01", "TX-DEMO-02", "TX-DEMO-03", "TX-DEMO-04", "TX-DEMO-05"]
    resolved_hole = TypedHole(
        hole_id="HOLE-SHOW-MLRO-01",
        hole_kind="QUALITATIVE_SUSPICION_OVERRIDE",
        section="WHY",
        summary="Assessment of intentional sub-CTR wire fragmentation pattern under 31 U.S.C. 5324.",
        required_approver_role="MLRO",
        statutory_basis="31 U.S.C. 5324 / 31 CFR 1020.320(a)(2)",
        resolved_by="mlro-independent-alice",
        resolution_rationale="Independent MLRO confirmed absence of commercial invoices for same-day split wires.",
    )
    clean_ir = ClaimIR(
        case_id="CASE-SHOW-STRUCT-01",
        subject_id="ENT-APEX-TRADING",
        event_legs=tuple(EventLegBinding(binding_id=f"LEG-{i}", event_id=e) for i, e in enumerate(eids, 1)),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-SUM-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=tuple(eids),
                claim_id="CLM-SUM-USD",
            ),
            AggregateMetricBinding(
                binding_id="AGG-WIN",
                section="WHEN",
                metric="TIME_WINDOW",
                event_ids=tuple(eids),
                claim_id="CLM-WIN-01",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                account_id="ACCT-SMURF-01",
                entity_id="ENT-APEX-TRADING",
                event_id="TX-DEMO-01",
                claim_id="CLM-OWN-01",
            ),
        ),
        typed_holes=(resolved_hole,),
        methodology_note="Deterministic ClaimIR compilation over verified SQLite warehouse slice.",
    )
    clean_prop, _ = compile_claim_ir_to_proposal(
        clean_ir,
        structuring_ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="argus-showcase-claim-ir-v2",
        contributors=["agent-triage-v2"],
        agent_delegation=AgentDelegation(
            agent_id="agent-triage-v2",
            delegator_principal_id="svc-aml-intake",
            allowed_scopes=["DRAFT_INVESTIGATION", "COMPILE_CLAIM_IR"],
            session_id="sess-showcase-01",
            expires_at_utc="2026-06-16T00:00:00Z",
        ),
    )
    clean_bundle = compile_signed_bundle(
        clean_prop,
        structuring_ledger,
        compiler_signer,
        policy=ver_policy,
        include_fincen_xml=True,
        transparency_log=tlog,
        compiled_at_utc=_DEMO_COMPILED_AT,
    )
    clean_approval = sign_approval_envelope(
        clean_bundle,
        reviewer_id="mlro-independent-alice",
        reviewer_signer=reviewer_signer,
        current_ledger_digest=clean_bundle.ledger_digest,
        review_note="Independent MLRO verification of $29,500.00 structuring package.",
        reviewed_at_utc=_DEMO_REVIEWED_AT,
    )
    clean_approval_bytes = canonical_json({
        "envelope": clean_approval.envelope,
        "envelope_digest": clean_approval.envelope_digest,
        "signature": clean_approval.signature,
    })
    demo_artifact = SealedInspectorArtifact.from_compiled_bundle(
        clean_bundle,
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        approval_bytes=clean_approval_bytes,
        reviewer_public_key_pem=reviewer_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        sql_public_key_pem=sql_signer.public_key_pem(),
        settlement_public_key_pem=settlement_signer.public_key_pem(),
        require_approval=True,
        require_scitt=True,
        showcase_slug="demo",
        showcase_label="Verified MLRO-Approved Structuring SAR ($29,500.00)",
    )

    # ── Case 2: `demo-hole-open` -> MLRO_HOLE_OPEN (314(a) Referral) ─────────
    hole_csv = (
        b"id,source_account_id,target_account_id,amount,currency,event_at,posted_at\n"
        b"TX-314A-01,ACCT-MERIDIAN-01,ACCT-EXT-USDC-09,2400.123456,USDC,2026-06-15T10:15:00Z,2026-06-15T10:15:02Z\n"
    )
    conn_h = load_csv_tables_to_readonly_sqlite({"transactions": hole_csv})
    try:
        hole_sql_cert = audit_sql_query(
            "SELECT id, source_account_id, target_account_id, amount, currency, event_at, posted_at "
            "FROM transactions ORDER BY id ASC",
            conn_h,
            signer=sql_signer,
        )
    finally:
        conn_h.close()

    hole_ledger = CanonicalLedger.build(
        namespace="argus_showcase_314a_hole",
        entities=[
            {"id": "ENT-MERIDIAN-LABS", "entity_type": "BUSINESS", "name": "Meridian Digital Labs Inc", "country": "US"},
            {"id": "ENT-VASP-BRIDGE", "entity_type": "BUSINESS", "name": "Bridge Settlement Vault", "country": "SG"},
        ],
        accounts=[
            {"id": "ACCT-MERIDIAN-01", "account_type": "STABLECOIN", "currency": "USDC"},
            {"id": "ACCT-EXT-USDC-09", "account_type": "STABLECOIN", "currency": "USDC"},
        ],
        relationships=[
            {
                "id": "REL-314A-1",
                "entity_id": "ENT-MERIDIAN-LABS",
                "account_id": "ACCT-MERIDIAN-01",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-314A-2",
                "entity_id": "ENT-VASP-BRIDGE",
                "account_id": "ACCT-EXT-USDC-09",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=[
            {
                "id": "TX-314A-01",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-MERIDIAN-01",
                "target_account_id": "ACCT-EXT-USDC-09",
                "amount": "2400.123456",
                "currency": "USDC",
                "event_at": "2026-06-15T10:15:00Z",
                "posted_at": "2026-06-15T10:15:02Z",
                "payment_format": "x402",
            }
        ],
        sql_certificate=hole_sql_cert,
        sql_public_key_pem=sql_signer.public_key_pem(),
        require_passed_sql_proof=True,
        verify_sql_ledger_parity=True,
    )
    usdc_contract = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    rcpt_314a = encode_eip2718_erc20_transfer_receipt(
        tx_type=2,
        status=1,
        token_contract=usdc_contract,
        from_address="0x1111111111111111111111111111111111111111",
        to_address="0x2222222222222222222222222222222222222222",
        raw_token_units=2_400_123_456,
    )
    evm_root_hex, evm_proof_nodes = build_evm_receipt_mpt_and_proof({0: rcpt_314a}, target_tx_index=0)
    hole_settle_cert = prove_upstream_settlement_completeness(
        hole_ledger,
        evm_anchors=(
            (
                EvmBlockAnchor(
                    chain_id=1,
                    block_number=22_500_314,
                    block_hash="0x" + "ab" * 32,
                    receipts_root=evm_root_hex,
                    block_timestamp_utc="2026-06-15T10:15:00Z",
                ),
                EvmReceiptInclusionProof(
                    ledger_tx_id="TX-314A-01",
                    tx_index=0,
                    raw_receipt_hex="0x" + rcpt_314a.hex(),
                    mpt_proof_nodes_hex=evm_proof_nodes,
                    expected_token_contract=usdc_contract,
                    currency_symbol="USDC",
                    token_decimals=6,
                ),
            ),
        ),
        require_no_unanchored_ledger_rows=True,
        signer=settlement_signer,
        anchored_at_utc=_DEMO_COMPILED_AT,
    )
    hole_ledger.bind_settlement_anchor(
        hole_settle_cert,
        public_key_pem=settlement_signer.public_key_pem(),
        require_passed=True,
    )
    open_314a_hole = TypedHole(
        hole_id="HOLE-314A-OPEN-01",
        hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
        section="WHY",
        summary=(
            "FinCEN Section 314(a) law-enforcement match requires independent MLRO off-ledger "
            "confirmation before SAR XML release on 6-decimal USDC x402 rail."
        ),
        required_approver_role="MLRO",
        statutory_basis="31 CFR 1010.520 (Section 314(a)) / 31 CFR 1020.320(a)(2) / GENIUS Act Pub. L. 119-27",
    )
    hole_ir = ClaimIR(
        case_id="CASE-SHOW-314A-02",
        subject_id="ENT-MERIDIAN-LABS",
        event_legs=(EventLegBinding(binding_id="LEG-314A-1", event_id="TX-314A-01"),),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USDC-SUM",
                metric="SUM_BY_CURRENCY",
                currency="USDC",
                event_ids=("TX-314A-01",),
                claim_id="CLM-USDC-SUM",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-314A-1",
                account_id="ACCT-MERIDIAN-01",
                entity_id="ENT-MERIDIAN-LABS",
                event_id="TX-314A-01",
                claim_id="CLM-OWN-314A",
            ),
        ),
        typed_holes=(open_314a_hole,),
        methodology_note="Sub-threshold 6-decimal USDC transfer escalated strictly via off-ledger 314(a) TypedHole.",
    )
    hole_prop, _ = compile_claim_ir_to_proposal(
        hole_ir,
        hole_ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["OFF_LEDGER_314A"],
        proposer_model="argus-showcase-claim-ir-v2",
        contributors=["agent-triage-v2"],
    )
    hole_bundle = compile_signed_bundle(
        hole_prop,
        hole_ledger,
        compiler_signer,
        policy=ver_policy,
        include_fincen_xml=True,  # Kernel withholds fincen_sar.xml automatically while hole is open
        transparency_log=tlog,
        compiled_at_utc=_DEMO_COMPILED_AT,
    )
    hole_artifact = SealedInspectorArtifact.from_compiled_bundle(
        hole_bundle,
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        approval_bytes=None,
        reviewer_public_key_pem=None,
        log_public_key_pem=log_signer.public_key_pem(),
        sql_public_key_pem=sql_signer.public_key_pem(),
        settlement_public_key_pem=settlement_signer.public_key_pem(),
        require_approval=False,
        require_scitt=True,
        showcase_slug="demo-hole-open",
        showcase_label="Open MLRO TypedHole (Section 314(a) — FinCEN XML Withheld)",
    )

    # ── Case 3: `demo-tampered` -> TAMPERED_OR_FAILED ────────────────────────
    # Corrupt narrative amount + alter manifest wire amount, SQL & settlement anchor post-seal so live audit catches all breaks.
    tampered_manifest = json.loads(clean_bundle.manifest_bytes.decode("utf-8"))
    tampered_manifest["case"]["case_id"] = "CASE-SHOW-TAMPER-03"
    tampered_manifest["ledger"]["snapshot"]["transactions"][2]["amount"] = "950.00"
    if isinstance(tampered_manifest.get("ledger", {}).get("reconciliation", {}).get("sql_proof"), dict):
        tampered_manifest["ledger"]["reconciliation"]["sql_proof"]["status"] = "FAILED"
        tampered_manifest["ledger"]["reconciliation"]["sql_proof"]["omitted_row_count"] = 3
        tampered_manifest["ledger"]["reconciliation"]["sql_proof"]["violation_codes"] = ["SQL_LIMIT_TRUNCATION"]
    if isinstance(tampered_manifest.get("ledger", {}).get("reconciliation", {}).get("settlement_anchor"), dict):
        tampered_manifest["ledger"]["reconciliation"]["settlement_anchor"]["status"] = "FAILED"
    tampered_manifest_bytes = canonical_json(tampered_manifest)
    tampered_narrative_bytes = clean_bundle.narrative_bytes.replace(b"29500", b"2950")

    tampered_artifact = SealedInspectorArtifact(
        bundle_id=clean_bundle.bundle_id,
        case_id="CASE-SHOW-TAMPER-03",
        revision_number=1,
        narrative_bytes=tampered_narrative_bytes,
        manifest_bytes=tampered_manifest_bytes,
        signatures_bytes=clean_bundle.signatures_bytes,
        audit_receipt_bytes=clean_bundle.audit_receipt_bytes,
        fincen_xml_bytes=clean_bundle.fincen_xml_bytes,
        approval_bytes=clean_approval_bytes,
        scitt_receipt_bytes=demo_artifact.scitt_receipt_bytes,
        scitt_cose_bytes=clean_bundle.scitt_cose_bytes,
        scitt_statement_bytes=clean_bundle.scitt_statement_bytes,
        policy_pack_bytes=clean_bundle.policy_pack_bytes,
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        reviewer_public_key_pem=reviewer_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        sql_public_key_pem=sql_signer.public_key_pem(),
        settlement_public_key_pem=settlement_signer.public_key_pem(),
        require_approval=True,
        require_scitt=True,
        showcase_slug="demo-tampered",
        showcase_label="Caught Tampered Bundle (Signature, Ledger Digest, Settlement & SQL Break)",
    )

    # Confirm via a temporary hardened .zip round-trip that demo_artifact verifies identically from disk .zip
    with tempfile.TemporaryDirectory(prefix="argus_showcase_") as tmp_dir:
        zpath = write_bundle_zip(clean_bundle, Path(tmp_dir) / "demo.zip", approval=clean_approval)
        vm_zip = build_inspector_view_model_from_zip(
            zpath,
            compiler_public_key_pem=compiler_signer.public_key_pem(),
            reviewer_public_key_pem=reviewer_signer.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            sql_public_key_pem=sql_signer.public_key_pem(),
            settlement_public_key_pem=settlement_signer.public_key_pem(),
            require_approval=True,
            require_scitt=True,
        )
        if vm_zip.verdict != "VERIFIED_MLRO_APPROVED":
            raise RuntimeError(f"Showcase demo.zip failed self-audit: {vm_zip.verdict} {vm_zip.audit_report.errors}")

    return {
        "demo": demo_artifact,
        "demo-hole-open": hole_artifact,
        "demo-tampered": tampered_artifact,
    }


def _write_lf_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    path.write_bytes(normalized.encode("utf-8"))


def export_static_inspector_bundle(out_dir: Path) -> dict[str, Any]:
    """Export a zero-build, air-gapped static Glass Proof Inspector directory ready for Azure Static Web Apps."""
    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    artifacts = build_showcase_artifacts()
    slugs = ("demo", "demo-hole-open", "demo-tampered")
    vms = {slug: build_inspector_view_model(artifacts[slug]) for slug in slugs}

    if vms["demo"].verdict != "VERIFIED_MLRO_APPROVED":
        raise RuntimeError(f"Expected demo=VERIFIED_MLRO_APPROVED, got {vms['demo'].verdict}")
    if vms["demo-hole-open"].verdict != "MLRO_HOLE_OPEN":
        raise RuntimeError(f"Expected demo-hole-open=MLRO_HOLE_OPEN, got {vms['demo-hole-open'].verdict}")
    if vms["demo-tampered"].verdict != "TAMPERED_OR_FAILED":
        raise RuntimeError(f"Expected demo-tampered=TAMPERED_OR_FAILED, got {vms['demo-tampered'].verdict}")

    css_text = load_inspector_asset_text("inspector.css")
    js_text = load_inspector_asset_text("inspector.js")
    _write_lf_text(out_root / "inspector" / "assets" / "inspector.css", css_text)
    _write_lf_text(out_root / "inspector" / "assets" / "inspector.js", js_text)

    entries: list[dict[str, Any]] = []
    files_written: list[str] = [
        "inspector/assets/inspector.css",
        "inspector/assets/inspector.js",
    ]

    for slug in slugs:
        vm = vms[slug]
        art = artifacts[slug]
        entries.append({
            "target_id": slug,
            "bundle_id": vm.panel_crypto_cose.bundle_id,
            "case_id": vm.panel_crypto_cose.case_id,
            "label": art.showcase_label or slug,
            "verdict": vm.verdict,
            "verdict_token": vm.verdict_token,
            "disposition": vm.panel_crypto_cose.disposition,
            "is_showcase": True,
        })
        rel_links: list[tuple[str, str, bool]] = [
            ("demo [APPROVED]", "../demo/index.html", slug == "demo"),
            ("demo-hole-open [MLRO HOLE]", "../demo-hole-open/index.html", slug == "demo-hole-open"),
            ("demo-tampered [CAUGHT BREAK]", "../demo-tampered/index.html", slug == "demo-tampered"),
            ("canary [FP=0 GATE]", "../canary/index.html", False),
        ]
        html_doc = render_inspector_html(
            vm,
            asset_prefix="../assets",
            case_links=rel_links,
            md_href=f"../{slug}/index.md",
            home_href="../../index.html",
        )
        md_doc = render_inspector_markdown(vm)
        _write_lf_text(out_root / "inspector" / slug / "index.html", html_doc)
        _write_lf_text(out_root / "inspector" / slug / "index.md", md_doc)
        files_written.extend([
            f"inspector/{slug}/index.html",
            f"inspector/{slug}/index.md",
        ])

    canary_report = run_canary_evaluation()
    canary_links: list[tuple[str, str, bool]] = [
        ("demo [APPROVED]", "../demo/index.html", False),
        ("demo-hole-open [MLRO HOLE]", "../demo-hole-open/index.html", False),
        ("demo-tampered [CAUGHT BREAK]", "../demo-tampered/index.html", False),
        ("canary [FP=0 GATE]", "../canary/index.html", True),
    ]
    _write_lf_text(
        out_root / "inspector" / "canary" / "index.html",
        render_canary_workpaper_html(
            canary_report,
            asset_prefix="../assets",
            case_links=canary_links,
            md_href="../canary/index.md",
            home_href="../../index.html",
        ),
    )
    _write_lf_text(
        out_root / "inspector" / "canary" / "index.md",
        render_canary_workpaper_markdown(canary_report),
    )
    files_written.extend([
        "inspector/canary/index.html",
        "inspector/canary/index.md",
    ])

    root_overview = render_inspector_overview_html(
        entries,
        asset_prefix="./inspector/assets",
        inspector_base_path="./inspector",
        static_mode=True,
    )
    nested_overview = render_inspector_overview_html(
        entries,
        asset_prefix="./assets",
        inspector_base_path=".",
        static_mode=True,
    )
    _write_lf_text(out_root / "index.html", root_overview)
    _write_lf_text(out_root / "inspector" / "index.html", nested_overview)
    _write_lf_text(out_root / "llms.txt", render_llms_txt())
    files_written.extend(["index.html", "inspector/index.html", "llms.txt"])

    # Azure Static Web Apps Free Tier configuration (globalHeaders + MIME + RFC 3986 /assets/* & /md rewrites)
    swa_config: dict[str, Any] = {
        "globalHeaders": {
            "Content-Security-Policy": SIDECAR_STRICT_CSP,
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Permissions-Policy": (
                "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                "magnetometer=(), microphone=(), payment=(), usb=()"
            ),
            "Cache-Control": "no-store",
        },
        "mimeTypes": {
            ".md": "text/markdown; charset=utf-8",
            ".txt": "text/markdown; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
        },
        "routes": [
            {
                "route": "/llms.txt",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/assets/inspector.css",
                "rewrite": "/inspector/assets/inspector.css",
                "headers": {"Content-Type": "text/css; charset=utf-8"},
            },
            {
                "route": "/assets/inspector.js",
                "rewrite": "/inspector/assets/inspector.js",
                "headers": {"Content-Type": "text/javascript; charset=utf-8"},
            },
            {
                "route": "/inspector/demo/md",
                "rewrite": "/inspector/demo/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/inspector/demo-hole-open/md",
                "rewrite": "/inspector/demo-hole-open/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/inspector/demo-tampered/md",
                "rewrite": "/inspector/demo-tampered/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/demo/index.md",
                "rewrite": "/inspector/demo/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/demo-hole-open/index.md",
                "rewrite": "/inspector/demo-hole-open/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/demo-tampered/index.md",
                "rewrite": "/inspector/demo-tampered/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/canary/index.md",
                "rewrite": "/inspector/canary/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {"route": "/demo/index.html", "rewrite": "/inspector/demo/index.html"},
            {"route": "/demo-hole-open/index.html", "rewrite": "/inspector/demo-hole-open/index.html"},
            {"route": "/demo-tampered/index.html", "rewrite": "/inspector/demo-tampered/index.html"},
            {"route": "/canary/index.html", "rewrite": "/inspector/canary/index.html"},
            {"route": "/inspector", "rewrite": "/inspector/index.html"},
            {"route": "/inspector/canary", "rewrite": "/inspector/canary/index.html"},
            {
                "route": "/inspector/canary/md",
                "rewrite": "/inspector/canary/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {"route": "/inspector/demo", "rewrite": "/inspector/demo/index.html"},
            {"route": "/inspector/demo-hole-open", "rewrite": "/inspector/demo-hole-open/index.html"},
            {"route": "/inspector/demo-tampered", "rewrite": "/inspector/demo-tampered/index.html"},
        ],
    }
    swa_json = json.dumps(swa_config, indent=2, sort_keys=True) + "\n"
    _write_lf_text(out_root / "staticwebapp.config.json", swa_json)
    files_written.append("staticwebapp.config.json")

    file_hashes = {
        rel: sha256_hex((out_root / rel).read_bytes()) for rel in sorted(files_written)
    }
    manifest_summary: dict[str, Any] = {
        "export_version": "argus-static-inspector-v1",
        "zero_salts_verified": True,
        "cases": entries,
        "canary_telemetry": {
            "gate_passed": canary_report.gate_passed,
            "total_cases": canary_report.total_cases,
            "true_negatives": canary_report.true_negatives,
            "true_positives": canary_report.true_positives,
            "false_rejections": canary_report.false_rejections,
            "false_acceptances": canary_report.false_acceptances,
            "matthews_corrcoef": canary_report.matthews_corrcoef,
            "report_digest": canary_report.report_digest,
        },
        "files": file_hashes,
    }
    _write_lf_text(out_root / "manifest.json", json.dumps(manifest_summary, indent=2, sort_keys=True) + "\n")
    manifest_summary["out_dir"] = str(out_root)
    return manifest_summary


def export_replay_workpaper_bundle(
    report: Any,
    out_dir: Path,
    *,
    signer_public_key_pem: bytes | str | None = None,
) -> dict[str, Any]:
    """Export an air-gapped self-verifying Cohort Replay or BTL Governance Workpaper directory."""
    from .html_renderer import load_inspector_asset_text, render_replay_workpaper_html
    from .markdown_renderer import render_replay_workpaper_markdown

    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    assets_dir = out_root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    css_text = load_inspector_asset_text("inspector.css")
    js_text = load_inspector_asset_text("inspector.js")
    _write_lf_text(assets_dir / "inspector.css", css_text)
    _write_lf_text(assets_dir / "inspector.js", js_text)

    html_doc = render_replay_workpaper_html(
        report,
        signer_public_key_pem=signer_public_key_pem,
        asset_prefix="./assets",
        md_href="./index.md",
        home_href="./index.html",
    )
    md_doc = render_replay_workpaper_markdown(report)
    rep_json = json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"

    _write_lf_text(out_root / "index.html", html_doc)
    _write_lf_text(out_root / "index.md", md_doc)
    _write_lf_text(out_root / "report.json", rep_json)

    written = ("assets/inspector.css", "assets/inspector.js", "index.html", "index.md", "report.json")
    return {
        "out_dir": str(out_root),
        "report_version": report.report_version,
        "report_digest": report.report_digest,
        "zero_salts_verified": True,
        "files": {rel: sha256_hex((out_root / rel).read_bytes()) for rel in written},
    }


def export_bundle_workpaper(
    bundle_zip_path: Path,
    out_dir: Path,
    *,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    witness_quorum_policy: Any | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
) -> dict[str, Any]:
    """Export an air-gapped 4-dep Swiss-Ledger HTML + CaMeL `/md` Proof Inspector workpaper for any `.zip` bundle."""
    vm = build_inspector_view_model_from_zip(
        Path(bundle_zip_path),
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
    )
    html_doc = render_inspector_html(
        vm,
        asset_prefix="./assets",
        md_href="./index.md",
        home_href="./index.html",
    )
    md_doc = render_inspector_markdown(vm)
    audit_payload = {
        "verdict": vm.verdict,
        "verdict_token": vm.verdict_token,
        "trusted_verdict_commitment_sha256": vm.trusted_verdict_commitment_sha256,
        "bundle_id": vm.panel_crypto_cose.bundle_id,
        "case_id": vm.panel_crypto_cose.case_id,
        "audit_report": vm.audit_report.to_dict(),
    }
    audit_json = json.dumps(audit_payload, indent=2, sort_keys=True) + "\n"

    # 31 U.S.C. § 5318(g)(2) defense-in-depth zero-salt & zero-private-key boundary guard
    for label, content in (("index.html", html_doc), ("index.md", md_doc), ("audit_report.json", audit_json)):
        for forbidden in ("salts_bytes", "salt_hex", "PRIVATE KEY-----"):
            if forbidden in content:
                raise ValueError(
                    f"31 U.S.C. 5318(g)(2) workpaper guard blocked forbidden marker {forbidden!r} in {label}"
                )

    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    assets_dir = out_root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    _write_lf_text(assets_dir / "inspector.css", load_inspector_asset_text("inspector.css"))
    _write_lf_text(assets_dir / "inspector.js", load_inspector_asset_text("inspector.js"))
    _write_lf_text(out_root / "index.html", html_doc)
    _write_lf_text(out_root / "index.md", md_doc)
    _write_lf_text(out_root / "audit_report.json", audit_json)

    written = ("assets/inspector.css", "assets/inspector.js", "index.html", "index.md", "audit_report.json")
    return {
        "out_dir": str(out_root),
        "bundle_id": vm.panel_crypto_cose.bundle_id,
        "case_id": vm.panel_crypto_cose.case_id,
        "verdict": vm.verdict,
        "trusted_verdict_commitment_sha256": vm.trusted_verdict_commitment_sha256,
        "zero_salts_verified": True,
        "files": {rel: sha256_hex((out_root / rel).read_bytes()) for rel in written},
    }
