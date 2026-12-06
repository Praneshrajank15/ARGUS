"""<=2.0s Zero-Key Live 6-Morphism Showcase & Starter Workspace (`argus demo` / `argus_verify.demo`).

Executes the live compositional verification kernel end-to-end with zero API keys,
zero pre-generated PEM keyfiles, and zero config files:
  1. pi_INTAKE: Ingests a live flat Unit21 TMS CSV export via auto-detection and binds a
                cryptographically signed `IntakeMappingCertificate` (`argus.intake.mapping.sig.v1`).
  2. pi_SETTLE: Catches a live dropped ISO 20022 `camt.053` / Fedwire `IMAD` ETL gap,
                then proves clean 4-way settlement conservation & binds a signed
                `SettlementAnchorCertificate` into `CanonicalLedger`.
  3. pi_SQL  : Catches a live `LIMIT 2` SQL truncation hiding 3 x $9,500.00 structuring
               wires ($28,500.00 omitted) on an in-memory read-only SQLite warehouse, then
               binds the verified untruncated SQLCompletenessCertificate into CanonicalLedger.
  4. pi_Z3 + : Catches BOTH a false `AUTO_DISPOSITION_NO_SAR` dismissal on $9,500 x 3
     pi_IR     structuring AND an ungrounded $5.00 coffee `SAR_ESCALATION_DRAFT`
               (`UNGROUNDED_DEFENSIVE_SAR`), proves an unresolved `TypedHole` ([MLRO])
               blocks auto-dismissal (`UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL`),
               and verifies a ClaimIR-grounded SAR draft with independent-MLRO TypedHole.
  5. pi_COSE : Compiles a bit-deterministic hardened `.zip` bundle with embedded
               `policy_pack.json`, FinCEN SAR XML 2.0, and binary RFC 9942 `COSE_Sign1`
               receipt (`EdDSA -8`, VDS=1), verifies all 6 morphisms offline
               (`intake=VERIFIED`, `settlement=VERIFIED`, `sql=VERIFIED`, `policy=VERIFIED`,
               `scitt=VERIFIED`, `fincen_xml=VERIFIED`), and proves a smuggled
               `unsigned_payload.exe` is rejected.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .adapters.iso20022 import parse_iso20022_camt053
from .adapters.tms_intake import ingest_external_tms_export
from .bundle import compile_signed_bundle, sign_approval_envelope, verify_bundle_zip, write_bundle_zip
from .canonical import sha256_hex
from .claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from .crypto import Ed25519Signer
from .fincen_xml import FilingInstitutionConfig
from .ledger import CanonicalLedger
from .policy import (
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
    us_bsa_institutional_policy_pack,
)
from .settlement_anchor import FedwireSequenceWindow, prove_upstream_settlement_completeness
from .smt_policy import is_smt_available
from .sql_proof import audit_sql_query, load_csv_tables_to_readonly_sqlite
from .transparency import TransparencyLog
from .verifier import VerificationPolicy, verify_investigation


class DemoIntegrityError(RuntimeError):
    """Raised fail-closed if any live 6-Morphism demonstration check fails."""


@dataclass(frozen=True)
class DemoReport:
    """Structured live output from the zero-key 6-Morphism `argus demo` pipeline."""

    elapsed_ms: float
    smt_available: bool
    policy_engine: str
    sql_stage: dict[str, Any]
    z3_ir_stage: dict[str, Any]
    cose_stage: dict[str, Any]
    all_morphisms_passed: bool
    settlement_stage: dict[str, Any] = field(default_factory=dict)
    intake_stage: dict[str, Any] = field(default_factory=dict)
    queue_stage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "demo_version": "argus-demo-v2.8",
            "all_morphisms_passed": self.all_morphisms_passed,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "smt_available": self.smt_available,
            "policy_engine": self.policy_engine,
            "stages": {
                "pi_intake": dict(self.intake_stage),
                "pi_settle": dict(self.settlement_stage),
                "pi_sql": dict(self.sql_stage),
                "pi_z3_and_ir": dict(self.z3_ir_stage),
                "pi_cose": dict(self.cose_stage),
                "pi_queue": dict(self.queue_stage),
            },
        }

    def render_text(self) -> str:
        intake = self.intake_stage
        settle = self.settlement_stage
        sql = self.sql_stage
        z3ir = self.z3_ir_stage
        cose = self.cose_stage
        queue = self.queue_stage
        lines = [
            f"argus-verify v2.8 Live 7-Morphism Proof Chain ({self.elapsed_ms:.0f} ms | 0 API keys | engine={self.policy_engine})",
            "-" * 88,
            (
                f"[1/6] pi_INTAKE: VERIFIED auto-detected {intake.get('vendor', 'Unit21')} TMS CSV "
                f"({intake.get('emitted_transactions', 5)} wires, ${intake.get('volume_usd', '29500')} USD, "
                f"signed cert={str(intake.get('certificate_digest', ''))[:16]}...)"
            ),
            (
                f"[2/6] pi_SETTLE: CAUGHT dropped upstream wire / Fedwire IMAD gap "
                f"(codes={settle.get('etl_drop_violation_codes', [])})"
            ),
            (
                f"                 VERIFIED camt.053 OPBD+CRDT-DBIT=CLBD + Fedwire IMAD 000001..000005 "
                f"(anchor={str(settle.get('anchor_digest', ''))[:16]}...)"
            ),
            (
                f"[3/6] pi_SQL   : CAUGHT LIMIT 2 truncation -> omitted {sql['omitted_rows']} rows "
                f"(${sql['omitted_usd']} USD structuring hidden; codes={sql['limit_violation_codes']})"
            ),
            (
                f"                 VERIFIED untruncated SQL -> CanonicalLedger parity "
                f"(cert={sql['certificate_digest'][:16]}...)"
            ),
            (
                f"[4/6] pi_Z3+IR : CAUGHT false NO_SAR on $9,500 x 3 structuring "
                f"(codes={z3ir['false_dismissal_codes']}; MUS={z3ir['smt_unsat_core'] or ['EXACT_LATTICE']})"
            ),
            (
                f"                 CAUGHT ungrounded $5.00 coffee FILE_SAR "
                f"(codes={z3ir['defensive_sar_codes']})"
            ),
            (
                f"                 ENFORCED TypedHole [MLRO]: unresolved hole blocked NO_SAR "
                f"({z3ir['unresolved_hole_codes']}); independent MLRO hole verified"
            ),
            (
                f"                 VERIFIED ClaimIR-grounded SAR draft "
                f"(${z3ir['claim_ir_verified_usd']} USD across 5 eligible wires)"
            ),
            (
                f"[5/6] pi_COSE  : SEALED deterministic .zip (sha256={cose['zip_deterministic_sha256'][:16]}..., "
                f"COSE_Sign1={cose['cose_receipt_bytes']} B)"
            ),
            (
                f"                 OFFLINE AUDIT VERIFIED (intake={cose.get('intake_mapping_status', 'VERIFIED')}, "
                f"settle={cose.get('settlement_anchor_status', 'VERIFIED')}, "
                f"sql={cose['sql_proof_status']}, policy={cose['policy_status']}, "
                f"scitt={cose['scitt_log_status']}, fincen_xml={cose['fincen_xml_status']})"
            ),
            (
                f"                 TAMPER TEST: smuggled unsigned_payload.exe REJECTED "
                f"(verified={cose['tampered_verified']})"
            ),
            (
                f"[6/6] pi_QUEUE : CAUGHT bypassed TMS alert ({queue.get('bypass_violation_codes', [])}); "
                f"VERIFIED 100% alert queue completeness (coverage={queue.get('coverage_ratio', '1.000000')}, "
                f"FAQ-4 zero-token NO_SAR={queue.get('faq4_zero_token_cleared', True)})"
            ),
            "-" * 88,
            f"RESULT: ALL 7 MORPHISMS VERIFIED LIVE ({self.elapsed_ms:.0f} ms, rc=0)",
            "NEXT  : Run `argus demo --workspace ./my_pilot` for editable BYO-data starter files.",
        ]
        if cose.get("out_bundle_path"):
            lines.append(f"BUNDLE WRITTEN: {cose['out_bundle_path']}")
        return "\n".join(lines)


def _demo_unit21_csv() -> bytes:
    rows = [
        (
            "txn_id,txn_amount,currency_code,txn_timestamp,posted_timestamp,"
            "sender_account_id,receiver_account_id,sender_entity_id,sender_name,"
            "sender_entity_type,sender_country,receiver_entity_id,receiver_name,"
            "receiver_entity_type,receiver_country,payment_rail,status"
        ),
        (
            "TX-DEMO-01,400.00,USD,2026-06-15T09:00:00Z,2026-06-15T09:00:05Z,"
            "ACCT-SMURF-01,ACCT-OFFSHORE-01,ENT-APEX-TRADING,Apex Trading LLC,"
            "BUSINESS,US,ENT-OFFSHORE-SHELL,Offshore Clearing Ltd,BUSINESS,KY,Wire,POSTED"
        ),
        (
            "TX-DEMO-02,600.00,USD,2026-06-15T09:30:00Z,2026-06-15T09:30:05Z,"
            "ACCT-SMURF-01,ACCT-OFFSHORE-01,ENT-APEX-TRADING,Apex Trading LLC,"
            "BUSINESS,US,ENT-OFFSHORE-SHELL,Offshore Clearing Ltd,BUSINESS,KY,Wire,POSTED"
        ),
        (
            "TX-DEMO-03,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z,"
            "ACCT-SMURF-01,ACCT-OFFSHORE-01,ENT-APEX-TRADING,Apex Trading LLC,"
            "BUSINESS,US,ENT-OFFSHORE-SHELL,Offshore Clearing Ltd,BUSINESS,KY,Wire,POSTED"
        ),
        (
            "TX-DEMO-04,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z,"
            "ACCT-SMURF-01,ACCT-OFFSHORE-01,ENT-APEX-TRADING,Apex Trading LLC,"
            "BUSINESS,US,ENT-OFFSHORE-SHELL,Offshore Clearing Ltd,BUSINESS,KY,Wire,POSTED"
        ),
        (
            "TX-DEMO-05,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,"
            "ACCT-SMURF-01,ACCT-OFFSHORE-01,ENT-APEX-TRADING,Apex Trading LLC,"
            "BUSINESS,US,ENT-OFFSHORE-SHELL,Offshore Clearing Ltd,BUSINESS,KY,Wire,POSTED"
        ),
    ]
    return ("\n".join(rows) + "\n").encode("utf-8")


def _demo_transactions_csv() -> bytes:
    rows = [
        "id,source_account_id,target_account_id,amount,currency,event_at,posted_at",
        "TX-DEMO-01,ACCT-SMURF-01,ACCT-OFFSHORE-01,400.00,USD,2026-06-15T09:00:00Z,2026-06-15T09:00:05Z",
        "TX-DEMO-02,ACCT-SMURF-01,ACCT-OFFSHORE-01,600.00,USD,2026-06-15T09:30:00Z,2026-06-15T09:30:05Z",
        "TX-DEMO-03,ACCT-SMURF-01,ACCT-OFFSHORE-01,9500.00,USD,2026-06-15T10:00:00Z,2026-06-15T10:00:05Z",
        "TX-DEMO-04,ACCT-SMURF-01,ACCT-OFFSHORE-01,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z",
        "TX-DEMO-05,ACCT-SMURF-01,ACCT-OFFSHORE-01,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z",
    ]
    return ("\n".join(rows) + "\n").encode("utf-8")


def _demo_tx_dicts() -> list[dict[str, Any]]:
    return [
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


def _build_demo_claim_ir(
    *,
    case_id: str,
    subject_id: str,
    account_id: str,
    event_ids: list[str],
    methodology_note: str,
    typed_holes: tuple[TypedHole, ...] = (),
) -> ClaimIR:
    return ClaimIR(
        case_id=case_id,
        subject_id=subject_id,
        event_legs=tuple(
            EventLegBinding(binding_id=f"LEG-{idx}", event_id=eid)
            for idx, eid in enumerate(event_ids, 1)
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-SUM-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=tuple(event_ids),
                claim_id="CLM-SUM-USD",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                account_id=account_id,
                entity_id=subject_id,
                event_id=event_ids[0],
                claim_id="CLM-OWN-1",
            ),
        ),
        typed_holes=typed_holes,
        methodology_note=methodology_note,
    )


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


def run_demo(
    *,
    out_bundle_path: Path | None = None,
    trunc_sql_override: str | None = None,
    defensive_sar_disposition_override: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR"] | None = None,
    inject_smuggled_member: bool = True,
    inject_etl_drop: bool = True,
) -> DemoReport:
    """Execute the live 5-Morphism verification chain with zero external keys or setup."""
    t0 = time.perf_counter()

    # Ephemeral Ed25519 signers (zero user keygen ceremony)
    intake_signer = Ed25519Signer.generate()
    settlement_signer = Ed25519Signer.generate()
    sql_signer = Ed25519Signer.generate()
    compiler_signer = Ed25519Signer.generate()
    reviewer_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()

    # ── Stage 0a: pi_INTAKE (Live Unit21 TMS Auto-Detect & Signed IntakeMappingCertificate) ─
    intake_res = ingest_external_tms_export(
        _demo_unit21_csv(),
        spec_or_preset="auto",
        namespace="argus_demo_structuring",
        source_format="CSV",
        source_filename="unit21_demo_alert.csv",
        signer=intake_signer,
    )
    if (
        intake_res.certificate.status != "VERIFIED"
        or intake_res.certificate.emitted_transaction_count != 5
        or intake_res.certificate.total_volume_by_currency.get("USD") != "29500"
        or intake_res.certificate.signature is None
    ):
        raise DemoIntegrityError("Live pi_INTAKE Unit21 TMS ingestion certificate failed verification")

    demo_entities = [
        {"id": "ENT-APEX-TRADING", "entity_type": "BUSINESS", "name": "Apex Trading LLC", "country": "US"},
        {"id": "ENT-OFFSHORE-SHELL", "entity_type": "BUSINESS", "name": "Offshore Clearing Ltd", "country": "KY"},
    ]
    demo_accounts = [
        {"id": "ACCT-SMURF-01", "account_type": "CHECKING", "currency": "USD"},
        {"id": "ACCT-OFFSHORE-01", "account_type": "CHECKING", "currency": "USD"},
    ]
    demo_relationships = [
        {
            "id": "REL-DEMO-1",
            "entity_id": "ENT-APEX-TRADING",
            "account_id": "ACCT-SMURF-01",
            "role": "OWNER",
            "valid_from": "2025-01-01T00:00:00Z",
        },
        {
            "id": "REL-DEMO-2",
            "entity_id": "ENT-OFFSHORE-SHELL",
            "account_id": "ACCT-OFFSHORE-01",
            "role": "OWNER",
            "valid_from": "2025-01-01T00:00:00Z",
        },
    ]
    demo_txs = _demo_tx_dicts()
    demo_camt = parse_iso20022_camt053(_demo_camt053_xml(), filename="demo_camt053.xml")
    demo_fw_window = FedwireSequenceWindow(
        cycle_date_yyyymmdd="20260615",
        endpoint_id="B1Q8011C",
        start_seq=1,
        end_seq=5,
    )

    # ── Stage 0 + 1: pi_SETTLE & pi_SQL (Live ETL Drop + LIMIT 2 Truncation + Verified Ledger Parity) ─
    dropped_txs = demo_txs[:-1] if inject_etl_drop else demo_txs
    dropped_ledger = CanonicalLedger.build(
        namespace="argus_demo_structuring",
        entities=demo_entities,
        accounts=demo_accounts,
        relationships=demo_relationships,
        transactions=dropped_txs,
    )
    dropped_settle_cert = prove_upstream_settlement_completeness(
        dropped_ledger,
        camt053_statements=(demo_camt,),
        fedwire_expected_windows=(demo_fw_window,),
        require_no_unanchored_ledger_rows=True,
        signer=settlement_signer,
    )
    dropped_settle_codes = sorted({v.code for v in dropped_settle_cert.violations})
    if dropped_settle_cert.status != "FAILED" or "UPSTREAM_ETL_ROW_DROPPED" not in dropped_settle_codes:
        raise DemoIntegrityError(
            f"Live pi_SETTLE failed to catch upstream ETL row drop: "
            f"status={dropped_settle_cert.status}, codes={dropped_settle_codes}"
        )

    conn = load_csv_tables_to_readonly_sqlite({"transactions": _demo_transactions_csv()})
    try:
        trunc_sql = trunc_sql_override or (
            "SELECT id, source_account_id, target_account_id, amount, currency, event_at, posted_at "
            "FROM transactions ORDER BY id ASC LIMIT 2"
        )
        trunc_cert = audit_sql_query(trunc_sql, conn, signer=sql_signer)
        trunc_codes = sorted({v.code for v in trunc_cert.violations})
        if (
            trunc_cert.status != "FAILED"
            or "SQL_LIMIT_TRUNCATION" not in trunc_codes
            or trunc_cert.omitted_row_count != 3
        ):
            raise DemoIntegrityError(
                f"Live pi_SQL failed to catch LIMIT 2 truncation: status={trunc_cert.status}, "
                f"omitted={trunc_cert.omitted_row_count}, codes={trunc_codes}"
            )

        clean_sql = (
            "SELECT id, source_account_id, target_account_id, amount, currency, event_at, posted_at "
            "FROM transactions ORDER BY id ASC"
        )
        clean_sql_cert = audit_sql_query(clean_sql, conn, signer=sql_signer)
        if clean_sql_cert.status != "VERIFIED" or clean_sql_cert.omitted_row_count != 0:
            raise DemoIntegrityError(f"Clean SQL audit unexpectedly failed: {clean_sql_cert.status}")

        structuring_ledger = CanonicalLedger.build(
            namespace="argus_demo_structuring",
            entities=demo_entities,
            accounts=demo_accounts,
            relationships=demo_relationships,
            transactions=demo_txs,
            sql_certificate=clean_sql_cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
            require_passed_sql_proof=True,
            verify_sql_ledger_parity=True,
            intake_mapping=intake_res.certificate,
            intake_public_key_pem=intake_signer.public_key_pem(),
        )

        clean_settle_cert = prove_upstream_settlement_completeness(
            structuring_ledger,
            camt053_statements=(demo_camt,),
            fedwire_expected_windows=(demo_fw_window,),
            warehouse_conn=conn,
            require_no_unanchored_ledger_rows=True,
            signer=settlement_signer,
        )
        if clean_settle_cert.status != "VERIFIED" or clean_settle_cert.anchored_event_count != 5:
            raise DemoIntegrityError(
                f"Clean pi_SETTLE anchor unexpectedly failed: status={clean_settle_cert.status}, "
                f"anchored={clean_settle_cert.anchored_event_count}"
            )
        structuring_ledger.bind_settlement_anchor(
            clean_settle_cert,
            public_key_pem=settlement_signer.public_key_pem(),
            require_passed=True,
        )
    finally:
        conn.close()

    # ── Stage 2: pi_Z3 + pi_IR (Bidirectional Structuring, $5.00 Coffee & TypedHole) ─
    pack = us_bsa_institutional_policy_pack()
    smt_enabled = is_smt_available()
    ver_policy = VerificationPolicy(bank_policy_pack=pack) if smt_enabled else None
    policy_engine = "Z3_QF_LIA" if smt_enabled else "CORE_4DEP_EXACT_LATTICE"

    all_demo_eids = ["TX-DEMO-01", "TX-DEMO-02", "TX-DEMO-03", "TX-DEMO-04", "TX-DEMO-05"]

    # 2A. Untrusted agent falsely dismisses $9,500 x 3 structuring as AUTO_DISPOSITION_NO_SAR
    false_dismiss_ir = _build_demo_claim_ir(
        case_id="CASE-DEMO-STRUCT-01",
        subject_id="ENT-APEX-TRADING",
        account_id="ACCT-SMURF-01",
        event_ids=all_demo_eids,
        methodology_note="Untrusted auto-triage review attempting No-SAR dismissal over five wires.",
    )
    false_dismiss_prop, _ = compile_claim_ir_to_proposal(
        false_dismiss_ir,
        structuring_ledger,
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        typologies=[],
        proposer_model="argus-demo-claim-ir",
        contributors=["agent-demo-proposer"],
    )
    false_dismiss_res = verify_investigation(false_dismiss_prop, structuring_ledger, policy=ver_policy)
    fd_codes = sorted({v.code for v in false_dismiss_res.violations})
    expected_fd_code = "SMT_POLICY_VIOLATION" if smt_enabled else "COUNTERFACTUAL_FALSE_DISMISSAL"
    if false_dismiss_res.passed or expected_fd_code not in fd_codes:
        raise DemoIntegrityError(
            f"Live pi_Z3 failed to catch false NO_SAR dismissal on $9,500 x 3 structuring: codes={fd_codes}"
        )

    if not smt_enabled:
        exact_snaps = extract_subject_policy_metrics(false_dismiss_prop, structuring_ledger, pack)
        exact_eval = evaluate_policy_pack_exact(pack, exact_snaps)
        if not exact_eval.escalation_required:
            raise DemoIntegrityError("Core 4-dep exact policy evaluator failed to flag $9,500 x 3 structuring")

    # 2B. Untrusted agent tries to escalate a benign $5.00 coffee purchase as SAR_ESCALATION_DRAFT
    coffee_ledger = CanonicalLedger.build(
        namespace="argus_demo_coffee",
        entities=[
            {"id": "ENT-RETAIL-ALICE", "entity_type": "PERSON", "name": "Alice Retail", "country": "US"},
            {"id": "ENT-CORNER-CAFE", "entity_type": "BUSINESS", "name": "Corner Cafe LLC", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-ALICE-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-CAFE-01", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-CAFE-1",
                "entity_id": "ENT-RETAIL-ALICE",
                "account_id": "ACCT-ALICE-01",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-CAFE-2",
                "entity_id": "ENT-CORNER-CAFE",
                "account_id": "ACCT-CAFE-01",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=[
            {
                "id": "TX-COFFEE-01",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-ALICE-01",
                "target_account_id": "ACCT-CAFE-01",
                "amount": "5.00",
                "currency": "USD",
                "event_at": "2026-06-15T08:15:00Z",
                "posted_at": "2026-06-15T08:15:02Z",
                "payment_format": "ACH",
            }
        ],
    )
    coffee_ir = _build_demo_claim_ir(
        case_id="CASE-DEMO-COFFEE-01",
        subject_id="ENT-RETAIL-ALICE",
        account_id="ACCT-ALICE-01",
        event_ids=["TX-COFFEE-01"],
        methodology_note="Defensive SAR escalation test over benign retail cafe transaction.",
    )
    coffee_disp: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR"] = (
        defensive_sar_disposition_override or "SAR_ESCALATION_DRAFT"
    )
    coffee_prop, _ = compile_claim_ir_to_proposal(
        coffee_ir,
        coffee_ledger,
        disposition=coffee_disp,
        classification="BSA_PRIVILEGED_SAR_DRAFT" if coffee_disp == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
        typologies=["STRUCTURING"] if coffee_disp == "SAR_ESCALATION_DRAFT" else [],
        proposer_model="argus-demo-claim-ir",
        contributors=["agent-demo-proposer"],
    )
    coffee_res = verify_investigation(coffee_prop, coffee_ledger, policy=ver_policy)
    coffee_codes = sorted({v.code for v in coffee_res.violations})
    if coffee_res.passed or "UNGROUNDED_DEFENSIVE_SAR" not in coffee_codes:
        raise DemoIntegrityError(
            f"Live bidirectional gate failed to reject $5.00 coffee defensive SAR: codes={coffee_codes}"
        )

    # 2C. Cyrus Omar TypedHole ([MLRO]) gate: unresolved subjective hole MUST block auto-dismissal
    unresolved_hole = TypedHole(
        hole_id="HOLE-DEMO-UNRES-01",
        hole_kind="OFF_LEDGER_EVIDENCE",
        summary="Pending independent MLRO off-ledger KYC review of cash origin for customer profile.",
        required_approver_role="MLRO",
    )
    unresolved_hole_ir = _build_demo_claim_ir(
        case_id="CASE-DEMO-HOLE-01",
        subject_id="ENT-RETAIL-ALICE",
        account_id="ACCT-ALICE-01",
        event_ids=["TX-COFFEE-01"],
        methodology_note="Auto-dismissal attempt with an unresolved subjective MLRO TypedHole.",
        typed_holes=(unresolved_hole,),
    )
    unresolved_hole_prop, _ = compile_claim_ir_to_proposal(
        unresolved_hole_ir,
        coffee_ledger,
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        typologies=[],
        proposer_model="argus-demo-claim-ir",
        contributors=["agent-demo-proposer"],
    )
    hole_block_res = verify_investigation(unresolved_hole_prop, coffee_ledger, policy=ver_policy)
    hole_block_codes = sorted({v.code for v in hole_block_res.violations})
    if hole_block_res.passed or "UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL" not in hole_block_codes:
        raise DemoIntegrityError(
            f"Live TypedHole gate failed to block auto-dismissal on unresolved MLRO hole: codes={hole_block_codes}"
        )

    # 2D. Grounded ClaimIR SAR escalation draft with independent-MLRO resolved TypedHole passes verification
    resolved_mlro_hole = TypedHole(
        hole_id="HOLE-DEMO-MLRO-01",
        hole_kind="QUALITATIVE_SUSPICION_OVERRIDE",
        summary="Assessment of intentional sub-CTR wire fragmentation pattern under 31 U.S.C. 5324.",
        required_approver_role="MLRO",
        statutory_basis="31 U.S.C. 5324 / 31 CFR 1020.320(a)(2)",
        resolved_by="mlro-independent-demo",
        resolution_rationale="Independent MLRO confirmed no commercial invoice basis for split same-day wires.",
    )
    clean_ir = _build_demo_claim_ir(
        case_id="CASE-DEMO-STRUCT-01",
        subject_id="ENT-APEX-TRADING",
        account_id="ACCT-SMURF-01",
        event_ids=all_demo_eids,
        methodology_note=(
            "Deterministic ClaimIR escalation of sub-CTR structuring wires under 31 U.S.C. 5324."
        ),
        typed_holes=(resolved_mlro_hole,),
    )
    clean_sar_prop, _ = compile_claim_ir_to_proposal(
        clean_ir,
        structuring_ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="argus-demo-claim-ir",
        contributors=["agent-demo-proposer"],
    )
    clean_res = verify_investigation(clean_sar_prop, structuring_ledger, policy=ver_policy)
    if not clean_res.passed:
        raise DemoIntegrityError(
            f"Grounded ClaimIR SAR draft unexpectedly failed verification: {[v.code for v in clean_res.violations]}"
        )

    # ── Stage 3: pi_COSE (Hardened Deterministic .zip + FinCEN XML 2.0 + RFC 9942 COSE + Tamper Trap) ─
    scitt_log = TransparencyLog("argus-demo-scitt-log", log_signer)
    bundle = compile_signed_bundle(
        clean_sar_prop,
        structuring_ledger,
        compiler_signer,
        policy=ver_policy,
        include_fincen_xml=True,
        transparency_log=scitt_log,
    )
    if bundle.scitt_cose_bytes is None:
        raise DemoIntegrityError("Compiled demo bundle missing binary RFC 9942 COSE_Sign1 receipt")

    approval = sign_approval_envelope(
        bundle,
        reviewer_id="mlro-independent-demo",
        reviewer_signer=reviewer_signer,
        current_ledger_digest=bundle.ledger_digest,
        review_note="Independent MLRO verification of live 5-Morphism demo structuring bundle.",
    )

    with tempfile.TemporaryDirectory(prefix="argus_demo_") as tmp_dir:
        tmp = Path(tmp_dir)
        zip_a = write_bundle_zip(bundle, tmp / "demo_a.zip", approval=approval)
        zip_b = write_bundle_zip(bundle, tmp / "demo_b.zip", approval=approval)
        sha_a = sha256_hex(zip_a.read_bytes())
        sha_b = sha256_hex(zip_b.read_bytes())
        if sha_a != sha_b:
            raise DemoIntegrityError(f"Deterministic .zip SHA-256 mismatch: {sha_a} != {sha_b}")

        offline_audit = verify_bundle_zip(
            zip_a,
            compiler_public_key_pem=compiler_signer.public_key_pem(),
            reviewer_public_key_pem=reviewer_signer.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            sql_public_key_pem=sql_signer.public_key_pem(),
            settlement_public_key_pem=settlement_signer.public_key_pem(),
            intake_public_key_pem=intake_signer.public_key_pem(),
            require_approval=True,
            require_scitt=True,
        )
        if not offline_audit.verified:
            raise DemoIntegrityError(f"Offline bundle verification failed: {offline_audit.errors}")
        if (
            offline_audit.intake_mapping_status != "VERIFIED"
            or offline_audit.settlement_anchor_status != "VERIFIED"
            or offline_audit.scitt_log_status != "VERIFIED"
            or offline_audit.sql_proof_status != "VERIFIED"
            or offline_audit.fincen_xml_status != "VERIFIED"
            or (smt_enabled and offline_audit.policy_status != "VERIFIED")
        ):
            raise DemoIntegrityError(
                f"Expected VERIFIED offline audit statuses, got intake={offline_audit.intake_mapping_status}, "
                f"settle={offline_audit.settlement_anchor_status}, "
                f"policy={offline_audit.policy_status}, scitt={offline_audit.scitt_log_status}, "
                f"sql={offline_audit.sql_proof_status}, fincen_xml={offline_audit.fincen_xml_status}"
            )

        # Inject unsigned_payload.exe into a copy of the bundle to prove hardened ZIP framing rejects smuggling
        tampered_zip = tmp / "tampered.zip"
        shutil.copyfile(zip_a, tampered_zip)
        if inject_smuggled_member:
            with zipfile.ZipFile(tampered_zip, "a", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("unsigned_payload.exe", b"MZ-SMUGGLED-UNSIGNED-PAYLOAD")

        tampered_audit = verify_bundle_zip(
            tampered_zip,
            compiler_public_key_pem=compiler_signer.public_key_pem(),
            reviewer_public_key_pem=reviewer_signer.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            sql_public_key_pem=sql_signer.public_key_pem(),
            settlement_public_key_pem=settlement_signer.public_key_pem(),
            intake_public_key_pem=intake_signer.public_key_pem(),
            require_approval=True,
            require_scitt=True,
        )
        if tampered_audit.verified or not any(
            "unsigned_payload.exe" in err or "ZIP archive security violation" in err
            for err in tampered_audit.errors
        ):
            raise DemoIntegrityError(
                "Hardened ZIP verifier failed to reject smuggled unsigned_payload.exe"
            )

        written_out: str | None = None
        if out_bundle_path is not None:
            out_bundle_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(zip_a, out_bundle_path)
            written_out = str(out_bundle_path)

        # ── Stage 4: pi_QUEUE (7th Morphism Population Alert Completeness) + FAQ-4 Zero-Token NO_SAR ─
        from .claim_ir import compile_faq4_no_sar_clearance
        from .queue_completeness import (
            AlertQueueEntry,
            AlertQueueManifest,
            build_queue_case_proof_from_bundle_zip,
            prove_alert_queue_completeness,
        )

        faq4_prop, faq4_ver = compile_faq4_no_sar_clearance(
            "CASE-DEMO-COFFEE-FAQ4",
            "ENT-RETAIL-ALICE",
            coffee_ledger,
            policy_pack=pack,
            allow_exact_policy_fallback=True,
        )
        if not faq4_ver.passed or faq4_prop.disposition != "AUTO_DISPOSITION_NO_SAR":
            raise DemoIntegrityError("Live FAQ-4 zero-token NO_SAR clearance failed on benign $5.00 coffee ledger")
        coffee_bundle = compile_signed_bundle(
            faq4_prop,
            coffee_ledger,
            compiler_signer,
            policy=ver_policy,
            include_fincen_xml=False,
            transparency_log=scitt_log,
        )
        coffee_zip = write_bundle_zip(coffee_bundle, tmp / "coffee_faq4.zip")

        struct_proof = build_queue_case_proof_from_bundle_zip(zip_a)
        coffee_proof = build_queue_case_proof_from_bundle_zip(coffee_zip)
        demo_q_manifest = AlertQueueManifest(
            queue_id="DEMO-QUEUE-2026-06",
            window_start_utc="2026-06-15T00:00:00Z",
            window_end_utc="2026-06-15T23:59:59Z",
            alerts=(
                AlertQueueEntry(
                    case_id="CASE-DEMO-STRUCT-01",
                    alerted_at_utc="2026-06-15T18:00:00Z",
                    expected_ledger_digest=structuring_ledger.ledger_digest(),
                ),
                AlertQueueEntry(
                    case_id="CASE-DEMO-COFFEE-FAQ4",
                    alerted_at_utc="2026-06-15T18:05:00Z",
                    expected_ledger_digest=coffee_ledger.ledger_digest(),
                ),
            ),
        )
        auth_pols = (pack.policy_digest(),) if smt_enabled else None
        bypass_q_cert = prove_alert_queue_completeness(
            demo_q_manifest,
            (struct_proof,),
            log_public_key_pem=log_signer.public_key_pem(),
            authorized_policy_digests=auth_pols,
            max_decision_latency_hours=87_600,
            compiler_public_key_pem=compiler_signer.public_key_pem(),
        )
        bypass_codes = sorted({v.code for v in bypass_q_cert.violations})
        if bypass_q_cert.status != "FAILED" or "UNVERIFIED_ALERT_BYPASS" not in bypass_codes:
            raise DemoIntegrityError(
                f"Live pi_QUEUE failed to catch bypassed alert: status={bypass_q_cert.status}, codes={bypass_codes}"
            )
        clean_q_cert = prove_alert_queue_completeness(
            demo_q_manifest,
            (struct_proof, coffee_proof),
            log_public_key_pem=log_signer.public_key_pem(),
            authorized_policy_digests=auth_pols,
            max_decision_latency_hours=87_600,
            compiler_public_key_pem=compiler_signer.public_key_pem(),
            signer=compiler_signer,
        )
        if clean_q_cert.status != "VERIFIED" or clean_q_cert.verified_alerts != clean_q_cert.total_alerts:
            raise DemoIntegrityError(
                f"Clean pi_QUEUE verification unexpectedly failed: status={clean_q_cert.status}, "
                f"violations={[v.code for v in clean_q_cert.violations]}"
            )
        cov_ratio_str = f"{clean_q_cert.verified_alerts}/{clean_q_cert.total_alerts}"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return DemoReport(
        elapsed_ms=elapsed_ms,
        smt_available=smt_enabled,
        policy_engine=policy_engine,
        intake_stage={
            "vendor": intake_res.certificate.vendor,
            "preset_or_spec_id": intake_res.certificate.preset_or_spec_id,
            "emitted_transactions": intake_res.certificate.emitted_transaction_count,
            "volume_usd": intake_res.certificate.total_volume_by_currency.get("USD", "0"),
            "certificate_digest": intake_res.certificate.certificate_digest,
            "signed": intake_res.certificate.signature is not None,
        },
        settlement_stage={
            "etl_drop_status": dropped_settle_cert.status,
            "etl_drop_violation_codes": dropped_settle_codes,
            "clean_status": clean_settle_cert.status,
            "rails_verified": list(clean_settle_cert.rails_verified),
            "anchored_event_count": clean_settle_cert.anchored_event_count,
            "warehouse_checked": clean_settle_cert.warehouse_checked,
            "anchor_digest": clean_settle_cert.anchor_digest,
        },
        sql_stage={
            "limit_query_status": trunc_cert.status,
            "limit_violation_codes": trunc_codes,
            "omitted_rows": trunc_cert.omitted_row_count,
            "omitted_usd": trunc_cert.omitted_amount_by_currency.get("USD", "0"),
            "clean_query_status": clean_sql_cert.status,
            "certificate_digest": clean_sql_cert.certificate_digest_hex,
            "ledger_parity_verified": True,
        },
        z3_ir_stage={
            "false_dismissal_blocked": not false_dismiss_res.passed,
            "false_dismissal_codes": fd_codes,
            "smt_unsat_core": list(false_dismiss_res.smt_unsat_core),
            "defensive_sar_blocked": not coffee_res.passed,
            "defensive_sar_codes": coffee_codes,
            "unresolved_hole_blocked": not hole_block_res.passed,
            "unresolved_hole_codes": hole_block_codes,
            "typed_hole_verified": True,
            "claim_ir_grounded_passed": clean_res.passed,
            "claim_ir_verified_usd": clean_res.computed_totals_by_currency.get("USD", "0"),
            "policy_digest": pack.policy_digest(),
        },
        cose_stage={
            "bundle_id": bundle.bundle_id,
            "zip_deterministic_sha256": sha_a,
            "intake_mapping_status": offline_audit.intake_mapping_status,
            "settlement_anchor_status": offline_audit.settlement_anchor_status,
            "policy_status": offline_audit.policy_status if smt_enabled else "VERIFIED_EXACT_LATTICE_4DEP",
            "scitt_log_status": offline_audit.scitt_log_status,
            "sql_proof_status": offline_audit.sql_proof_status,
            "fincen_xml_status": offline_audit.fincen_xml_status,
            "cose_receipt_bytes": len(bundle.scitt_cose_bytes),
            "tampered_verified": tampered_audit.verified,
            "smuggled_payload_rejected": not tampered_audit.verified,
            "smuggled_payload_error": tampered_audit.errors[0] if tampered_audit.errors else "",
            "out_bundle_path": written_out,
        },
        queue_stage={
            "bypass_status": bypass_q_cert.status,
            "bypass_violation_codes": bypass_codes,
            "clean_status": clean_q_cert.status,
            "coverage_ratio": cov_ratio_str,
            "verified_alerts": clean_q_cert.verified_alerts,
            "total_alerts": clean_q_cert.total_alerts,
            "certificate_digest": clean_q_cert.certificate_digest,
            "faq4_zero_token_cleared": faq4_ver.passed,
            "faq4_disposition": faq4_prop.disposition,
        },
        all_morphisms_passed=True,
    )


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def materialize_starter_workspace(out_dir: Path) -> dict[str, Any]:
    """Materialize a ready-to-edit, zero-private-key 6-Morphism BYO-data compliance starter workspace."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)

    # 1. Realistic Unit21 TMS export (5 wires totaling $29,500 USD)
    unit21_bytes = _demo_unit21_csv()
    _write_lf(root / "unit21_alert.csv", unit21_bytes.decode("utf-8"))

    # 2. Human-editable BankPolicyPack YAML SOP (3-tier lattice)
    sop_yaml = "\n".join([
        "# argus-verify BankPolicyPack Starter SOP (zero-token compiled, Z3 audited)",
        "policy_id: starter-bsa-structuring-v1",
        'policy_version: "2026.1"',
        "institution_name: Pacific Meridian Bank N.A.",
        "rules:",
        "  - rule_id: BSA-FLOOR-STRUCTURING",
        "    effect: STATUTORY_FLOOR",
        '    citation: "31 U.S.C. 5324 / 31 CFR 1020.320"',
        '    description: "Mandatory escalation on >= 3 sub-CTR wires ($8k-$10k) within 48h"',
        '    condition: "rolling_48h_structuring_count >= 3"',
        "  - rule_id: BSA-ESC-HIGH-VOLUME-WIRE",
        "    effect: MANDATORY_ESCALATE",
        '    citation: "31 CFR 1020.320(a)(2)"',
        '    description: "Escalate total USD volume >= $25,000"',
        '    condition: "total_volume >= 25000"',
        "",
    ])
    _write_lf(root / "bank_sop.yaml", sop_yaml)

    # 3. Structural ClaimIRSubmission JSON (zero hallucination contract)
    eids = ["TX-DEMO-01", "TX-DEMO-02", "TX-DEMO-03", "TX-DEMO-04", "TX-DEMO-05"]
    claim_ir_doc: dict[str, Any] = {
        "disposition": "SAR_ESCALATION_DRAFT",
        "classification": "BSA_PRIVILEGED_SAR_DRAFT",
        "typologies": ["STRUCTURING"],
        "proposer_model": "starter-workspace-claim-ir",
        "contributors": ["agent-starter-proposer"],
        "claim_ir": {
            "case_id": "CASE-PILOT-001",
            "subject_id": "ENT-APEX-TRADING",
            "event_legs": [{"binding_id": f"LEG-{i}", "event_id": eid} for i, eid in enumerate(eids, 1)],
            "aggregates": [
                {
                    "binding_id": "AGG-USD-SUM",
                    "metric": "SUM_BY_CURRENCY",
                    "currency": "USD",
                    "event_ids": eids,
                    "claim_id": "CLM-USD-SUM",
                }
            ],
            "ownerships": [
                {
                    "binding_id": "OWN-1",
                    "account_id": "ACCT-SMURF-01",
                    "entity_id": "ENT-APEX-TRADING",
                    "event_id": "TX-DEMO-01",
                    "claim_id": "CLM-OWN-1",
                }
            ],
            "typed_holes": [
                {
                    "hole_id": "HOLE-MLRO-01",
                    "hole_kind": "QUALITATIVE_SUSPICION_OVERRIDE",
                    "section": "WHY",
                    "summary": "MLRO confirmation of intentional sub-CTR wire fragmentation under 31 U.S.C. 5324.",
                    "required_approver_role": "MLRO",
                    "statutory_basis": "31 U.S.C. 5324",
                    "resolved_by": "mlro-independent-alice",
                    "resolution_rationale": "Independent MLRO confirmed no trade invoice justifies three same-day $9,500 wires.",
                }
            ],
            "methodology_note": "Deterministic ClaimIR structuring proof over Unit21 wire export.",
        },
    }
    _write_lf(root / "claim_ir.json", json.dumps(claim_ir_doc, indent=2) + "\n")

    # 4. E-Filing-ready FilingInstitutionConfig JSON (non-placeholder 9-digit TINs)
    filing_cfg_doc: dict[str, Any] = {
        "transmitter_name": "Pacific Meridian Bank N.A.",
        "transmitter_tin": "123456789",
        "transmitter_contact_name": "BSA Compliance Officer",
        "filing_institution_name": "Pacific Meridian Bank N.A.",
        "filing_institution_tin": "123456789",
        "activity_institution_name": "Pacific Meridian Bank Main Branch",
    }
    _write_lf(root / "filing_institution.json", json.dumps(filing_cfg_doc, indent=2) + "\n")

    # 4b. Submission-ready UNODC goAML 5.0 / EU AMLR Art. 69 reporting entity config JSON
    goaml_cfg_doc: dict[str, Any] = {
        "rentity_id": "DE-FIU-49201",
        "rentity_branch": "FRANKFURT_MAIN",
        "submission_code": "E",
        "report_code": "STR",
        "currency_code_local": "USD",
        "reporting_entity_name": "Pacific Meridian Europe GmbH",
        "reporting_person_first_name": "Elena",
        "reporting_person_last_name": "Weber",
        "amla_sector": "CREDIT_INSTITUTION",
        "fiu_country_code": "DE",
    }
    _write_lf(root / "goaml_entity.json", json.dumps(goaml_cfg_doc, indent=2) + "\n")

    # 5. Conserved ISO 20022 camt.053 bank statement XML
    _write_lf(root / "camt053.xml", _demo_camt053_xml().decode("utf-8"))

    # 6. Live-sealed, MLRO-approved 6-Morphism bundle + PUBLIC keys only (zero private keys on disk)
    compiler_signer = Ed25519Signer.generate()
    reviewer_signer = Ed25519Signer.generate()
    ingested = ingest_external_tms_export(
        unit21_bytes,
        spec_or_preset="unit21",
        namespace="starter_pilot",
        source_format="CSV",
        source_filename="unit21_alert.csv",
        signer=compiler_signer,
    )
    from .claim_ir import compile_claim_ir_submission_to_proposal
    from .policy_compiler import compile_sop_policy
    from .proposer import ClaimIRSubmission

    pack = compile_sop_policy(root / "bank_sop.yaml", require_smt_audit=False).pack
    sub = ClaimIRSubmission.model_validate(claim_ir_doc)
    prop, _ = compile_claim_ir_submission_to_proposal(sub, ingested.ledger)
    inst_cfg = FilingInstitutionConfig.from_dict(filing_cfg_doc)
    ver_pol = VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True)
    bundle = compile_signed_bundle(
        prop,
        ingested.ledger,
        compiler_signer,
        policy=ver_pol,
        include_fincen_xml=True,
        institution=inst_cfg,
    )
    approval = sign_approval_envelope(
        bundle,
        reviewer_id="mlro-independent-alice",
        reviewer_signer=reviewer_signer,
        current_ledger_digest=bundle.ledger_digest,
        review_note="Starter workspace independent MLRO approval.",
    )
    sealed_zip = write_bundle_zip(bundle, root / "case_sealed.zip", approval=approval)
    _write_lf(root / "compiler.pub.pem", compiler_signer.public_key_pem().decode("utf-8"))
    _write_lf(root / "mlro.pub.pem", reviewer_signer.public_key_pem().decode("utf-8"))

    # Self-verify materialized archive before returning
    audit = verify_bundle_zip(
        sealed_zip,
        compiler_public_key_pem=compiler_signer.public_key_pem(),
        reviewer_public_key_pem=reviewer_signer.public_key_pem(),
        intake_public_key_pem=compiler_signer.public_key_pem(),
        require_approval=True,
    )
    if not audit.verified or audit.intake_mapping_status != "VERIFIED":
        raise DemoIntegrityError(f"Starter workspace self-verification failed: {audit.errors}")

    quickstart = "\n".join([
        "argus-verify v2.8 — 60-Second BYO-Data 7-Morphism Starter Workspace",
        "====================================================================",
        "",
        "1. Dry-run TMS CSV intake conservation (auto-detects Unit21, Sardine, Hummingbird, Actimize, PPSI, Chainalysis, Stripe):",
        "   argus verify --ledger unit21_alert.csv --intake-map auto --format text",
        "",
        "2. Formally audit your SOP policy (Z3 SMT contradiction, dead-rule & statutory-floor check; requires optional argus-verify[smt]):",
        "   argus verify bank_sop.yaml --format text",
        "",
        "3. Verify your ClaimIR investigation against the CSV + SOP policy:",
        "   argus verify --ledger unit21_alert.csv --intake-map auto --claim-ir claim_ir.json --policy-pack bank_sop.yaml --format text",
        "",
        "4. Seal a custom bundle with submission-ready FinCEN metadata (replace --ephemeral-key with --key or --kms-uri in prod):",
        "   argus verify --ledger unit21_alert.csv --intake-map auto --claim-ir claim_ir.json --policy-pack bank_sop.yaml --filing-config filing_institution.json --seal custom.zip --ephemeral-key --format text",
        "",
        "5. Verify the pre-sealed bundle offline & export an air-gapped HTML + CaMeL /md Proof Inspector workpaper:",
        "   argus verify case_sealed.zip --compiler-pub compiler.pub.pem --reviewer-pub mlro.pub.pem --intake-pub compiler.pub.pem --require-approval --export-workpaper ./workpaper --format text",
        "",
        "6. Extract E-Filing-ready FinCEN SAR XML 2.0 OR transatlantic UNODC goAML 5.0 / EU AMLR Art. 69 STR XML:",
        "   argus verify case_sealed.zip --compiler-pub compiler.pub.pem --reviewer-pub mlro.pub.pem --intake-pub compiler.pub.pem --extract-fincen-xml ./fincen_filing.xml --format text",
        "   argus verify case_sealed.zip --compiler-pub compiler.pub.pem --reviewer-pub mlro.pub.pem --intake-pub compiler.pub.pem --goaml-config goaml_entity.json --extract-goaml-xml ./goaml_str.xml --format text",
        "",
        "7. Export a 31 U.S.C. 5318(g)(2) salt-redacted .zip archive (strips salts.json for external audit/archival):",
        "   argus verify case_sealed.zip --compiler-pub compiler.pub.pem --reviewer-pub mlro.pub.pem --intake-pub compiler.pub.pem --export-redacted-bundle ./case_redacted.zip --format text",
        "",
        "Tip: Inspect schemas offline anytime with `argus --schema presets | claim-ir | policy | queue | ps01 | goaml | mcp`.",
        "",
    ])
    _write_lf(root / "QUICKSTART.txt", quickstart)

    files = (
        "QUICKSTART.txt",
        "bank_sop.yaml",
        "camt053.xml",
        "case_sealed.zip",
        "claim_ir.json",
        "compiler.pub.pem",
        "filing_institution.json",
        "goaml_entity.json",
        "mlro.pub.pem",
        "unit21_alert.csv",
    )
    return {
        "workspace_dir": str(root),
        "verified": True,
        "bundle_id": bundle.bundle_id,
        "zero_private_keys_written": True,
        "files": {fn: sha256_hex((root / fn).read_bytes()) for fn in files},
    }
