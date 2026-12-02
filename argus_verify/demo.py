"""<=2.0s Zero-Key Live 5-Morphism Showcase (`argus demo` / `argus_verify.demo`).

Executes the live compositional verification kernel end-to-end with zero API keys,
zero pre-generated PEM keyfiles, and zero config files:
  1. pi_SETTLE: Catches a live dropped ISO 20022 `camt.053` / Fedwire `IMAD` ETL gap,
                then proves clean 4-way settlement conservation & binds a signed
                `SettlementAnchorCertificate` into `CanonicalLedger`.
  2. pi_SQL  : Catches a live `LIMIT 2` SQL truncation hiding 3 x $9,500.00 structuring
               wires ($28,500.00 omitted) on an in-memory read-only SQLite warehouse, then
               binds the verified untruncated SQLCompletenessCertificate into CanonicalLedger.
  3. pi_Z3 + : Catches BOTH a false `AUTO_DISPOSITION_NO_SAR` dismissal on $9,500 x 3
     pi_IR     structuring AND an ungrounded $5.00 coffee `SAR_ESCALATION_DRAFT`
               (`UNGROUNDED_DEFENSIVE_SAR`), proves an unresolved `TypedHole` ([MLRO])
               blocks auto-dismissal (`UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL`),
               and verifies a ClaimIR-grounded SAR draft with independent-MLRO TypedHole.
  4. pi_COSE : Compiles a bit-deterministic hardened `.zip` bundle with embedded
               `policy_pack.json`, FinCEN SAR XML 2.0, and binary RFC 9942 `COSE_Sign1`
               receipt (`EdDSA -8`, VDS=1), verifies all 5 morphisms offline
               (`settlement=VERIFIED`, `sql=VERIFIED`, `policy=VERIFIED`, `scitt=VERIFIED`,
               `fincen_xml=VERIFIED`), and proves a smuggled `unsigned_payload.exe` is rejected.
"""
from __future__ import annotations

import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .adapters.iso20022 import parse_iso20022_camt053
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
    """Raised fail-closed if any live 5-Morphism demonstration check fails."""


@dataclass(frozen=True)
class DemoReport:
    """Structured live output from the zero-key 5-Morphism `argus demo` pipeline."""

    elapsed_ms: float
    smt_available: bool
    policy_engine: str
    sql_stage: dict[str, Any]
    z3_ir_stage: dict[str, Any]
    cose_stage: dict[str, Any]
    all_morphisms_passed: bool
    settlement_stage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "demo_version": "argus-demo-v2.1",
            "all_morphisms_passed": self.all_morphisms_passed,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "smt_available": self.smt_available,
            "policy_engine": self.policy_engine,
            "stages": {
                "pi_settle": dict(self.settlement_stage),
                "pi_sql": dict(self.sql_stage),
                "pi_z3_and_ir": dict(self.z3_ir_stage),
                "pi_cose": dict(self.cose_stage),
            },
        }

    def render_text(self) -> str:
        settle = self.settlement_stage
        sql = self.sql_stage
        z3ir = self.z3_ir_stage
        cose = self.cose_stage
        lines = [
            f"argus-verify v2.1 Live 5-Morphism Proof Chain ({self.elapsed_ms:.0f} ms | 0 API keys | engine={self.policy_engine})",
            "-" * 88,
            (
                f"[1/4] pi_SETTLE: CAUGHT dropped upstream wire / Fedwire IMAD gap "
                f"(codes={settle.get('etl_drop_violation_codes', [])})"
            ),
            (
                f"                 VERIFIED camt.053 OPBD+CRDT-DBIT=CLBD + Fedwire IMAD 000001..000005 "
                f"(anchor={str(settle.get('anchor_digest', ''))[:16]}...)"
            ),
            (
                f"[2/4] pi_SQL   : CAUGHT LIMIT 2 truncation -> omitted {sql['omitted_rows']} rows "
                f"(${sql['omitted_usd']} USD structuring hidden; codes={sql['limit_violation_codes']})"
            ),
            (
                f"                 VERIFIED untruncated SQL -> CanonicalLedger parity "
                f"(cert={sql['certificate_digest'][:16]}...)"
            ),
            (
                f"[3/4] pi_Z3+IR : CAUGHT false NO_SAR on $9,500 x 3 structuring "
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
                f"[4/4] pi_COSE  : SEALED deterministic .zip (sha256={cose['zip_deterministic_sha256'][:16]}..., "
                f"COSE_Sign1={cose['cose_receipt_bytes']} B)"
            ),
            (
                f"                 OFFLINE AUDIT VERIFIED (settle={cose.get('settlement_anchor_status', 'VERIFIED')}, "
                f"sql={cose['sql_proof_status']}, policy={cose['policy_status']}, "
                f"scitt={cose['scitt_log_status']}, fincen_xml={cose['fincen_xml_status']})"
            ),
            (
                f"                 TAMPER TEST: smuggled unsigned_payload.exe REJECTED "
                f"(verified={cose['tampered_verified']})"
            ),
            "-" * 88,
            f"RESULT: ALL 5 MORPHISMS VERIFIED LIVE ({self.elapsed_ms:.0f} ms, rc=0)",
        ]
        if cose.get("out_bundle_path"):
            lines.append(f"BUNDLE WRITTEN: {cose['out_bundle_path']}")
        return "\n".join(lines)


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
    settlement_signer = Ed25519Signer.generate()
    sql_signer = Ed25519Signer.generate()
    compiler_signer = Ed25519Signer.generate()
    reviewer_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()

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
            require_approval=True,
            require_scitt=True,
        )
        if not offline_audit.verified:
            raise DemoIntegrityError(f"Offline bundle verification failed: {offline_audit.errors}")
        if (
            offline_audit.settlement_anchor_status != "VERIFIED"
            or offline_audit.scitt_log_status != "VERIFIED"
            or offline_audit.sql_proof_status != "VERIFIED"
            or offline_audit.fincen_xml_status != "VERIFIED"
            or (smt_enabled and offline_audit.policy_status != "VERIFIED")
        ):
            raise DemoIntegrityError(
                f"Expected VERIFIED offline audit statuses, got settle={offline_audit.settlement_anchor_status}, "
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

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return DemoReport(
        elapsed_ms=elapsed_ms,
        smt_available=smt_enabled,
        policy_engine=policy_engine,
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
        all_morphisms_passed=True,
    )
