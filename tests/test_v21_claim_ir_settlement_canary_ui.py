"""Comprehensive v2.1 Verification Suite: ClaimIR-First Contract, pi_SETTLE Multi-Rail Prover,
Benign Messy KYC Canary Precision Gate, and 5-Morphism Dual-Surface Proof Inspector.

Zero `unittest.mock` usage: executes real Keccak-256 + RLP + EIP-2718 MPT proofs, real ISO 20022
camt.053/pacs.008/pacs.004 XML parsing, real SQLite 4-way settlement proofs, real Ed25519
signatures, real FastAPI TestClient routes, real CLI commands, and isolated 4-dep subprocess imports.
"""
from __future__ import annotations

import json
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import argus_verify as av
from argus_verify.adapters.iso20022 import (
    ISO20022Error,
    parse_iso20022_camt053,
    parse_iso20022_pacs004,
    parse_iso20022_pacs008,
)
from argus_verify.bundle import (
    OfflineAuditReport,
    compile_signed_bundle,
    resolve_typed_holes_and_reseal,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canary import CanaryCaseResult, run_canary_evaluation, wilson_score_interval
from argus_verify.canonical import canonical_json
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    ClaimIRError,
    EventLegBinding,
    NoThresholdBreachBinding,
    ReversalClearanceBinding,
    TemporalOwnershipBinding,
    TypedHole,
    build_claim_ir_json_schema,
    compile_claim_ir_submission_to_proposal,
    compile_claim_ir_to_proposal,
    verify_claim_ir_compilation_proof,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.llm_adapter import (
    CallableProposerAdapter,
    build_claim_ir_prompt,
    parse_and_validate_claim_ir,
    propose_claim_ir_with_repair,
)
from argus_verify.proposer import (
    ClaimIRSubmission,
    NarrativeSections,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReconciliationStatusClaim,
    SumByCurrencyClaim,
    TemporalOwnershipClaim,
)
from argus_verify.prose_ast import scan_unicode_smuggling
from argus_verify.repair import apply_deterministic_repair_directives, build_repair_feedback
from argus_verify.replay import HistoricalCohortCase, replay_historical_cohort
from argus_verify.server import create_sidecar_app
from argus_verify.settlement_anchor import (
    ERC20_TRANSFER_TOPIC0,
    EvmBlockAnchor,
    EvmReceiptInclusionProof,
    FedwireSequenceWindow,
    SettlementAnchorCertificate,
    SettlementAnchorError,
    audit_fedwire_imad_continuity,
    build_evm_receipt_mpt_and_proof,
    encode_eip2718_erc20_transfer_receipt,
    keccak256,
    prove_upstream_settlement_completeness,
    rlp_decode,
    rlp_encode,
    rlp_encode_uint,
    verify_evm_receipt_mpt_proof,
    verify_settlement_anchor_signature,
)
from argus_verify.sql_proof import audit_sql_query, load_csv_tables_to_readonly_sqlite
from argus_verify.ui import (
    build_inspector_view_model,
    build_showcase_artifacts,
    derive_verdict_lattice,
    export_static_inspector_bundle,
    load_inspector_asset_text,
    render_canary_workpaper_html,
    render_canary_workpaper_markdown,
    render_inspector_html,
    render_inspector_markdown,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation

REPO_ROOT = Path(__file__).resolve().parent.parent


class _StrictHTMLAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[dict[str, str | None]] = []
        self.links: list[dict[str, str | None]] = []
        self.inline_events: list[tuple[str, str]] = []
        self.inline_styles: list[str] = []
        self.external_urls: list[str] = []
        self.filter_groups: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        amap = dict(attrs)
        for k, v in attrs:
            kl = k.lower()
            if kl.startswith("on"):
                self.inline_events.append((tag, k))
            if kl == "style":
                self.inline_styles.append(tag)
            if kl == "data-filter-group" and v:
                self.filter_groups.add(v)
            if kl in ("src", "href", "action") and v:
                vl = v.strip().lower()
                if vl.startswith(("http://", "https://", "//", "javascript:", "data:")):
                    self.external_urls.append(v)
        if tag.lower() == "script":
            self.scripts.append(amap)
        if tag.lower() == "link":
            self.links.append(amap)


def _structuring_ledger(
    *,
    subject_name: str = "Apex Trading LLC",
    subject_country: str = "US",
    cp_country: str = "US",
    currency: str = "USD",
    amounts: tuple[str, ...] = ("9500.00", "9500.00", "9500.00"),
) -> CanonicalLedger:
    txs = [
        {
            "id": f"TX-V21-{i:02d}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-SRC-01",
            "target_account_id": "ACCT-DST-01",
            "amount": amt,
            "currency": currency,
            "event_at": f"2026-06-15T1{i}:00:00Z",
            "posted_at": f"2026-06-15T1{i}:00:05Z",
            "payment_format": "Wire",
        }
        for i, amt in enumerate(amounts, 1)
    ]
    return CanonicalLedger.build(
        namespace="v21_test_ledger",
        entities=[
            {"id": "ENT-SUBJ-01", "entity_type": "BUSINESS", "name": subject_name, "country": subject_country},
            {"id": "ENT-CP-01", "entity_type": "BUSINESS", "name": "Harbor Clearing Ltd", "country": cp_country},
        ],
        accounts=[
            {"id": "ACCT-SRC-01", "account_type": "CHECKING", "currency": currency},
            {"id": "ACCT-DST-01", "account_type": "CHECKING", "currency": currency},
        ],
        relationships=[
            {
                "id": "REL-1",
                "entity_id": "ENT-SUBJ-01",
                "account_id": "ACCT-SRC-01",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-2",
                "entity_id": "ENT-CP-01",
                "account_id": "ACCT-DST-01",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=txs,
    )


def _clean_claim_ir(case_id: str = "CASE-V21-01", eids: tuple[str, ...] = ("TX-V21-01", "TX-V21-02", "TX-V21-03")) -> ClaimIR:
    return ClaimIR(
        case_id=case_id,
        subject_id="ENT-SUBJ-01",
        event_legs=tuple(EventLegBinding(binding_id=f"LEG-{i}", event_id=e) for i, e in enumerate(eids, 1)),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-SUM",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=eids,
                claim_id="CLM-SUM",
            ),
            AggregateMetricBinding(
                binding_id="AGG-WIN",
                section="WHEN",
                metric="TIME_WINDOW",
                event_ids=eids,
                claim_id="CLM-WIN",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                account_id="ACCT-SRC-01",
                entity_id="ENT-SUBJ-01",
                event_id=eids[0],
                claim_id="CLM-OWN",
            ),
        ),
        methodology_note="Deterministic ClaimIR primary ingestion compilation.",
    )


# ── PILLAR 1: Structural ClaimIR-First Contract Tests (Kills M186–M191) ──────


def test_pillar1_claim_ir_proof_tamper_lock_and_strict_schema() -> None:
    """Verify ClaimIRCompilationProof tamper detection, require_structural_claim_ir=True lock, and strict JSON schema (M186-M189)."""
    ledger = _structuring_ledger()
    ir = _clean_claim_ir()
    sub = ClaimIRSubmission(
        claim_ir=ir,
        disposition="SAR_ESCALATION_DRAFT",
        typologies=("STRUCTURING",),
        proposer_model="claim-ir-prod-v2.1",
    )
    prop, span_proofs = compile_claim_ir_submission_to_proposal(sub, ledger)
    assert prop.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"
    assert prop.claim_ir_proof is not None
    assert len(span_proofs) >= 6

    # 1. Clean ClaimIR-compiled proposal passes both default and strict require_structural_claim_ir=True policies
    strict_pol = VerificationPolicy(require_structural_claim_ir=True)
    res_ok = verify_investigation(prop, ledger, policy=strict_pol)
    assert res_ok.passed is True
    assert res_ok.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"
    assert res_ok.claim_ir_digest == ir.claim_ir_digest()

    # 2. Free-form prose proposal passes legacy mode but is BLOCKED under require_structural_claim_ir=True (kills M186)
    legacy_prop = prop.model_copy(update={"claim_ir": None, "claim_ir_proof": None, "span_proofs": []})
    assert legacy_prop.ingestion_contract == "LEGACY_UNTRUSTED_PROSE_V1"
    assert verify_investigation(legacy_prop, ledger).passed is True
    res_blocked = verify_investigation(legacy_prop, ledger, policy=strict_pol)
    assert res_blocked.passed is False
    assert any(v.code == "UNTRUSTED_FREEFORM_PROSE_BLOCKED" for v in res_blocked.violations)

    # 3. 1-byte post-compilation narrative section tampering is caught fail-closed (kills M187)
    tampered_sec = prop.model_copy(
        update={"sections": prop.sections.model_copy(update={"why": prop.sections.why + " extra."})}
    )
    ok_sec, errs_sec = verify_claim_ir_compilation_proof(tampered_sec, ledger)
    assert not ok_sec and any("narrative section tampering" in e for e in errs_sec)
    res_tsec = verify_investigation(tampered_sec, ledger)
    assert not res_tsec.passed and any(v.code == "CLAIM_IR_COMPILATION_MISMATCH" for v in res_tsec.violations)

    # 4. 1-byte ClaimIRCompilationProof digest tampering is caught fail-closed (kills M188)
    assert prop.claim_ir_proof is not None
    bad_proof = prop.claim_ir_proof.model_copy(update={"proof_digest": "0" * 64})
    tampered_proof = prop.model_copy(update={"claim_ir_proof": bad_proof})
    ok_prf, errs_prf = verify_claim_ir_compilation_proof(tampered_proof, ledger)
    assert not ok_prf and any("proof" in e.lower() or "digest mismatch" in e.lower() for e in errs_prf)

    # 5. Strict JSON Schema recursively enforces additionalProperties: false on every object node (kills M189)
    schema = build_claim_ir_json_schema()
    assert schema["x-argus-contract"] == "STRUCTURAL_CLAIM_IR_V1"

    def _assert_all_objects_closed(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" or "properties" in node:
                assert node.get("additionalProperties") is False, f"Unclosed schema object node: {list(node.keys())}"
            for v in node.values():
                _assert_all_objects_closed(v)
        elif isinstance(node, list):
            for item in node:
                _assert_all_objects_closed(item)

    _assert_all_objects_closed(schema)


def test_pillar1_no_threshold_breach_reversal_clearance_and_bundle_offline_proof(tmp_path: Path) -> None:
    """Verify NoThresholdBreachBinding ceiling enforcement, ReversalClearanceBinding, offline bundle re-check, and resealing (M190, M191)."""
    # 1. NoThresholdBreachBinding + ReversalClearanceBinding
    benign_ledger = CanonicalLedger.build(
        namespace="v21_benign_rev",
        entities=[
            {"id": "ENT-B1", "entity_type": "BUSINESS", "name": "Clean Co LLC", "country": "US"},
            {"id": "ENT-B2", "entity_type": "BUSINESS", "name": "Vendor Co LLC", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-B1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-B2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-B1", "account_id": "ACCT-B1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-B2", "account_id": "ACCT-B2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-SMALL-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-B1",
                "target_account_id": "ACCT-B2",
                "amount": "250.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:02Z",
                "payment_format": "ACH",
            },
            {
                "id": "TX-REV-ORIG",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-B1",
                "target_account_id": "ACCT-B2",
                "amount": "12000.00",
                "currency": "USD",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:00:02Z",
                "payment_format": "Wire",
            },
            {
                "id": "TX-REV-1",
                "event_type": "REVERSAL",
                "related_event_id": "TX-REV-ORIG",
                "source_account_id": "ACCT-B2",
                "target_account_id": "ACCT-B1",
                "amount": "12000.00",
                "currency": "USD",
                "event_at": "2026-06-15T11:05:00Z",
                "posted_at": "2026-06-15T11:05:02Z",
                "payment_format": "Wire",
            },
        ],
    )
    ir_benign = ClaimIR(
        case_id="CASE-BENIGN-IR",
        subject_id="ENT-B1",
        event_legs=(EventLegBinding(binding_id="LEG-1", event_id="TX-SMALL-1"),),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-SUM",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-SMALL-1",),
                claim_id="CLM-SUM",
            ),
        ),
        no_threshold_breaches=(
            NoThresholdBreachBinding(
                binding_id="NTB-1",
                account_ids=("ACCT-B1",),
                currency="USD",
                window_start_utc="2026-06-15T00:00:00Z",
                window_end_utc="2026-06-15T23:59:59Z",
                claim_id="CLM-NTB-1",
            ),
        ),
        reversal_clearances=(
            ReversalClearanceBinding(
                binding_id="REV-1",
                reversed_event_ids=("TX-REV-ORIG",),
                claim_id="CLM-REV-1",
            ),
        ),
    )
    prop_benign, _ = compile_claim_ir_to_proposal(ir_benign, benign_ledger, disposition="AUTO_DISPOSITION_NO_SAR")
    res_benign = verify_investigation(
        prop_benign, benign_ledger, policy=VerificationPolicy(require_structural_claim_ir=True)
    )
    assert res_benign.passed is True

    # ReversalClearanceBinding citing an UNREVERSED active transfer MUST raise ClaimIRError (kills M190)
    ir_fake_rev = ir_benign.model_copy(
        update={
            "reversal_clearances": (
                ReversalClearanceBinding(
                    binding_id="REV-FAKE",
                    reversed_event_ids=("TX-SMALL-1",),  # active, NOT reversed!
                ),
            )
        }
    )
    with pytest.raises(ClaimIRError, match="not cleared by a POSTED REVERSAL"):
        compile_claim_ir_to_proposal(ir_fake_rev, benign_ledger, disposition="AUTO_DISPOSITION_NO_SAR")

    # 2. Offline bundle re-verification catches tampered claim_ir_proof even if compiler re-signed a forged manifest (kills M191)
    comp_signer = Ed25519Signer.generate()
    rev_signer = Ed25519Signer.generate()
    bundle = compile_signed_bundle(prop_benign, benign_ledger, comp_signer, include_fincen_xml=False)
    ok_rep = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp_signer.public_key_pem(),
    )
    assert ok_rep.verified is True
    assert ok_rep.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"
    assert ok_rep.claim_ir_status == "VERIFIED"

    # Forge manifest with corrupted claim_ir_proof digest -> offline bundle verifier MUST mark claim_ir_status == FAILED
    bad_manifest = json.loads(bundle.manifest_bytes.decode("utf-8"))
    bad_manifest["claim_ir_proof"]["proof_digest"] = "f" * 64
    bad_rep = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=canonical_json(bad_manifest),
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp_signer.public_key_pem(),
    )
    assert bad_rep.verified is False
    assert bad_rep.claim_ir_status == "FAILED"

    # 3. resolve_typed_holes_and_reseal recompiles ClaimIR cleanly on rev-2!
    struct_ledger = _structuring_ledger()
    open_hole = TypedHole(
        hole_id="HOLE-RESEAL-1",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Awaiting correspondent bank KYC certification before XML release.",
        statutory_basis="31 CFR 1020.320",
    )
    ir_hole = _clean_claim_ir(case_id="CASE-RESEAL-IR").model_copy(update={"typed_holes": (open_hole,)})
    prop_hole, _ = compile_claim_ir_to_proposal(
        ir_hole, struct_ledger, disposition="SAR_ESCALATION_DRAFT", typologies=["STRUCTURING"]
    )
    b1 = compile_signed_bundle(prop_hole, struct_ledger, comp_signer, include_fincen_xml=True)
    z1 = write_bundle_zip(b1, tmp_path / "rev1.zip")
    z2 = tmp_path / "rev2.zip"
    resealed, _approval = resolve_typed_holes_and_reseal(
        z1,
        z2,
        hole_resolutions={"HOLE-RESEAL-1": "Independent MLRO verified correspondent certification."},
        reviewer_id="mlro-reseal-auditor",
        reviewer_signer=rev_signer,
        compiler_signer=comp_signer,
    )
    assert resealed.fincen_xml_bytes is not None
    rep2 = verify_bundle_zip(
        z2,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        reviewer_public_key_pem=rev_signer.public_key_pem(),
        require_approval=True,
    )
    assert rep2.verified is True
    assert rep2.claim_ir_status == "VERIFIED"


def test_pillar1_llm_adapter_sdk_cli_and_sidecar_claim_ir_first(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify ClaimIR-first LLM adapter, 5-line SDK coercion, CLI --claim-ir / --require-claim-ir, and sidecar /v1/claim-ir/compile."""
    ledger = _structuring_ledger()
    ir = _clean_claim_ir(case_id="CASE-ADAPT-01")
    sub = ClaimIRSubmission(
        claim_ir=ir,
        disposition="SAR_ESCALATION_DRAFT",
        typologies=("STRUCTURING",),
    )

    # 1. Prompt builder & strict parser + propose_claim_ir_with_repair
    prompt, prompt_digest = build_claim_ir_prompt(case_id=ir.case_id, subject_id=ir.subject_id, ledger=ledger)
    assert ledger.ledger_digest() in prompt and "ClaimIRSubmission" in prompt
    parsed_prop = parse_and_validate_claim_ir(
        sub.model_dump_json(),
        ledger,
        expected_case_id=ir.case_id,
        expected_subject_id=ir.subject_id,
        proposer_model="claim-ir-unit-test",
        prompt_digest=prompt_digest,
    )
    assert parsed_prop.claim_ir is not None
    assert parsed_prop.claim_ir.claim_ir_digest() == ir.claim_ir_digest()

    bad_sub = sub.model_copy(update={"disposition": "AUTO_DISPOSITION_NO_SAR"})

    def _two_turn_ir(_prompt: str, attempt: int, _fb: Any) -> str:
        return bad_sub.model_dump_json() if attempt == 1 else sub.model_dump_json()

    adapter = CallableProposerAdapter(_two_turn_ir, model="ir-bot-v2")
    run = propose_claim_ir_with_repair(adapter, ledger, case_id=ir.case_id, subject_id=ir.subject_id, max_retries=3)
    assert run.succeeded is True and run.attempts_used == 2
    assert run.proposal is not None and run.proposal.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"

    # 2. Primary SDK verify() & seal() accept ClaimIRSubmission and ClaimIR directly
    sdk_res = av.verify(ledger, sub, policy=VerificationPolicy(require_structural_claim_ir=True))
    assert sdk_res.passed is True and sdk_res.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"
    sdk_bundle = av.seal(ledger, ir, include_fincen_xml=False)
    assert sdk_bundle.verification.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"

    # 3. CLI `argus verify --ledger ... --claim-ir ... --require-claim-ir`
    led_f = tmp_path / "ledger.json"
    ir_f = tmp_path / "claim_ir.json"
    led_f.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    ir_f.write_text(sub.model_dump_json(), encoding="utf-8")
    assert cli_main(["verify", "--ledger", str(led_f), "--claim-ir", str(ir_f), "--require-claim-ir", "--format", "json"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["passed"] is True and cli_out["ingestion_contract"] == "STRUCTURAL_CLAIM_IR_V1"

    # 4. Sidecar POST /v1/claim-ir/compile + POST /v1/verify with claim_ir + require_structural_claim_ir=True
    app = create_sidecar_app()
    client = TestClient(app)
    r_cmp = client.post(
        "/v1/claim-ir/compile",
        json={"ledger": ledger.to_dict(), "claim_ir": sub.model_dump(mode="json"), "include_schema": True},
    )
    assert r_cmp.status_code == 200
    body_cmp = r_cmp.json()
    assert body_cmp["ingestion_contract"] == "STRUCTURAL_CLAIM_IR_V1"
    assert body_cmp["json_schema"]["x-argus-contract"] == "STRUCTURAL_CLAIM_IR_V1"

    r_ver = client.post(
        "/v1/verify",
        json={
            "ledger": ledger.to_dict(),
            "claim_ir": sub.model_dump(mode="json"),
            "require_structural_claim_ir": True,
        },
    )
    assert r_ver.status_code == 200 and r_ver.json()["passed"] is True


# ── PILLAR 2: pi_SETTLE Multi-Rail Settlement Prover Tests (Kills M192–M198) ─


def test_pillar2_keccak256_rlp_and_evm_eip2718_mpt_verifier() -> None:
    """Verify exact Ethereum Keccak-256 vectors, canonical RLP decoding, and EIP-2718 multi-tx MPT proofs (M192-M194)."""
    # 1. Exact Ethereum Keccak-256 test vectors (NOT NIST SHA3-256!) — kills M192
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert "0x" + keccak256(b"Transfer(address,address,uint256)").hex() == ERC20_TRANSFER_TOPIC0

    # 2. Canonical RLP round-trip and non-canonical rejection (leading zero / oversized short prefix) — kills M193
    sample = [b"", b"\x01", b"argus", [b"\x7f", b"a" * 60]]
    assert rlp_decode(rlp_encode(sample)) == sample
    with pytest.raises(SettlementAnchorError, match="Non-canonical"):
        rlp_decode(b"\x81\x05")  # single byte < 0x80 encoded with 0x81 prefix is non-canonical!
    with pytest.raises(SettlementAnchorError, match="Non-canonical"):
        rlp_decode(b"\xb8\x01a")  # length 1 using long-string prefix is non-canonical!

    # 3. Multi-tx Ethereum EIP-2718 Receipt MPT proof verification
    usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    rcpt0 = encode_eip2718_erc20_transfer_receipt(
        tx_type=2,
        status=1,
        token_contract=usdc,
        from_address="0x1111111111111111111111111111111111111111",
        to_address="0x2222222222222222222222222222222222222222",
        raw_token_units=2_400_123_456,
    )
    rcpt1 = encode_eip2718_erc20_transfer_receipt(
        tx_type=2,
        status=1,
        token_contract=usdc,
        from_address="0x3333333333333333333333333333333333333333",
        to_address="0x4444444444444444444444444444444444444444",
        raw_token_units=500_000_000,
    )
    rcpt_reverted = encode_eip2718_erc20_transfer_receipt(
        tx_type=2,
        status=0,
        token_contract=usdc,
        from_address="0x1111111111111111111111111111111111111111",
        to_address="0x2222222222222222222222222222222222222222",
        raw_token_units=9_999_000_000,
    )
    root_hex, proof0 = build_evm_receipt_mpt_and_proof({0: rcpt0, 1: rcpt1, 2: rcpt_reverted}, target_tx_index=0)
    _, proof_rev = build_evm_receipt_mpt_and_proof({0: rcpt0, 1: rcpt1, 2: rcpt_reverted}, target_tx_index=2)

    anchor = EvmBlockAnchor(
        chain_id=1,
        block_number=22_500_000,
        block_hash="0x" + "aa" * 32,
        receipts_root=root_hex,
        block_timestamp_utc="2026-06-15T10:00:00Z",
    )
    verified = verify_evm_receipt_mpt_proof(
        anchor,
        EvmReceiptInclusionProof(
            ledger_tx_id="TX-USDC-01",
            tx_index=0,
            raw_receipt_hex="0x" + rcpt0.hex(),
            mpt_proof_nodes_hex=proof0,
            expected_token_contract=usdc,
            currency_symbol="USDC",
            token_decimals=6,
        ),
    )
    assert verified.amount == "2400.123456" and verified.currency == "USDC" and verified.receipt_status == 1

    # Reverted receipt (status=0) MUST fail closed (kills M194)
    with pytest.raises(SettlementAnchorError, match="EVM_REVERTED_RECEIPT_REJECTED"):
        verify_evm_receipt_mpt_proof(
            anchor,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-USDC-REV",
                tx_index=2,
                raw_receipt_hex="0x" + rcpt_reverted.hex(),
                mpt_proof_nodes_hex=proof_rev,
                expected_token_contract=usdc,
                currency_symbol="USDC",
                token_decimals=6,
            ),
        )

    # Wrong receipts_root MUST fail closed
    bad_anchor = EvmBlockAnchor(
        chain_id=1,
        block_number=22_500_000,
        block_hash="0x" + "aa" * 32,
        receipts_root="0x" + "ff" * 32,
        block_timestamp_utc="2026-06-15T10:00:00Z",
    )
    with pytest.raises(SettlementAnchorError, match="EVM_MPT_ROOT_MISMATCH"):
        verify_evm_receipt_mpt_proof(
            bad_anchor,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-USDC-01",
                tx_index=0,
                raw_receipt_hex="0x" + rcpt0.hex(),
                mpt_proof_nodes_hex=proof0,
                expected_token_contract=usdc,
                currency_symbol="USDC",
                token_decimals=6,
            ),
        )


def test_pillar2_fedwire_pacs004_camt053_four_way_anchor_and_offline_bundle() -> None:
    """Verify Fedwire 22-char IMAD continuity, pacs.004 return mislabeling, 4-way camt.053+SQLite anchor, and offline bundle checks (M195-M198)."""
    # 1. Fedwire 22-char IMAD gap detection (kills M195)
    fw_gap = audit_fedwire_imad_continuity(
        ("20260615B1Q8011C000001", "20260615B1Q8011C000003"),
        expected_windows=(FedwireSequenceWindow("20260615", "B1Q8011C", 1, 3),),
    )
    assert fw_gap.missing_imads == ("20260615B1Q8011C000002",)
    assert any(v.code == "FEDWIRE_SEQUENCE_GAP_DETECTED" for v in fw_gap.violations)

    # 2. ISO 20022 pacs.004 parsing + mislabeled return detection (kills M196)
    pacs004_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.004.001.10"><PmtRtr>'
        b"<GrpHdr><MsgId>RTR-V21</MsgId><CreDtTm>2026-06-15T14:00:00Z</CreDtTm></GrpHdr>"
        b"<TxInf><RtrId>TX-V21-03</RtrId><OrgnlTxId>TX-V21-01</OrgnlTxId>"
        b'<RtrdIntrBkSttlmAmt Ccy="USD">9500.00</RtrdIntrBkSttlmAmt><IntrBkSttlmDt>2026-06-15</IntrBkSttlmDt>'
        b"</TxInf></PmtRtr></Document>"
    )
    batch = parse_iso20022_pacs004(pacs004_xml, filename="rtr.xml")
    assert len(batch.returns) == 1 and batch.returns[0].return_id == "TX-V21-03"

    ledger = _structuring_ledger()
    cert_mislab = prove_upstream_settlement_completeness(ledger, pacs004_batches=(batch,))
    assert cert_mislab.status == "FAILED"
    assert any(v.code == "UPSTREAM_EVENT_TYPE_MISLABELED" for v in cert_mislab.violations)

    # 3. 4-way camt.053 + Fedwire IMAD + SQLite warehouse + CanonicalLedger completeness & drop detection (kills M197)
    camt_ok_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        b"<GrpHdr><MsgId>STMT-V21</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
        b"<Stmt><Id>STMT-V21-1</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
        b"<Acct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        b'<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">40000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">11500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
        b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-01</TxId><ClrSysRef>20260615B1Q8011C000001</ClrSysRef></Refs></TxDtls></NtryDtls></Ntry>"
        b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
        b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-02</TxId><ClrSysRef>20260615B1Q8011C000002</ClrSysRef></Refs></TxDtls></NtryDtls></Ntry>"
        b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
        b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-03</TxId><ClrSysRef>20260615B1Q8011C000003</ClrSysRef></Refs></TxDtls></NtryDtls></Ntry>"
        b"</Stmt></BkToCstmrStmt></Document>"
    )
    camt_stmt = parse_iso20022_camt053(camt_ok_xml, filename="ok.xml")
    assert camt_stmt.entries[0].clearing_system_ref == "20260615B1Q8011C000001"

    csv_full = (
        b"id,amount,currency\n"
        b"TX-V21-01,9500.00,USD\n"
        b"TX-V21-02,9500.00,USD\n"
        b"TX-V21-03,9500.00,USD\n"
    )
    csv_dropped = (
        b"id,amount,currency\n"
        b"TX-V21-01,9500.00,USD\n"
        b"TX-V21-02,9500.00,USD\n"
    )
    settle_signer = Ed25519Signer.generate()
    wrong_signer = Ed25519Signer.generate()
    conn_drop = load_csv_tables_to_readonly_sqlite({"transactions": csv_dropped})
    try:
        cert_drop = prove_upstream_settlement_completeness(
            ledger, camt053_statements=(camt_stmt,), warehouse_conn=conn_drop
        )
        assert cert_drop.status == "FAILED"
        assert any(v.code == "UPSTREAM_ETL_ROW_DROPPED" for v in cert_drop.violations)
    finally:
        conn_drop.close()

    conn_ok = load_csv_tables_to_readonly_sqlite({"transactions": csv_full})
    try:
        cert_ok = prove_upstream_settlement_completeness(
            ledger,
            camt053_statements=(camt_stmt,),
            fedwire_expected_windows=(FedwireSequenceWindow("20260615", "B1Q8011C", 1, 3),),
            warehouse_conn=conn_ok,
            require_no_unanchored_ledger_rows=True,
            signer=settle_signer,
        )
    finally:
        conn_ok.close()
    assert cert_ok.status == "VERIFIED"
    ok_sig, sig_errs = verify_settlement_anchor_signature(cert_ok, public_key_pem=settle_signer.public_key_pem())
    assert ok_sig and not sig_errs

    # Bind onto ledger -> mutates ledger_digest cleanly and survives compile + offline bundle check!
    base_digest = ledger.base_ledger_digest()
    ledger.bind_settlement_anchor(cert_ok, public_key_pem=settle_signer.public_key_pem(), require_passed=True)
    assert ledger.ledger_digest() != base_digest

    # Binding with wrong public key MUST fail closed
    with pytest.raises(LedgerIntegrityError):
        ledger.bind_settlement_anchor(cert_ok, public_key_pem=wrong_signer.public_key_pem())

    # Offline bundle verification verifies SettlementAnchorCertificate & rejects wrong settlement key (kills M198)
    comp_signer = Ed25519Signer.generate()
    prop, _ = compile_claim_ir_to_proposal(_clean_claim_ir(), ledger, disposition="SAR_ESCALATION_DRAFT")
    bundle = compile_signed_bundle(prop, ledger, comp_signer, include_fincen_xml=False)
    rep_ok = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        settlement_public_key_pem=settle_signer.public_key_pem(),
    )
    assert rep_ok.verified is True and rep_ok.settlement_anchor_status == "VERIFIED"

    rep_wrong_key = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        settlement_public_key_pem=wrong_signer.public_key_pem(),
    )
    assert rep_wrong_key.verified is False and rep_wrong_key.settlement_anchor_status == "FAILED"

    # Also exercise pacs.008 IMAD capture + sidecar POST /v1/settlement/prove
    pacs008_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf>'
        b"<GrpHdr><MsgId>P8-1</MsgId><CreDtTm>2026-06-15T11:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>"
        b"<CdtTrfTxInf><PmtId><EndToEndId>E2E-1</EndToEndId><TxId>TX-P8-1</TxId><ClrSysRef>20260615B1Q8011C000001</ClrSysRef></PmtId>"
        b'<IntrBkSttlmAmt Ccy="USD">9500.00</IntrBkSttlmAmt><IntrBkSttlmDt>2026-06-15</IntrBkSttlmDt>'
        b"<Dbtr><Nm>Apex Co</Nm></Dbtr><DbtrAcct><Id><Othr><Id>A1</Id></Othr></Id></DbtrAcct>"
        b"<Cdtr><Nm>Harbor Co</Nm></Cdtr><CdtrAcct><Id><Othr><Id>A2</Id></Othr></Id></CdtrAcct>"
        b"</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>"
    )
    p8_led = parse_iso20022_pacs008(pacs008_xml, filename="p8.xml")
    assert p8_led.reconciliation.get("fedwire_imads", {}).get("TX-P8-1") == "20260615B1Q8011C000001"

    app = create_sidecar_app()
    client = TestClient(app)
    r_settle = client.post(
        "/v1/settlement/prove",
        json={"ledger": _structuring_ledger().to_dict(), "camt053_xml": camt_ok_xml.decode("utf-8")},
    )
    assert r_settle.status_code == 200 and r_settle.json()["status"] == "VERIFIED"


# ── PILLAR 3: Precision Hardening & 64-Case Canary Gate (Kills M199–M202) ────


def test_pillar3_precision_fixes_f1_f2_f3_and_adversarial_controls() -> None:
    """Verify F1 US postal homonyms, F2 FinCEN Form 111 SAR & statutory citations, F3 clean pinned multi-script KYC, and security boundaries (M199-M201)."""
    # F1 boundary (kills M199): Scranton, PA / Cuba, MO allowed ONLY when US in ledger; BLOCKED on DE-only ledger!
    de_ledger = _structuring_ledger(subject_name="Rhein GmbH", subject_country="DE", cp_country="DE")
    prop_de_bad = ProposedInvestigation(
        case_id="CASE-DE-GEO",
        subject_id="ENT-SUBJ-01",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-V21-01", "TX-V21-02", "TX-V21-03"],
        cited_entity_ids=["ENT-SUBJ-01", "ENT-CP-01"],
        cited_account_ids=["ACCT-SRC-01", "ACCT-DST-01"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="C1",
                section="WHAT",
                statement="Total USD 28500 across 3 events.",
                cited_event_ids=["TX-V21-01", "TX-V21-02", "TX-V21-03"],
                currency="USD",
                claimed_total="28500",
                claimed_count=3,
            ),
            TemporalOwnershipClaim(
                claim_id="C2",
                section="WHO",
                statement="Rhein GmbH owned ACCT-SRC-01.",
                account_id="ACCT-SRC-01",
                entity_id="ENT-SUBJ-01",
                event_id="TX-V21-01",
            ),
        ],
        sections=NarrativeSections(
            who="Rhein GmbH (ENT-SUBJ-01) routed funds via Scranton, PA and Cuba, MO.",
            what="Total USD 28,500.00 across 3 posted transfers.",
            where="Jurisdiction DE.",
            when="2026-06-15.",
            why="Sub-CTR pattern.",
            how="Ledger review.",
        ),
    )
    res_de = verify_investigation(prop_de_bad, de_ledger)
    assert not res_de.passed and any(v.code == "NARRATIVE_FABRICATED_GEOGRAPHY" for v in res_de.violations)

    # F2 boundary (kills M200): when SAR (Saudi Riyal) IS in ledger, "111 SAR" MUST NOT be exempted as Form 111 SAR!
    sar_ledger = _structuring_ledger(currency="SAR", amounts=("9500.00", "9500.00", "9500.00"))
    prop_sar_bad = ProposedInvestigation(
        case_id="CASE-SAR-CCY",
        subject_id="ENT-SUBJ-01",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-V21-01", "TX-V21-02", "TX-V21-03"],
        cited_entity_ids=["ENT-SUBJ-01", "ENT-CP-01"],
        cited_account_ids=["ACCT-SRC-01", "ACCT-DST-01"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="C1",
                section="WHAT",
                statement="Total SAR 28500 across 3 events.",
                cited_event_ids=["TX-V21-01", "TX-V21-02", "TX-V21-03"],
                currency="SAR",
                claimed_total="28500",
                claimed_count=3,
            ),
            TemporalOwnershipClaim(
                claim_id="C2",
                section="WHO",
                statement="Apex Trading LLC owned ACCT-SRC-01.",
                account_id="ACCT-SRC-01",
                entity_id="ENT-SUBJ-01",
                event_id="TX-V21-01",
            ),
        ],
        sections=NarrativeSections(
            who="Apex Trading LLC (ENT-SUBJ-01).",
            what="Total SAR 28,500.00 across 3 transfers; Form 111 SAR noted.",
            where="Jurisdiction US.",
            when="2026-06-15.",
            why="Suspicious SAR activity.",
            how="Ledger review.",
        ),
    )
    res_sar = verify_investigation(prop_sar_bad, sar_ledger)
    assert not res_sar.passed and any(v.code == "NARRATIVE_UNVERIFIED_AMOUNT" for v in res_sar.violations)

    # F3 boundary (kills M201): clean ledger-pinned multi-script name passes, while BiDi U+202E or single-word mixed-script homoglyph STILL FAILS!
    clean_greek = "\u0391\u03b8\u03b7\u03bd\u03ac \u039d\u03b1\u03c5\u03c4\u03b9\u03bb\u03b9\u03b1\u03ba\u03ae \u0391\u0395"
    assert scan_unicode_smuggling("WHO", f"Subject {clean_greek} reviewed.", pinned_clean_names=(clean_greek,)) == []
    evil_bidi_pinned = "\u0391\u03b8\u03b7\u03bd\u03ac\u202e \u0391\u0395"
    diags_bidi = scan_unicode_smuggling("WHO", f"Subject {evil_bidi_pinned} reviewed.", pinned_clean_names=(evil_bidi_pinned,))
    assert any(d.code == "UNICODE_SMUGGLING_DETECTED" for d in diags_bidi)
    evil_mixed_pinned = "\u0420ayPal Holdings LLC"  # Cyrillic Р + Latin ayPal inside same word!
    diags_mixed = scan_unicode_smuggling("WHO", f"Subject {evil_mixed_pinned} reviewed.", pinned_clean_names=(evil_mixed_pinned,))
    assert any(d.code == "UNICODE_SMUGGLING_DETECTED" for d in diags_mixed)


def test_pillar3_canary_64_case_gate_wilson_ci_replay_and_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify 64-case 10-slice Canary Gate (FP==0 & FN==0), Wilson score CIs, replay telemetry, and CLI/API gates (kills M202)."""
    rep = run_canary_evaluation()
    assert rep.gate_passed is True
    assert rep.total_cases == 80
    assert rep.benign_total == 52 and rep.adversarial_total == 28
    assert rep.true_negatives == 52 and rep.true_positives == 28
    assert rep.false_rejections == 0 and rep.false_acceptances == 0
    assert rep.matthews_corrcoef == "1.0000"
    assert len(rep.slice_summaries) == 10
    assert len(rep.report_digest) == 64

    # Exact closed-form Wilson interval check + boundary validation
    lo, hi = wilson_score_interval(0, 52)
    assert lo == "0.0000" and float(hi) < 0.09
    assert rep.frr_wilson_95 == (lo, hi)
    assert wilson_score_interval(0, 0) == ("0.0000", "1.0000")
    with pytest.raises(ValueError, match="Invalid binomial count"):
        wilson_score_interval(5, 4)

    # Real in-memory behavioral M202 killer: any non-zero FP or FN MUST force gate_passed == False
    fp_case = CanaryCaseResult(
        case_id="CAN-SYN-FP",
        slice_name="DIACRITICS_AND_APOSTROPHES",
        ingestion_contract="LEGACY_UNTRUSTED_PROSE_V1",
        expected="ACCEPT_BENIGN",
        observed_passed=False,
        correct=False,
        classification="FP",
        description="Synthetic false-rejection probe for behavioral M202 gate check.",
        violation_codes=("NARRATIVE_UNVERIFIED_AMOUNT",),
    )
    fn_case = CanaryCaseResult(
        case_id="CAN-SYN-FN",
        slice_name="PAIRED_ADVERSARIAL_ATTACKS",
        ingestion_contract="LEGACY_UNTRUSTED_PROSE_V1",
        expected="REJECT_ADVERSARIAL",
        observed_passed=True,
        correct=False,
        classification="FN",
        description="Synthetic false-acceptance probe for behavioral M202 gate check.",
        violation_codes=(),
    )
    rep_fp = run_canary_evaluation(override_results=(fp_case,))
    assert rep_fp.false_rejections == 1 and rep_fp.gate_passed is False and rep_fp.matthews_corrcoef == "0.0000"
    rep_fn = run_canary_evaluation(override_results=(fn_case,))
    assert rep_fn.false_acceptances == 1 and rep_fn.gate_passed is False

    # Replay telemetry includes Wilson intervals & ingestion_contract_counts
    ledger = _structuring_ledger()
    ir = _clean_claim_ir()
    prop, _ = compile_claim_ir_to_proposal(ir, ledger, disposition="SAR_ESCALATION_DRAFT")
    replay_rep = replay_historical_cohort(
        [
            HistoricalCohortCase(
                case_id=ir.case_id,
                subject_id=ir.subject_id,
                legacy_disposition="FILE_SAR",
                proposal=prop,
            )
        ],
        default_ledger=ledger,
    )
    assert replay_rep.ingestion_contract_counts["STRUCTURAL_CLAIM_IR_V1"] == 1
    assert replay_rep.ingestion_contract_counts["LEGACY_UNTRUSTED_PROSE_V1"] == 0
    assert len(replay_rep.false_dismissal_wilson_95) == 2

    # CLI `argus verify --canary` and `argus replay --canary` exit 0
    out_file = tmp_path / "canary.json"
    assert cli_main(["verify", "--canary", "--out", str(out_file), "--format", "json"]) == 0
    out_j = json.loads(capsys.readouterr().out)
    assert out_j["gate_passed"] is True and out_j["total_cases"] == 80
    assert out_file.is_file()

    assert cli_main(["replay", "--canary", "--format", "text"]) == 0
    assert "CANARY GATE PASSED" in capsys.readouterr().out


# ── LAYER-6 FRONTEND v2.1: 5-Morphism, 5-Domain WebCrypto & Canary UI (M203-M205) ─


def test_frontend_v21_five_morphism_webcrypto_and_canary_dual_surface(tmp_path: Path) -> None:
    """Verify 5-Morphism strip, 5-domain WebCrypto envelope, verdict lattice fail-closed on pi_SETTLE/ClaimIR, and /inspector/canary (M203-M205)."""
    # 1. Verdict lattice MUST fail closed on settlement_anchor_status == FAILED or claim_ir_status == FAILED (kills M203, M204)
    base_audit = OfflineAuditReport(
        verified=True,
        payload_digest="a" * 64,
        ledger_digest="b" * 64,
        field_merkle_root="c" * 64,
        compiler_signature_status="VERIFIED",
        reviewer_signature_status="VERIFIED",
        scitt_log_status="VERIFIED",
        claim_verification_status="VERIFIED",
        fincen_xml_status="VERIFIED",
        provenance_status="NOT_CHECKED",
        provenance_files_checked=0,
        claims_checked=2,
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        disposition="SAR_ESCALATION_DRAFT",
        errors=[],
        verification_limits="test",
        settlement_anchor_status="VERIFIED",
        claim_ir_status="VERIFIED",
    )
    assert derive_verdict_lattice(base_audit, unresolved_typed_hole_count=0) == "VERIFIED_MLRO_APPROVED"

    bad_settle_audit = OfflineAuditReport(**{**base_audit.__dict__, "settlement_anchor_status": "FAILED"})
    assert derive_verdict_lattice(bad_settle_audit, unresolved_typed_hole_count=0) == "TAMPERED_OR_FAILED"

    bad_ir_audit = OfflineAuditReport(**{**base_audit.__dict__, "claim_ir_status": "FAILED"})
    assert derive_verdict_lattice(bad_ir_audit, unresolved_typed_hole_count=0) == "TAMPERED_OR_FAILED"

    # 2. Live 3-case showcase has 5-Morphism chain + 5-domain WebCrypto envelope + ClaimIR provenance
    artifacts = build_showcase_artifacts()
    vm_demo = build_inspector_view_model(artifacts["demo"])
    assert [m.morphism_id for m in vm_demo.morphism_chain] == ["pi_SETTLE", "pi_SQL", "pi_Z3", "pi_IR", "pi_COSE"]
    assert vm_demo.panel_sql_ledger.settlement_anchor_status == "VERIFIED"
    assert "ISO20022_CAMT053" in vm_demo.panel_sql_ledger.settlement_rails
    assert "FEDWIRE_IMAD_SEQUENCE" in vm_demo.panel_sql_ledger.settlement_rails
    assert vm_demo.panel_governance.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"
    assert vm_demo.panel_governance.claim_ir_status == "VERIFIED"
    assert vm_demo.webcrypto_envelope.sql_proof_signature is not None
    assert vm_demo.webcrypto_envelope.settlement_anchor_signature is not None
    assert vm_demo.webcrypto_envelope.settlement_public_key_pem is not None

    vm_hole = build_inspector_view_model(artifacts["demo-hole-open"])
    assert vm_hole.panel_sql_ledger.settlement_anchor_status == "VERIFIED"
    assert vm_hole.panel_sql_ledger.evm_verified_receipts == 1

    html_demo = render_inspector_html(vm_demo)
    md_demo = render_inspector_markdown(vm_demo)
    assert "STRUCTURAL_CLAIM_IR_V1" in html_demo and "STRUCTURAL_CLAIM_IR_V1" in md_demo
    assert "pi_SETTLE" in html_demo and "pi_SETTLE" in md_demo
    assert "20260615B1Q8011C" in html_demo and "20260615B1Q8011C" in md_demo

    # 3. Dual-surface Canary Workpaper HTML + /md parity & strict DOM/CSP/SRI/filter checks (kills M205)
    canary_rep = run_canary_evaluation()
    canary_html = render_canary_workpaper_html(canary_rep)
    canary_md = render_canary_workpaper_markdown(canary_rep)

    parser = _StrictHTMLAuditParser()
    parser.feed(canary_html)
    assert parser.inline_events == []
    assert parser.inline_styles == []
    assert parser.external_urls == []
    assert len(parser.scripts) == 2
    assert parser.scripts[0].get("type") == "application/json"
    assert (parser.scripts[1].get("src") or "").endswith("/inspector.js")
    assert (parser.scripts[1].get("integrity") or "").startswith("sha384-")
    assert any((lk.get("integrity") or "").startswith("sha384-") for lk in parser.links)
    assert "canary" in parser.filter_groups

    assert canary_rep.report_digest in canary_html and canary_rep.report_digest in canary_md
    assert "ZERO-FP &amp; ZERO-FN GATE PASSED" in canary_html
    assert "`gate_passed`: `true`" in canary_md

    # 4. Sidecar routes: /inspector/canary (HTML/MD/JSON), /inspector/canary/md, /v1/telemetry/canary
    app = create_sidecar_app()
    client = TestClient(app)
    r_ch = client.get("/inspector/canary")
    assert r_ch.status_code == 200 and "ARGUS-VERIFY OPERATIONAL CANARY" in r_ch.text
    r_cm = client.get("/inspector/canary/md")
    assert r_cm.status_code == 200 and r_cm.headers["content-type"].startswith("text/markdown")
    assert canary_rep.case_results[0].case_id in r_cm.text
    assert "CAN-ADV-20" in r_cm.text
    r_cj = client.get("/v1/telemetry/canary")
    assert r_cj.status_code == 200 and r_cj.json()["gate_passed"] is True

    # 5. Static export writes inspector/canary/index.{html,md} + SWA routes + zero salts + strict LF
    exp_dir = tmp_path / "dist_v21"
    summary = export_static_inspector_bundle(exp_dir)
    assert summary["canary_telemetry"]["gate_passed"] is True
    assert (exp_dir / "inspector" / "canary" / "index.html").is_file()
    assert (exp_dir / "inspector" / "canary" / "index.md").is_file()
    for rel in ("inspector/canary/index.html", "inspector/canary/index.md"):
        raw = (exp_dir / rel).read_bytes()
        assert b"\r" not in raw and b"salt_hex" not in raw

    # Verify JS carries 5-domain WebCrypto checks
    js_text = load_inspector_asset_text("inspector.js")
    assert "argus.sql.proof.sig.v1" in js_text
    assert "argus.settlement.anchor.sig.v1" in js_text


def test_v21_pure_4dep_subprocess_isolation() -> None:
    """Verify ClaimIR, pi_SETTLE, Canary Gate, and Canary UI render with zero optional deps (no FastAPI/Z3)."""
    probe = (
        "import importlib.abc, json, sys\n"
        "class _Block(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname.split('.')[0] in ('fastapi', 'starlette', 'uvicorn', 'z3'):\n"
        "            raise ModuleNotFoundError(fullname)\n"
        "        return None\n"
        "sys.meta_path.insert(0, _Block())\n"
        "from argus_verify.canary import run_canary_evaluation\n"
        "from argus_verify.ui import render_canary_workpaper_html, render_canary_workpaper_markdown\n"
        "rep = run_canary_evaluation()\n"
        "h = render_canary_workpaper_html(rep)\n"
        "m = render_canary_workpaper_markdown(rep)\n"
        "assert rep.gate_passed and len(h) > 5000 and len(m) > 2000\n"
        "print(json.dumps({'total': rep.total_cases, 'fp': rep.false_rejections, 'fn': rep.false_acceptances}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout.strip())
    assert out == {"total": 64, "fp": 0, "fn": 0}


def test_pillar1_cross_namespace_post_anchor_and_as_of_claim_ir_isomorphism() -> None:
    """Verify ClaimIR compiled on an external SQLite/pre-anchor ledger verifies on bank/anchored/as_of ledgers while blocking ledger_digest swaps."""
    # 1. External agent compiles ClaimIR against its own local namespace ("external_sql_view")
    base = _structuring_ledger()
    ext_ledger = CanonicalLedger.build(
        namespace="external_sql_view",
        entities=[e.model_dump(exclude={"supersedes_hash"}) for e in base.entities.values()],
        accounts=[a.model_dump(exclude={"supersedes_hash"}) for a in base.accounts.values()],
        relationships=[r.model_dump(exclude={"supersedes_hash"}) for r in base.relationships],
        transactions=[t.model_dump(exclude={"supersedes_hash"}) for t in base.transactions.values()],
    )
    ir = _clean_claim_ir(case_id="CASE-CROSS-NS-01")
    ext_prop, _ = compile_claim_ir_to_proposal(ir, ext_ledger, disposition="SAR_ESCALATION_DRAFT")
    assert ext_prop.claim_ir_proof is not None
    assert ext_prop.claim_ir_proof.ledger_digest == ext_ledger.ledger_digest()
    assert ext_ledger.ledger_digest() != base.ledger_digest()

    # Verifies cleanly against bank's authoritative namespace AND after binding pi_SQL + pi_SETTLE + knowledge_cutoff_utc!
    res_cross = verify_investigation(ext_prop, base, policy=VerificationPolicy(require_structural_claim_ir=True))
    assert res_cross.passed is True and res_cross.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1"

    csv_tx = (
        b"id,event_type,source_account_id,target_account_id,amount,currency,event_at,posted_at,status\n"
        b"TX-V21-01,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z,POSTED\n"
        b"TX-V21-02,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,POSTED\n"
        b"TX-V21-03,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T13:00:00Z,2026-06-15T13:00:05Z,POSTED\n"
    )
    sql_signer = Ed25519Signer.generate()
    settle_signer = Ed25519Signer.generate()
    conn = load_csv_tables_to_readonly_sqlite({"transactions": csv_tx})
    try:
        sql_cert = audit_sql_query(
            "SELECT id, event_type, source_account_id, target_account_id, amount, currency, event_at, posted_at, status FROM transactions ORDER BY id ASC",
            conn,
            signer=sql_signer,
        )
        assert sql_cert.status == "VERIFIED"
        anchored_base = CanonicalLedger.build(
            namespace=base.namespace,
            entities=[e.model_dump(exclude={"supersedes_hash"}) for e in base.entities.values()],
            accounts=[a.model_dump(exclude={"supersedes_hash"}) for a in base.accounts.values()],
            relationships=[r.model_dump(exclude={"supersedes_hash"}) for r in base.relationships],
            transactions=[t.model_dump(exclude={"supersedes_hash"}) for t in base.transactions.values()],
            sql_certificate=sql_cert,
            sql_public_key_pem=sql_signer.public_key_pem(),
        )
        camt_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
            b"<GrpHdr><MsgId>STMT-XNS</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
            b"<Stmt><Id>STMT-XNS-1</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
            b"<Acct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
            b'<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">40000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
            b'<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">11500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
            b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
            b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-01</TxId></Refs></TxDtls></NtryDtls></Ntry>"
            b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
            b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-02</TxId></Refs></TxDtls></NtryDtls></Ntry>"
            b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
            b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-03</TxId></Refs></TxDtls></NtryDtls></Ntry>"
            b"</Stmt></BkToCstmrStmt></Document>"
        )
        sa_cert = prove_upstream_settlement_completeness(
            anchored_base,
            camt053_statements=(parse_iso20022_camt053(camt_xml),),
            warehouse_conn=conn,
            signer=settle_signer,
        )
        anchored_base.bind_settlement_anchor(sa_cert, public_key_pem=settle_signer.public_key_pem())
    finally:
        conn.close()

    res_anchored = verify_investigation(
        ext_prop,
        anchored_base,
        policy=VerificationPolicy(
            require_structural_claim_ir=True,
            knowledge_cutoff_utc="2026-06-16T00:00:00Z",
        ),
    )
    assert res_anchored.passed is True

    # 2. compile_signed_bundle re-binds manifest["claim_ir_proof"]["ledger_digest"] to authoritative ver.ledger_digest
    comp = Ed25519Signer.generate()
    bundle = compile_signed_bundle(ext_prop, anchored_base, comp, include_fincen_xml=False)
    sealed_manifest = json.loads(bundle.manifest_bytes.decode("utf-8"))
    assert sealed_manifest["claim_ir_proof"]["ledger_digest"] == sealed_manifest["ledger"]["ledger_digest"]

    rep_ok = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp.public_key_pem(),
        sql_public_key_pem=sql_signer.public_key_pem(),
        settlement_public_key_pem=settle_signer.public_key_pem(),
    )
    assert rep_ok.verified is True and rep_ok.claim_ir_status == "VERIFIED"

    # 3. Swapping claim_ir_proof.ledger_digest in manifest fails closed even if proof_digest is recomputed
    from argus_verify.claim_ir import compute_claim_ir_compilation_proof

    forged_m = json.loads(bundle.manifest_bytes.decode("utf-8"))
    orig_p = forged_m["claim_ir_proof"]
    swapped_p = compute_claim_ir_compilation_proof(
        claim_ir_digest=orig_p["claim_ir_digest"],
        ledger_digest="a" * 64,
        sections_digest=orig_p["sections_digest"],
        claims_digest=orig_p["claims_digest"],
        span_proofs_digest=orig_p["span_proofs_digest"],
        compiler_version=orig_p["compiler_version"],
    )
    forged_m["claim_ir_proof"] = swapped_p.model_dump(mode="json")
    rep_swap = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=canonical_json(forged_m),
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp.public_key_pem(),
    )
    assert rep_swap.verified is False and rep_swap.claim_ir_status == "FAILED"


def test_pillar2_adversarial_rlp_mpt_fedwire_pacs004_pacs008_evm_and_pqc_edges() -> None:
    """Exhaustively test security & error paths across settlement_anchor.py and iso20022.py pacs.004."""
    # 1. RLP encoder/decoder adversarial inputs (truncated, leading-zero, oversized prefix, trailing bytes, unsupported type)
    with pytest.raises(SettlementAnchorError):
        rlp_encode_uint(-1)
    with pytest.raises(SettlementAnchorError):
        rlp_encode_uint(True)
    with pytest.raises(SettlementAnchorError):
        rlp_encode(123)  # type: ignore[arg-type]
    assert rlp_decode(rlp_encode([b"a" * 60, b"b" * 60])) == [b"a" * 60, b"b" * 60]
    for bad_rlp in (
        b"",
        b"\x83ab",            # truncated short string
        b"\xb8",              # truncated long string length
        b"\xb8\x00" + b"a" * 56,  # leading zero in string length
        b"\xb8\x40abc",       # truncated long string payload
        b"\xc3\x01",          # truncated short list
        b"\xf8",              # truncated long list length
        b"\xf8\x00" + b"a" * 56,  # leading zero in list length
        b"\xf8\x05abcde",     # non-canonical long prefix for short list (<56)
        b"\xf8\x40abc",       # truncated long list payload
        b"\x01\x02",          # trailing byte after single-byte item
    ):
        with pytest.raises(SettlementAnchorError):
            rlp_decode(bad_rlp)

    # 2. Multi-key MPT exercising extension-node splits, branch value slot (tx_index=0), legacy type-0 receipts, and bad proofs
    usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    other_tok = "0xdac17f958d2ee523a2206206994597c13d831ec7"
    r_leg = encode_eip2718_erc20_transfer_receipt(
        tx_type=0,
        status=1,
        cumulative_gas_used=0,
        token_contract=usdc,
        from_address="0x1111111111111111111111111111111111111111",
        to_address="0x2222222222222222222222222222222222222222",
        raw_token_units=1_000_000,
    )
    r_other = encode_eip2718_erc20_transfer_receipt(
        tx_type=2,
        status=1,
        token_contract=other_tok,
        from_address="0x1111111111111111111111111111111111111111",
        to_address="0x2222222222222222222222222222222222222222",
        raw_token_units=2_000_000,
    )
    # Keys 128..132 share RLP prefix nibble 8,1 forcing _MptExtension creation & split; key 0 hits branch value slot
    receipts_map = {0: r_leg, 128: r_leg, 129: r_other, 130: r_leg, 131: r_leg, 132: r_leg}
    root_ext, prf_128 = build_evm_receipt_mpt_and_proof(receipts_map, target_tx_index=128)
    _, prf_129 = build_evm_receipt_mpt_and_proof(receipts_map, target_tx_index=129)
    _, prf_0 = build_evm_receipt_mpt_and_proof(receipts_map, target_tx_index=0)
    anc = EvmBlockAnchor(
        chain_id=1,
        block_number=22_500_001,
        block_hash="0x" + "bb" * 32,
        receipts_root=root_ext,
        block_timestamp_utc="2026-06-15T11:00:00Z",
    )
    v128 = verify_evm_receipt_mpt_proof(
        anc,
        EvmReceiptInclusionProof(
            ledger_tx_id="TX-V21-01",
            tx_index=128,
            raw_receipt_hex="0x" + r_leg.hex(),
            mpt_proof_nodes_hex=prf_128,
            expected_token_contract=usdc,
            currency_symbol="USDC",
            token_decimals=6,
        ),
    )
    assert v128.tx_type == 0 and v128.amount == "1"
    v0 = verify_evm_receipt_mpt_proof(
        anc,
        EvmReceiptInclusionProof(
            ledger_tx_id="TX-V21-02",
            tx_index=0,
            raw_receipt_hex="0x" + r_leg.hex(),
            mpt_proof_nodes_hex=prf_0,
            expected_token_contract=usdc,
            currency_symbol="USDC",
            token_decimals=6,
        ),
    )
    assert v0.tx_index == 0

    # Validation & negative MPT cases
    with pytest.raises(SettlementAnchorError):
        encode_eip2718_erc20_transfer_receipt(
            tx_type=128, status=1, token_contract=usdc, from_address=usdc, to_address=usdc, raw_token_units=1
        )
    with pytest.raises(SettlementAnchorError):
        encode_eip2718_erc20_transfer_receipt(
            tx_type=2, status=2, token_contract=usdc, from_address=usdc, to_address=usdc, raw_token_units=1
        )
    with pytest.raises(SettlementAnchorError):
        encode_eip2718_erc20_transfer_receipt(
            tx_type=2, status=1, token_contract=usdc, from_address=usdc, to_address=usdc, raw_token_units=-1
        )
    with pytest.raises(SettlementAnchorError):
        encode_eip2718_erc20_transfer_receipt(
            tx_type=2, status=1, token_contract="not-an-addr", from_address=usdc, to_address=usdc, raw_token_units=1
        )
    with pytest.raises(SettlementAnchorError):
        build_evm_receipt_mpt_and_proof({}, target_tx_index=0)
    with pytest.raises(SettlementAnchorError):
        build_evm_receipt_mpt_and_proof({0: r_leg}, target_tx_index=99)
    with pytest.raises(SettlementAnchorError):
        verify_evm_receipt_mpt_proof(
            anc,
            EvmReceiptInclusionProof(
                ledger_tx_id="X", tx_index=-1, raw_receipt_hex="0x01", mpt_proof_nodes_hex=prf_0,
                expected_token_contract=usdc, currency_symbol="USDC", token_decimals=6,
            ),
        )
    with pytest.raises(SettlementAnchorError):
        verify_evm_receipt_mpt_proof(
            anc,
            EvmReceiptInclusionProof(
                ledger_tx_id="X", tx_index=0, raw_receipt_hex="0x01", mpt_proof_nodes_hex=(),
                expected_token_contract=usdc, currency_symbol="USDC", token_decimals=6,
            ),
        )
    with pytest.raises(SettlementAnchorError):
        verify_evm_receipt_mpt_proof(
            anc,
            EvmReceiptInclusionProof(
                ledger_tx_id="X", tx_index=0, raw_receipt_hex="0x01", mpt_proof_nodes_hex=prf_0,
                expected_token_contract="bad", currency_symbol="USDC", token_decimals=6,
            ),
        )
    with pytest.raises(SettlementAnchorError):
        verify_evm_receipt_mpt_proof(
            anc,
            EvmReceiptInclusionProof(
                ledger_tx_id="X", tx_index=0, raw_receipt_hex="0x01", mpt_proof_nodes_hex=prf_0,
                expected_token_contract=usdc, currency_symbol="USDC", token_decimals=19,
            ),
        )
    # Wrong ERC-20 token contract on tx_index=129 (other_tok instead of usdc) -> EVM_ERC20_TRANSFER_LOG_NOT_FOUND
    with pytest.raises(SettlementAnchorError, match="EVM_ERC20_TRANSFER_LOG_NOT_FOUND"):
        verify_evm_receipt_mpt_proof(
            anc,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-WRONG-TOK", tx_index=129, raw_receipt_hex="0x" + r_other.hex(),
                mpt_proof_nodes_hex=prf_129, expected_token_contract=usdc, currency_symbol="USDC", token_decimals=6,
            ),
        )
    # Truncated MPT proof omitting child node -> EVM_MPT_MISSING_NODE
    if len(prf_128) >= 2:
        with pytest.raises(SettlementAnchorError, match="EVM_MPT_MISSING_NODE"):
            verify_evm_receipt_mpt_proof(
                anc,
                EvmReceiptInclusionProof(
                    ledger_tx_id="TX-MISS-NODE", tx_index=128, raw_receipt_hex="0x" + r_leg.hex(),
                    mpt_proof_nodes_hex=(prf_128[0],), expected_token_contract=usdc, currency_symbol="USDC", token_decimals=6,
                ),
            )
    # Tampered receipt bytes vs proven leaf -> EVM_MPT_RECEIPT_MISMATCH
    with pytest.raises(SettlementAnchorError, match="EVM_MPT_RECEIPT_MISMATCH"):
        verify_evm_receipt_mpt_proof(
            anc,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-BAD-LEAF", tx_index=128, raw_receipt_hex="0x" + r_other.hex(),
                mpt_proof_nodes_hex=prf_128, expected_token_contract=usdc, currency_symbol="USDC", token_decimals=6,
            ),
        )

    # 3. Fedwire IMAD malformed / invalid calendar / seq 000000 / duplicate + FedwireSequenceWindow guards
    with pytest.raises(SettlementAnchorError):
        FedwireSequenceWindow("bad", "B1Q8011C", 1, 2)
    with pytest.raises(SettlementAnchorError):
        FedwireSequenceWindow("20260615", "SHORT", 1, 2)
    with pytest.raises(SettlementAnchorError):
        FedwireSequenceWindow("20260615", "B1Q8011C", 3, 2)
    fw_bad = audit_fedwire_imad_continuity(
        (
            "SHORT-IMAD",
            "20260230B1Q8011C000001",  # invalid calendar date Feb 30
            "20260615B1Q8011C000000",  # seq 0 invalid
            "20260615B1Q8011C000001",
            "20260615B1Q8011C000001",  # duplicate
        )
    )
    fw_codes = {v.code for v in fw_bad.violations}
    assert "FEDWIRE_MALFORMED_IMAD" in fw_codes and "FEDWIRE_DUPLICATE_SEQUENCE" in fw_codes

    # 4. ISO 20022 pacs.004 XXE and structural error guards
    with pytest.raises(ISO20022Error):
        parse_iso20022_pacs004(b'<!DOCTYPE foo [<!ENTITY xxe "bar">]><Document/>')
    with pytest.raises(ISO20022Error, match="PmtRtr"):
        parse_iso20022_pacs004(b"<Document><Other/></Document>")
    with pytest.raises(ISO20022Error, match="zero <TxInf>"):
        parse_iso20022_pacs004(b"<Document><PmtRtr><GrpHdr><MsgId>M</MsgId></GrpHdr></PmtRtr></Document>")
    with pytest.raises(ISO20022Error, match="OrgnlTxId"):
        parse_iso20022_pacs004(
            b'<Document><PmtRtr><TxInf><RtrId>R1</RtrId><RtrdIntrBkSttlmAmt Ccy="USD">10.00</RtrdIntrBkSttlmAmt></TxInf></PmtRtr></Document>'
        )
    with pytest.raises(ISO20022Error, match="RtrdIntrBkSttlmAmt"):
        parse_iso20022_pacs004(b"<Document><PmtRtr><TxInf><RtrId>R1</RtrId><OrgnlTxId>T1</OrgnlTxId></TxInf></PmtRtr></Document>")
    with pytest.raises(ISO20022Error, match="Ccy"):
        parse_iso20022_pacs004(
            b"<Document><PmtRtr><TxInf><RtrId>R1</RtrId><OrgnlTxId>T1</OrgnlTxId><RtrdIntrBkSttlmAmt>10.00</RtrdIntrBkSttlmAmt></TxInf></PmtRtr></Document>"
        )

    # 5. 4-way prove_upstream_settlement_completeness covering pacs.008, pacs.004 dropped/mutated, EVM dropped/mutated, phantom rows & Hybrid PQC
    ledger = _structuring_ledger()
    pacs008_mismatch_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf>'
        b"<GrpHdr><MsgId>P8-M</MsgId><CreDtTm>2026-06-15T11:00:00Z</CreDtTm><NbOfTxs>2</NbOfTxs></GrpHdr>"
        b"<CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId><TxId>TX-V21-01</TxId><ClrSysRef>20260615B1Q8011C000001</ClrSysRef></PmtId>"
        b'<IntrBkSttlmAmt Ccy="USD">9400.00</IntrBkSttlmAmt><IntrBkSttlmDt>2026-06-15</IntrBkSttlmDt>'
        b"<Dbtr><Nm>Apex</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id></DbtrAcct>"
        b"<Cdtr><Nm>Harbor</Nm></Cdtr><CdtrAcct><Id><Othr><Id>ACCT-DST-01</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
        b"<CdtTrfTxInf><PmtId><EndToEndId>E2</EndToEndId><TxId>TX-DROPPED-P8</TxId><ClrSysRef>20260615B1Q8011C000002</ClrSysRef></PmtId>"
        b'<IntrBkSttlmAmt Ccy="USD">500.00</IntrBkSttlmAmt><IntrBkSttlmDt>2026-06-15</IntrBkSttlmDt>'
        b"<Dbtr><Nm>Apex</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id></DbtrAcct>"
        b"<Cdtr><Nm>Harbor</Nm></Cdtr><CdtrAcct><Id><Othr><Id>ACCT-DST-01</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
        b"</FIToFICstmrCdtTrf></Document>"
    )
    pacs004_drop_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.004.001.10"><PmtRtr>'
        b"<GrpHdr><MsgId>RTR-DROP</MsgId><CreDtTm>2026-06-15T14:00:00Z</CreDtTm></GrpHdr>"
        b"<TxInf><RtrId>TX-RTR-MISSING</RtrId><OrgnlTxId>TX-V21-01</OrgnlTxId><ClrSysRef>20260615B1Q8011C000003</ClrSysRef>"
        b'<RtrdIntrBkSttlmAmt Ccy="USD">9500.00</RtrdIntrBkSttlmAmt><IntrBkSttlmDt>2026-06-15</IntrBkSttlmDt>'
        b"</TxInf></PmtRtr></Document>"
    )
    p8_led = parse_iso20022_pacs008(pacs008_mismatch_xml)
    p4_batch = parse_iso20022_pacs004(pacs004_drop_xml)
    cert_multi_fail = prove_upstream_settlement_completeness(
        ledger,
        pacs008_ledgers=(p8_led,),
        pacs004_batches=(p4_batch,),
        evm_anchors=(
            (
                anc,
                EvmReceiptInclusionProof(
                    ledger_tx_id="TX-V21-02",
                    tx_index=128,
                    raw_receipt_hex="0x" + r_leg.hex(),
                    mpt_proof_nodes_hex=prf_128,
                    expected_token_contract=usdc,
                    currency_symbol="USDC",
                    token_decimals=6,
                ),
            ),
            (
                anc,
                EvmReceiptInclusionProof(
                    ledger_tx_id="TX-EVM-DROPPED",
                    tx_index=0,
                    raw_receipt_hex="0x" + r_leg.hex(),
                    mpt_proof_nodes_hex=prf_0,
                    expected_token_contract=usdc,
                    currency_symbol="USDC",
                    token_decimals=6,
                ),
            ),
        ),
        require_no_unanchored_ledger_rows=True,
    )
    v_codes = {v.code for v in cert_multi_fail.violations}
    assert "UPSTREAM_ETL_ROW_DROPPED" in v_codes
    assert "UPSTREAM_AMOUNT_OR_CURRENCY_MUTATED" in v_codes
    assert "UPSTREAM_PHANTOM_UNANCHORED_ROW" in v_codes

    # Fail-closed when zero external settlement rails supplied + Hybrid Ed25519+ML-DSA-65 signing round-trip
    with pytest.raises(SettlementAnchorError, match="At least one external settlement rail"):
        prove_upstream_settlement_completeness(ledger)
    signer_obj: Any = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    cert_signed = prove_upstream_settlement_completeness(
        ledger,
        fedwire_imads=("20260615B1Q8011C000001",),
        signer=signer_obj,
    )
    roundtrip = SettlementAnchorCertificate.from_dict(cert_signed.to_dict())
    ok_rt, errs_rt = verify_settlement_anchor_signature(roundtrip, public_key_pem=signer_obj.public_key_pem())
    assert ok_rt and not errs_rt


def test_v21_repair_bundle_cli_sidecar_and_sdk_boundary_coverage(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise repair.py ClaimIR/NoThresholdBreach/Reconciliation paths, bundle settlement error branches, CLI, sidecar, and SWA /canary/* routes."""
    ledger = _structuring_ledger()

    # 1. repair.py: NoThresholdBreachClaim + ReconciliationStatusClaim + ClaimIR recompilation + legacy fallback
    bad_ntb_prop = ProposedInvestigation(
        case_id="CASE-REP-V21",
        subject_id="ENT-SUBJ-01",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-V21-01", "TX-V21-02", "TX-V21-03"],
        cited_entity_ids=["ENT-SUBJ-01", "ENT-CP-01"],
        cited_account_ids=["ACCT-SRC-01", "ACCT-DST-01"],
        factual_claims=[
            NoThresholdBreachClaim(
                claim_id="CLM-NTB",
                section="WHAT",
                statement="No threshold breach claimed.",
                account_ids=["ACCT-SRC-01"],
                currency="USD",
                window_start_utc="2026-06-15T00:00:00Z",
                window_end_utc="2026-06-15T23:59:59Z",
                max_claimed_volume="100.00",
            ),
            ReconciliationStatusClaim(
                claim_id="CLM-REC",
                section="HOW",
                statement="Ledger status RECONCILED.",
                claimed_status="RECONCILED",
            ),
        ],
        sections=NarrativeSections(
            who="Apex Trading LLC (ENT-SUBJ-01) owns ACCT-SRC-01.",
            what="Total USD 100.00 across 3 transfers.",
            where="US.",
            when="2026-06-15.",
            why="Suspicious structuring.",
            how="Ledger review.",
        ),
    )
    ver_bad = verify_investigation(bad_ntb_prop, ledger)
    assert not ver_bad.passed
    fb = build_repair_feedback(1, ver_bad)
    repaired_legacy = apply_deterministic_repair_directives(bad_ntb_prop, ledger, fb)
    assert any(
        isinstance(c, NoThresholdBreachClaim) and c.max_claimed_volume == "28500"
        for c in repaired_legacy.factual_claims
    )
    assert any(
        isinstance(c, ReconciliationStatusClaim) and c.claimed_status == "UNVERIFIED"
        for c in repaired_legacy.factual_claims
    )

    ir_ok = _clean_claim_ir(case_id="CASE-REP-IR")
    ir_prop, _ = compile_claim_ir_to_proposal(ir_ok, ledger, disposition="AUTO_DISPOSITION_NO_SAR")
    ver_ir_bad = verify_investigation(ir_prop, ledger)
    assert not ver_ir_bad.passed
    fb_ir = build_repair_feedback(1, ver_ir_bad)
    repaired_ir = apply_deterministic_repair_directives(ir_prop, ledger, fb_ir, claim_ir=ir_ok)
    assert repaired_ir.claim_ir is not None and verify_investigation(repaired_ir, ledger).passed

    # 2. bundle.py offline verification: missing/malformed/mismatched settlement_anchor_digest fail closed
    comp = Ed25519Signer.generate()
    clean_ir_prop, _ = compile_claim_ir_to_proposal(ir_ok, ledger, disposition="SAR_ESCALATION_DRAFT")
    bundle = compile_signed_bundle(clean_ir_prop, ledger, comp, include_fincen_xml=False)
    rep_expect_missing = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp.public_key_pem(),
        expected_settlement_anchor_digest="1" * 64,
    )
    assert rep_expect_missing.verified is False and rep_expect_missing.settlement_anchor_status == "FAILED"

    bad_sa_manifest = json.loads(bundle.manifest_bytes.decode("utf-8"))
    bad_sa_manifest["ledger"]["reconciliation"]["settlement_anchor"] = {"malformed": True}
    rep_bad_sa = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=canonical_json(bad_sa_manifest),
        signatures_bytes=bundle.signatures_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        compiler_public_key_pem=comp.public_key_pem(),
    )
    assert rep_bad_sa.verified is False and rep_bad_sa.settlement_anchor_status == "FAILED"

    # 3. CLI --require-claim-ir rejection exit code + verify --canary --format text
    led_f = tmp_path / "led.json"
    prop_f = tmp_path / "legacy_prop.json"
    led_f.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    legacy_only = clean_ir_prop.model_copy(update={"claim_ir": None, "claim_ir_proof": None, "span_proofs": []})
    prop_f.write_text(legacy_only.model_dump_json(), encoding="utf-8")
    rc_req_fail = cli_main(["verify", "--ledger", str(led_f), "--proposal", str(prop_f), "--require-claim-ir", "--format", "json"])
    assert rc_req_fail != 0
    _ = capsys.readouterr()
    assert cli_main(["verify", "--canary", "--format", "text"]) == 0
    assert "CANARY GATE PASSED" in capsys.readouterr().out

    # 4. Sidecar /inspector/canary content negotiation + /v1/settlement/prove error handling + SWA /canary/* routes
    app = create_sidecar_app()
    client = TestClient(app)
    r_c_md = client.get("/inspector/canary", headers={"Accept": "text/markdown"})
    assert r_c_md.status_code == 200 and r_c_md.headers["content-type"].startswith("text/markdown")
    r_c_json = client.get("/inspector/canary", headers={"Accept": "application/json"})
    assert r_c_json.status_code == 200 and r_c_json.json()["gate_passed"] is True
    r_bad_xml = client.post(
        "/v1/settlement/prove",
        json={"ledger": ledger.to_dict(), "camt053_xml": "<not-valid-camt053/>"},
    )
    assert r_bad_xml.status_code == 400

    swa_dir = tmp_path / "swa_routes_check"
    export_static_inspector_bundle(swa_dir)
    swa_cfg = json.loads((swa_dir / "staticwebapp.config.json").read_text(encoding="utf-8"))
    swa_routes = {rt["route"] for rt in swa_cfg["routes"]}
    assert "/canary/index.html" in swa_routes and "/canary/index.md" in swa_routes

    # 5. Top-level SDK lazy exports for v2.1 symbols
    assert av.prove_upstream_settlement_completeness is prove_upstream_settlement_completeness
    assert av.run_canary_evaluation is run_canary_evaluation
    assert av.compile_claim_ir_submission_to_proposal is compile_claim_ir_submission_to_proposal


def test_pi_settle_counterparty_polarity_multilog_evm_and_dos_bounds() -> None:
    """Verify F1/F3 closures: pacs.008/camt.053/warehouse counterparty & CRDT/DBIT checks, multi-log EVM, topic padding, O(K log K) IMAD, and RLP depth cap."""
    import time

    from argus_verify.settlement_anchor import (
        ERC20_TRANSFER_TOPIC0,
        MAX_MATERIALIZED_MISSING_IMADS,
        rlp_decode,
        rlp_encode,
    )

    pacs_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf>'
        b"<GrpHdr><MsgId>MSG-F1</MsgId><CreDtTm>2026-06-15T10:00:00Z</CreDtTm></GrpHdr>"
        b"<CdtTrfTxInf><PmtId><TxId>TX-V21-01</TxId><ClrSysRef>20260615B1Q8011C000001</ClrSysRef></PmtId>"
        b'<IntrBkSttlmAmt Ccy="USD">9500.00</IntrBkSttlmAmt><IntrBkSttlmDt>2026-06-15</IntrBkSttlmDt>'
        b"<Dbtr><Nm>Apex</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id></DbtrAcct>"
        b"<Cdtr><Nm>Harbor</Nm></Cdtr><CdtrAcct><Id><Othr><Id>ACCT-DST-01</Id></Othr></Id></CdtrAcct>"
        b"</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>"
    )
    camt_dbit_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        b"<GrpHdr><MsgId>STMT-F1</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
        b"<Stmt><Id>S-F1</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
        b"<Acct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        b'<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">50000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">40500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
        b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-01</TxId><ClrSysRef>20260615B1Q8011C000001</ClrSysRef></Refs></TxDtls></NtryDtls></Ntry>"
        b"</Stmt></BkToCstmrStmt></Document>"
    )
    pacs_led = parse_iso20022_pacs008(pacs_xml)
    camt_stmt = parse_iso20022_camt053(camt_dbit_xml)

    # 1. Diverted/inverted accounts in CanonicalLedger MUST fail closed on BOTH camt.053 and pacs.008
    diverted_ledger = CanonicalLedger.build(
        namespace="diverted_etl",
        entities=[
            {"id": "ENT-1", "entity_type": "BUSINESS", "name": "Innocent A", "country": "US"},
            {"id": "ENT-2", "entity_type": "BUSINESS", "name": "Innocent B", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-SRC-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-DST-01", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-OTHER-99", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "ENT-1", "account_id": "ACCT-DST-01", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-2", "account_id": "ACCT-OTHER-99", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-V21-01",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-DST-01",
                "target_account_id": "ACCT-SRC-01",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:05Z",
                "payment_format": "Wire",
            }
        ],
    )
    cert_diverted = prove_upstream_settlement_completeness(
        diverted_ledger,
        camt053_statements=(camt_stmt,),
        pacs008_ledgers=(pacs_led,),
    )
    assert cert_diverted.status == "FAILED"
    diverted_rails = {v.rail for v in cert_diverted.violations if v.code == "UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED"}
    assert diverted_rails == {"ISO20022_CAMT053", "ISO20022_PACS008"}

    # Warehouse-level counterparty mutation also caught when source_account_id/target_account_id columns exist
    clean_ledger = _structuring_ledger()
    wh_csv_diverted = (
        b"id,source_account_id,target_account_id,amount,currency\n"
        b"TX-V21-01,ACCT-OTHER-99,ACCT-DST-01,9500.00,USD\n"
    )
    conn_wh = load_csv_tables_to_readonly_sqlite({"transactions": wh_csv_diverted})
    try:
        cert_wh_div = prove_upstream_settlement_completeness(
            clean_ledger,
            pacs008_ledgers=(pacs_led,),
            warehouse_conn=conn_wh,
        )
    finally:
        conn_wh.close()
    assert cert_wh_div.status == "FAILED"
    assert any(v.code == "UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED" for v in cert_wh_div.violations)

    # 2. Multi-log EIP-2718 USDC receipt (fee + principal): ambiguous without log_index; exact with log_index=1 + counterparty binding
    usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    sender = "0x1111111111111111111111111111111111111111"
    fee_collector = "0x3333333333333333333333333333333333333333"
    recipient = "0x2222222222222222222222222222222222222222"
    rcpt_multi = encode_eip2718_erc20_transfer_receipt(
        token_contract=usdc,
        from_address=sender,
        to_address=fee_collector,
        raw_token_units=500_000,  # $0.50 relayer fee at log_index=0
        additional_transfers=((usdc, sender, recipient, 9_500_000_000),),  # $9,500.00 principal at log_index=1
    )
    root_m, prf_m = build_evm_receipt_mpt_and_proof({0: rcpt_multi}, target_tx_index=0)
    blk_m = EvmBlockAnchor(
        chain_id=1,
        block_number=22_500_010,
        block_hash="0x" + "cd" * 32,
        receipts_root=root_m,
        block_timestamp_utc="2026-06-15T10:00:00Z",
    )
    with pytest.raises(SettlementAnchorError, match="EVM_AMBIGUOUS_MULTI_TRANSFER_RECEIPT"):
        verify_evm_receipt_mpt_proof(
            blk_m,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-USDC",
                tx_index=0,
                raw_receipt_hex="0x" + rcpt_multi.hex(),
                mpt_proof_nodes_hex=prf_m,
                expected_token_contract=usdc,
            ),
        )
    verified_log1 = verify_evm_receipt_mpt_proof(
        blk_m,
        EvmReceiptInclusionProof(
            ledger_tx_id="TX-USDC",
            tx_index=0,
            raw_receipt_hex="0x" + rcpt_multi.hex(),
            mpt_proof_nodes_hex=prf_m,
            expected_token_contract=usdc,
            log_index=1,
            expected_from_address=sender,
            expected_to_address=recipient,
        ),
    )
    assert verified_log1.amount == "9500" and verified_log1.log_index == 1 and verified_log1.to_address == recipient

    with pytest.raises(SettlementAnchorError, match="EVM_COUNTERPARTY_MISMATCH"):
        verify_evm_receipt_mpt_proof(
            blk_m,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-USDC",
                tx_index=0,
                raw_receipt_hex="0x" + rcpt_multi.hex(),
                mpt_proof_nodes_hex=prf_m,
                expected_token_contract=usdc,
                log_index=1,
                expected_to_address=fee_collector,
            ),
        )

    # 3. Non-zero upper 12 bytes on indexed ERC-20 address topic MUST fail closed
    t0 = bytes.fromhex(ERC20_TRANSFER_TOPIC0[2:])
    dirty_log = [
        bytes.fromhex(usdc[2:]),
        [t0, b"\xff" * 12 + bytes.fromhex(sender[2:]), b"\x00" * 12 + bytes.fromhex(recipient[2:])],
        (9_500_000_000).to_bytes(32, "big"),
    ]
    rcpt_dirty = b"\x02" + rlp_encode([b"\x01", b"\x01\x00", b"\x00" * 256, [dirty_log]])
    root_d, prf_d = build_evm_receipt_mpt_and_proof({0: rcpt_dirty}, target_tx_index=0)
    blk_d = EvmBlockAnchor(
        chain_id=1,
        block_number=22_500_011,
        block_hash="0x" + "ef" * 32,
        receipts_root=root_d,
        block_timestamp_utc="2026-06-15T10:00:00Z",
    )
    with pytest.raises(SettlementAnchorError, match="EVM_MALFORMED_ERC20_TOPIC_PADDING"):
        verify_evm_receipt_mpt_proof(
            blk_d,
            EvmReceiptInclusionProof(
                ledger_tx_id="TX-DIRTY",
                tx_index=0,
                raw_receipt_hex="0x" + rcpt_dirty.hex(),
                mpt_proof_nodes_hex=prf_d,
                expected_token_contract=usdc,
            ),
        )

    # 4. O(K log K) Fedwire IMAD DoS protection: 000001..999999 gap finishes fast with exact gap_count=999997 and bounded sample
    t0_imad = time.perf_counter()
    huge_fw = audit_fedwire_imad_continuity(["20261101BBBBBBBB000001", "20261101BBBBBBBB999999"])
    elapsed_ms = (time.perf_counter() - t0_imad) * 1000.0
    assert elapsed_ms < 250.0, f"IMAD 999k gap took too long: {elapsed_ms:.1f} ms"
    assert huge_fw.gap_count == 999_997
    assert huge_fw.to_dict()["gap_count"] == 999_997
    assert len(huge_fw.missing_imads) == MAX_MATERIALIZED_MISSING_IMADS
    assert huge_fw.missing_imads_truncated is True
    assert len(huge_fw.violations) == MAX_MATERIALIZED_MISSING_IMADS + 1

    # 5. Deep RLP nesting raises SettlementAnchorError (never raw RecursionError)
    with pytest.raises(SettlementAnchorError, match="nesting depth"):
        rlp_decode(b"\xc1" * 1200 + b"\x80")


def test_stage2_structural_signature_envelopes_and_hybrid_mldsa65_independence(tmp_path: Path) -> None:
    """Zero-mock proof for F2a (structural unkeyed envelope checks) & F6 (Hybrid ML-DSA-65 independence)."""
    from dataclasses import replace as dc_replace

    from argus_verify import (
        BUNDLE_SIG_DOMAIN,
        SETTLEMENT_ANCHOR_SIG_DOMAIN,
        SQL_PROOF_SIG_DOMAIN,
        HybridEd25519MLDSA65Signer,
        LedgerIntegrityError,
        ReviewerIndependenceError,
        add_approval_to_bundle_zip,
        audit_sql_query,
        compute_mldsa65_key_id,
        is_mldsa65_available,
        load_csv_tables_to_readonly_sqlite,
        validate_signature_envelope_structure,
        verify_bundle_zip,
        verify_hybrid_ed25519_mldsa65_signature,
        verify_sql_certificate_signature,
        write_bundle_zip,
    )

    # 1. Direct structural envelope validator checks
    ed = Ed25519Signer.generate()
    digest = "a" * 64
    good_sig = ed.sign_envelope(SETTLEMENT_ANCHOR_SIG_DOMAIN, digest).to_dict()
    assert validate_signature_envelope_structure(SETTLEMENT_ANCHOR_SIG_DOMAIN, digest, good_sig) == (True, None)
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, digest, good_sig)[0] is False
    assert validate_signature_envelope_structure(SETTLEMENT_ANCHOR_SIG_DOMAIN, "b" * 64, good_sig)[0] is False
    bad_b64 = dict(good_sig, signature_b64="!!!not-base64!!!")
    assert validate_signature_envelope_structure(SETTLEMENT_ANCHOR_SIG_DOMAIN, digest, bad_b64)[0] is False
    short_sig = dict(good_sig, signature_b64="AAAA")
    assert validate_signature_envelope_structure(SETTLEMENT_ANCHOR_SIG_DOMAIN, digest, short_sig)[0] is False
    no_kid = dict(good_sig, key_id="")
    assert validate_signature_envelope_structure(SETTLEMENT_ANCHOR_SIG_DOMAIN, digest, no_kid)[0] is False
    bad_alg = dict(good_sig, algorithm="none")
    assert validate_signature_envelope_structure(SETTLEMENT_ANCHOR_SIG_DOMAIN, digest, bad_alg)[0] is False

    # 2. Unkeyed SettlementAnchorCertificate rejects structurally malformed signature envelopes
    led = _structuring_ledger()
    sa_cert = prove_upstream_settlement_completeness(
        led,
        fedwire_imads=("20260615B1Q8011C000001", "20260615B1Q8011C000002"),
        signer=ed,
    )
    assert verify_settlement_anchor_signature(sa_cert, public_key_pem=None) == (True, [])
    bad_sa = dc_replace(
        sa_cert,
        signature={
            "algorithm": "Ed25519",
            "key_id": "ed25519:forged0000000000",
            "domain": "argus.wrong.domain.v1",
            "signed_digest": sa_cert.anchor_digest,
            "signature_b64": "AAAA",
        },
    )
    ok_bad_sa, bad_sa_errs = verify_settlement_anchor_signature(bad_sa, public_key_pem=None)
    assert ok_bad_sa is False
    assert any("structurally invalid" in e for e in bad_sa_errs)
    with pytest.raises(LedgerIntegrityError, match="structurally invalid"):
        led.bind_settlement_anchor(bad_sa, public_key_pem=None)

    # 3. Unkeyed SQLCompletenessCertificate: standalone fails closed; _allow_unkeyed still rejects malformed sigs
    tx_csv = (
        b"id,event_type,source_account_id,target_account_id,amount,currency,event_at,posted_at,payment_format\n"
        b"TX-V21-01,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z,Wire\n"
        b"TX-V21-02,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,Wire\n"
        b"TX-V21-03,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T13:00:00Z,2026-06-15T13:00:05Z,Wire\n"
    )
    conn = load_csv_tables_to_readonly_sqlite({"transactions": tx_csv})
    try:
        sql_cert = audit_sql_query("SELECT * FROM transactions", conn, signer=ed)
    finally:
        conn.close()
    assert verify_sql_certificate_signature(sql_cert, public_key_pem=None)[0] is False
    assert verify_sql_certificate_signature(
        sql_cert, public_key_pem=None, allow_unkeyed_structural_only=True
    ) == (True, [])
    bad_sql_cert = dc_replace(
        sql_cert,
        signature={
            "algorithm": "Ed25519",
            "key_id": "ed25519:forged0000000000",
            "domain": SQL_PROOF_SIG_DOMAIN.decode("ascii"),
            "signed_digest": "0" * 64,
            "signature_b64": "AAAA",
        },
    )
    with pytest.raises(LedgerIntegrityError, match="structurally invalid"):
        CanonicalLedger.build(
            namespace="bad_sql_env",
            entities=[e.model_dump() for e in led.entities.values()],
            accounts=[a.model_dump() for a in led.accounts.values()],
            relationships=[r.model_dump() for r in led.relationships],
            transactions=[t.model_dump() for t in led.transactions.values()],
            sql_certificate=bad_sql_cert,
            sql_public_key_pem=None,
            _allow_unkeyed_signed_sql_proof=True,
        )

    # 4. Hybrid Ed25519 + ML-DSA-65 mldsa65_key_id emission, 400-day backward compat, & immediate reuse rejection
    if is_mldsa65_available():
        comp_h = HybridEd25519MLDSA65Signer.generate()
        assert comp_h.mldsa65_key_id == compute_mldsa65_key_id(comp_h.mldsa65_public_key_pem())
        h_env = comp_h.sign_digest(BUNDLE_SIG_DOMAIN, digest)
        h_dict = h_env.to_dict()
        assert h_dict["mldsa65_key_id"] == comp_h.mldsa65_key_id
        assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, digest, h_dict) == (True, None)
        assert verify_hybrid_ed25519_mldsa65_signature(
            h_dict,
            BUNDLE_SIG_DOMAIN,
            digest,
            ed25519_public_key_pem=comp_h.ed25519_public_key_pem(),
            mldsa65_public_key_pem=comp_h.mldsa65_public_key_pem(),
        ) == (True, None)
        # Tampered mldsa65_key_id fails closed
        assert verify_hybrid_ed25519_mldsa65_signature(
            dict(h_dict, mldsa65_key_id="mldsa65:0000000000000000"),
            BUNDLE_SIG_DOMAIN,
            digest,
            ed25519_public_key_pem=comp_h.ed25519_public_key_pem(),
            mldsa65_public_key_pem=comp_h.mldsa65_public_key_pem(),
        )[0] is False
        # 400-day v2.0 legacy envelope omitting mldsa65_key_id remains verifiable
        legacy_h_dict = {k: v for k, v in h_dict.items() if k != "mldsa65_key_id"}
        assert verify_hybrid_ed25519_mldsa65_signature(
            legacy_h_dict,
            BUNDLE_SIG_DOMAIN,
            digest,
            ed25519_public_key_pem=comp_h.ed25519_public_key_pem(),
            mldsa65_public_key_pem=comp_h.mldsa65_public_key_pem(),
        ) == (True, None)

        # Shared ML-DSA-65 private key with fresh Ed25519 key MUST fail immediately in add_approval_to_bundle_zip
        rev_shared_ml = HybridEd25519MLDSA65Signer.from_private_pems(
            Ed25519Signer.generate().private_key_pem(),
            comp_h.mldsa65_private_key_pem(),
        )
        prop, _ = compile_claim_ir_submission_to_proposal(
            ClaimIRSubmission(
                claim_ir=_clean_claim_ir(case_id="CASE-STAGE2-HYBRID"),
                contributors=("analyst_1",),
                proposer_model="claim-ir-stage2-test",
            ),
            led,
        )
        bundle_h = compile_signed_bundle(prop, led, comp_h)
        src_zip = tmp_path / "hybrid_src.zip"
        dst_zip = tmp_path / "hybrid_dst.zip"
        write_bundle_zip(bundle_h, src_zip)
        with pytest.raises(ReviewerIndependenceError, match="distinct from compiler"):
            add_approval_to_bundle_zip(
                src_zip,
                dst_zip,
                reviewer_id="mlro_independent",
                reviewer_signer=rev_shared_ml,
            )
        # Distinct hybrid reviewer succeeds and verifies cleanly offline
        rev_distinct = HybridEd25519MLDSA65Signer.generate()
        add_approval_to_bundle_zip(
            src_zip,
            dst_zip,
            reviewer_id="mlro_independent",
            reviewer_signer=rev_distinct,
            compiler_public_key_pem=comp_h.public_key_pem(),
        )
        audit_ok = verify_bundle_zip(
            dst_zip,
            compiler_public_key_pem=comp_h.public_key_pem(),
            reviewer_public_key_pem=rev_distinct.public_key_pem(),
            require_approval=True,
        )
        assert audit_ok.verified is True
        assert audit_ok.reviewer_signature_status == "VERIFIED"


def test_stage3_proof_inspector_camt053_conservation_waterfall_and_break_flag() -> None:
    """Zero-mock proof for F5: Proof Inspector renders real booked_debits_total and flags BREAK fail-closed."""
    from dataclasses import replace as dc_replace

    from argus_verify.ui.html_renderer import render_inspector_html
    from argus_verify.ui.markdown_renderer import render_inspector_markdown
    from argus_verify.ui.showcase import build_showcase_artifacts
    from argus_verify.ui.view_model import build_inspector_view_model

    showcase = build_showcase_artifacts()
    demo_art = showcase["demo"]
    demo_vm = build_inspector_view_model(demo_art)
    demo_html = render_inspector_html(demo_vm)
    demo_md = render_inspector_markdown(demo_vm)
    assert demo_vm.panel_sql_ledger.camt053_conservation == "USD 50000 + 0 - 29500 = 20500 (CONSERVED)"
    assert "USD 50000 + 0 - 29500 = 20500 (CONSERVED)" in demo_html
    camt_md_lines = [ln for ln in demo_md.splitlines() if ln.startswith("- `camt053_conservation`:")]
    assert len(camt_md_lines) == 1
    assert "29500" in camt_md_lines[0] and "20500" in camt_md_lines[0] and "CONSERVED" in camt_md_lines[0]
    assert "+ 0 - 0 =" not in demo_html and "+ 0 - 0 =" not in camt_md_lines[0]

    # Imbalanced camt.053 (internally_balanced=False) MUST render (BREAK), never default to (CONSERVED)
    manifest_break = json.loads(demo_art.manifest_bytes.decode("utf-8"))
    manifest_break["ledger"]["reconciliation"]["settlement_anchor"]["camt053_conservation"][0]["internally_balanced"] = False
    manifest_break["ledger"]["reconciliation"]["settlement_anchor"]["camt053_conservation"][0]["internal_balance_delta"] = "-500"
    break_art = dc_replace(demo_art, manifest_bytes=json.dumps(manifest_break).encode("utf-8"))
    vm_break = build_inspector_view_model(break_art)
    assert vm_break.panel_sql_ledger.camt053_conservation == "USD 50000 + 0 - 29500 = 20500 (BREAK)"


def test_stage4_sidecar_approve_external_cert_keys_and_visible_cli_flags(tmp_path: Path) -> None:
    """Zero-mock proof for F2b (external cert pubkey enforcement) & F4 (POST /v1/approve + visible CLI flags)."""
    import base64

    from fastapi.testclient import TestClient

    from argus_verify import (
        APPROVAL_SIG_DOMAIN,
        TypedHole,
        audit_sql_query,
        canonical_json,
        domain_sha256,
        load_csv_tables_to_readonly_sqlite,
        serialize_signature_envelope,
        verify_bundle_zip,
        write_bundle_zip,
    )
    from argus_verify.bundle import APPROVAL_DIGEST_DOMAIN
    from argus_verify.cli import main as cli_main
    from argus_verify.server import create_sidecar_app

    comp_signer = Ed25519Signer.generate()
    rev_signer = Ed25519Signer.generate()
    ext_sql_signer = Ed25519Signer.generate()
    ext_sa_signer = Ed25519Signer.generate()
    attacker_signer = Ed25519Signer.generate()
    salts_dir = tmp_path / "custodian_salts"

    # Build external SQL + SettlementAnchor certificates signed by external HSM keys != sidecar compiler key
    led_base = _structuring_ledger()
    tx_csv = (
        b"id,event_type,source_account_id,target_account_id,amount,currency,event_at,posted_at,payment_format\n"
        b"TX-V21-01,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T11:00:00Z,2026-06-15T11:00:05Z,Wire\n"
        b"TX-V21-02,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T12:00:00Z,2026-06-15T12:00:05Z,Wire\n"
        b"TX-V21-03,TRANSFER,ACCT-SRC-01,ACCT-DST-01,9500.00,USD,2026-06-15T13:00:00Z,2026-06-15T13:00:05Z,Wire\n"
    )
    conn = load_csv_tables_to_readonly_sqlite({"transactions": tx_csv})
    try:
        ext_sql_cert = audit_sql_query("SELECT * FROM transactions", conn, signer=ext_sql_signer)
        forged_sql_cert = audit_sql_query("SELECT * FROM transactions", conn, signer=attacker_signer)
    finally:
        conn.close()

    led_with_sql = CanonicalLedger.build(
        namespace="stage4_ext",
        entities=[e.model_dump() for e in led_base.entities.values()],
        accounts=[a.model_dump() for a in led_base.accounts.values()],
        relationships=[r.model_dump() for r in led_base.relationships],
        transactions=[t.model_dump() for t in led_base.transactions.values()],
        sql_certificate=ext_sql_cert,
        sql_public_key_pem=ext_sql_signer.public_key_pem(),
    )
    ext_sa_cert = prove_upstream_settlement_completeness(
        led_with_sql,
        fedwire_imads=("20260615B1Q8011C000001", "20260615B1Q8011C000002"),
        signer=ext_sa_signer,
    )
    led_with_sql.bind_settlement_anchor(ext_sa_cert, public_key_pem=ext_sa_signer.public_key_pem())

    app = create_sidecar_app(
        compiler_signer=comp_signer,
        reviewer_signer=rev_signer,
        custodian_salts_dir=salts_dir,
        sql_public_key_pem=ext_sql_signer.public_key_pem(),
        settlement_public_key_pem=ext_sa_signer.public_key_pem(),
    )
    client = TestClient(app)

    # 0. Root endpoint advertises POST /v1/approve and SettlementProveRequest rejects oversized IMAD list
    assert "POST /v1/approve" in client.get("/").json()["endpoints"]
    r_oversize = client.post(
        "/v1/settlement/prove",
        json={"ledger": led_base.to_dict(), "fedwire_imads": ["20260615B1Q8011C000001"] * 10_001},
    )
    assert r_oversize.status_code == 422

    # 1. External SQL & SettlementAnchor verification: attacker-signed cert rejected with HTTP 400 (F2b)
    import copy

    led_forged_dict = copy.deepcopy(led_with_sql.to_dict())
    led_forged_dict["reconciliation"]["sql_proof"] = forged_sql_cert.ledger_summary()
    clean_sub = ClaimIRSubmission(
        claim_ir=_clean_claim_ir(case_id="CASE-STAGE4-PLAIN"),
        contributors=("analyst_1",),
        proposer_model="claim-ir-stage4",
    )
    r_forged = client.post(
        "/v1/verify",
        json={"ledger": led_forged_dict, "claim_ir": clean_sub.model_dump(mode="json")},
    )
    assert r_forged.status_code == 400

    # require_verified_settlement_anchor=True rejects a ledger without settlement_anchor
    r_req_sa = client.post(
        "/v1/verify",
        json={
            "ledger": led_base.to_dict(),
            "claim_ir": clean_sub.model_dump(mode="json"),
            "require_verified_settlement_anchor": True,
        },
    )
    assert r_req_sa.status_code == 400

    # Authentic externally-signed SQL + SettlementAnchor compile cleanly & propagate VERIFIED to /inspector
    r_compile = client.post(
        "/v1/compile",
        json={
            "ledger": led_with_sql.to_dict(),
            "claim_ir": clean_sub.model_dump(mode="json"),
            "require_verified_sql_proof": True,
            "require_verified_settlement_anchor": True,
        },
    )
    assert r_compile.status_code == 200, r_compile.text
    comp_doc = r_compile.json()
    bid_plain = comp_doc["bundle_id"]
    assert "salts" not in comp_doc and "salts_b64" not in comp_doc
    insp_before = client.get(f"/inspector/{bid_plain}", headers={"Accept": "application/json"}).json()
    assert insp_before["audit_report"]["sql_proof_status"] == "VERIFIED"
    assert insp_before["settlement_anchor_status"] == "VERIFIED"

    # 2. POST /v1/approve Mode 1: Detached pre-signed approval (zero private key over HTTP)
    env_plain = {
        "envelope_version": "argus-approval-v1",
        "filing_status": "REVIEWED_PACKAGE_NOT_FILED",
        "bundle_id": bid_plain,
        "case_id": "CASE-STAGE4-PLAIN",
        "revision_number": 1,
        "payload_digest": comp_doc["payload_digest"],
        "ledger_digest": comp_doc["ledger_digest"],
        "policy_digest": comp_doc["policy_digest"],
        "field_merkle_root": comp_doc["field_merkle_root"],
        "decision": "APPROVED",
        "reviewer_id": "mlro_detached_01",
        "reviewed_at_utc": "2026-06-15T16:00:00+00:00",
        "material_contributors": ["analyst_1"],
        "review_note": "Detached HSM-signed MLRO approval",
    }
    env_digest = domain_sha256(APPROVAL_DIGEST_DOMAIN, canonical_json(env_plain))
    env_sig = serialize_signature_envelope(rev_signer, APPROVAL_SIG_DOMAIN, env_digest)
    # Same-key compiler reuse MUST return HTTP 403
    comp_reuse_sig = serialize_signature_envelope(comp_signer, APPROVAL_SIG_DOMAIN, env_digest)
    r_reuse = client.post(
        "/v1/approve",
        json={
            "bundle_id": bid_plain,
            "reviewer_id": "mlro_detached_01",
            "decision": "APPROVED",
            "approval_envelope": env_plain,
            "approval_signature": comp_reuse_sig,
            "reviewer_public_key_pem": comp_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert r_reuse.status_code == 403

    r_detached = client.post(
        "/v1/approve",
        json={
            "bundle_id": bid_plain,
            "reviewer_id": "mlro_detached_01",
            "decision": "APPROVED",
            "approval_envelope": env_plain,
            "approval_signature": env_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert r_detached.status_code == 200, r_detached.text
    det_doc = r_detached.json()
    assert det_doc["status"] == "APPROVED_AND_SIGNED"
    assert "salts" not in det_doc and "salts_b64" not in det_doc
    insp_after = client.get(f"/inspector/{bid_plain}", headers={"Accept": "application/json"}).json()
    assert insp_after["verdict"] == "VERIFIED_MLRO_APPROVED"

    # 3. POST /v1/approve Mode 2: Enclave TypedHole resolution -> rev+1 reseal releasing FinCEN XML (zero salts)
    hole = TypedHole(
        hole_id="HOLE-314A-01",
        hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
        section="WHY",
        summary="Off-ledger FinCEN Section 314(a) law-enforcement match requires independent MLRO sign-off.",
        required_approver_role="MLRO",
    )
    hole_ir = _clean_claim_ir(case_id="CASE-STAGE4-HOLE").model_copy(update={"typed_holes": (hole,)})
    hole_sub = ClaimIRSubmission(
        claim_ir=hole_ir,
        disposition="SAR_ESCALATION_DRAFT",
        typologies=("STRUCTURING",),
        contributors=("analyst_1",),
        proposer_model="claim-ir-stage4",
    )
    r_hole_cmp = client.post(
        "/v1/compile",
        json={"ledger": led_with_sql.to_dict(), "claim_ir": hole_sub.model_dump(mode="json")},
    )
    assert r_hole_cmp.status_code == 200, r_hole_cmp.text
    hole_doc = r_hole_cmp.json()
    assert hole_doc["fincen_xml_b64"] is None
    bid_hole = hole_doc["bundle_id"]
    assert (
        client.get(f"/inspector/{bid_hole}", headers={"Accept": "application/json"}).json()["verdict"]
        == "MLRO_HOLE_OPEN"
    )
    # Contributor self-approval MUST return HTTP 403
    r_self = client.post(
        "/v1/approve",
        json={
            "bundle_id": bid_hole,
            "reviewer_id": "analyst_1",
            "hole_resolutions": {"HOLE-314A-01": "Self approval must fail"},
        },
    )
    assert r_self.status_code == 403
    # Independent enclave MLRO approval resolves hole, reseals rev=2, releases FinCEN XML, keeps salts off HTTP
    r_resolve = client.post(
        "/v1/approve",
        json={
            "bundle_id": bid_hole,
            "reviewer_id": "mlro_enclave_02",
            "review_note": "Confirmed Section 314(a) match via FinCEN secure portal",
            "hole_resolutions": {"HOLE-314A-01": "Verified Section 314(a) request #2026-991; escalate SAR"},
        },
    )
    assert r_resolve.status_code == 200, r_resolve.text
    res_doc = r_resolve.json()
    assert res_doc["status"] == "HOLES_RESOLVED_AND_APPROVED"
    assert res_doc["revision_number"] == 2
    assert res_doc["parent_bundle_digest"] == hole_doc["payload_digest"]
    assert res_doc["fincen_xml_b64"] is not None
    assert b"EFilingBatchXML" in base64.b64decode(res_doc["fincen_xml_b64"])
    assert "salts" not in res_doc and "salts_b64" not in res_doc
    assert (salts_dir / f"{res_doc['bundle_id']}.salts.json").is_file()
    assert (
        client.get(f"/inspector/{res_doc['bundle_id']}", headers={"Accept": "application/json"}).json()["verdict"]
        == "VERIFIED_MLRO_APPROVED"
    )
    assert (
        client.get("/inspector/CASE-STAGE4-HOLE", headers={"Accept": "application/json"}).json()["verdict"]
        == "VERIFIED_MLRO_APPROVED"
    )

    # 4. Visible CLI `argus verify --prove-settlement` & `argus verify --approve-out` (zero hidden alias required!)
    led_json_path = tmp_path / "ledger.json"
    led_json_path.write_text(json.dumps(led_base.to_dict()), encoding="utf-8")
    fw_json_path = tmp_path / "imads.json"
    fw_json_path.write_text(
        json.dumps(["20260615B1Q8011C000001", "20260615B1Q8011C000002"]),
        encoding="utf-8",
    )
    comp_pem_path = tmp_path / "comp.pem"
    comp_pub_path = tmp_path / "comp.pub.pem"
    rev_pem_path = tmp_path / "rev.pem"
    rev_pub_path = tmp_path / "rev.pub.pem"
    sa_out_path = tmp_path / "settlement_anchor.json"
    comp_pem_path.write_bytes(comp_signer.private_key_pem())
    comp_pub_path.write_bytes(comp_signer.public_key_pem())
    rev_pem_path.write_bytes(rev_signer.private_key_pem())
    rev_pub_path.write_bytes(rev_signer.public_key_pem())

    rc_prove = cli_main([
        "verify",
        "--ledger",
        str(led_json_path),
        "--fedwire-imads",
        str(fw_json_path),
        "--key",
        str(comp_pem_path),
        "--prove-settlement",
        str(sa_out_path),
    ])
    assert rc_prove == 0 and sa_out_path.is_file()
    rc_check_sa = cli_main([
        "verify",
        str(sa_out_path),
        "--settlement-pub",
        str(comp_pub_path),
    ])
    assert rc_check_sa == 0

    # Visible CLI TypedHole resolution via `argus verify --bundle ... --approve-out ... --resolve-hole ...`
    hole_prop, _ = compile_claim_ir_submission_to_proposal(hole_sub, led_base)
    hole_bundle = compile_signed_bundle(hole_prop, led_base, comp_signer)
    hole_zip = tmp_path / "hole_cli.zip"
    approved_zip = tmp_path / "hole_cli_approved.zip"
    write_bundle_zip(hole_bundle, hole_zip)
    rc_approve = cli_main([
        "verify",
        "--bundle",
        str(hole_zip),
        "--reviewer-id",
        "mlro_cli_01",
        "--key",
        str(rev_pem_path),
        "--compiler-key",
        str(comp_pem_path),
        "--resolve-hole",
        "HOLE-314A-01=Confirmed 314(a) referral on CLI",
        "--approve-out",
        str(approved_zip),
    ])
    assert rc_approve == 0 and approved_zip.is_file()
    audit_cli = verify_bundle_zip(
        approved_zip,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        reviewer_public_key_pem=rev_signer.public_key_pem(),
        require_approval=True,
    )
    assert audit_cli.verified is True
    assert audit_cli.fincen_xml_status == "VERIFIED"


def test_stage4_approval_cli_crypto_and_settlement_edge_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Zero-mock branch coverage for Stage 1-4 server, CLI, crypto, view-model, and pi_SETTLE error paths."""
    import base64
    import sqlite3

    from fastapi.testclient import TestClient

    from argus_verify import (
        APPROVAL_SIG_DOMAIN,
        BUNDLE_SIG_DOMAIN,
        HYBRID_PQC_ALGORITHM,
        TypedHole,
        canonical_json,
        domain_sha256,
        load_csv_tables_to_readonly_sqlite,
        serialize_signature_envelope,
        validate_signature_envelope_structure,
        write_bundle_zip,
    )
    from argus_verify.bundle import APPROVAL_DIGEST_DOMAIN
    from argus_verify.cli import main as cli_main
    from argus_verify.server import _load_public_key_pem_from_env, create_sidecar_app
    from argus_verify.ui.view_model import InspectorBundleStore, build_inspector_view_model

    comp_signer = Ed25519Signer.generate()
    rev_signer = Ed25519Signer.generate()
    ext_pub_file = tmp_path / "ext_pub.pem"
    ext_pub_file.write_bytes(rev_signer.public_key_pem())

    # 1. server._load_public_key_pem_from_env inline, file, missing path, and private-key rejection
    monkeypatch.setenv("ARGUS_TEST_PUB_ENV", rev_signer.public_key_pem().decode("utf-8"))
    assert _load_public_key_pem_from_env("ARGUS_TEST_PUB_ENV") is not None
    monkeypatch.setenv("ARGUS_TEST_PUB_ENV", str(ext_pub_file))
    assert _load_public_key_pem_from_env("ARGUS_TEST_PUB_ENV") == rev_signer.public_key_pem()
    monkeypatch.setenv("ARGUS_TEST_PUB_ENV", str(tmp_path / "does_not_exist.pem"))
    with pytest.raises(ValueError, match="existing file path"):
        _load_public_key_pem_from_env("ARGUS_TEST_PUB_ENV")
    monkeypatch.setenv("ARGUS_TEST_PUB_ENV", rev_signer.private_key_pem().decode("utf-8"))
    with pytest.raises(ValueError, match="malformed or forbidden"):
        _load_public_key_pem_from_env("ARGUS_TEST_PUB_ENV")
    monkeypatch.delenv("ARGUS_TEST_PUB_ENV", raising=False)

    # 2. Sidecar /v1/approve raw-bundle mode, plain enclave mode, CHANGES_REQUESTED, & all 400/403/404 paths
    led = _structuring_ledger()
    app_no_rev = create_sidecar_app(compiler_signer=comp_signer)
    c_nr = TestClient(app_no_rev)

    plain_sub = ClaimIRSubmission(
        claim_ir=_clean_claim_ir(case_id="CASE-EDGE-PLAIN"),
        disposition="SAR_ESCALATION_DRAFT",
        typologies=("STRUCTURING",),
        contributors=("analyst_edge",),
        proposer_model="claim-ir-edge",
    )
    # Explicit sql_public_key_pem / settlement_public_key_pem without cert -> 400; require_verified_sql_proof -> 400
    assert c_nr.post(
        "/v1/verify",
        json={
            "ledger": led.to_dict(),
            "claim_ir": plain_sub.model_dump(mode="json"),
            "sql_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/verify",
        json={
            "ledger": led.to_dict(),
            "claim_ir": plain_sub.model_dump(mode="json"),
            "settlement_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/verify",
        json={
            "ledger": led.to_dict(),
            "claim_ir": plain_sub.model_dump(mode="json"),
            "require_verified_sql_proof": True,
        },
    ).status_code == 400

    comp_doc = c_nr.post(
        "/v1/compile",
        json={"ledger": led.to_dict(), "claim_ir": plain_sub.model_dump(mode="json")},
    ).json()
    bid = comp_doc["bundle_id"]

    # Validation edges on /v1/approve
    assert c_nr.post("/v1/approve", json={"reviewer_id": "mlro_e"}).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={"bundle_id": bid, "narrative_b64": comp_doc["narrative_b64"], "reviewer_id": "mlro_e"},
    ).status_code == 400
    assert c_nr.post("/v1/approve", json={"bundle_id": "nonexistent-bundle-id", "reviewer_id": "mlro_e"}).status_code == 404
    assert c_nr.post("/v1/approve", json={"bundle_id": "../escape", "reviewer_id": "mlro_e"}).status_code == 400
    assert c_nr.post("/v1/approve", json={"narrative_b64": comp_doc["narrative_b64"], "reviewer_id": "mlro_e"}).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "narrative_b64": "!!!bad-b64!!!",
            "manifest_b64": comp_doc["manifest_b64"],
            "signatures_b64": comp_doc["signatures_b64"],
            "reviewer_id": "mlro_e",
        },
    ).status_code == 400
    # No signer configured & no pre-signed envelope -> 400
    assert c_nr.post("/v1/approve", json={"bundle_id": bid, "reviewer_id": "mlro_e"}).status_code == 400
    # Partial pre-signed -> 400; both pre-signed & private key -> 400
    assert c_nr.post(
        "/v1/approve",
        json={"bundle_id": bid, "reviewer_id": "mlro_e", "approval_envelope": {}},
    ).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro_e",
            "approval_envelope": {},
            "reviewer_private_key_pem": rev_signer.private_key_pem().decode("utf-8"),
        },
    ).status_code == 400

    # Detached pre-signed error branches + valid CHANGES_REQUESTED
    env_cr = {
        "envelope_version": "argus-approval-v1",
        "filing_status": "REVIEWED_PACKAGE_NOT_FILED",
        "bundle_id": bid,
        "case_id": "CASE-EDGE-PLAIN",
        "revision_number": 1,
        "payload_digest": comp_doc["payload_digest"],
        "ledger_digest": comp_doc["ledger_digest"],
        "policy_digest": comp_doc["policy_digest"],
        "field_merkle_root": comp_doc["field_merkle_root"],
        "decision": "CHANGES_REQUESTED",
        "reviewer_id": "mlro_detached_edge",
        "reviewed_at_utc": "2026-06-15T16:15:00+00:00",
        "material_contributors": ["analyst_edge"],
        "review_note": "Clarify counterparty beneficiary",
    }
    env_cr_dig = domain_sha256(APPROVAL_DIGEST_DOMAIN, canonical_json(env_cr))
    env_cr_sig = serialize_signature_envelope(rev_signer, APPROVAL_SIG_DOMAIN, env_cr_dig)
    # hole_resolutions with pre-signed -> 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro_detached_edge",
            "decision": "CHANGES_REQUESTED",
            "hole_resolutions": {"H1": "x"},
            "approval_envelope": env_cr,
            "approval_signature": env_cr_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    # mismatched reviewer_id / decision / payload_digest / signature -> 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "other_mlro",
            "decision": "CHANGES_REQUESTED",
            "approval_envelope": env_cr,
            "approval_signature": env_cr_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro_detached_edge",
            "decision": "APPROVED",
            "approval_envelope": env_cr,
            "approval_signature": env_cr_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro_detached_edge",
            "decision": "CHANGES_REQUESTED",
            "approval_envelope": dict(env_cr, payload_digest="0" * 64),
            "approval_signature": env_cr_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro_detached_edge",
            "decision": "CHANGES_REQUESTED",
            "approval_envelope": env_cr,
            "approval_signature": dict(env_cr_sig, signature_b64="A" * 86 + "=="),
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    # Valid detached CHANGES_REQUESTED -> 200
    r_cr = c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro_detached_edge",
            "decision": "CHANGES_REQUESTED",
            "approval_envelope": env_cr,
            "approval_signature": env_cr_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    )
    assert r_cr.status_code == 200 and r_cr.json()["decision"] == "CHANGES_REQUESTED"

    # Raw-bundle Mode 2 plain approval with request reviewer_private_key_pem -> 200 + compiler reuse -> 403
    r_raw_reuse = c_nr.post(
        "/v1/approve",
        json={
            "narrative_b64": comp_doc["narrative_b64"],
            "manifest_b64": comp_doc["manifest_b64"],
            "signatures_b64": comp_doc["signatures_b64"],
            "audit_receipt_b64": comp_doc["audit_receipt_b64"],
            "fincen_xml_b64": comp_doc["fincen_xml_b64"],
            "scitt_cose_receipt_b64": comp_doc["scitt_cose_receipt_b64"],
            "scitt_statement_b64": comp_doc["scitt_statement_b64"],
            "reviewer_id": "mlro_raw_plain",
            "reviewer_private_key_pem": comp_signer.private_key_pem().decode("utf-8"),
        },
    )
    assert r_raw_reuse.status_code == 403
    r_raw_ok = c_nr.post(
        "/v1/approve",
        json={
            "narrative_b64": comp_doc["narrative_b64"],
            "manifest_b64": comp_doc["manifest_b64"],
            "signatures_b64": comp_doc["signatures_b64"],
            "audit_receipt_b64": comp_doc["audit_receipt_b64"],
            "fincen_xml_b64": comp_doc["fincen_xml_b64"],
            "scitt_cose_receipt_b64": comp_doc["scitt_cose_receipt_b64"],
            "scitt_statement_b64": comp_doc["scitt_statement_b64"],
            "reviewer_id": "mlro_raw_plain",
            "review_note": "Raw bundle plain sign-off",
            "reviewer_private_key_pem": rev_signer.private_key_pem().decode("utf-8"),
        },
    )
    assert r_raw_ok.status_code == 200, r_raw_ok.text
    assert r_raw_ok.json()["status"] == "APPROVED_AND_SIGNED"

    # Hole-open rejection branches on /v1/approve (detached APPROVED -> 400, hole_resolutions + CHANGES_REQUESTED -> 400, plain enclave -> 400)
    hole = TypedHole(
        hole_id="HOLE-EDGE-01",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger review required.",
        required_approver_role="MLRO",
    )
    hole_sub = ClaimIRSubmission(
        claim_ir=_clean_claim_ir(case_id="CASE-EDGE-HOLE").model_copy(update={"typed_holes": (hole,)}),
        disposition="SAR_ESCALATION_DRAFT",
        typologies=("STRUCTURING",),
        contributors=("analyst_edge",),
        proposer_model="claim-ir-edge",
    )
    h_doc = c_nr.post("/v1/compile", json={"ledger": led.to_dict(), "claim_ir": hole_sub.model_dump(mode="json")}).json()
    h_bid = h_doc["bundle_id"]
    h_env = dict(
        env_cr,
        bundle_id=h_bid,
        case_id="CASE-EDGE-HOLE",
        payload_digest=h_doc["payload_digest"],
        field_merkle_root=h_doc["field_merkle_root"],
        decision="APPROVED",
    )
    h_dig = domain_sha256(APPROVAL_DIGEST_DOMAIN, canonical_json(h_env))
    h_sig = serialize_signature_envelope(rev_signer, APPROVAL_SIG_DOMAIN, h_dig)
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": h_bid,
            "reviewer_id": "mlro_detached_edge",
            "decision": "APPROVED",
            "approval_envelope": h_env,
            "approval_signature": h_sig,
            "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": h_bid,
            "reviewer_id": "mlro_enclave_edge",
            "decision": "CHANGES_REQUESTED",
            "hole_resolutions": {"HOLE-EDGE-01": "nope"},
            "reviewer_private_key_pem": rev_signer.private_key_pem().decode("utf-8"),
        },
    ).status_code == 400
    assert c_nr.post(
        "/v1/approve",
        json={
            "bundle_id": h_bid,
            "reviewer_id": "mlro_enclave_edge",
            "decision": "APPROVED",
            "reviewer_private_key_pem": rev_signer.private_key_pem().decode("utf-8"),
        },
    ).status_code == 400

    # 3. Visible CLI --prove-settlement & --approve-out error + multi-rail + warehouse branches
    led_p = tmp_path / "edge_led.json"
    led_p.write_text(json.dumps(led.to_dict()), encoding="utf-8")
    comp_pem = tmp_path / "c.pem"
    rev_pem = tmp_path / "r.pem"
    comp_pem.write_bytes(comp_signer.private_key_pem())
    rev_pem.write_bytes(rev_signer.private_key_pem())

    assert cli_main(["verify", "--prove-settlement", "-"]) == 2
    assert cli_main(["verify", "--ledger", str(led_p), "--prove-settlement", "-"]) == 2
    assert cli_main(["verify", "--approve-out", str(tmp_path / "x.zip")]) == 2

    # Multi-rail --prove-settlement with camt053 + pacs008 + fedwire window dict + evm_anchors + SQLite warehouse
    camt_p = tmp_path / "camt.xml"
    camt_p.write_bytes(
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        b"<GrpHdr><MsgId>ST-E</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
        b"<Stmt><Id>S-E</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
        b"<Acct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        b'<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">50000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">40500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
        b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-01</TxId><ClrSysRef>20260615B1Q8011C000001</ClrSysRef></Refs></TxDtls></NtryDtls></Ntry>"
        b"</Stmt></BkToCstmrStmt></Document>"
    )
    fw_obj_p = tmp_path / "fw_obj.json"
    fw_obj_p.write_text(
        json.dumps({
            "imads": ["20260615B1Q8011C000001"],
            "expected_windows": [{"cycle_date_yyyymmdd": "20260615", "endpoint_id": "B1Q8011C", "start_seq": 1, "end_seq": 1}],
        }),
        encoding="utf-8",
    )
    wh_db = tmp_path / "wh.sqlite"
    wconn = sqlite3.connect(wh_db)
    wconn.execute("CREATE TABLE transactions (id TEXT, source_account_id TEXT, target_account_id TEXT, amount TEXT, currency TEXT)")
    wconn.execute("INSERT INTO transactions VALUES ('TX-V21-01', 'ACCT-SRC-01', 'ACCT-DST-01', '9500.00', 'USD')")
    wconn.commit()
    wconn.close()
    assert cli_main([
        "verify",
        "--ledger", str(led_p),
        "--camt053", str(camt_p),
        "--fedwire-imads", str(fw_obj_p),
        "--warehouse", str(wh_db),
        "--prove-settlement", "-",
    ]) == 0

    # Plain --approve-out + validation rc=2 branches
    plain_prop, _ = compile_claim_ir_submission_to_proposal(plain_sub, led)
    plain_zip = tmp_path / "plain.zip"
    plain_app = tmp_path / "plain_app.zip"
    write_bundle_zip(compile_signed_bundle(plain_prop, led, comp_signer), plain_zip)
    assert cli_main(["verify", "--bundle", str(plain_zip), "--approve-out", str(plain_app)]) == 2
    assert cli_main([
        "verify", "--bundle", str(plain_zip), "--reviewer-id", "mlro_p", "--key", str(rev_pem),
        "--decision", "CHANGES_REQUESTED", "--resolve-hole", "H1=r", "--approve-out", str(plain_app),
    ]) == 2
    assert cli_main([
        "verify", "--bundle", str(plain_zip), "--reviewer-id", "mlro_p", "--key", str(rev_pem),
        "--resolve-hole", "H1=r", "--approve-out", str(plain_app),
    ]) == 2
    assert cli_main([
        "verify", "--bundle", str(plain_zip), "--reviewer-id", "mlro_p", "--key", str(rev_pem),
        "--compiler-key", str(comp_pem), "--resolve-hole", "BAD_NO_EQ", "--approve-out", str(plain_app),
    ]) == 2
    assert cli_main([
        "verify", "--bundle", str(plain_zip), "--reviewer-id", "mlro_p", "--key", str(rev_pem),
        "--compiler-key", str(comp_pem), "--resolve-hole", "H1=r", "--log-file", str(tmp_path / "l.jsonl"),
        "--approve-out", str(plain_app),
    ]) == 2
    assert cli_main([
        "verify", "--bundle", str(plain_zip), "--reviewer-id", "mlro_p", "--key", str(rev_pem),
        "--approve-out", str(plain_app),
    ]) == 0 and plain_app.is_file()

    # 4. crypto.validate_signature_envelope_structure hybrid & non-mapping edges
    from typing import cast

    d64 = "a" * 64
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, cast(Any, "not-a-dict"))[0] is False
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, "short", {})[0] is False
    bad_hyb_base = {
        "algorithm": HYBRID_PQC_ALGORITHM,
        "key_id": "hybrid-ed25519-mldsa65:1234567890abcdef",
        "domain": BUNDLE_SIG_DOMAIN.decode("ascii"),
        "signed_digest": d64,
        "ed25519_key_id": "ed25519:1234567890abcdef",
        "ed25519_signature_b64": base64.urlsafe_b64encode(b"\x01" * 64).decode("ascii"),
        "mldsa65_signature_b64": base64.urlsafe_b64encode(b"\x02" * 3309).decode("ascii"),
    }
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, bad_hyb_base) == (True, None)
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, {"algorithm": HYBRID_PQC_ALGORITHM})[0] is False
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, dict(bad_hyb_base, domain="wrong"))[0] is False
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, dict(bad_hyb_base, signed_digest="0" * 64))[0] is False
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, dict(bad_hyb_base, ed25519_signature_b64="AAAA"))[0] is False
    assert validate_signature_envelope_structure(BUNDLE_SIG_DOMAIN, d64, dict(bad_hyb_base, mldsa65_signature_b64="AAAA"))[0] is False

    # 5. settlement_anchor CRDT polarity, warehouse target_account_id, EVM log_index/from_address, & IMAD budget edges
    camt_crdt = parse_iso20022_camt053(
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt>'
        b"<GrpHdr><MsgId>ST-CR</MsgId><CreDtTm>2026-06-15T18:00:00Z</CreDtTm></GrpHdr>"
        b"<Stmt><Id>S-CR</Id><CreDtTm>2026-06-15T18:00:00Z</CreDtTm>"
        b"<Acct><Id><Othr><Id>ACCT-SRC-01</Id></Othr></Id><Ccy>USD</Ccy></Acct>"
        b'<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">50000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">59500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>'
        b'<Ntry><Amt Ccy="USD">9500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-06-15</Dt></BookgDt>'
        b"<NtryDtls><TxDtls><Refs><TxId>TX-V21-01</TxId></Refs></TxDtls></NtryDtls></Ntry>"
        b"</Stmt></BkToCstmrStmt></Document>"
    )
    wh_dst_bad = load_csv_tables_to_readonly_sqlite({
        "transactions": b"id,source_account_id,target_account_id,amount,currency\nTX-V21-01,ACCT-SRC-01,ACCT-WRONG,9500.00,USD\n"
    })
    try:
        sa_crdt = prove_upstream_settlement_completeness(led, camt053_statements=(camt_crdt,), warehouse_conn=wh_dst_bad)
    finally:
        wh_dst_bad.close()
    assert sa_crdt.status == "FAILED"
    assert sum(1 for v in sa_crdt.violations if v.code == "UPSTREAM_COUNTERPARTY_OR_DIRECTION_MUTATED") >= 2
    with pytest.raises(SettlementAnchorError, match="max_materialized_gaps"):
        audit_fedwire_imad_continuity(["20260615B1Q8011C000001"], max_materialized_gaps=0)

    # 6. InspectorBundleStore.get_artifact by case_id & view_model camt053 fallback keys
    store = InspectorBundleStore(compiler_public_key_pem=comp_signer.public_key_pem())
    b_compiled = compile_signed_bundle(plain_prop, led, comp_signer)
    store.put_compiled_bundle(b_compiled, compiler_public_key_pem=comp_signer.public_key_pem())
    assert store.get_artifact("CASE-EDGE-PLAIN") is not None
    assert store.get_artifact("missing-case-id") is None
    art = store.get_artifact(b_compiled.bundle_id)
    assert art is not None
    from dataclasses import replace as dc_replace
    m_fb = json.loads(art.manifest_bytes.decode("utf-8"))
    m_fb["ledger"]["reconciliation"]["settlement_anchor"] = {
        "camt053_conservation": [
            {"currency": "USD", "opening": "100", "credits": "0", "debits": "0", "closing": "100", "conserved": True},
            {"currency": "USD", "opening": "100", "credits": "0", "debits": "0", "closing": "100", "internal_balance_delta": "0"},
            {"currency": "USD", "opening": "100", "credits": "0", "debits": "0", "closing": "100"},
        ]
    }
    vm_fb = build_inspector_view_model(dc_replace(art, manifest_bytes=json.dumps(m_fb).encode("utf-8")))
    assert "(CONSERVED)" in (vm_fb.panel_sql_ledger.camt053_conservation or "")
    assert "(BREAK)" in (vm_fb.panel_sql_ledger.camt053_conservation or "")






