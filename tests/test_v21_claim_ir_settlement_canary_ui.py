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
from argus_verify.canary import run_canary_evaluation, wilson_score_interval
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
from argus_verify.crypto import Ed25519Signer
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
    ProposedInvestigation,
    SumByCurrencyClaim,
    TemporalOwnershipClaim,
)
from argus_verify.prose_ast import scan_unicode_smuggling
from argus_verify.replay import HistoricalCohortCase, replay_historical_cohort
from argus_verify.server import create_sidecar_app
from argus_verify.settlement_anchor import (
    ERC20_TRANSFER_TOPIC0,
    EvmBlockAnchor,
    EvmReceiptInclusionProof,
    FedwireSequenceWindow,
    SettlementAnchorError,
    audit_fedwire_imad_continuity,
    build_evm_receipt_mpt_and_proof,
    encode_eip2718_erc20_transfer_receipt,
    keccak256,
    prove_upstream_settlement_completeness,
    rlp_decode,
    rlp_encode,
    verify_evm_receipt_mpt_proof,
    verify_settlement_anchor_signature,
)
from argus_verify.sql_proof import load_csv_tables_to_readonly_sqlite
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
    assert rep.total_cases == 64
    assert rep.benign_total == 44 and rep.adversarial_total == 20
    assert rep.true_negatives == 44 and rep.true_positives == 20
    assert rep.false_rejections == 0 and rep.false_acceptances == 0
    assert rep.matthews_corrcoef == "1.0000"
    assert len(rep.slice_summaries) == 10
    assert len(rep.report_digest) == 64

    # Exact closed-form Wilson interval check
    lo, hi = wilson_score_interval(0, 44)
    assert lo == "0.0000" and float(hi) < 0.09
    assert rep.frr_wilson_95 == (lo, hi)

    # Confirm gate_passed expression rejects non-zero FP/FN in source (direct check for M202)
    canary_src = (REPO_ROOT / "argus_verify" / "canary.py").read_text(encoding="utf-8")
    assert "gate_passed=(fp == 0 and fn == 0)" in canary_src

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
    assert out_j["gate_passed"] is True and out_j["total_cases"] == 64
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
