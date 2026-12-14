"""v3.0 System-of-Truth Durability, Crash Consistency, Idempotency, Concurrency & O(log N) Merkle Proof Suite.

Zero `unittest.mock`: proves every failure mode by causing it against real filesystems, real OS
subprocesses, real fault-injecting LogStore/Signer doubles, and Hypothesis Differential Randomized
Testing (DRT) against reference RFC 9162 functions. Covers compliance mutants M311–M318.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from argus_verify.bundle import (
    RECEIPT_DIGEST_DOMAIN,
    build_bundle_quorum_bytes,
    compile_signed_bundle,
    read_hardened_bundle_zip,
    resolve_typed_holes_and_reseal,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import (
    AtomicWriteConflictError,
    atomic_write_bytes,
    canonical_digest,
    canonical_json,
)
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
    compile_faq4_no_sar_clearance,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.dossier import (
    compile_mrm_examination_dossier,
    export_mrm_examination_dossier,
    verify_mrm_examination_dossier,
)
from argus_verify.federation import (
    FederationEquivocationError,
    SCITTWitness,
    VerifiableSupersessionIndex,
    build_verifiable_supersession_index,
    export_c2sp_tiles,
    verify_c2sp_tile_inclusion,
    verify_verifiable_supersession_index,
)
from argus_verify.kms import KMSError
from argus_verify.ledger import CanonicalLedger
from argus_verify.mcp_server import ArgusMCPServer
from argus_verify.policy import us_bsa_institutional_policy_pack
from argus_verify.queue_completeness import (
    REQUIRED_QUEUE_DISCLOSURE_FIELDS,
    AlertQueueEntry,
    AlertQueueManifest,
    QueueCaseProofEntry,
    prove_alert_queue_completeness,
)
from argus_verify.selective_disclosure import (
    CryptoShreddingCertificate,
    CustodianVaultManager,
    PrematureCryptoShredError,
    SaltedClaimTree,
    create_selective_disclosure,
    sign_legal_hold_record,
    verify_crypto_shredding_certificate,
    verify_legal_hold_record,
    verify_selective_disclosure,
)
from argus_verify.server import (
    CustodianSaltConflictError,
    _IdempotencyJournal,
    _RuntimeTelemetry,
    _write_custodian_salts_atomic,
    create_sidecar_app,
)
from argus_verify.transparency import (
    InclusionProof,
    JsonlFileLogStore,
    MemoryLogStore,
    TornLogRecordError,
    TransparencyError,
    TransparencyLog,
    build_consistency_path,
    build_inclusion_path,
    compute_merkle_root,
    merkle_leaf_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from argus_verify.trust_root import InstitutionalTrustRoot, KeyGovernanceRecord

REPO_ROOT = Path(__file__).resolve().parent.parent


def _clean_benign_ledger(namespace: str = "sot_benign") -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace=namespace,
        entities=[{"id": "ENT-1", "name": "Alice Bakery LLC", "entity_type": "PERSON", "country": "US"}],
        accounts=[{"id": "ACC-1", "account_type": "CHECKING", "currency": "USD", "bank_id": "BANK-1"}],
        relationships=[{
            "id": "REL-1",
            "entity_id": "ENT-1",
            "account_id": "ACC-1",
            "role": "OWNER",
            "valid_from": "2025-01-01T00:00:00Z",
        }],
        transactions=[{
            "id": "TX-1",
            "event_type": "TRANSFER",
            "source_account_id": "ACC-1",
            "target_account_id": "ACC-1",
            "amount": "125.00",
            "currency": "USD",
            "event_at": "2026-06-15T10:00:00Z",
            "posted_at": "2026-06-15T10:00:00Z",
            "status": "POSTED",
        }],
    )


def _hole_open_sar_ledger_and_proposal() -> tuple[CanonicalLedger, Any]:
    ledger = CanonicalLedger.build(
        namespace="sot_hole_open",
        entities=[
            {"id": "ENT-S", "name": "Apex Shell Corp", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-C", "name": "Harbor Front LLC", "entity_type": "BUSINESS", "country": "US"},
        ],
        accounts=[
            {"id": "ACC-S", "account_type": "CHECKING", "currency": "USD", "bank_id": "BANK-A"},
            {"id": "ACC-C", "account_type": "CHECKING", "currency": "USD", "bank_id": "BANK-B"},
        ],
        relationships=[
            {"id": "REL-S", "entity_id": "ENT-S", "account_id": "ACC-S", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "REL-C", "entity_id": "ENT-C", "account_id": "ACC-C", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-101",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACC-S",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-15T09:00:00Z",
                "posted_at": "2026-06-15T09:00:00Z",
                "status": "POSTED",
            },
            {
                "id": "TX-102",
                "event_type": "CASH_DEPOSIT",
                "source_account_id": None,
                "target_account_id": "ACC-S",
                "amount": "9600.00",
                "currency": "USD",
                "event_at": "2026-06-15T12:00:00Z",
                "posted_at": "2026-06-15T12:00:00Z",
                "status": "POSTED",
            },
        ],
    )
    ir = ClaimIR(
        case_id="CASE-SOT-HOLE-01",
        subject_id="ENT-S",
        event_legs=(
            EventLegBinding(binding_id="LEG-1", section="WHAT", event_id="TX-101"),
            EventLegBinding(binding_id="LEG-2", section="WHAT", event_id="TX-102"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-1",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-101", "TX-102"),
            ),
        ),
        typed_holes=(
            TypedHole(
                hole_id="HOLE-SOT-1",
                hole_kind="QUALITATIVE_SUSPICION_OVERRIDE",
                section="WHY",
                summary="Independent MLRO review required to confirm structuring intent.",
                required_approver_role="MLRO",
                statutory_basis="31 CFR 1020.320",
            ),
        ),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="deterministic-test",
    )
    return ledger, prop


# ── M311: HTTP Sidecar Stratum-S0 Strict-JSON Boundary ───────────────────────


def test_m311_sidecar_http_strict_json_blocks_dup_keys_floats_nan_and_nuls() -> None:
    """Kill M311: /v1/* HTTP routes enforce Stratum-S0 loads_strict_json (HTTP 400 STRICT_JSON_VIOLATION)."""
    app = create_sidecar_app()
    client = TestClient(app)

    # 1. Duplicate JSON object key rejected
    dup_body = (
        '{"sql":"SELECT id, amount, currency FROM tx",'
        '"sql":"SELECT id, amount, currency FROM tx",'
        '"tables":{"tx":[{"id":"t1","amount":"9500.00","currency":"USD"}]},'
        '"sign":false}'
    )
    r_dup = client.post("/v1/sql/audit", content=dup_body, headers={"Content-Type": "application/json"})
    assert r_dup.status_code == 400
    assert r_dup.json()["error_code"] == "STRICT_JSON_VIOLATION"
    assert "Duplicate JSON object key" in r_dup.json()["detail"]
    assert r_dup.headers.get("x-request-id")

    # 2. Binary IEEE-754 float rejected
    float_body = (
        '{"sql":"SELECT id, amount, currency FROM tx",'
        '"tables":{"tx":[{"id":"t1","amount":9500.10,"currency":"USD"}]},'
        '"sign":false}'
    )
    r_flt = client.post("/v1/sql/audit", content=float_body, headers={"Content-Type": "application/json"})
    assert r_flt.status_code == 400
    assert r_flt.json()["error_code"] == "STRICT_JSON_VIOLATION"
    assert "IEEE-754" in r_flt.json()["detail"]

    # 3. NaN constant & NUL byte rejected
    r_nan = client.post(
        "/v1/transparency/append",
        content='{"leaf_payload":{"v":NaN}}',
        headers={"Content-Type": "application/json"},
    )
    assert r_nan.status_code == 400 and r_nan.json()["error_code"] == "STRICT_JSON_VIOLATION"

    r_nul = client.post(
        "/v1/transparency/append",
        content=b'{"leaf_payload":{"v":"ok\x00"}}',
        headers={"Content-Type": "application/json"},
    )
    assert r_nul.status_code == 400 and r_nul.json()["error_code"] == "STRICT_JSON_VIOLATION"

    # 4. Valid canonical decimal string payload succeeds & telemetry records 4 strict_json_rejections
    clean_body = (
        '{"sql":"SELECT id, amount, currency FROM tx",'
        '"tables":{"tx":[{"id":"t1","amount":"9500.00","currency":"USD"}]},'
        '"sign":false}'
    )
    r_ok = client.post("/v1/sql/audit", content=clean_body, headers={"Content-Type": "application/json"})
    assert r_ok.status_code == 200
    tel = client.get("/v1/telemetry/runtime").json()
    assert tel["strict_json_rejections"] >= 4


# ── M312: Write-Once Custodian Salt Guard & Deterministic Salt Seed ──────────


def test_m312_write_once_custodian_vault_blocks_retry_salt_clobber_and_preserves_leaf0(tmp_path: Path) -> None:
    """Kill M312: retrying same bundle_id with fresh random salts fails closed BEFORE SCITT append, preserving leaf #0."""
    vault = tmp_path / "vault"
    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("m312-log", signer, store=JsonlFileLogStore(tmp_path / "m312.jsonl"))
    ledger = _clean_benign_ledger()
    prop, _ = compile_faq4_no_sar_clearance("CASE-M312-1", "ENT-1", ledger)
    fixed_ts = "2026-06-15T12:00:00+00:00"

    def seal_cb(bid: str, sb: bytes) -> None:
        _write_custodian_salts_atomic(vault, bid, sb)

    b1 = compile_signed_bundle(
        prop, ledger, signer, transparency_log=tlog, compiled_at_utc=fixed_ts, on_salts_sealed=seal_cb
    )
    assert tlog.tree_size == 1

    # Direct second call with same compiled_at_utc produces same bundle_id with fresh random salts -> MUST fail closed!
    with pytest.raises(CustodianSaltConflictError, match="refusing to overwrite"):
        compile_signed_bundle(
            prop, ledger, signer, transparency_log=tlog, compiled_at_utc=fixed_ts, on_salts_sealed=seal_cb
        )
    # Leaf #1 was NEVER appended and vault still unlocks leaf #0!
    assert tlog.tree_size == 1
    persisted = SaltedClaimTree.from_salts_dict(json.loads((vault / f"{b1.bundle_id}.salts.json").read_text("utf-8")))
    assert b1.scitt_inclusion_proof is not None
    sd = create_selective_disclosure(
        b1.bundle_id,
        persisted,
        ["case_id"],
        scitt_leaf_payload=b1.audit_receipt,
        scitt_inclusion_proof=b1.scitt_inclusion_proof,
    )
    ok_sd, errs_sd = verify_selective_disclosure(sd, log_public_key_pem=signer.public_key_pem())
    assert ok_sd and errs_sd == []

    # Idempotent identical-bytes re-write succeeds as no-op, and deterministic salt_seed reproduces identical roots
    assert _write_custodian_salts_atomic(vault, b1.bundle_id, b1.salts_bytes) == vault / f"{b1.bundle_id}.salts.json"
    seed = b"0123456789abcdef0123456789abcdef"
    t1 = SaltedClaimTree.build({"case_id": "C1", "status": "PASSED"}, salt_seed=seed)
    t2 = SaltedClaimTree.build({"case_id": "C1", "status": "PASSED"}, salt_seed=seed)
    assert t1.field_merkle_root == t2.field_merkle_root


# ── M313: HTTP & MCP Idempotency, Cold-Restart Convergence & Approval CAS ────


def test_m313_http_and_mcp_idempotency_replay_conflict_restart_and_approval_cas(tmp_path: Path) -> None:
    """Kill M313: Idempotency-Key replays exact receipt across restarts, 409 on payload conflict & approval CAS."""
    comp_signer = Ed25519Signer.generate()
    rev_signer = Ed25519Signer.generate()
    wit_signer = Ed25519Signer.generate()
    log_path = tmp_path / "scitt.jsonl"
    vault_dir = tmp_path / "vault"
    bundle_dir = tmp_path / "bundles"
    ledger, prop = _hole_open_sar_ledger_and_proposal()

    def _new_client() -> TestClient:
        tlog = TransparencyLog("sot-log", comp_signer, store=JsonlFileLogStore(log_path))
        app = create_sidecar_app(
            compiler_signer=comp_signer,
            reviewer_signer=rev_signer,
            transparency_log=tlog,
            custodian_salts_dir=vault_dir,
            bundle_store_dir=bundle_dir,
        )
        return TestClient(app)

    c1 = _new_client()
    compile_req = {
        "ledger": ledger.to_dict(),
        "proposal": prop.model_dump(mode="json"),
        "compiled_at_utc": "2026-06-15T14:00:00Z",
    }
    # 1. First /v1/compile with Idempotency-Key
    r1 = c1.post("/v1/compile", json=compile_req, headers={"Idempotency-Key": "idem-compile-001"})
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    bid_rev1 = d1["bundle_id"]
    assert JsonlFileLogStore(log_path).entry_count() == 1
    assert (bundle_dir / f"{bid_rev1}.zip").is_file()
    assert (vault_dir / f"{bid_rev1}.salts.json").is_file()

    # 2. Duplicate retry with identical key + payload -> exact cached receipt, X-Idempotent-Replay: true, tree_size still 1
    r2 = c1.post("/v1/compile", json=compile_req, headers={"Idempotency-Key": "idem-compile-001"})
    assert r2.status_code == 200
    assert r2.headers.get("x-idempotent-replay") == "true"
    assert r2.json()["bundle_id"] == bid_rev1
    assert r2.json()["field_merkle_root"] == d1["field_merkle_root"]
    assert JsonlFileLogStore(log_path).entry_count() == 1

    # 3. Conflicting payload under same Idempotency-Key -> HTTP 409 IDEMPOTENCY_KEY_PAYLOAD_CONFLICT
    conflict_req = {**compile_req, "compiled_at_utc": "2026-06-15T15:00:00Z"}
    r_conf = c1.post("/v1/compile", json=conflict_req, headers={"Idempotency-Key": "idem-compile-001"})
    assert r_conf.status_code == 409
    assert r_conf.json()["error_code"] == "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"

    # 4. Simulated cold restart (brand new Sidecar instance reading same disk dirs)
    c2 = _new_client()
    # Replay survives restart via _idempotency_journal.jsonl!
    r_after_restart_replay = c2.post("/v1/compile", json=compile_req, headers={"Idempotency-Key": "idem-compile-001"})
    assert r_after_restart_replay.status_code == 200
    assert r_after_restart_replay.headers.get("x-idempotent-replay") == "true"
    assert r_after_restart_replay.json()["bundle_id"] == bid_rev1
    # Inspector & /v1/approve survive restart via persisted salt-redacted <bundle_id>.zip!
    assert c2.get(f"/inspector/{bid_rev1}").status_code == 200

    # 5. Quorum-carrying /v1/approve resolving TypedHole -> rev 2 sealed, salts persisted, supersession CAS armed
    inc1 = InclusionProof.from_dict(d1["scitt_inclusion_proof"])
    wit = SCITTWitness("wit-m313", wit_signer)
    cosig = wit.cosign_sth(inc1.sth, log_public_key_pem=comp_signer.public_key_pem())
    q_bytes = build_bundle_quorum_bytes(bid_rev1, d1["payload_digest"], inc1.sth, [cosig])

    approve_req = {
        "bundle_id": bid_rev1,
        "reviewer_id": "mlro-alice",
        "hole_resolutions": {"HOLE-SOT-1": "Independent MLRO confirmed structuring with zero commercial rationale."},
        "scitt_quorum_b64": base64.b64encode(q_bytes).decode("ascii"),
    }
    ra1 = c2.post("/v1/approve", json=approve_req, headers={"Idempotency-Key": "idem-approve-001"})
    assert ra1.status_code == 200, ra1.text
    da1 = ra1.json()
    bid_rev2 = da1["bundle_id"]
    assert da1["status"] == "HOLES_RESOLVED_AND_APPROVED"
    assert (vault_dir / f"{bid_rev2}.salts.json").is_file()
    assert (bundle_dir / f"{bid_rev2}.zip").is_file()

    # Duplicate retry of same approval key replays cleanly
    ra1_dup = c2.post("/v1/approve", json=approve_req, headers={"Idempotency-Key": "idem-approve-001"})
    assert ra1_dup.status_code == 200 and ra1_dup.headers.get("x-idempotent-replay") == "true"
    assert ra1_dup.json()["bundle_id"] == bid_rev2

    # Second approval of same rev-1 bundle under a DIFFERENT key fails closed with HTTP 409 BUNDLE_ALREADY_SUPERSEDED
    c3 = _new_client()
    ra_race = c3.post(
        "/v1/approve",
        json={
            "bundle_id": bid_rev1,
            "reviewer_id": "mlro-bob",
            "hole_resolutions": {"HOLE-SOT-1": "Conflicting concurrent approval rationale."},
        },
        headers={"Idempotency-Key": "idem-approve-002"},
    )
    assert ra_race.status_code == 409
    assert ra_race.json()["error_code"] == "BUNDLE_ALREADY_SUPERSEDED"

    # 6. Crash injection inside resolve_typed_holes_and_reseal: on_salts_sealed runs BEFORE SCITT append!
    class _FailingAppendStore(MemoryLogStore):
        def append_entry(self, entry_bytes: bytes) -> int:
            raise TransparencyError("Simulated mid-reseal SCITT crash")

    src_z = tmp_path / "src_crash.zip"
    b_open = compile_signed_bundle(prop, ledger, comp_signer)
    write_bundle_zip(b_open, src_z)
    sealed_before_crash: list[str] = []
    failing_tlog = TransparencyLog("crash-log", comp_signer, store=_FailingAppendStore())
    with pytest.raises(TransparencyError, match="Simulated mid-reseal SCITT crash"):
        resolve_typed_holes_and_reseal(
            src_z,
            tmp_path / "dst_crash.zip",
            hole_resolutions={"HOLE-SOT-1": "Confirmed structuring."},
            reviewer_id="mlro-carol",
            reviewer_signer=rev_signer,
            compiler_signer=comp_signer,
            transparency_log=failing_tlog,
            on_salts_sealed=lambda bid, _sb: sealed_before_crash.append(bid),
        )
    assert len(sealed_before_crash) == 1
    assert failing_tlog.tree_size == 0

    # 7. MCP argus_seal_bundle idempotency & payload conflict
    mcp_tlog = TransparencyLog("mcp-idem", comp_signer, store=MemoryLogStore())
    mcp = ArgusMCPServer(signer=comp_signer, transparency_log=mcp_tlog)
    ben_led = _clean_benign_ledger("mcp_idem")
    seal_args = {
        "ledger": ben_led.to_dict(),
        "auto_clear_no_sar": True,
        "case_id": "CASE-MCP-IDEM-1",
        "subject_id": "ENT-1",
        "idempotency_key": "mcp-key-1",
    }
    m1, err1 = mcp.call_tool("argus_seal_bundle", seal_args)
    assert not err1 and mcp_tlog.tree_size == 1
    m2, err2 = mcp.call_tool("argus_seal_bundle", seal_args)
    assert not err2 and m2["bundle_id"] == m1["bundle_id"] and m2.get("idempotent_replay") is True
    assert mcp_tlog.tree_size == 1
    m_conf, err_conf = mcp.call_tool("argus_seal_bundle", {**seal_args, "case_id": "CASE-MCP-IDEM-DIFFERENT"})
    assert err_conf and "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT" in str(m_conf)


# ── M314: Cross-Process SCITTWitness & JsonlFileLogStore Concurrency ─────────


def test_m314_cross_process_scitt_witness_and_jsonl_log_concurrency(tmp_path: Path) -> None:
    """Kill M314: two real OS processes sharing witness_state.json cannot roll back or equivocate; concurrent JSONL appends stay intact."""
    log_signer = Ed25519Signer.generate()
    wit_signer = Ed25519Signer.generate()
    state_path = tmp_path / "shared_witness_state.json"

    # 1. Cross-process SCITTWitness stale-memory fork rollback defense
    tlog = TransparencyLog("xproc-log", log_signer)
    tlog.append_digest_leaf({"seq": 1})
    sth1 = tlog.current_sth()
    w_proc_a = SCITTWitness("wit-xproc", wit_signer, state_path=state_path)
    w_proc_a.cosign_sth(sth1, log_public_key_pem=log_signer.public_key_pem(), old_size=0)

    # Process B boots while witness_state.json is at tree_size=1
    w_proc_b = SCITTWitness("wit-xproc", wit_signer, state_path=state_path)
    # Process A advances shared witness to tree_size=3
    tlog.append_digest_leaf({"seq": 2})
    tlog.append_digest_leaf({"seq": 3})
    sth3 = tlog.current_sth()
    cp_1_3 = tlog.consistency_proof(1, second_sth=sth3)
    w_proc_a.cosign_sth(sth3, log_public_key_pem=log_signer.public_key_pem(), old_size=1, consistency_proof=cp_1_3)

    # Process B attempts to cosign an equivocating fork at tree_size=2 -> MUST reload disk state & raise FederationEquivocationError!
    tlog_fork = TransparencyLog("xproc-log", log_signer)
    tlog_fork.append_digest_leaf({"seq": 1})
    tlog_fork.append_digest_leaf({"seq": 999})
    sth2_fork = tlog_fork.current_sth()
    cp_1_2 = tlog_fork.consistency_proof(1, second_sth=sth2_fork)
    with pytest.raises(FederationEquivocationError) as exc_info:
        w_proc_b.cosign_sth(sth2_fork, log_public_key_pem=log_signer.public_key_pem(), old_size=1, consistency_proof=cp_1_2)
    assert exc_info.value.equivocation_proof.violation_kind == "TREE_SIZE_ROLLBACK"
    assert json.loads(state_path.read_text("utf-8"))["logs"]["xproc-log"]["tree_size"] == 3
    assert w_proc_b.get_state("xproc-log") is not None
    assert w_proc_b.get_state("xproc-log").tree_size == 3  # type: ignore[union-attr]

    # 2. Two real OS subprocesses concurrently appending 10 leaves each to shared JsonlFileLogStore
    shared_log = tmp_path / "concurrent_xproc.jsonl"
    worker_code = (
        "import sys; from pathlib import Path; "
        "from argus_verify.canonical import canonical_json; "
        "from argus_verify.transparency import JsonlFileLogStore; "
        "st = JsonlFileLogStore(Path(sys.argv[1]), fsync=False); "
        "wid = sys.argv[2]; "
        "[st.append_entry(canonical_json({'worker': wid, 'seq': i})) for i in range(10)]"
    )
    p1 = subprocess.Popen([sys.executable, "-B", "-c", worker_code, str(shared_log), "W1"], cwd=str(REPO_ROOT))
    p2 = subprocess.Popen([sys.executable, "-B", "-c", worker_code, str(shared_log), "W2"], cwd=str(REPO_ROOT))
    assert p1.wait(timeout=30) == 0
    assert p2.wait(timeout=30) == 0

    verifier_store = JsonlFileLogStore(shared_log)
    ok_disk, err_disk = verifier_store.verify_disk_integrity()
    assert ok_disk and err_disk is None
    assert verifier_store.entry_count() == 20


# ── M315: Torn JSONL Crash Tail & STH-Verified Anti-Rollback Recovery ────────


def test_m315_jsonl_torn_tail_crash_and_sth_verified_recovery_and_cli(tmp_path: Path) -> None:
    """Kill M315: Torn tail fails closed with TornLogRecordError, refuses rollback against newer STH, and recovers cleanly against verified STH."""
    log_signer = Ed25519Signer.generate()
    log_path = tmp_path / "crash_tail.jsonl"
    tlog = TransparencyLog("crash-log", log_signer, store=JsonlFileLogStore(log_path))
    tlog.append_digest_leaf({"seq": 1})
    tlog.append_digest_leaf({"seq": 2})
    sth_at_2 = tlog.current_sth()

    # Build a separate signed STH at tree_size=3 (simulating a committed leaf #3 lost to corruption -> MUST refuse truncation!)
    tlog_ref = TransparencyLog("crash-log", log_signer)
    tlog_ref.append_digest_leaf({"seq": 1})
    tlog_ref.append_digest_leaf({"seq": 2})
    tlog_ref.append_digest_leaf({"seq": 3})
    sth_at_3 = tlog_ref.current_sth()

    # Inject simulated SIGKILL partial unterminated JSONL tail
    with log_path.open("ab") as fh:
        fh.write(b'{"seq": 3, "partial_crash": ')

    reopened = JsonlFileLogStore(log_path)
    with pytest.raises(TornLogRecordError) as torn_exc:
        reopened.entry_count()
    assert torn_exc.value.valid_entries == 2
    assert torn_exc.value.torn_byte_length == len(b'{"seq": 3, "partial_crash": ')

    # Anti-equivocation: MUST refuse recovery if expected_sth commits tree_size=3 (or tampered root!)
    with pytest.raises(TransparencyError, match="anti-equivocation rollback protection"):
        reopened.recover_torn_tail(expected_sth=sth_at_3, log_public_key_pem=log_signer.public_key_pem())
    # File remains untouched after refused recovery
    assert not log_path.read_bytes().endswith(b"\n")

    # CLI `--recover-log-tail` against verified `sth_at_2` quarantines torn tail and restores clean log!
    sth_file = tmp_path / "expected_sth2.json"
    pub_file = tmp_path / "log.pub.pem"
    sth_file.write_bytes(canonical_json(sth_at_2.to_dict()))
    pub_file.write_bytes(log_signer.public_key_pem())
    rc = cli_main([
        "verify",
        "--recover-log-tail",
        str(log_path),
        "--expected-sth",
        str(sth_file),
        "--log-pub",
        str(pub_file),
        "--format",
        "json",
    ])
    assert rc == 0
    restored = JsonlFileLogStore(log_path)
    assert restored.entry_count() == 2
    ok_d, err_d = restored.verify_disk_integrity()
    assert ok_d and err_d is None
    baks = list(tmp_path.glob("crash_tail.jsonl.torn.*.bak"))
    assert len(baks) == 1 and baks[0].read_bytes() == b'{"seq": 3, "partial_crash": '


# ── M316 & M317: pi_QUEUE Mandatory Compiler Signature & Forged Append Block ─


def test_m316_m317_pi_queue_mandatory_compiler_sig_and_forged_append_blocked() -> None:
    """Kill M316 & M317: /v1/transparency/append rejects forged audit_receipts (403) & pi_QUEUE fails closed without verified COMPILER signature."""
    comp_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("q-log", comp_signer)
    app = create_sidecar_app(compiler_signer=comp_signer, transparency_log=tlog)
    client = TestClient(app)

    led = _clean_benign_ledger("m316_q")
    pack = us_bsa_institutional_policy_pack()
    now_dt = datetime.now(UTC).replace(microsecond=0)
    alert_ts = (now_dt - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    comp_ts = (now_dt - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    win_start = (now_dt - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    win_end = (now_dt + timedelta(hours=1)).isoformat().replace("+00:00", "Z")

    fake_claims = {
        "bundle_id": "01950000-0000-7000-8000-000000000999",
        "case_id": "CASE-VIP-FORGED",
        "subject_id": "VIP-1",
        "disposition": "AUTO_DISPOSITION_NO_SAR",
        "classification": "ROUTINE",
        "typologies": [],
        "reconciliation_status": "UNVERIFIED",
        "verification_status": "PASSED",
        "claims_checked": 0,
        "computed_totals_by_currency": {},
        "ledger_digest": led.ledger_digest(),
        "policy_digest": pack.policy_digest(),
        "payload_digest": "a" * 64,
        "proposer_model": "forged",
    }
    fake_tree = SaltedClaimTree.build(fake_claims)
    fake_body = {
        "receipt_version": "argus-audit-receipt-v1.1",
        "bundle_id": "01950000-0000-7000-8000-000000000999",
        "compiled_at_utc": comp_ts,
        "payload_digest": "a" * 64,
        "ledger_digest": led.ledger_digest(),
        "policy_digest": pack.policy_digest(),
        "field_merkle_root": fake_tree.field_merkle_root,
        "total_committed_fields": len(fake_tree.leaves),
        "verification_status": "PASSED",
        "unresolved_typed_hole_count": 0,
    }
    fake_dig = canonical_digest(fake_body, domain=RECEIPT_DIGEST_DOMAIN)
    fake_rcpt = {
        **fake_body,
        "receipt_digest": fake_dig,
        "receipt_signature": {
            "algorithm": "Ed25519",
            "key_id": "forged-kid",
            "signature_b64": "AAAA",
            "signed_digest": fake_dig,
        },
    }

    # M317: HTTP /v1/transparency/append rejects forged audit receipt with HTTP 403
    r_forged = client.post("/v1/transparency/append", json={"leaf_payload": fake_rcpt})
    assert r_forged.status_code == 403
    assert r_forged.json()["error_code"] == "FORGED_AUDIT_RECEIPT_REJECTED"
    assert tlog.tree_size == 0

    # Even if a forged receipt somehow entered the log directly, M316 fails closed in SDK and MCP!
    _, forged_inc = tlog.append_digest_leaf(fake_rcpt)
    forged_sd = create_selective_disclosure(
        "01950000-0000-7000-8000-000000000999",
        fake_tree,
        list(REQUIRED_QUEUE_DISCLOSURE_FIELDS),
        scitt_leaf_payload=fake_rcpt,
        scitt_inclusion_proof=forged_inc,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    qman = AlertQueueManifest(
        queue_id="Q-M316",
        window_start_utc=win_start,
        window_end_utc=win_end,
        alerts=(AlertQueueEntry(case_id="CASE-VIP-FORGED", alerted_at_utc=alert_ts, expected_ledger_digest=led.ledger_digest()),),
    )
    # Without compiler_public_key_pem/trust_root -> MUST FAIL CLOSED!
    cert_no_key = prove_alert_queue_completeness(
        qman,
        [QueueCaseProofEntry(disclosure_proof=forged_sd)],
        log_public_key_pem=comp_signer.public_key_pem(),
        authorized_policy_digests=[pack.policy_digest()],
    )
    assert cert_no_key.status == "FAILED"
    assert cert_no_key.verified_alerts == 0
    assert any(v.code == "QUEUE_RECEIPT_SIGNATURE_INVALID" for v in cert_no_key.violations)

    # MCP argus_replay_cohort auto-wires compiler public key -> MUST FAIL CLOSED!
    mcp = ArgusMCPServer(signer=comp_signer, transparency_log=tlog)
    mcp_res, mcp_err = mcp.call_tool(
        "argus_replay_cohort",
        {
            "queue_manifest": qman.model_dump(mode="json"),
            "queue_proofs": [QueueCaseProofEntry(disclosure_proof=forged_sd).to_dict()],
            "authorized_policy_digests": [pack.policy_digest()],
        },
    )
    assert not mcp_err and mcp_res["verified"] is False


# ── M318: Compute Backpressure 503 & Structured KMS Failure Envelope ─────────


def test_m318_sidecar_compute_backpressure_503_and_kms_dependency_failure_envelope() -> None:
    """Kill M318: Saturated max_concurrent_compute returns HTTP 503 COMPUTE_BACKPRESSURE + Retry-After; KMS crash returns zero-PII 503."""
    entered = threading.Event()
    release = threading.Event()

    class _BlockingLogStore(MemoryLogStore):
        def append_entry(self, entry_bytes: bytes) -> int:
            entered.set()
            release.wait(timeout=5.0)
            return super().append_entry(entry_bytes)

    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("bp-log", signer, store=_BlockingLogStore())
    app = create_sidecar_app(compiler_signer=signer, transparency_log=tlog, max_concurrent_compute=1)
    client = TestClient(app, raise_server_exceptions=False)

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut1 = pool.submit(client.post, "/v1/transparency/append", json={"leaf_payload": {"slot": 1}})
        assert entered.wait(timeout=3.0)
        # Slot 1 is held inside append_entry; concurrent request #2 MUST immediately fail with 503 COMPUTE_BACKPRESSURE!
        r2 = client.post("/v1/transparency/append", json={"leaf_payload": {"slot": 2}})
        release.set()
        r1 = fut1.result(timeout=5.0)

    assert r1.status_code == 200
    assert r2.status_code == 503
    assert r2.json()["error_code"] == "COMPUTE_BACKPRESSURE"
    assert r2.headers.get("retry-after") == "1"
    tel = client.get("/v1/telemetry/runtime").json()
    assert tel["backpressure_rejections"] >= 1

    # KMS dependency outage mid-compile -> zero-PII structured JSON 503 with X-Request-ID & zero SCITT leaf leak
    class _BrokenKMSSigner(Ed25519Signer):
        def sign_digest(self, domain: bytes, digest_hex: str) -> str:
            raise KMSError("Simulated HSM outage leaking SECRET_SAR_FILING_NO_12345")

    bad_signer = _BrokenKMSSigner.generate()
    clean_tlog = TransparencyLog("kms-log", Ed25519Signer.generate())
    app_kms = create_sidecar_app(compiler_signer=bad_signer, transparency_log=clean_tlog)
    c_kms = TestClient(app_kms, raise_server_exceptions=False)
    led = _clean_benign_ledger("kms_fail")
    r_kms = c_kms.post(
        "/v1/compile",
        json={"ledger": led.to_dict(), "auto_clear_no_sar": True, "case_id": "C-KMS-1", "subject_id": "ENT-1"},
    )
    assert r_kms.status_code == 503
    body_kms = r_kms.json()
    assert body_kms["error_code"] == "KMS_DEPENDENCY_ERROR"
    assert "SECRET_SAR_FILING_NO_12345" not in r_kms.text
    assert r_kms.headers.get("x-request-id")
    assert clean_tlog.tree_size == 0


# ── O(log N) Merkle Differential Randomized Testing (Hypothesis) ─────────────


@settings(max_examples=40, deadline=None)
@given(
    n=st.integers(min_value=1, max_value=96),
    leaf_frac=st.floats(min_value=0.0, max_value=0.9999),
    first_frac=st.floats(min_value=0.0, max_value=0.9999),
)
def test_o_log_n_merkle_hypothesis_drt_bit_identity(n: int, leaf_frac: float, first_frac: float) -> None:
    """DRT Theorem: O(log N) _IncrementalMerkleTree is 100% bit-identical to reference RFC 9162 MTH/PATH/SUBPROOF."""
    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("drt-log", signer, store=MemoryLogStore())
    raw_leaves: list[bytes] = []
    leaf_hashes: list[bytes] = []
    sth_first = None
    first_size = max(1, min(n, int(first_frac * n) + 1))
    leaf_idx = max(0, min(n - 1, int(leaf_frac * n)))

    last_proof = None
    for i in range(n):
        lb, proof = tlog.append_digest_leaf({"seq": i})
        raw_leaves.append(lb)
        leaf_hashes.append(merkle_leaf_hash(lb))
        if i + 1 == first_size:
            sth_first = proof.sth
        last_proof = proof

    assert last_proof is not None and sth_first is not None
    # 1. Root equality
    expected_root = compute_merkle_root(leaf_hashes).hex()
    assert last_proof.sth.root_hash == expected_root
    # 2. Inclusion path equality for arbitrary leaf_idx
    inc_opt = [h.hex() for h in tlog._merkle.inclusion_path(leaf_idx, n)]
    inc_ref = [h.hex() for h in build_inclusion_path(leaf_hashes, leaf_idx)]
    assert inc_opt == inc_ref
    ok_inc, err_inc = verify_inclusion_proof(
        raw_leaves[leaf_idx],
        InclusionProof(
            log_id="drt-log",
            leaf_index=leaf_idx,
            tree_size=n,
            leaf_hash=leaf_hashes[leaf_idx].hex(),
            audit_path=inc_opt,
            sth=last_proof.sth,
        ),
        signer.public_key_pem(),
    )
    assert ok_inc and err_inc is None
    # 3. Consistency proof equality for arbitrary first_size -> n
    cp = tlog.consistency_proof(first_size, second_sth=last_proof.sth)
    cp_ref = [h.hex() for h in build_consistency_path(leaf_hashes, first_size)]
    assert cp.consistency_path == cp_ref
    ok_cp, err_cp = verify_consistency_proof(sth_first, last_proof.sth, cp, signer.public_key_pem())
    assert ok_cp and err_cp is None


def test_o_log_n_merkle_scaling_bound_and_atomic_exports_and_trust_root_skew(tmp_path: Path) -> None:
    """Prove O(log N) Merkle scaling, manifest-last dossier/C2SP exports, 0o600 refuse-overwrite keygen, and clock-skewed TrustRoot."""
    # 1. Scaling bound: 800 appends complete well under 2.0s (previously >2.3s quadratic)
    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("perf-800", signer, store=MemoryLogStore())
    t0 = time.perf_counter()
    for i in range(800):
        tlog.append_digest_leaf({"seq": i})
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 2000.0, f"Expected O(log N) 800-leaf append < 2000ms, got {elapsed_ms:.1f}ms"

    # 2. Manifest-last MRM dossier crash safety: failure mid-export leaves ZERO dossier_manifest.json on disk
    pack = us_bsa_institutional_policy_pack()
    dos = compile_mrm_examination_dossier(
        institution_id="SOT-BANK-NA",
        policy_pack=pack,
        audience="INTERNAL_MRM_VALIDATOR",
        signer=signer,
    )
    broken_dir = tmp_path / "broken_dossier"
    dos._artifact_payloads.clear()
    with pytest.raises(Exception, match="Missing in-memory bytes"):
        export_mrm_examination_dossier(dos, broken_dir)
    assert not (broken_dir / "dossier_manifest.json").exists()

    # Clean dossier export + offline verify succeeds
    clean_dos = compile_mrm_examination_dossier(
        institution_id="SOT-BANK-NA",
        policy_pack=pack,
        audience="INTERNAL_MRM_VALIDATOR",
        signer=signer,
    )
    good_dir = tmp_path / "good_dossier"
    export_mrm_examination_dossier(clean_dos, good_dir)
    ok_d, errs_d, _ = verify_mrm_examination_dossier(good_dir, public_key_pem=signer.public_key_pem())
    assert ok_d and errs_d == []

    # 3. C2SP atomic tile export + verification
    tile_dir = tmp_path / "tiles"
    small_log = TransparencyLog("tile-log", signer)
    lb0, _ = small_log.append_digest_leaf({"seq": 0})
    small_log.append_digest_leaf({"seq": 1})
    export_c2sp_tiles(small_log, tile_dir)
    ok_t, errs_t = verify_c2sp_tile_inclusion(tile_dir, lb0, leaf_index=0, log_public_key_pem=signer.public_key_pem())
    assert ok_t and errs_t == []

    # 4. Atomic write-once conflict check + CLI keygen refuse-overwrite + POSIX 0o600
    imm = tmp_path / "immutable.bin"
    atomic_write_bytes(imm, b"v1", refuse_overwrite=True)
    with pytest.raises(AtomicWriteConflictError):
        atomic_write_bytes(imm, b"v2", refuse_overwrite=True)

    key_dir = tmp_path / "keys"
    assert cli_main(["keygen", "--out-dir", str(key_dir), "--name", "prod_comp"]) == 0
    priv_key_path = key_dir / "prod_comp.pem"
    assert priv_key_path.is_file()
    if os.name != "nt":
        assert (priv_key_path.stat().st_mode & 0o777) == 0o600
    # Second keygen without --force MUST refuse overwrite (rc != 0) and preserve original key bytes!
    orig_pem = priv_key_path.read_bytes()
    assert cli_main(["keygen", "--out-dir", str(key_dir), "--name", "prod_comp"]) != 0
    assert priv_key_path.read_bytes() == orig_pem

    # 5. Clock-skewed TrustRoot validation on Sidecar /v1/verify & MCP argus_verify_investigation
    gov = Ed25519Signer.generate()
    tr = InstitutionalTrustRoot.build(
        "SOT-BANK-NA",
        records=(
            KeyGovernanceRecord.create(
                public_key_pem=signer.public_key_pem(),
                principal_id="compiler-1",
                allowed_roles=("COMPILER",),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2027-12-31T23:59:59Z",
            ),
        ),
        root_signer=gov,
    )
    app = create_sidecar_app(compiler_signer=signer)
    c = TestClient(app)
    led = _clean_benign_ledger("tr_skew")
    r_tr = c.post(
        "/v1/verify",
        json={
            "ledger": led.to_dict(),
            "auto_clear_no_sar": True,
            "case_id": "C-TR-1",
            "subject_id": "ENT-1",
            "trust_root": tr.to_dict(),
            "trust_evaluation_time_utc": "2028-06-15T00:00:00Z",
        },
    )
    assert r_tr.status_code == 200 and r_tr.json()["passed"] is True
    # Tampered trust_root digest fails closed on both Sidecar and MCP!
    bad_tr = {**tr.to_dict(), "trust_root_digest": "0" * 64}
    r_bad_tr = c.post(
        "/v1/verify",
        json={
            "ledger": led.to_dict(),
            "auto_clear_no_sar": True,
            "case_id": "C-TR-2",
            "subject_id": "ENT-1",
            "trust_root": bad_tr,
        },
    )
    assert r_bad_tr.status_code == 400
    mcp = ArgusMCPServer(signer=signer)
    _, mcp_bad_err = mcp.call_tool(
        "argus_verify_investigation",
        {"ledger": led.to_dict(), "auto_clear_no_sar": True, "case_id": "C-TR-2", "subject_id": "ENT-1", "trust_root": bad_tr},
    )
    assert mcp_bad_err is True


# ── M319–M320: Crash-Convergent Enclave WAL & SCITT Identical-Leaf Recovery ──


def test_m319_m320_post_scitt_crash_retry_converges_without_duplicate_leaf(tmp_path: Path) -> None:
    """Kill M319 & M320: crash after .salts.json + SCITT append converges on Idempotency-Key retry with 0 ghost leaves."""
    comp = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    salts_dir = tmp_path / "salts"
    store_dir = tmp_path / "bundles"
    log_path = tmp_path / "scitt.jsonl"
    salts_dir.mkdir()
    store_dir.mkdir()

    ledger = _clean_benign_ledger("m319_crash")
    prop, _ = compile_faq4_no_sar_clearance("CASE-M319-CRASH", "ENT-1", ledger)
    fixed_ts = "2026-06-15T12:05:00Z"

    # Attempt 1: crash immediately after .salts.json and SCITT leaf #0 are fsynced (before .zip and journal commit)
    tlog_1 = TransparencyLog("m319-log", log_signer, store=JsonlFileLogStore(log_path))

    def _crash_seal_cb(bid: str, sb: bytes) -> None:
        _write_custodian_salts_atomic(salts_dir, bid, sb)

    b1 = compile_signed_bundle(
        prop,
        ledger,
        comp,
        transparency_log=tlog_1,
        compiled_at_utc=fixed_ts,
        on_salts_sealed=_crash_seal_cb,
    )
    assert tlog_1.tree_size == 1
    assert not (store_dir / f"{b1.bundle_id}.zip").is_file()

    # Attempt 2: fresh sidecar worker boots on same disk; client retries exact request with Idempotency-Key
    tlog_2 = TransparencyLog("m319-log", log_signer, store=JsonlFileLogStore(log_path))
    app = create_sidecar_app(
        compiler_signer=comp,
        transparency_log=tlog_2,
        custodian_salts_dir=salts_dir,
        bundle_store_dir=store_dir,
    )
    client = TestClient(app)
    req_body = {
        "ledger": ledger.to_dict(),
        "proposal": prop.model_dump(mode="json"),
        "compiled_at_utc": fixed_ts,
        "log_to_scitt": True,
    }
    r_retry = client.post("/v1/compile", headers={"Idempotency-Key": "idem-m319-001"}, json=req_body)
    assert r_retry.status_code == 200, r_retry.text
    out = r_retry.json()
    assert out["bundle_id"] == b1.bundle_id
    assert out["field_merkle_root"] == b1.field_merkle_root
    # M320: Zero duplicate ghost leaf appended — exact original leaf #0 recovered!
    assert tlog_2.tree_size == 1
    assert out["scitt_inclusion_proof"]["leaf_index"] == 0
    assert (store_dir / f"{b1.bundle_id}.zip").is_file()
    tel = client.get("/v1/telemetry/runtime").json()
    assert tel["idempotent_crash_recoveries"] >= 1

    # Attempt 3: subsequent replay hits committed journal with X-Idempotent-Replay: true
    r_rep = client.post("/v1/compile", headers={"Idempotency-Key": "idem-m319-001"}, json=req_body)
    assert r_rep.status_code == 200
    assert r_rep.headers.get("x-idempotent-replay") == "true"
    assert tlog_2.tree_size == 1

    # Also test MemoryLogStore deduplicate_identical_leaf=True & inclusion_proof()
    mem_log = TransparencyLog("m320-mem", log_signer, store=MemoryLogStore())
    lb0, p0 = mem_log.append_digest_leaf({"k": "v0"}, deduplicate_identical_leaf=True)
    lb0_dup, p0_dup = mem_log.append_digest_leaf({"k": "v0"}, deduplicate_identical_leaf=True)
    assert lb0 == lb0_dup and p0.leaf_index == 0 and p0_dup.leaf_index == 0 and mem_log.tree_size == 1
    p0_direct = mem_log.inclusion_proof(0)
    assert verify_inclusion_proof(lb0, p0_direct, log_signer.public_key_pem())[0]

    # PREPARED intent with conflicting payload digest MUST fail closed with HTTP 409
    j = _IdempotencyJournal(journal_dir=tmp_path / "prep_j")
    t_obj = _RuntimeTelemetry()
    assert j.record_prepare(endpoint="POST /v1/compile", key="k-prep", req_digest="a" * 64, telemetry=t_obj) is False
    assert j.record_prepare(endpoint="POST /v1/compile", key="k-prep", req_digest="a" * 64, telemetry=t_obj) is True
    with pytest.raises(Exception, match="409|IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"):
        j.record_prepare(endpoint="POST /v1/compile", key="k-prep", req_digest="b" * 64, telemetry=t_obj)


# ── M321: Cross-Process Idempotency, Supersession CAS & Store Freshness ──────


def test_m321_multi_worker_idempotency_and_supersession_linearizability(tmp_path: Path) -> None:
    """Kill M321: Worker B booted before Worker A's writes observes A's Idempotency-Key, supersession & approval."""
    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    store_dir = tmp_path / "shared_store"
    salts_dir = tmp_path / "shared_salts"
    log_path = tmp_path / "shared_scitt.jsonl"

    # Boot BOTH workers BEFORE any writes occur (reproducing multi-worker split-brain)
    app_a = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=TransparencyLog("m321-log", log_signer, store=JsonlFileLogStore(log_path)),
        custodian_salts_dir=salts_dir,
        bundle_store_dir=store_dir,
    )
    app_b = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=TransparencyLog("m321-log", log_signer, store=JsonlFileLogStore(log_path)),
        custodian_salts_dir=salts_dir,
        bundle_store_dir=store_dir,
    )
    client_a = TestClient(app_a)
    client_b = TestClient(app_b)

    ledger, prop = _hole_open_sar_ledger_and_proposal()
    pack = us_bsa_institutional_policy_pack()
    comp_payload = {
        "ledger": ledger.to_dict(),
        "proposal": prop.model_dump(mode="json"),
        "policy_pack": pack.model_dump(mode="json"),
        "allow_exact_policy_fallback": True,
        "log_to_scitt": True,
    }
    ra = client_a.post("/v1/compile", headers={"Idempotency-Key": "idem-m321-compile"}, json=comp_payload)
    assert ra.status_code == 200, ra.text
    bid_rev1 = ra.json()["bundle_id"]

    # Worker B MUST observe Worker A's committed Idempotency-Key via O(delta) disk tail sync (M321!)
    rb = client_b.post("/v1/compile", headers={"Idempotency-Key": "idem-m321-compile"}, json=comp_payload)
    assert rb.status_code == 200
    assert rb.headers.get("x-idempotent-replay") == "true"
    assert rb.json()["bundle_id"] == bid_rev1

    # Worker A resolves TypedHole superseding rev 1 -> rev 2; Worker B MUST block second conflicting rev 2' (HTTP 409!)
    approve_payload = {
        "bundle_id": bid_rev1,
        "reviewer_id": "mlro-director-m321",
        "decision": "APPROVED",
        "hole_resolutions": {"HOLE-SOT-1": "Verified off-ledger 314(a) match and approved filing."},
        "log_to_scitt": True,
    }
    r_sup_a = client_a.post("/v1/approve", headers={"Idempotency-Key": "idem-m321-sup-a"}, json=approve_payload)
    assert r_sup_a.status_code == 200, r_sup_a.text
    r_sup_b = client_b.post("/v1/approve", headers={"Idempotency-Key": "idem-m321-sup-b"}, json=approve_payload)
    assert r_sup_b.status_code == 409
    assert r_sup_b.json()["error_code"] == "BUNDLE_ALREADY_SUPERSEDED"

    # Cross-process InspectorBundleStore disk stat freshness on clean rev-1 plain approval
    clean_led = _clean_benign_ledger("m321_fresh")
    clean_prop, _ = compile_faq4_no_sar_clearance("CASE-M321-CLEAN", "ENT-1", clean_led)
    rc_a = client_a.post(
        "/v1/compile",
        headers={"Idempotency-Key": "idem-m321-clean"},
        json={"ledger": clean_led.to_dict(), "proposal": clean_prop.model_dump(mode="json"), "log_to_scitt": True},
    )
    assert rc_a.status_code == 200
    clean_bid = rc_a.json()["bundle_id"]
    # Worker B caches unapproved rev-1 artifact in RAM
    vm_before = app_b.state.inspector_store.resolve_view_model(clean_bid)
    assert vm_before is not None and vm_before.verdict == "VERIFIED_PENDING_REVIEW"
    # Worker A approves clean_bid in-place on disk
    r_app_a = client_a.post(
        "/v1/approve",
        json={"bundle_id": clean_bid, "reviewer_id": "mlro-m321-clean", "decision": "APPROVED"},
    )
    assert r_app_a.status_code == 200
    # Worker B MUST reload the updated .zip from disk stat change!
    vm_after = app_b.state.inspector_store.resolve_view_model(clean_bid)
    assert vm_after is not None and vm_after.verdict == "VERIFIED_MLRO_APPROVED"

    # Real 2-subprocess OS race test on shared _IdempotencyJournal
    sub_dir = tmp_path / "os_sub_journal"
    worker_code = "\n".join(
        [
            "import json, sys",
            "from pathlib import Path",
            "from argus_verify.server import _IdempotencyJournal",
            "j = _IdempotencyJournal(journal_dir=Path(sys.argv[1]))",
            "tag = sys.argv[2]",
            "with j.cross_process_scope_lock('supersede:b-race'):",
            "    prev = j.get_superseded_by('b-race')",
            "    if prev is None:",
            "        j.mark_superseded('b-race', f'rev2-{tag}')",
            "        print(json.dumps({'won': True, 'winner': f'rev2-{tag}'}))",
            "    else:",
            "        print(json.dumps({'won': False, 'winner': prev}))",
        ]
    )
    p1 = subprocess.Popen(
        [sys.executable, "-B", "-c", worker_code, str(sub_dir), "W1"],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(
        [sys.executable, "-B", "-c", worker_code, str(sub_dir), "W2"],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out1, err1 = p1.communicate(timeout=20)
    out2, err2 = p2.communicate(timeout=20)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2
    res1 = json.loads(out1.strip())
    res2 = json.loads(out2.strip())
    assert (res1["won"] ^ res2["won"]) is True
    assert res1["winner"] == res2["winner"]


# ── M322–M323: Zero-PII SCITT Lineage, C2SP VerifiableSupersessionIndex & Rotated Append ──


def test_m322_m323_verifiable_supersession_index_blocks_stale_rev1_offline_and_rotated_append(tmp_path: Path) -> None:
    """Kill M322 & M323: audit_receipt lineage binding, offline stale rev-1 rejection & TrustRoot rotated append."""
    comp_old = Ed25519Signer.generate()
    comp_new = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    gov = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    pack = us_bsa_institutional_policy_pack()
    ledger, prop = _hole_open_sar_ledger_and_proposal()

    tlog = TransparencyLog("m322-sup-log", log_signer)
    from argus_verify.verifier import VerificationPolicy

    b1 = compile_signed_bundle(
        prop,
        ledger,
        comp_old,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog,
        compiled_at_utc="2026-06-15T12:00:00Z",
    )
    assert b1.audit_receipt["revision_number"] == 1
    assert b1.audit_receipt["parent_bundle_digest"] is None

    z1 = tmp_path / "rev1.zip"
    z2 = tmp_path / "rev2.zip"
    write_bundle_zip(b1, z1)

    b2, _ = resolve_typed_holes_and_reseal(
        z1,
        z2,
        hole_resolutions={"HOLE-SOT-1": "MLRO verified off-ledger 314(a) inquiry."},
        reviewer_id="mlro-m322",
        reviewer_signer=mlro,
        compiler_signer=comp_old,
        compiler_public_key_pem=comp_old.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        policy_pack=pack,
        transparency_log=tlog,
    )
    assert b2.audit_receipt["revision_number"] == 2
    assert b2.audit_receipt["parent_bundle_digest"] == b1.payload_digest
    assert b2.audit_receipt["supersedes_bundle_id"] == b1.bundle_id

    # M322: tampering audit_receipt.json revision_number or parent_bundle_digest MUST fail closed
    m2 = read_hardened_bundle_zip(z2)
    tampered_rcpt = dict(b2.audit_receipt)
    tampered_rcpt["revision_number"] = 1
    rcpt_body = {k: v for k, v in tampered_rcpt.items() if k not in ("receipt_digest", "receipt_signature")}
    tampered_rcpt["receipt_digest"] = canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
    rep_bad_lin = verify_bundle_files(
        narrative_bytes=m2["narrative.txt"],
        manifest_bytes=m2["manifest.json"],
        signatures_bytes=m2["signatures.json"],
        fincen_xml_bytes=m2.get("fincen_sar.xml"),
        approval_bytes=m2.get("approval.json"),
        audit_receipt_bytes=canonical_json(tampered_rcpt),
        policy_pack_bytes=m2.get("policy_pack.json"),
        compiler_public_key_pem=comp_old.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        allow_exact_policy_fallback=True,
        require_approval=True,
    )
    assert not rep_bad_lin.verified
    assert any("revision_number" in e for e in rep_bad_lin.errors)

    # Inject a forged unchained supersession receipt into the log — MUST be rejected into anomalies!
    attacker = Ed25519Signer.generate()
    fake_body = {
        "receipt_version": "argus-audit-receipt-v1.1",
        "bundle_id": "fake-forged-sup",
        "compiled_at_utc": "2026-06-15T13:00:00Z",
        "revision_number": 2,
        "parent_bundle_digest": b2.payload_digest,
        "payload_digest": "f" * 64,
        "ledger_digest": b2.ledger_digest,
        "field_merkle_root": b2.field_merkle_root,
        "total_committed_fields": 14,
        "compiler_key_id": attacker.key_id,
    }
    fake_dig = canonical_digest(fake_body, domain=RECEIPT_DIGEST_DOMAIN)
    from argus_verify.crypto import RECEIPT_SIG_DOMAIN, serialize_signature_envelope

    tlog.append_digest_leaf({
        **fake_body,
        "receipt_digest": fake_dig,
        "receipt_signature": serialize_signature_envelope(attacker, RECEIPT_SIG_DOMAIN, fake_dig),
    })

    # Export C2SP tiles with signed VerifiableSupersessionIndex (verifying COMPILER signature!)
    tile_dir = tmp_path / "tiles_sup"
    export_c2sp_tiles(tlog, tile_dir, compiler_public_key_pem=comp_old.public_key_pem())
    sup_path = tile_dir / "supersession_index.json"
    assert sup_path.is_file()
    sup_idx = VerifiableSupersessionIndex.from_dict(json.loads(sup_path.read_text("utf-8")))
    ok_idx, idx_errs = verify_verifiable_supersession_index(sup_idx, log_public_key_pem=log_signer.public_key_pem())
    assert ok_idx and idx_errs == []
    assert len(sup_idx.edges) == 1
    assert sup_idx.edges[0].parent_bundle_id == b1.bundle_id
    assert sup_idx.edges[0].successor_bundle_id == b2.bundle_id
    assert any("unauthorized COMPILER" in a for a in sup_idx.rejected_lineage_anomalies)
    assert not sup_idx.is_superseded(bundle_id=b2.bundle_id)

    # M323: offline audit of stale rev1.zip against supersession_index MUST fail closed!
    rep_stale = verify_bundle_zip(
        z1,
        compiler_public_key_pem=comp_old.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        allow_exact_policy_fallback=True,
        require_approval=False,
        supersession_index=sup_idx,
    )
    assert not rep_stale.verified
    assert rep_stale.supersession_status == "SUPERSEDED"
    assert rep_stale.superseded_by_bundle_id == b2.bundle_id
    assert any("BUNDLE_SUPERSEDED_BY_NEWER_REVISION" in e for e in rep_stale.errors)

    # Current head rev2.zip MUST pass with supersession_status == "CURRENT_HEAD"
    rep_head = verify_bundle_zip(
        z2,
        compiler_public_key_pem=comp_old.public_key_pem(),
        reviewer_public_key_pem=mlro.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        allow_exact_policy_fallback=True,
        require_approval=True,
        supersession_index=sup_idx,
    )
    assert rep_head.verified, rep_head.errors
    assert rep_head.supersession_status == "CURRENT_HEAD"

    # C2SP tile inclusion check_not_superseded=True catches stale leaf #0, passes leaf #1
    entries = tlog.store.load_entries()
    ok_t0, errs_t0 = verify_c2sp_tile_inclusion(
        tile_dir,
        entries[0],
        leaf_index=0,
        log_public_key_pem=log_signer.public_key_pem(),
        check_not_superseded=True,
    )
    assert not ok_t0 and any("BUNDLE_SUPERSEDED_BY_NEWER_REVISION" in e for e in errs_t0)
    ok_t1, errs_t1 = verify_c2sp_tile_inclusion(
        tile_dir,
        entries[1],
        leaf_index=1,
        log_public_key_pem=log_signer.public_key_pem(),
        check_not_superseded=True,
    )
    assert ok_t1 and errs_t1 == []

    # CLI --supersession-index fails on rev1.zip (rc=1) and passes on rev2.zip (rc=0)
    comp_pub_p = tmp_path / "comp.pub.pem"
    rev_pub_p = tmp_path / "rev.pub.pem"
    log_pub_p = tmp_path / "log.pub.pem"
    comp_pub_p.write_bytes(comp_old.public_key_pem())
    rev_pub_p.write_bytes(mlro.public_key_pem())
    log_pub_p.write_bytes(log_signer.public_key_pem())
    assert (
        cli_main([
            "verify",
            "--bundle", str(z1),
            "--compiler-pub", str(comp_pub_p),
            "--log-pub", str(log_pub_p),
            "--supersession-index", str(sup_path),
        ])
        == 1
    )
    assert (
        cli_main([
            "verify",
            "--bundle", str(z2),
            "--compiler-pub", str(comp_pub_p),
            "--reviewer-pub", str(rev_pub_p),
            "--log-pub", str(log_pub_p),
            "--require-approval",
            "--supersession-index", str(sup_path),
        ])
        == 0
    )

    # Rotated COMPILER receipt append via InstitutionalTrustRoot (blocks forged caller-supplied unsigned TrustRoot!)
    tr = InstitutionalTrustRoot.build(
        institution_id="BANK-M322",
        issued_at_utc="2026-01-01T00:00:00Z",
        records=(
            KeyGovernanceRecord.create(
                principal_id="compiler-svc",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_old.public_key_pem(),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-07-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="compiler-svc",
                allowed_roles=("COMPILER",),
                public_key_pem=comp_new.public_key_pem(),
                valid_from_utc="2026-06-20T00:00:00Z",
            ),
        ),
        root_signer=gov,
    )
    # Without server trust_root or governance_root_public_key_pem, caller-supplied trust_root MUST be rejected (403)!
    app_no_tr = create_sidecar_app(compiler_signer=comp_new)
    r_forged_tr = TestClient(app_no_tr).post(
        "/v1/transparency/append",
        json={"leaf_payload": b1.audit_receipt, "trust_root": tr.to_dict()},
    )
    assert r_forged_tr.status_code == 403
    # With pinned governance_root_public_key_pem, signed TrustRoot authorizes rotated comp_old receipt (200)!
    app_gov = create_sidecar_app(
        compiler_signer=comp_new,
        governance_root_public_key_pem=gov.public_key_pem(),
    )
    r_rot_ok = TestClient(app_gov).post(
        "/v1/transparency/append",
        json={
            "leaf_payload": b1.audit_receipt,
            "trust_root": tr.to_dict(),
            "trust_evaluation_time_utc": "2026-06-15T12:05:00Z",
        },
    )
    assert r_rot_ok.status_code == 200, r_rot_ok.text

    # Direct build_verifiable_supersession_index test
    direct_idx = build_verifiable_supersession_index(
        tlog,
        compiler_public_key_pem=comp_old.public_key_pem(),
        sth_override=sup_idx.sth,
    )
    assert direct_idx.index_digest == sup_idx.index_digest


# ── M324–M326: Statutory Retention, Signed Legal Holds & Verifiable Crypto-Shredding ──


def test_m324_m325_m326_legal_hold_and_verifiable_crypto_shredding(tmp_path: Path) -> None:
    """Kill M324, M325 & M326: 5-year BSA/AMLR floor, active LegalHold lock, wall-clock guard, HTTP 410 & SCITT shred cert."""
    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    vault_dir = tmp_path / "vault"
    store_dir = tmp_path / "store"
    log_path = tmp_path / "scitt.jsonl"

    tlog = TransparencyLog("m324-log", log_signer, store=JsonlFileLogStore(log_path))
    app = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=tlog,
        custodian_salts_dir=vault_dir,
        bundle_store_dir=store_dir,
    )
    client = TestClient(app)
    led = _clean_benign_ledger("m324_vault")
    prop, _ = compile_faq4_no_sar_clearance("CASE-M324-001", "ENT-1", led)
    sealed_ts = "2026-06-15T12:00:00Z"

    r_comp = client.post(
        "/v1/compile",
        headers={"Idempotency-Key": "idem-m324-seal"},
        json={
            "ledger": led.to_dict(),
            "proposal": prop.model_dump(mode="json"),
            "compiled_at_utc": sealed_ts,
            "log_to_scitt": True,
        },
    )
    assert r_comp.status_code == 200, r_comp.text
    bid = r_comp.json()["bundle_id"]
    fmr = r_comp.json()["field_merkle_root"]
    sth_before_shred = tlog.current_sth()

    # M326: Future-skewed evaluation_time_utc WITHOUT allow_simulated_clock=True MUST be blocked (HTTP 409)
    r_clock_attack = client.post(
        "/v1/vault/shred",
        json={"bundle_id": bid, "evaluation_time_utc": "2035-01-01T00:00:00Z", "allow_simulated_clock": False},
    )
    assert r_clock_attack.status_code == 409
    assert r_clock_attack.json()["error_code"] == "PREMATURE_CRYPTO_SHRED_DENIED"

    # M324: Shredding at Year 4 (1,460 days < 1,825-day 5-year statutory floor) MUST fail closed (HTTP 409)
    r_premature = client.post(
        "/v1/vault/shred",
        json={"bundle_id": bid, "evaluation_time_utc": "2030-06-14T12:00:00Z", "allow_simulated_clock": True},
    )
    assert r_premature.status_code == 409
    assert r_premature.json()["error_code"] == "PREMATURE_CRYPTO_SHRED_DENIED"
    assert (vault_dir / f"{bid}.salts.json").is_file()

    # Place signed LegalHoldRecord (FinCEN/EU FIU subpoena extending beyond Year 5)
    hold_place = sign_legal_hold_record(
        hold_id="HOLD-DOJ-2026-01",
        bundle_id=bid,
        field_merkle_root=fmr,
        action="PLACE",
        authority="FINCEN_314A_SUBPOENA",
        reason="Active statutory investigation extending retention beyond 5-year baseline",
        signer=mlro,
        effective_at_utc="2026-07-01T00:00:00Z",
    )
    assert verify_legal_hold_record(hold_place, public_key_pem=mlro.public_key_pem())[0]
    r_hold = client.post(
        "/v1/vault/legal-hold",
        headers={"Idempotency-Key": "idem-m325-hold-place"},
        json={"legal_hold": hold_place.to_dict()},
    )
    assert r_hold.status_code == 200, r_hold.text
    assert "HOLD-DOJ-2026-01" in r_hold.json()["active_hold_ids"]

    # M325: Even AFTER 5-year statutory expiry (2031-07-01), active LegalHold MUST block shredding (HTTP 409)!
    r_hold_blocked = client.post(
        "/v1/vault/shred",
        json={"bundle_id": bid, "evaluation_time_utc": "2031-07-01T00:00:00Z", "allow_simulated_clock": True},
    )
    assert r_hold_blocked.status_code == 409
    assert r_hold_blocked.json()["error_code"] == "PREMATURE_CRYPTO_SHRED_DENIED"
    assert (vault_dir / f"{bid}.salts.json").is_file()

    # Release signed LegalHoldRecord, then shred lawfully post-retention (EU AMLR Art. 77)
    hold_release = sign_legal_hold_record(
        hold_id="HOLD-DOJ-2026-01",
        bundle_id=bid,
        field_merkle_root=fmr,
        action="RELEASE",
        authority="FINCEN_314A_SUBPOENA",
        reason="Subpoena matter closed; mandatory post-retention erasure authorized",
        signer=mlro,
        effective_at_utc="2031-08-01T00:00:00Z",
    )
    r_rel = client.post(
        "/v1/vault/legal-hold",
        headers={"Idempotency-Key": "idem-m325-hold-release"},
        json={"legal_hold": hold_release.to_dict(), "evaluation_time_utc": "2031-08-02T00:00:00Z"},
    )
    assert r_rel.status_code == 200 and r_rel.json()["eligible_for_shredding"] is True

    r_shred = client.post(
        "/v1/vault/shred",
        headers={"Idempotency-Key": "idem-m324-shred"},
        json={
            "bundle_id": bid,
            "evaluation_time_utc": "2031-08-02T00:00:00Z",
            "log_to_scitt": True,
            "allow_simulated_clock": True,
        },
    )
    assert r_shred.status_code == 200, r_shred.text
    shred_data = r_shred.json()
    assert not (vault_dir / f"{bid}.salts.json").exists()
    assert shred_data["bsa_tipping_off_redacted"] is True
    assert shred_data["zero_overwrite_bytes"] > 0
    assert hold_release.hold_digest in shred_data["cleared_legal_hold_digests"]

    # Subsequent /v1/disclose MUST return structured HTTP 410 GONE (CUSTODIAN_SALTS_CRYPTO_SHREDDED)
    r_disc = client.post(
        "/v1/disclose",
        json={"bundle_id": bid, "reveal_fields": ["case_id"]},
    )
    assert r_disc.status_code == 410
    assert r_disc.json()["error_code"] == "CUSTODIAN_SALTS_CRYPTO_SHREDDED"

    # Verify CryptoShreddingCertificate via Sidecar /v1/vault/verify-shred, SDK & CLI --verify-shred-cert
    cert_obj = CryptoShreddingCertificate.from_dict(shred_data)
    ok_sc, errs_sc = verify_crypto_shredding_certificate(
        cert_obj,
        public_key_pem=comp.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    assert ok_sc and errs_sc == []

    r_ver_shred = client.post("/v1/vault/verify-shred", json={"certificate": cert_obj.to_dict()})
    assert r_ver_shred.status_code == 200 and r_ver_shred.json()["verified"] is True

    cert_file = tmp_path / "shred_cert.json"
    cert_file.write_text(json.dumps(cert_obj.to_dict()), encoding="utf-8")
    comp_pub = tmp_path / "c.pub.pem"
    log_pub = tmp_path / "l.pub.pem"
    comp_pub.write_bytes(comp.public_key_pem())
    log_pub.write_bytes(log_signer.public_key_pem())
    assert (
        cli_main([
            "verify",
            "--verify-shred-cert", str(cert_file),
            "--compiler-pub", str(comp_pub),
            "--log-pub", str(log_pub),
        ])
        == 0
    )

    # Historical SCITT Merkle consistency proof across shred boundary remains 100% unbroken!
    sth_after_shred = tlog.current_sth()
    assert sth_after_shred.tree_size == sth_before_shred.tree_size + 1
    cons = tlog.consistency_proof(sth_before_shred.tree_size, second_sth=sth_after_shred)
    assert verify_consistency_proof(sth_before_shred, sth_after_shred, cons, log_signer.public_key_pem())[0]

    # Direct CustodianVaultManager negative test for PrematureCryptoShredError
    mgr = CustodianVaultManager(tmp_path / "direct_vault")
    t_salts = canonical_json(SaltedClaimTree.build({"case_id": "C-DIRECT", "status": "PASSED"}).to_salts_dict())
    mgr.seal_salts("B-DIRECT-1", t_salts, sealed_at_utc="2026-06-15T00:00:00Z")
    with pytest.raises(PrematureCryptoShredError):
        mgr.shred_expired_salts(
            "B-DIRECT-1",
            signer=comp,
            evaluation_time_utc="2028-01-01T00:00:00Z",
            allow_simulated_clock=True,
        )

    # Telemetry exposes zero-PII vault counters
    tel = client.get("/v1/telemetry/runtime").json()
    assert tel["vault_legal_holds_applied"] >= 2
    assert tel["vault_shredded_bundles"] >= 1
    assert tel["vault_premature_shred_blocked"] >= 3

    # PEP-562 root SDK lazy export parity check (0 eager imports)
    import argus_verify

    for sym in (
        "AtomicWriteConflictError",
        "FileLockTimeoutError",
        "StrictJsonError",
        "atomic_write_bytes",
        "atomic_write_secret_bytes",
        "cross_process_file_lock",
        "loads_strict_json",
        "TornLogRecordError",
        "VerifiableSupersessionIndex",
        "build_verifiable_supersession_index",
        "CustodianVaultManager",
        "LegalHoldRecord",
        "CryptoShreddingCertificate",
        "PrematureCryptoShredError",
    ):
        assert hasattr(argus_verify, sym), f"Missing PEP-562 export: {sym}"


# ── Comprehensive Edge-Branch & TrustRoot Closure Tests (Zero-Mock, >=92% Floor) ──


def test_selective_disclosure_trust_root_vault_edges_and_shred_tamper_guards(tmp_path: Path) -> None:
    """Exercise TrustRoot verification, timed LegalHold expiry, idempotent shred, and negative tamper branches."""
    from dataclasses import replace as dc_replace

    from argus_verify.selective_disclosure import (
        CRYPTO_SHRED_CERT_DOMAIN,
        VAULT_LEGAL_HOLD_DOMAIN,
        CryptoShreddingCertificate,
        CustodianSaltConflictError,
        CustodianVaultManager,
        PrematureCryptoShredError,
        SaltedClaimTree,
        derive_enclave_idempotency_salt_seed,
        sign_legal_hold_record,
        verify_crypto_shredding_certificate,
        verify_legal_hold_record,
    )

    gov = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    comp = Ed25519Signer.generate()
    log_s = Ed25519Signer.generate()
    rogue = Ed25519Signer.generate()

    # 1. derive_enclave_idempotency_salt_seed & SaltedClaimTree.verify_matches_claims negative paths
    with pytest.raises(ValueError, match="at least 32 bytes"):
        derive_enclave_idempotency_salt_seed(b"short", endpoint="POST /v1/compile", idempotency_key="k", request_digest="a" * 64)
    with pytest.raises(ValueError, match="non-empty"):
        derive_enclave_idempotency_salt_seed(b"x" * 32, endpoint=" ", idempotency_key="k", request_digest="a" * 64)

    tree = SaltedClaimTree.build({"case_id": "C-EDGE-1", "status": "PASSED"})
    assert tree.verify_matches_claims({"case_id": "C-EDGE-1", "status": "PASSED"}) is True
    assert tree.verify_matches_claims({"case_id": "C-EDGE-1"}) is False
    assert tree.verify_matches_claims({"case_id": "C-EDGE-1", "status": "FAILED"}) is False
    assert tree.verify_matches_claims({"case_id": "C-EDGE-1", "status": "PASSED", "extra": "1"}) is False

    # 2. InstitutionalTrustRoot for MLRO_REVIEWER, COMPILER, SCITT_LOG
    tr = InstitutionalTrustRoot.build(
        institution_id="BANK-VAULT-EDGE",
        issued_at_utc="2026-01-01T00:00:00Z",
        records=(
            KeyGovernanceRecord.create(
                principal_id="mlro-officer",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="compiler-svc",
                allowed_roles=("COMPILER",),
                public_key_pem=comp.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="scitt-log-svc",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_s.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ),
        root_signer=gov,
    )
    bad_tr = dc_replace(tr, trust_root_digest="0" * 64)

    # 3. sign_legal_hold_record & verify_legal_hold_record edge branches
    with pytest.raises(ValueError, match="non-empty"):
        sign_legal_hold_record(
            hold_id="",
            bundle_id="B-EDGE-1",
            field_merkle_root=tree.field_merkle_root,
            action="PLACE",
            authority="BSA",
            reason="r",
            signer=mlro,
        )
    with pytest.raises(ValueError, match="Unsupported LegalHoldRecord action"):
        sign_legal_hold_record(
            hold_id="H-1",
            bundle_id="B-EDGE-1",
            field_merkle_root=tree.field_merkle_root,
            action="DELETE",  # type: ignore[arg-type]
            authority="BSA",
            reason="r",
            signer=mlro,
        )
    with pytest.raises(ValueError, match="strictly after"):
        sign_legal_hold_record(
            hold_id="H-1",
            bundle_id="B-EDGE-1",
            field_merkle_root=tree.field_merkle_root,
            action="PLACE",
            authority="BSA",
            reason="r",
            signer=mlro,
            effective_at_utc="2026-07-01T00:00:00Z",
            expires_at_utc="2026-06-01T00:00:00Z",
        )

    timed_hold = sign_legal_hold_record(
        hold_id="H-TIMED-1",
        bundle_id="B-EDGE-1",
        field_merkle_root=tree.field_merkle_root,
        action="PLACE",
        authority="EU_AMLA_FIU",
        reason="Timed 2-year hold",
        signer=mlro,
        effective_at_utc="2026-07-01T00:00:00Z",
        expires_at_utc="2028-07-01T00:00:00Z",
    )
    ok_tr_h, errs_tr_h = verify_legal_hold_record(timed_hold, trust_root=tr, evaluation_time_utc="2026-08-01T00:00:00Z")
    assert ok_tr_h and errs_tr_h == []

    assert verify_legal_hold_record({"bad": "shape"}, public_key_pem=mlro.public_key_pem())[0] is False
    assert verify_legal_hold_record(timed_hold)[0] is False
    assert verify_legal_hold_record(timed_hold, public_key_pem=rogue.public_key_pem())[0] is False
    assert verify_legal_hold_record(timed_hold, trust_root=bad_tr)[0] is False

    # COMPILER-only signer is NOT authorized for LegalHoldRecord under InstitutionalTrustRoot
    comp_hold = sign_legal_hold_record(
        hold_id="H-COMP",
        bundle_id="B-EDGE-1",
        field_merkle_root=tree.field_merkle_root,
        action="PLACE",
        authority="OPS",
        reason="Unauthorized role",
        signer=comp,
        effective_at_utc="2026-07-01T00:00:00Z",
    )
    ok_unauth, errs_unauth = verify_legal_hold_record(comp_hold, trust_root=tr)
    assert ok_unauth is False and any("rejected LegalHoldRecord signer" in e for e in errs_unauth)

    bad_dig_hold = dict(timed_hold.to_dict())
    bad_dig_hold["hold_digest"] = "f" * 64
    assert verify_legal_hold_record(bad_dig_hold, public_key_pem=mlro.public_key_pem())[0] is False
    assert VAULT_LEGAL_HOLD_DOMAIN == b"argus.vault.legal_hold.v1"

    # 4. CustodianVaultManager full lifecycle & error branches
    with pytest.raises(ValueError, match="default_retention_days"):
        CustodianVaultManager(tmp_path / "bad_mgr", default_retention_days=0)

    mgr = CustodianVaultManager(tmp_path / "edge_vault")
    with pytest.raises(ValueError, match="JSON object"):
        mgr.seal_salts("B-EDGE-1", b"[1,2,3]")

    salts_bytes = canonical_json(tree.to_salts_dict())
    mgr.seal_salts("B-EDGE-1", salts_bytes, sealed_at_utc="2026-06-15T00:00:00Z")
    # Idempotent identical seal_salts returns path cleanly
    assert mgr.seal_salts("B-EDGE-1", salts_bytes, sealed_at_utc="2026-06-15T00:00:00Z").is_file()

    # Divergent salt seal raises CustodianSaltConflictError
    div_tree = SaltedClaimTree.build({"case_id": "C-EDGE-1", "status": "FAILED"})
    with pytest.raises(CustodianSaltConflictError):
        mgr.seal_salts("B-EDGE-1", canonical_json(div_tree.to_salts_dict()))

    # Invalid LegalHoldRecord & mismatched field_merkle_root rejected
    with pytest.raises(ValueError, match="Invalid LegalHoldRecord"):
        mgr.apply_legal_hold(timed_hold, public_key_pem=rogue.public_key_pem())
    wrong_root_hold = sign_legal_hold_record(
        hold_id="H-WRONG-ROOT",
        bundle_id="B-EDGE-1",
        field_merkle_root=div_tree.field_merkle_root,
        action="PLACE",
        authority="BSA",
        reason="wrong root",
        signer=mlro,
        effective_at_utc="2026-07-01T00:00:00Z",
    )
    with pytest.raises(ValueError, match="does not match"):
        mgr.apply_legal_hold(wrong_root_hold, public_key_pem=mlro.public_key_pem())

    # Apply timed hold; inspect_retention_status shows active in 2027 and auto-expired in 2031
    mgr.apply_legal_hold(timed_hold, trust_root=tr, evaluation_time_utc="2026-08-01T00:00:00Z")
    st_2027 = mgr.inspect_retention_status("B-EDGE-1", evaluation_time_utc="2027-01-01T00:00:00Z")
    assert st_2027.eligible_for_shredding is False and "H-TIMED-1" in st_2027.active_hold_ids
    st_2031 = mgr.inspect_retention_status("B-EDGE-1", evaluation_time_utc="2031-07-01T00:00:00Z")
    assert st_2031.eligible_for_shredding is True and "H-TIMED-1" in st_2031.released_hold_ids

    # Shred after expiry + SCITT anchor; idempotent second shred returns same cert
    tlog = TransparencyLog("edge-shred-log", log_s)
    cert = mgr.shred_expired_salts(
        "B-EDGE-1",
        signer=comp,
        evaluation_time_utc="2031-07-01T00:00:00Z",
        transparency_log=tlog,
        allow_simulated_clock=True,
    )
    cert_again = mgr.shred_expired_salts(
        "B-EDGE-1",
        signer=comp,
        evaluation_time_utc="2031-07-02T00:00:00Z",
        allow_simulated_clock=True,
    )
    assert cert_again.certificate_digest == cert.certificate_digest

    # Post-shred inspect, seal_salts, and apply_legal_hold fail closed
    st_shred = mgr.inspect_retention_status("B-EDGE-1", evaluation_time_utc="2031-08-01T00:00:00Z")
    assert st_shred.shredded is True and "ALREADY_CRYPTO_SHREDDED" in st_shred.blocking_reasons
    with pytest.raises(CustodianSaltConflictError, match="already permanently crypto-shredded"):
        mgr.seal_salts("B-EDGE-1", salts_bytes)
    with pytest.raises(PrematureCryptoShredError, match="already crypto-shredded"):
        mgr.apply_legal_hold(timed_hold, public_key_pem=mlro.public_key_pem())
    with pytest.raises(FileNotFoundError):
        mgr.shred_expired_salts("B-MISSING-99", signer=comp, evaluation_time_utc="2031-07-01T00:00:00Z", allow_simulated_clock=True)

    # 5. verify_crypto_shredding_certificate TrustRoot + negative tamper matrix
    assert CRYPTO_SHRED_CERT_DOMAIN == b"argus.vault.shred_cert.v1"
    ok_tr_c, errs_tr_c = verify_crypto_shredding_certificate(cert, trust_root=tr)
    assert ok_tr_c and errs_tr_c == []

    with pytest.raises(ValueError, match="missing signature"):
        CryptoShreddingCertificate.from_dict({"certificate_version": "argus-crypto-shred-v1"})

    assert verify_crypto_shredding_certificate({"bad": "cert"}, public_key_pem=comp.public_key_pem())[0] is False
    assert verify_crypto_shredding_certificate(cert)[0] is False
    assert verify_crypto_shredding_certificate(cert, public_key_pem=comp.public_key_pem())[0] is False  # missing log_pub
    assert verify_crypto_shredding_certificate(
        cert,
        public_key_pem=comp.public_key_pem(),
        log_public_key_pem=log_s.public_key_pem(),
        expected_log_id="wrong-log-id",
    )[0] is False
    assert verify_crypto_shredding_certificate(
        cert,
        public_key_pem=rogue.public_key_pem(),
        log_public_key_pem=rogue.public_key_pem(),
    )[0] is False
    assert verify_crypto_shredding_certificate(cert, trust_root=bad_tr)[0] is False

    rogue_tr = InstitutionalTrustRoot.build(
        institution_id="ROGUE-BANK",
        issued_at_utc="2026-01-01T00:00:00Z",
        records=(
            KeyGovernanceRecord.create(
                principal_id="rogue-comp",
                allowed_roles=("COMPILER",),
                public_key_pem=rogue.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ),
        root_signer=gov,
    )
    assert verify_crypto_shredding_certificate(cert, trust_root=rogue_tr)[0] is False

    for mut in (
        {"bsa_tipping_off_redacted": False},
        {"zero_overwrite_bytes": 0},
        {"retention_until_utc": "2020-01-01T00:00:00Z"},
        {"shredded_at_utc": "2027-01-01T00:00:00Z"},
        {"shredded_at_utc": "not-a-timestamp"},
        {"certificate_digest": "0" * 64},
    ):
        tampered = dict(cert.to_dict())
        tampered.update(mut)
        ok_t, _ = verify_crypto_shredding_certificate(
            tampered,
            public_key_pem=comp.public_key_pem(),
            log_public_key_pem=log_s.public_key_pem(),
        )
        assert ok_t is False, f"Expected tamper rejection for {mut}"

    # Legacy pre-existing salts.json without .vault_meta.json auto-hydrates metadata on inspect
    legacy_salts_p = mgr.vault_dir / "B-LEGACY-1.salts.json"
    legacy_salts_p.write_bytes(salts_bytes)
    st_leg = mgr.inspect_retention_status("B-LEGACY-1")
    assert st_leg.bundle_id == "B-LEGACY-1" and st_leg.field_merkle_root == tree.field_merkle_root
    with pytest.raises(ValueError, match="retention_days must be >= 1"):
        mgr.seal_salts("B-BAD-RET", salts_bytes, retention_days=0)


def test_canonical_excl_fallback_reentrant_lock_timeout_and_transparency_edge_branches(tmp_path: Path) -> None:
    """Cover canonical.py _atomic_write_excl_fallback, lock reentrancy/timeout & transparency.py recovery/custom store."""
    from argus_verify.canonical import (
        AtomicWriteConflictError,
        CanonicalError,
        FileLockTimeoutError,
        _atomic_write_excl_fallback,
        cross_process_file_lock,
    )
    from argus_verify.transparency import LogStore, TransparencyError

    # 1. _atomic_write_excl_fallback write-once + collision
    excl_target = tmp_path / "excl_once.bin"
    _atomic_write_excl_fallback(excl_target, b"immutable-v1", mode=0o600, eff_mode=0o600, fsync=True)
    assert excl_target.read_bytes() == b"immutable-v1"
    with pytest.raises(AtomicWriteConflictError):
        _atomic_write_excl_fallback(excl_target, b"immutable-v2", mode=0o600, eff_mode=0o600, fsync=True)
    assert excl_target.read_bytes() == b"immutable-v1"

    # 2. cross_process_file_lock invalid timeout, nested reentrancy, and real 2-subprocess timeout contention
    lp = tmp_path / "contention.lock"
    with pytest.raises(CanonicalError, match="timeout_s must be > 0"):
        with cross_process_file_lock(lp, timeout_s=0):
            pass

    with cross_process_file_lock(lp, timeout_s=2.0):
        with cross_process_file_lock(lp, timeout_s=2.0):
            assert lp.exists()

    holder_code = "\n".join(
        [
            "import sys, time",
            "from pathlib import Path",
            "from argus_verify.canonical import cross_process_file_lock",
            "with cross_process_file_lock(Path(sys.argv[1]), timeout_s=5.0):",
            "    print('LOCKED', flush=True)",
            "    time.sleep(0.8)",
        ]
    )
    proc = subprocess.Popen(
        [sys.executable, "-B", "-c", holder_code, str(lp)],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready == "LOCKED"
        with pytest.raises(FileLockTimeoutError):
            with cross_process_file_lock(lp, timeout_s=0.12):
                pass
    finally:
        proc.wait(timeout=10)

    # 3. transparency.py recover_torn_tail clean/error paths + append_entry_idempotent + custom LogStore
    log_s = Ed25519Signer.generate()
    other_s = Ed25519Signer.generate()
    jpath = tmp_path / "edge_tlog.jsonl"
    jstore = JsonlFileLogStore(jpath)
    tlog = TransparencyLog("edge-tlog", log_s, store=jstore)

    # Missing file recovery fails closed
    empty_sth = tlog.current_sth()
    with pytest.raises(TransparencyError, match="does not exist"):
        jstore.recover_torn_tail(expected_sth=empty_sth, log_public_key_pem=log_s.public_key_pem())

    idx0, is_new0 = jstore.append_entry_idempotent(canonical_json({"seq": 0}))
    idx0_dup, is_new0_dup = jstore.append_entry_idempotent(canonical_json({"seq": 0}))
    assert (idx0, is_new0) == (0, True) and (idx0_dup, is_new0_dup) == (0, False)

    sth1 = tlog.current_sth()
    # Invalid STH signature rejected
    with pytest.raises(TransparencyError, match="invalid expected_sth signature"):
        jstore.recover_torn_tail(expected_sth=sth1, log_public_key_pem=other_s.public_key_pem())

    # Clean file with matching STH returns CLEAN_NO_TORN_TAIL
    clean_rep = jstore.recover_torn_tail(expected_sth=sth1, log_public_key_pem=log_s.public_key_pem())
    assert clean_rep["recovered"] is False and clean_rep["status"] == "CLEAN_NO_TORN_TAIL"

    # Clean file with mismatched STH fails closed
    with pytest.raises(TransparencyError, match="does not match expected_sth"):
        jstore.recover_torn_tail(expected_sth=empty_sth, log_public_key_pem=log_s.public_key_pem())

    # Torn tail with mismatched prefix root fails closed
    jpath.write_bytes(jpath.read_bytes() + b'{"torn":true')
    other_log = TransparencyLog("edge-tlog", log_s)
    other_log.append_digest_leaf({"different": "leaf"})
    wrong_root_sth = other_log.current_sth()
    with pytest.raises(TransparencyError, match="intact prefix Merkle root"):
        jstore.recover_torn_tail(expected_sth=wrong_root_sth, log_public_key_pem=log_s.public_key_pem())

    # Custom LogStore subclass exercises generic _sync_merkle_tree / tree_size / _leaf_hashes paths
    class _CustomListStore(LogStore):
        def __init__(self) -> None:
            self.items: list[bytes] = []

        def load_entries(self) -> list[bytes]:
            return list(self.items)

        def append_entry(self, entry_bytes: bytes) -> int:
            self.items.append(entry_bytes)
            return len(self.items) - 1

    cstore = _CustomListStore()
    clog = TransparencyLog("custom-log", log_s, store=cstore)
    clog.append_digest_leaf({"k": 1})
    clog.append_digest_leaf({"k": 2})
    assert clog.tree_size == 2 and len(clog._leaf_hashes()) == 2
    # Mutating prior entry triggers _merkle.reset() rebuild branch
    cstore.items[1] = canonical_json({"k": 22})
    cstore.items.append(canonical_json({"k": 3}))
    assert clog.current_sth().tree_size == 3
    # Truncation raises TransparencyError
    cstore.items.pop()
    with pytest.raises(TransparencyError, match="truncated"):
        clog.current_sth()


def test_federation_supersession_server_vault_errors_and_mcp_idempotency(tmp_path: Path) -> None:
    """Close differential coverage on federation VerifiableSupersessionIndex, server vault/journal errors & MCP idempotency."""
    from dataclasses import replace as dc_replace

    from argus_verify.federation import (
        FederationError,
        SupersessionEdge,
        VerifiableSupersessionIndex,
        build_verifiable_supersession_index,
        verify_verifiable_supersession_index,
    )
    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import _HardenedSidecarASGIMiddleware, _IdempotencyJournal

    gov = Ed25519Signer.generate()
    comp = Ed25519Signer.generate()
    rogue = Ed25519Signer.generate()
    log_s = Ed25519Signer.generate()

    tr = InstitutionalTrustRoot.build(
        institution_id="BANK-FED-EDGE",
        issued_at_utc="2026-01-01T00:00:00Z",
        records=(
            KeyGovernanceRecord.create(
                principal_id="compiler-svc",
                allowed_roles=("COMPILER",),
                public_key_pem=comp.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="scitt-log-svc",
                allowed_roles=("SCITT_LOG",),
                public_key_pem=log_s.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ),
        root_signer=gov,
    )
    bad_tr = dc_replace(tr, trust_root_digest="0" * 64)

    # 1. VerifiableSupersessionIndex from_dict & anomaly / verification error branches
    bad_payloads: tuple[dict[str, Any], ...] = (
        {},
        {"sth": {}},
        {"sth": {}, "log_signature": {}},
    )
    for bad_payload in bad_payloads:
        with pytest.raises(FederationError):
            VerifiableSupersessionIndex.from_dict(bad_payload)

    def _signed_receipt(
        signer_obj: Ed25519Signer,
        *,
        bundle_id: str,
        payload_digest: str,
        rev: int,
        parent_digest: str | None = None,
        supersedes_bid: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "receipt_version": "argus-audit-receipt-v1.1",
            "bundle_id": bundle_id,
            "compiled_at_utc": "2026-06-15T12:00:00Z",
            "revision_number": rev,
            "parent_bundle_digest": parent_digest,
            "payload_digest": payload_digest,
            "ledger_digest": "1" * 64,
            "field_merkle_root": "2" * 64,
            "compiler_key_id": signer_obj.key_id,
            "bsa_tipping_off_redacted": True,
        }
        if supersedes_bid is not None:
            body["supersedes_bundle_id"] = supersedes_bid
        from argus_verify.crypto import RECEIPT_SIG_DOMAIN, serialize_signature_envelope

        rdig = canonical_digest(body, domain=RECEIPT_SIG_DOMAIN)
        return {
            **body,
            "receipt_digest": rdig,
            "receipt_signature": serialize_signature_envelope(signer_obj, RECEIPT_SIG_DOMAIN, rdig),
        }

    tlog = TransparencyLog("fed-edge-log", log_s)
    # Leaf 0: valid rev 1
    tlog.append_digest_leaf(_signed_receipt(comp, bundle_id="B-PARENT", payload_digest="a" * 64, rev=1))
    # Leaf 1: non-JSON leaf (ignored cleanly)
    tlog.store.append_entry(b"not-json-leaf")
    # Leaf 2: tampered unsigned receipt claiming parent (anomaly)
    tlog.append_digest_leaf(
        {
            "receipt_version": "argus-audit-receipt-v1.1",
            "bundle_id": "B-UNSIGNED",
            "parent_bundle_digest": "a" * 64,
            "receipt_digest": "0" * 64,
        }
    )
    # Leaf 3: orphan parent_bundle_digest not in log (anomaly)
    tlog.append_digest_leaf(_signed_receipt(comp, bundle_id="B-ORPHAN", payload_digest="b" * 64, rev=2, parent_digest="9" * 64))
    # Leaf 4: non-increasing revision_number <= parent (anomaly)
    tlog.append_digest_leaf(_signed_receipt(comp, bundle_id="B-LOWREV", payload_digest="c" * 64, rev=1, parent_digest="a" * 64))
    # Leaf 5: mismatched supersedes_bundle_id (anomaly)
    tlog.append_digest_leaf(
        _signed_receipt(
            comp, bundle_id="B-BADBID", payload_digest="d" * 64, rev=2, parent_digest="a" * 64, supersedes_bid="B-OTHER"
        )
    )
    # Leaf 6: valid rev 2 superseding B-PARENT
    tlog.append_digest_leaf(
        _signed_receipt(
            comp, bundle_id="B-CHILD1", payload_digest="e" * 64, rev=2, parent_digest="a" * 64, supersedes_bid="B-PARENT"
        )
    )
    # Leaf 7: conflicting second supersession of B-PARENT (anomaly)
    tlog.append_digest_leaf(
        _signed_receipt(
            comp, bundle_id="B-CHILD2", payload_digest="f" * 64, rev=3, parent_digest="a" * 64, supersedes_bid="B-PARENT"
        )
    )
    # Leaf 8: unauthorized rogue COMPILER signature claiming parent (anomaly under TrustRoot)
    tlog.append_digest_leaf(_signed_receipt(rogue, bundle_id="B-ROGUE", payload_digest="7" * 64, rev=2, parent_digest="e" * 64))

    with pytest.raises(FederationError, match="Invalid InstitutionalTrustRoot"):
        build_verifiable_supersession_index(tlog, trust_root=bad_tr)
    with pytest.raises(FederationError, match="tree_size"):
        build_verifiable_supersession_index(tlog, trust_root=tr, entries_override=[])

    idx = build_verifiable_supersession_index(tlog, trust_root=tr)
    assert len(idx.edges) == 1
    assert idx.find_successor(bundle_id="B-PARENT") is not None
    assert idx.is_superseded(bundle_id="B-PARENT") is True
    assert len(idx.rejected_lineage_anomalies) >= 6

    # verify_verifiable_supersession_index with TrustRoot + all error branches
    ok_idx, errs_idx = verify_verifiable_supersession_index(idx, trust_root=tr)
    assert ok_idx and errs_idx == []
    assert verify_verifiable_supersession_index({"bad": "idx"}, log_public_key_pem=log_s.public_key_pem())[0] is False
    assert verify_verifiable_supersession_index(idx, log_public_key_pem=log_s.public_key_pem(), expected_log_id="other")[0] is False
    assert verify_verifiable_supersession_index(idx)[0] is False
    assert verify_verifiable_supersession_index(idx, log_public_key_pem=rogue.public_key_pem())[0] is False

    tr_no_log = InstitutionalTrustRoot.build(
        institution_id="NO-LOG-KEY",
        issued_at_utc="2026-01-01T00:00:00Z",
        records=(
            KeyGovernanceRecord.create(
                principal_id="compiler-only",
                allowed_roles=("COMPILER",),
                public_key_pem=comp.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ),
        root_signer=gov,
    )
    assert verify_verifiable_supersession_index(idx, trust_root=tr_no_log)[0] is False

    bad_hdr = dict(idx.to_dict())
    bad_hdr["tree_size"] = 999
    assert verify_verifiable_supersession_index(bad_hdr, log_public_key_pem=log_s.public_key_pem())[0] is False

    bad_edge_idx = VerifiableSupersessionIndex(
        index_version=idx.index_version,
        log_id=idx.log_id,
        tree_size=idx.tree_size,
        root_hash=idx.root_hash,
        sth=idx.sth,
        edges=(
            SupersessionEdge(
                parent_bundle_id="P",
                parent_payload_digest="a" * 64,
                parent_leaf_index=5,
                parent_revision_number=2,
                successor_bundle_id="C",
                successor_payload_digest="b" * 64,
                successor_leaf_index=2,
                successor_revision_number=2,
                compiler_key_id=comp.key_id,
            ),
        ),
        rejected_lineage_anomalies=(),
        bsa_tipping_off_redacted=True,
        index_digest=idx.index_digest,
        log_signature=idx.log_signature,
    )
    ok_be, errs_be = verify_verifiable_supersession_index(bad_edge_idx, log_public_key_pem=log_s.public_key_pem())
    assert ok_be is False and any("monotonic bounds" in e for e in errs_be) and any("strictly increasing" in e for e in errs_be)

    # 2. Server vault/trust-root/journal edge error branches
    async def _noop_asgi(scope: Any, receive: Any, send: Any) -> None:
        return None

    with pytest.raises(ValueError, match="max_concurrent_compute"):
        _HardenedSidecarASGIMiddleware(_noop_asgi, max_concurrent_compute=0)
    with pytest.raises(ValueError, match="governance signature check"):
        create_sidecar_app(trust_root=tr, governance_root_public_key_pem=rogue.public_key_pem())

    app_no_vault = create_sidecar_app(compiler_signer=comp)
    c_nv = TestClient(app_no_vault)
    assert c_nv.post("/v1/vault/legal-hold", json={"legal_hold": {}}).status_code == 400
    assert c_nv.post("/v1/vault/shred", json={"bundle_id": "B-1"}).status_code == 400
    assert c_nv.post("/v1/vault/verify-shred", json={"certificate": {}}).status_code == 400

    # Sidecar with vault: 404 missing bundle on /v1/vault/shred and 400 invalid Idempotency-Key / header-body conflict
    app_v = create_sidecar_app(compiler_signer=comp, custodian_salts_dir=tmp_path / "srv_vault")
    c_v = TestClient(app_v)
    assert c_v.post("/v1/vault/shred", json={"bundle_id": "B-NO-SUCH"}).status_code == 404
    assert c_v.post("/v1/vault/shred", headers={"Idempotency-Key": "bad key with spaces!"}, json={"bundle_id": "B-NO-SUCH"}).status_code == 400
    assert c_v.post(
        "/v1/vault/shred",
        headers={"Idempotency-Key": "k-hdr"},
        json={"bundle_id": "B-NO-SUCH", "idempotency_key": "k-body"},
    ).status_code == 400

    # _IdempotencyJournal truncation, malformed line, and LRU eviction paths
    jdir = tmp_path / "j_edges"
    j = _IdempotencyJournal(journal_dir=jdir, max_entries=1)
    j.commit_entry(endpoint="POST /v1/compile", key="k1", req_digest="1" * 64, result={"a": 1})
    j.commit_entry(endpoint="POST /v1/compile", key="k2", req_digest="2" * 64, result={"a": 2})
    assert len(j._entries) == 1
    assert j._journal_path is not None and j._superseded_path is not None
    # Append malformed + blank lines and truncate to exercise offset reset
    j._journal_path.write_bytes(b"\nnot-json\n[]\n{\"endpoint\":1}\n")
    j._superseded_path.write_bytes(b"\nnot-json\n")
    j._rehydrate_from_disk()
    assert j.get_superseded_by("missing") is None

    # 3. MCP argus_seal_bundle idempotency replay, conflict, and LRU eviction (mcp_server.py lines 1510-1527)
    mcp = ArgusMCPServer()
    mcp._max_seal_idempotency_entries = 1
    ledger, prop = _hole_open_sar_ledger_and_proposal()
    args1 = {
        "ledger": ledger.to_dict(),
        "proposal": prop.model_dump(mode="json"),
        "compiled_at_utc": "2026-06-15T12:05:00Z",
        "idempotency_key": "mcp-idem-1",
    }
    res1, err1 = mcp.call_tool("argus_seal_bundle", args1)
    assert err1 is False
    res1_rep, err1_rep = mcp.call_tool("argus_seal_bundle", args1)
    assert err1_rep is False and res1_rep.get("idempotent_replay") is True and res1_rep["bundle_id"] == res1["bundle_id"]

    # Same idempotency_key with different payload raises conflict error
    args_conflict = {**args1, "compiled_at_utc": "2026-06-15T12:06:00Z"}
    res_conf, err_conf = mcp.call_tool("argus_seal_bundle", args_conflict)
    assert err_conf is True and "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT" in str(res_conf)

    # Second distinct key triggers LRU eviction
    args2 = {**args1, "idempotency_key": "mcp-idem-2", "compiled_at_utc": "2026-06-15T12:07:00Z"}
    res2, err2 = mcp.call_tool("argus_seal_bundle", args2)
    assert err2 is False and len(mcp._seal_idempotency) == 1

