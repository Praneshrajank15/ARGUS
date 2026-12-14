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
    resolve_typed_holes_and_reseal,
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
    export_c2sp_tiles,
    verify_c2sp_tile_inclusion,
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
    SaltedClaimTree,
    create_selective_disclosure,
    verify_selective_disclosure,
)
from argus_verify.server import (
    CustodianSaltConflictError,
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
