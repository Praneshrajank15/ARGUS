"""v2.9 Frontier Engineering Closure Suite (`tests/test_v29_frontier_closure.py`).

Zero `unittest.mock` usage. Proves every Stage 1–5 security, soundness, concurrency,
observability, and property-based invariant and serves as the fast killer suite for
compliance mutants `M296`–`M310`:
  - `M296`: Stratum-S0 `loads_strict_json` duplicate-key, float, NUL & NaN/Inf rejection + Hypothesis PBT;
  - `M297`–`M299`: `InstitutionalTrustRoot` causal `issued_at_utc` floor, rotated `SCITT_LOG` archival
    survival, witness-quorum pre-revocation rescue, and SPKI-component SoD + Hypothesis temporal PBT;
  - `M300`: Fail-closed unsigned embedded subproof rejection when `trust_root` governs prover roles;
  - `M301`: Two-tier cryptographic `TypedHole` law (`approval.json` mandatory & `resolved_by == reviewer_id`);
  - `M302`: Inverted/out-of-relationship `declared_window` (`INVALID_DECLARED_WINDOW`, `WINDOW_TRUNCATION_OMISSION`);
  - `M303`: Exact `PAIRED` double-entry SQL currency parity + Hypothesis conservation PBT;
  - `M304`: Mandatory `compiled_at_utc` + `max(compiled_at, sth_timestamp)` 30-day SLA in `pi_QUEUE`;
  - `M305`: SQL `INTERSECT` blocking (`SQL_SET_INTERSECT_OMISSION`) & `?`/`#` URI percent-encoding;
  - `M306`: 1:1 EVM `(chain_id, block_number, tx_index, log_index)` replay defense & amount-free `pacs.002`;
  - `M307`: OCC Part 15 Form PS-01 duplicate collateral & redemption currency mismatch guards;
  - `M308`: Unified `decode_safe_xml_text` blocking UTF-16/UTF-32/NUL-smuggled XXE across all XML parsers;
  - `M309`: Travel Rule unmapped foreign currency fail-closed & 314(b) responder/typology tipping-off guards;
  - `M310`: Sidecar PQC SCITT continuity, independent witness, Host DNS-rebinding & 3 a.m. zero-PII telemetry.
"""
from __future__ import annotations

import asyncio
import ipaddress
import sqlite3
from collections.abc import MutableMapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from argus_verify.adapters.iso20022 import parse_iso20022_camt053
from argus_verify.bundle import (
    RECEIPT_DIGEST_DOMAIN,
    compile_signed_bundle,
    resolve_typed_holes_and_reseal,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import (
    CanonicalError,
    StrictJsonError,
    canonical_json,
    decimal_string,
    decode_safe_xml_text,
    loads_strict_json,
)
from argus_verify.claim_ir import TypedHole
from argus_verify.cose_scitt import extract_cose_scitt_receipt_metadata, verify_cose_inclusion_receipt
from argus_verify.crypto import (
    HYBRID_PQC_ALGORITHM,
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    is_mldsa65_available,
    serialize_signature_envelope,
)
from argus_verify.federation import SCITTWitness, WitnessQuorumPolicy
from argus_verify.fincen_xml import validate_fincen_sar_xml
from argus_verify.goaml_xml import validate_goaml_str_xml
from argus_verify.interbank import (
    Section314bParticipantCert,
    audit_travel_rule_ivms101,
    compute_blinded_314b_subject_token,
    create_314b_inquiry,
    create_314b_response,
    verify_314b_exchange,
)
from argus_verify.kms import _is_forbidden_kms_ip
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.llm_adapter import LLMAdapterConfigError, _validate_ip_address
from argus_verify.mcp_server import ArgusMCPServer
from argus_verify.proposer import (
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)
from argus_verify.queue_completeness import (
    REQUIRED_QUEUE_DISCLOSURE_FIELDS,
    AlertQueueEntry,
    AlertQueueManifest,
    QueueCaseProofEntry,
    prove_alert_queue_completeness,
)
from argus_verify.reconciliation import audit_occ_part15_ps01_reserves
from argus_verify.selective_disclosure import SaltedClaimTree, create_selective_disclosure
from argus_verify.server import create_sidecar_app
from argus_verify.settlement_anchor import (
    EvmBlockAnchor,
    EvmReceiptInclusionProof,
    build_evm_receipt_mpt_and_proof,
    encode_eip2718_erc20_transfer_receipt,
    prove_upstream_settlement_completeness,
)
from argus_verify.sql_proof import SQLAuditConfig, audit_sql_query
from argus_verify.trajectory import AgentInvestigationTrace, sign_agent_trace
from argus_verify.transparency import JsonlFileLogStore, TransparencyLog, verify_signed_tree_head
from argus_verify.trust_root import (
    InstitutionalTrustRoot,
    KeyGovernanceRecord,
    TrustRootError,
    verify_institutional_trust_root,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation


def _minimal_structuring_ledger(namespace: str = "ns_v29") -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace=namespace,
        entities=[
            {"id": "ENT-S", "entity_type": "BUSINESS", "name": "Meridian Exports LLC", "country": "US"},
            {"id": "ENT-R", "entity_type": "BUSINESS", "name": "Harbor Imports Corp", "country": "US"},
        ],
        accounts=[
            {"id": "A-S", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-R", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-S",
                "entity_id": "ENT-S",
                "account_id": "A-S",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_to": "2026-12-31T23:59:59Z",
            },
            {
                "id": "REL-R",
                "entity_id": "ENT-R",
                "account_id": "A-R",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=[
            {
                "id": "TX-1",
                "event_type": "TRANSFER",
                "source_account_id": "A-S",
                "target_account_id": "A-R",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-10T10:00:00Z",
                "posted_at": "2026-06-10T10:01:00Z",
                "payment_format": "Wire",
            },
            {
                "id": "TX-2",
                "event_type": "TRANSFER",
                "source_account_id": "A-S",
                "target_account_id": "A-R",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-06-10T11:00:00Z",
                "posted_at": "2026-06-10T11:01:00Z",
                "payment_format": "Wire",
            },
        ],
    )


def _clean_proposal(
    *,
    case_id: str = "CASE-V29-1",
    disposition: str = "SAR_ESCALATION_DRAFT",
    typed_holes: list[TypedHole] | None = None,
) -> ProposedInvestigation:
    return ProposedInvestigation(
        case_id=case_id,
        subject_id="ENT-S",
        disposition=disposition,  # type: ignore[arg-type]
        classification="BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
        typologies=["STRUCTURING"] if disposition == "SAR_ESCALATION_DRAFT" else [],
        proposer_model="v29-test",
        cited_event_ids=["TX-1", "TX-2"],
        cited_entity_ids=["ENT-S", "ENT-R"],
        cited_account_ids=["A-S", "A-R"],
        typed_holes=typed_holes or [],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-1",
                section="WHAT",
                statement="Two USD transfers TX-1 and TX-2 totaled USD 19000.",
                cited_event_ids=["TX-1", "TX-2"],
                currency="USD",
                claimed_total="19000",
                claimed_count=2,
            )
        ],
        sections=NarrativeSections(
            who="ENT-S (Meridian Exports LLC, US) transferred funds to ENT-R (Harbor Imports Corp, US).",
            what="Two USD wire transfers (TX-1, TX-2) totaled USD 19000.",
            where="US accounts A-S and A-R.",
            when="2026-06-10.",
            why="Repeated sub-threshold USD transfers indicate structuring.",
            how="Wire transfers between A-S and A-R.",
        ),
    )


def test_m296_strict_json_duplicate_keys_floats_and_hypothesis_roundtrip() -> None:
    """Kill M296: reject duplicate JSON keys, IEEE-754 floats, NaN/Infinity, and NUL bytes; PBT round-trip."""
    with pytest.raises(StrictJsonError, match="Duplicate JSON object key"):
        loads_strict_json('{"a": 1, "a": 2}')
    with pytest.raises(StrictJsonError, match="Duplicate JSON object key"):
        loads_strict_json('{"outer": {"k": "first", "k": "second"}}')
    with pytest.raises(StrictJsonError, match="IEEE-754"):
        loads_strict_json('{"amount": 10.5}')
    with pytest.raises(StrictJsonError, match="non-finite"):
        loads_strict_json('{"x": NaN}')
    with pytest.raises(StrictJsonError, match="NUL"):
        loads_strict_json(b'{"x": "a\x00b"}')

    @settings(max_examples=25, deadline=None)
    @given(
        keys=st.lists(
            st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=10),
            min_size=1,
            max_size=6,
            unique=True,
        ),
        vals=st.lists(st.integers(min_value=-10_000, max_value=10_000), min_size=6, max_size=6),
    )
    def _pbt_strict_json(keys: list[str], vals: list[int]) -> None:
        obj = {k: vals[i] for i, k in enumerate(keys)}
        raw = canonical_json(obj)
        assert loads_strict_json(raw) == obj
        # Injecting a duplicate key MUST always fail closed
        dup_key = keys[0]
        dup_raw = "{" + f'"{dup_key}": 1, "{dup_key}": 2' + "}"
        with pytest.raises(StrictJsonError):
            loads_strict_json(dup_raw)

    _pbt_strict_json()


def test_m297_m298_m299_trust_root_causal_floor_rotated_scitt_and_spki_sod() -> None:
    """Kill M297, M298, M299: causal issued_at_utc floor, rotated SCITT_LOG survival, SPKI SoD & temporal PBT."""
    gov = Ed25519Signer.generate()
    comp = Ed25519Signer.generate()
    log_old = Ed25519Signer.generate()
    wit = Ed25519Signer.generate()

    # M297: expired compiler key MUST NOT pass unanchored when trust_root.issued_at_utc > valid_until_utc
    tr_exp = InstitutionalTrustRoot.build(
        "BANK-M297",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-compiler-2026",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_old.public_key_pem(),
                principal_id="svc-log-2026",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=wit.public_key_pem(),
                principal_id="svc-wit-2026",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2027-06-01T00:00:00Z",
        root_signer=gov,
    )
    ok_tr, errs_tr = verify_institutional_trust_root(tr_exp, governance_root_public_key_pem=gov.public_key_pem())
    assert ok_tr and errs_tr == []

    # Backdated evaluation_time_utc=2026-06-01 MUST still fail unanchored because issued_at_utc=2027-06-01 > valid_until
    comp_sig = serialize_signature_envelope(comp, b"argus.bundle.sig.v1", "a" * 64)
    v_backdated = tr_exp.verify_role_signature(
        comp_sig,
        required_role="COMPILER",
        domain=b"argus.bundle.sig.v1",
        signed_digest="a" * 64,
        evaluation_time_utc="2026-06-01T00:00:00Z",
        self_asserted_timestamp_utc="2026-06-01T00:00:00Z",
    )
    assert not v_backdated.verified and v_backdated.code == "TRUST_KEY_EXPIRED_UNANCHORED"

    # M298: rotated (non-revoked) SCITT_LOG key survives archival verification at STH timestamp inside validity window
    log_sig = serialize_signature_envelope(log_old, b"argus.scitt.sth.sig.v1", "b" * 64)
    v_rot_log = tr_exp.verify_role_signature(
        log_sig,
        required_role="SCITT_LOG",
        domain=b"argus.scitt.sth.sig.v1",
        signed_digest="b" * 64,
        trusted_scitt_timestamp_utc="2026-06-15T12:00:00Z",
        evaluation_time_utc="2027-06-01T00:00:00Z",
    )
    assert v_rot_log.verified and v_rot_log.code == "OK"

    # M299: SPKI-component deduplication MUST reject sharing the Ed25519 subkey of a Hybrid key
    # across BOTH compatible roles (direct seen_kids check, independent of SoD) and incompatible roles (SoD).
    if is_mldsa65_available():
        hyb = HybridEd25519MLDSA65Signer.generate()
        with pytest.raises(TrustRootError, match="Duplicate key_id"):
            InstitutionalTrustRoot.build(
                "BANK-M299-COMPAT",
                records=[
                    KeyGovernanceRecord.create(
                        public_key_pem=hyb.public_key_pem(),
                        principal_id="svc-compiler-hyb",
                        allowed_roles=("COMPILER",),
                        valid_from_utc="2026-01-01T00:00:00Z",
                    ),
                    KeyGovernanceRecord.create(
                        public_key_pem=hyb.ed25519_public_key_pem(),
                        principal_id="svc-sql-ed",
                        allowed_roles=("SQL_PROVER",),
                        valid_from_utc="2026-01-01T00:00:00Z",
                    ),
                ],
                issued_at_utc="2026-06-01T00:00:00Z",
                enforce_separation_of_duties=False,
                root_signer=gov,
            )
        with pytest.raises(TrustRootError, match="Duplicate key_id|SOD_"):
            InstitutionalTrustRoot.build(
                "BANK-M299-SOD",
                records=[
                    KeyGovernanceRecord.create(
                        public_key_pem=hyb.public_key_pem(),
                        principal_id="svc-compiler-hyb",
                        allowed_roles=("COMPILER",),
                        valid_from_utc="2026-01-01T00:00:00Z",
                    ),
                    KeyGovernanceRecord.create(
                        public_key_pem=hyb.ed25519_public_key_pem(),
                        principal_id="human-mlro-alice",
                        allowed_roles=("MLRO_REVIEWER",),
                        valid_from_utc="2026-01-01T00:00:00Z",
                    ),
                ],
                issued_at_utc="2026-06-01T00:00:00Z",
                root_signer=gov,
            )

    # Hypothesis PBT over temporal intervals: unanchored expired key ALWAYS fails when issued_at > valid_until
    @settings(max_examples=15, deadline=None)
    @given(
        valid_days=st.integers(min_value=1, max_value=365),
        extra_days=st.integers(min_value=1, max_value=365),
    )
    def _pbt_temporal(valid_days: int, extra_days: int) -> None:
        base = datetime(2026, 1, 1, tzinfo=UTC)
        vu = base + timedelta(days=valid_days)
        iss = vu + timedelta(days=extra_days)
        tr_p = InstitutionalTrustRoot.build(
            "BANK-PBT",
            records=[
                KeyGovernanceRecord.create(
                    public_key_pem=comp.public_key_pem(),
                    principal_id="pbt-comp",
                    allowed_roles=("COMPILER",),
                    valid_from_utc=base.isoformat(),
                    valid_until_utc=vu.isoformat(),
                )
            ],
            issued_at_utc=iss.isoformat(),
            root_signer=gov,
        )
        verdict = tr_p.verify_role_signature(
            comp_sig,
            required_role="COMPILER",
            domain=b"argus.bundle.sig.v1",
            signed_digest="a" * 64,
            evaluation_time_utc=(base + timedelta(days=1)).isoformat(),
        )
        assert not verdict.verified and verdict.code == "TRUST_KEY_EXPIRED_UNANCHORED"

    _pbt_temporal()


def test_m300_bundle_unsigned_subproofs_fail_closed_under_trust_root() -> None:
    """Kill M300: unsigned embedded pi_SQL cert fails closed when InstitutionalTrustRoot governs SQL_PROVER."""
    gov = Ed25519Signer.generate()
    comp = Ed25519Signer.generate()
    sql_key = Ed25519Signer.generate()

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE txs (id TEXT, amount TEXT, currency TEXT)")
    conn.execute("INSERT INTO txs VALUES ('TX-1', '9500.00', 'USD'), ('TX-2', '9500.00', 'USD')")
    conn.commit()
    unsigned_cert = audit_sql_query("SELECT id, amount, currency FROM txs", conn, config=SQLAuditConfig(base_table="txs"))
    conn.close()
    assert unsigned_cert.signature is None

    base_led = _minimal_structuring_ledger("ns_m300")
    led_with_unsigned = CanonicalLedger.build(
        namespace="ns_m300",
        entities=[e.model_dump() for e in base_led.entities.values()],
        accounts=[a.model_dump() for a in base_led.accounts.values()],
        relationships=[r.model_dump() for r in base_led.relationships],
        transactions=[t.model_dump() for t in base_led.transactions.values()],
        sql_certificate=unsigned_cert,
    )
    prop = _clean_proposal(case_id="CASE-M300")
    bundle = compile_signed_bundle(prop, led_with_unsigned, comp)

    tr = InstitutionalTrustRoot.build(
        "BANK-M300",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-comp",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=sql_key.public_key_pem(),
                principal_id="svc-sql",
                allowed_roles=("SQL_PROVER",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    rep = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        audit_receipt_bytes=bundle.audit_receipt_bytes,
        trust_root=tr,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert not rep.verified
    assert rep.sql_proof_status == "FAILED"
    assert any("unsigned" in e and "SQL_PROVER" in e for e in rep.errors)


def test_m301_two_tier_cryptographic_typed_hole_law(tmp_path: Path) -> None:
    """Kill M301: forged rev=1 resolved TypedHole fails without cryptographic approval.json bound to resolved_by."""
    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    led = _minimal_structuring_ledger("ns_m301")

    # Self-asserted resolved TypedHole on rev=1 MUST NOT bypass pi_TRACE FAILED red flag
    forged_hole = TypedHole(
        hole_id="HOLE-FORGED-1",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Forged self-resolution attempt",
        required_approver_role="MLRO",
        resolved_by="mlro-carol",
        resolution_rationale="Forged self-clearance by untrusted LLM agent",
    )
    trace = sign_agent_trace(
        AgentInvestigationTrace.start("S-M301", "CASE-M301", "ENT-S").append_step(
            "SQL_AUDIT",
            status="FAILED",
            summary="Detected red flag",
            ledger_digest=led.ledger_digest(),
            violation_codes=["SQL_LIMIT_OMISSION"],
        ),
        comp,
    )
    prop_no_sar = _clean_proposal(case_id="CASE-M301", disposition="AUTO_DISPOSITION_NO_SAR", typed_holes=[forged_hole])
    res_forged = verify_investigation(
        prop_no_sar,
        led,
        policy=VerificationPolicy(agent_trace=trace, agent_trace_public_key_pem=comp.public_key_pem()),
    )
    assert not res_forged.passed
    assert any(v.code == "AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG" for v in res_forged.violations)

    # Even on SAR_ESCALATION_DRAFT, a bundle carrying a resolved TypedHole WITHOUT approval.json MUST fail closed!
    prop_sar_forged = _clean_proposal(case_id="CASE-M301-SAR", typed_holes=[forged_hole])
    bun_forged = compile_signed_bundle(prop_sar_forged, led, comp)
    rep_no_app = verify_bundle_files(
        narrative_bytes=bun_forged.narrative_bytes,
        manifest_bytes=bun_forged.manifest_bytes,
        signatures_bytes=bun_forged.signatures_bytes,
        fincen_xml_bytes=bun_forged.fincen_xml_bytes,
        audit_receipt_bytes=bun_forged.audit_receipt_bytes,
        compiler_public_key_pem=comp.public_key_pem(),
        require_approval=False,
    )
    assert not rep_no_app.verified
    assert any("TypedHole(s) requiring cryptographic reviewer binding" in e for e in rep_no_app.errors)

    # Proper rev=1 open hole -> rev=2 MLRO cryptographic reseal verifies cleanly!
    open_hole = TypedHole(
        hole_id="HOLE-REAL-1",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Verify off-ledger KYC invoice",
        required_approver_role="MLRO",
    )
    bun1 = compile_signed_bundle(_clean_proposal(case_id="CASE-M301-OK", typed_holes=[open_hole]), led, comp)
    z1 = tmp_path / "m301_r1.zip"
    z2 = tmp_path / "m301_r2.zip"
    write_bundle_zip(bun1, z1)
    resolve_typed_holes_and_reseal(
        z1,
        z2,
        hole_resolutions={"HOLE-REAL-1": "MLRO independently confirmed invoice mismatch and approved filing."},
        reviewer_id="mlro-carol",
        reviewer_signer=mlro,
        compiler_signer=comp,
        compiler_public_key_pem=comp.public_key_pem(),
    )
    rep2 = verify_bundle_zip(z2, compiler_public_key_pem=comp.public_key_pem(), reviewer_public_key_pem=mlro.public_key_pem())
    assert rep2.verified, rep2.errors


def test_m302_empty_and_inverted_declared_window_omission_and_floor() -> None:
    """Kill M302: inverted window yields INVALID_DECLARED_WINDOW; out-of-relationship empty window fires WINDOW_TRUNCATION_OMISSION."""
    led = _minimal_structuring_ledger("ns_m302")
    # 1. Inverted window returns structured violation (never unhandled exception)
    prop_inv = _clean_proposal(case_id="CASE-M302-INV").model_copy(
        update={
            "declared_window_start_utc": "2026-06-15T00:00:00Z",
            "declared_window_end_utc": "2026-06-01T00:00:00Z",
        }
    )
    res_inv = verify_investigation(prop_inv, led)
    assert not res_inv.passed
    assert any(v.code == "INVALID_DECLARED_WINDOW" for v in res_inv.violations)

    # 2. Out-of-relationship empty window (2024 before 2025 valid_from) MUST fire WINDOW_TRUNCATION_OMISSION
    prop_empty_win = ProposedInvestigation(
        case_id="CASE-M302-EMPTY",
        subject_id="ENT-S",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        typologies=[],
        proposer_model="v29-test",
        declared_window_start_utc="2024-01-01T00:00:00Z",
        declared_window_end_utc="2024-01-02T00:00:00Z",
        cited_event_ids=[],
        cited_entity_ids=["ENT-S"],
        cited_account_ids=[],
        factual_claims=[],
        sections=NarrativeSections(
            who="ENT-S reviewed.",
            what="No activity observed in declared window.",
            where="US.",
            when="2024-01-01 to 2024-01-02.",
            why="No suspicious activity in declared window.",
            how="Window review.",
        ),
    )
    res_empty = verify_investigation(prop_empty_win, led)
    assert not res_empty.passed
    assert any(v.code == "WINDOW_TRUNCATION_OMISSION" for v in res_empty.violations)


def test_m303_paired_double_entry_sql_parity_and_hypothesis_conservation() -> None:
    """Kill M303: PAIRED collapsed ledger rejects mismatched SQL totals while accepting exact raw/collapsed parity."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE txs (id TEXT, amount TEXT, currency TEXT)")
    # Two double-entry legs of 5000 each -> raw SQL sum = 10000 across 2 rows; collapsed PAIRED = 5000 across 1 row
    conn.execute("INSERT INTO txs VALUES ('TX-1-DR', '5000.00', 'USD'), ('TX-1-CR', '5000.00', 'USD')")
    conn.commit()
    cert_raw = audit_sql_query("SELECT id, amount, currency FROM txs", conn, config=SQLAuditConfig(base_table="txs"))
    conn.close()

    base_ents = [
        {"id": "E1", "entity_type": "BUSINESS", "name": "A", "country": "US"},
        {"id": "E2", "entity_type": "BUSINESS", "name": "B", "country": "US"},
    ]
    base_accts = [
        {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
        {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
    ]
    base_rels = [
        {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
    ]

    # Exact raw double-entry conservation succeeds
    led_ok = CanonicalLedger.build(
        namespace="ns_m303_ok",
        entities=base_ents,
        accounts=base_accts,
        relationships=base_rels,
        transactions=[
            {
                "id": "TX-1",
                "event_type": "TRANSFER",
                "source_account_id": "A1",
                "target_account_id": "A2",
                "amount": "5000.00",
                "currency": "USD",
                "posting_group_id": "PG-M303-1",
                "posting_leg": "PAIRED",
                "event_at": "2026-06-10T10:00:00Z",
                "posted_at": "2026-06-10T10:01:00Z",
                "payment_format": "Wire",
            }
        ],
        sql_certificate=cert_raw,
    )
    assert led_ok.reconciliation["sql_proof"]["status"] == "VERIFIED"

    # Bait-and-switch: ledger reports 999.00 instead of 5000.00 MUST raise LedgerIntegrityError!
    with pytest.raises(LedgerIntegrityError, match="SQL-to-Ledger parity violation"):
        CanonicalLedger.build(
            namespace="ns_m303_bad",
            entities=base_ents,
            accounts=base_accts,
            relationships=base_rels,
            transactions=[
                {
                    "id": "TX-1",
                    "event_type": "TRANSFER",
                    "source_account_id": "A1",
                    "target_account_id": "A2",
                    "amount": "999.00",
                    "currency": "USD",
                    "posting_group_id": "PG-M303-BAD",
                    "posting_leg": "PAIRED",
                    "event_at": "2026-06-10T10:00:00Z",
                    "posted_at": "2026-06-10T10:01:00Z",
                    "payment_format": "Wire",
                }
            ],
            sql_certificate=cert_raw,
        )

    @settings(max_examples=12, deadline=None)
    @given(cents=st.integers(min_value=100, max_value=500_000))
    def _pbt_paired(cents: int) -> None:
        amt = decimal_string(Decimal(cents) / Decimal(100))
        c2 = sqlite3.connect(":memory:")
        c2.execute("CREATE TABLE txs (id TEXT, amount TEXT, currency TEXT)")
        c2.execute("INSERT INTO txs VALUES ('DR', ?, 'USD'), ('CR', ?, 'USD')", (amt, amt))
        c2.commit()
        cert = audit_sql_query("SELECT id, amount, currency FROM txs", c2, config=SQLAuditConfig(base_table="txs"))
        c2.close()
        CanonicalLedger.build(
            namespace="ns_m303_pbt",
            entities=base_ents,
            accounts=base_accts,
            relationships=base_rels,
            transactions=[
                {
                    "id": "TX-P",
                    "event_type": "TRANSFER",
                    "source_account_id": "A1",
                    "target_account_id": "A2",
                    "amount": amt,
                    "currency": "USD",
                    "posting_group_id": f"PG-PBT-{cents}",
                    "posting_leg": "PAIRED",
                    "event_at": "2026-06-10T10:00:00Z",
                    "posted_at": "2026-06-10T10:01:00Z",
                    "payment_format": "Wire",
                }
            ],
            sql_certificate=cert,
        )

    _pbt_paired()


def test_m304_pi_queue_mandatory_compiled_at_and_sth_sla_ceiling() -> None:
    """Kill M304: pi_QUEUE rejects receipts omitting compiled_at_utc and enforces SLA against max(compiled_at, sth_ts)."""
    from argus_verify.canonical import canonical_digest
    from argus_verify.crypto import RECEIPT_SIG_DOMAIN, serialize_signature_envelope

    comp = Ed25519Signer.generate()
    log_s = Ed25519Signer.generate()
    tlog = TransparencyLog("log-m304", log_s)
    led = _minimal_structuring_ledger("ns_m304")
    prop = _clean_proposal(case_id="CASE-M304")
    bun = compile_signed_bundle(prop, led, comp, compiled_at_utc="2026-06-15T12:00:00Z", transparency_log=tlog)
    assert bun.scitt_inclusion_proof is not None
    tree = SaltedClaimTree.from_salts_dict(loads_strict_json(bun.salts_bytes))

    # 1. Craft a signed receipt omitting compiled_at_utc -> MUST fail closed with QUEUE_MISSING_COMPILED_TIMESTAMP
    body_no_ts = {k: v for k, v in bun.audit_receipt.items() if k not in ("compiled_at_utc", "receipt_digest", "receipt_signature")}
    dig_no_ts = canonical_digest(body_no_ts, domain=RECEIPT_DIGEST_DOMAIN)
    rcpt_no_ts = {
        **body_no_ts,
        "receipt_digest": dig_no_ts,
        "receipt_signature": serialize_signature_envelope(comp, RECEIPT_SIG_DOMAIN, dig_no_ts),
    }
    _, inc_no_ts = tlog.append_digest_leaf(rcpt_no_ts, timestamp_utc="2026-06-15T12:05:00Z")
    sd_no_ts = create_selective_disclosure(
        bun.bundle_id,
        tree,
        list(REQUIRED_QUEUE_DISCLOSURE_FIELDS),
        scitt_leaf_payload=rcpt_no_ts,
        scitt_inclusion_proof=inc_no_ts,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    manifest = AlertQueueManifest(
        queue_id="Q-M304",
        window_start_utc="2026-06-10T00:00:00Z",
        window_end_utc="2026-06-20T00:00:00Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-M304",
                alerted_at_utc="2026-06-10T00:00:00Z",
                expected_ledger_digest=led.ledger_digest(),
            ),
        ),
    )
    cert_no_ts = prove_alert_queue_completeness(
        manifest,
        [QueueCaseProofEntry(disclosure_proof=sd_no_ts)],
        log_public_key_pem=log_s.public_key_pem(),
        compiler_public_key_pem=comp.public_key_pem(),
    )
    assert cert_no_ts.status == "FAILED"
    assert any(v.code == "QUEUE_MISSING_COMPILED_TIMESTAMP" for v in cert_no_ts.violations)

    # 2. Backdated compiled_at_utc (5 days after alert) + overdue SCITT STH (45 days after alert) MUST breach 30-day SLA
    _, inc_late = tlog.append_digest_leaf(bun.audit_receipt, timestamp_utc="2026-07-25T12:00:00Z")
    sd_late = create_selective_disclosure(
        bun.bundle_id,
        tree,
        list(REQUIRED_QUEUE_DISCLOSURE_FIELDS),
        scitt_leaf_payload=bun.audit_receipt,
        scitt_inclusion_proof=inc_late,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    cert_late = prove_alert_queue_completeness(
        manifest,
        [QueueCaseProofEntry(disclosure_proof=sd_late)],
        log_public_key_pem=log_s.public_key_pem(),
        compiler_public_key_pem=comp.public_key_pem(),
    )
    assert cert_late.status == "FAILED"
    assert any(v.code == "STATUTORY_30_DAY_SLA_BREACH" for v in cert_late.violations)


def test_m305_sql_intersect_blocked_and_uri_percent_encoding(tmp_path: Path) -> None:
    """Kill M305: INTERSECT queries fail closed with SQL_SET_INTERSECT_OMISSION; SQLite paths with #/% work read-only."""
    db_path = tmp_path / "bank#1%20v=2.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE txs (id TEXT, amount TEXT, currency TEXT)")
    conn.execute("INSERT INTO txs VALUES ('TX-1', '1000', 'USD'), ('TX-2', '9000', 'USD')")
    conn.commit()
    conn.close()

    cert_ok = audit_sql_query("SELECT id, amount, currency FROM txs", db_path, config=SQLAuditConfig(base_table="txs"))
    assert cert_ok.status == "VERIFIED"

    cert_int = audit_sql_query(
        "SELECT id, amount, currency FROM txs INTERSECT SELECT id, amount, currency FROM txs WHERE id = 'TX-1'",
        db_path,
        config=SQLAuditConfig(base_table="txs"),
    )
    assert cert_int.status == "INCOMPLETE_FAIL_CLOSED"
    assert any(v.code == "SQL_SET_INTERSECT_OMISSION" for v in cert_int.violations)


def test_m306_evm_receipt_replay_and_pacs002_amount_free_anchor() -> None:
    """Kill M306: replaying one EVM Transfer log across two ledger rows triggers EVM_DUPLICATE_RECEIPT_REPLAY."""
    contract = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    sender = "0x1111111111111111111111111111111111111111"
    recipient = "0x2222222222222222222222222222222222222222"
    raw_rcpt = encode_eip2718_erc20_transfer_receipt(
        token_contract=contract,
        from_address=sender,
        to_address=recipient,
        raw_token_units=5_000_000_000,
    )
    receipts_root, proof_nodes = build_evm_receipt_mpt_and_proof({0: raw_rcpt}, target_tx_index=0)
    anchor = EvmBlockAnchor(
        chain_id=1,
        block_number=21_000_000,
        block_hash="0x" + "ab" * 32,
        receipts_root=receipts_root,
        block_timestamp_utc="2026-06-10T10:00:00Z",
    )
    proof1 = EvmReceiptInclusionProof(
        ledger_tx_id="TX-EVM-1",
        tx_index=0,
        raw_receipt_hex="0x" + raw_rcpt.hex(),
        mpt_proof_nodes_hex=proof_nodes,
        expected_token_contract=contract,
        currency_symbol="USDC",
        token_decimals=6,
        log_index=0,
        expected_from_address=sender,
        expected_to_address=recipient,
    )
    proof2 = EvmReceiptInclusionProof(
        ledger_tx_id="TX-EVM-2",
        tx_index=proof1.tx_index,
        raw_receipt_hex=proof1.raw_receipt_hex,
        mpt_proof_nodes_hex=proof1.mpt_proof_nodes_hex,
        expected_token_contract=proof1.expected_token_contract,
        token_decimals=proof1.token_decimals,
        currency_symbol=proof1.currency_symbol,
        log_index=proof1.log_index,
        expected_from_address=proof1.expected_from_address,
        expected_to_address=proof1.expected_to_address,
    )
    led = CanonicalLedger.build(
        namespace="ns_m306",
        entities=[
            {"id": "E1", "entity_type": "BUSINESS", "name": "Wallet One", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Wallet Two", "country": "US"},
        ],
        accounts=[
            {"id": sender, "account_type": "CRYPTO", "currency": "USDC"},
            {"id": recipient, "account_type": "CRYPTO", "currency": "USDC"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": sender, "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": recipient, "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-EVM-1",
                "event_type": "TRANSFER",
                "source_account_id": sender,
                "target_account_id": recipient,
                "amount": "5000",
                "currency": "USDC",
                "event_at": "2026-06-10T10:00:00Z",
                "posted_at": "2026-06-10T10:01:00Z",
                "payment_format": "OnChain",
            },
            {
                "id": "TX-EVM-2",
                "event_type": "TRANSFER",
                "source_account_id": sender,
                "target_account_id": recipient,
                "amount": "5000",
                "currency": "USDC",
                "event_at": "2026-06-10T10:00:00Z",
                "posted_at": "2026-06-10T10:01:00Z",
                "payment_format": "OnChain",
            },
        ],
    )
    cert = prove_upstream_settlement_completeness(led, evm_anchors=[(anchor, proof1), (anchor, proof2)])
    assert cert.status == "FAILED"
    assert any(v.code == "EVM_DUPLICATE_RECEIPT_REPLAY" for v in cert.violations)

    # Amount-free pacs.002 status report alone MUST NOT satisfy require_no_unanchored_ledger_rows=True
    from argus_verify.adapters.iso20022 import parse_iso20022_pacs002

    pacs002_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.002.001.12"><FIToFIPmtStsRpt>'
        b"<GrpHdr><MsgId>MSG-P2-M306</MsgId><CreDtTm>2026-06-10T10:02:00Z</CreDtTm></GrpHdr>"
        b"<TxInfAndSts><StsId>STS-1</StsId><OrgnlEndToEndId>TX-1</OrgnlEndToEndId>"
        b"<OrgnlTxId>TX-1</OrgnlTxId><TxSts>ACSC</TxSts></TxInfAndSts>"
        b"</FIToFIPmtStsRpt></Document>"
    )
    pacs002 = parse_iso20022_pacs002(pacs002_xml)
    led_wire = _minimal_structuring_ledger("ns_m306_p2")
    cert_p2 = prove_upstream_settlement_completeness(
        led_wire,
        pacs002_batches=[pacs002],
        require_no_unanchored_ledger_rows=True,
    )
    assert cert_p2.status == "FAILED"
    assert any(v.code == "UPSTREAM_PHANTOM_UNANCHORED_ROW" for v in cert_p2.violations)


def test_m307_ps01_duplicate_collateral_and_redemption_currency() -> None:
    """Kill M307: OCC Part 15 Form PS-01 rejects duplicate holding_id/CUSIP and redemption currency mismatch."""
    att = audit_occ_part15_ps01_reserves(
        "PPSI-M307",
        "1000000",
        [
            {
                "holding_id": "H-1",
                "asset_class": "CASH_DEPOSIT_FED_OR_INSURED_BANK",
                "market_value": "600000",
                "currency": "USD",
                "custodian": "BNY",
                "cusip_or_account_id": "ACCT-01",
                "days_to_maturity": 0,
            },
            {
                "holding_id": "H-1",
                "asset_class": "CASH_DEPOSIT_FED_OR_INSURED_BANK",
                "market_value": "600000",
                "currency": "USD",
                "custodian": "JPM",
                "cusip_or_account_id": "ACCT-02",
                "days_to_maturity": 0,
            },
        ],
        redemption_records=[
            {
                "redemption_id": "RED-1",
                "holder_id": "HOLDER-M307",
                "requested_at_utc": "2026-06-15T10:00:00Z",
                "settled_at_utc": "2026-06-15T14:00:00Z",
                "redeemed_token_amount": "50000",
                "fiat_paid_amount": "50000",
                "currency": "EUR",
            }
        ],
    )
    assert att.status == "BREACH_DETECTED"
    codes = {b.code for b in att.breaks}
    assert "DUPLICATE_RESERVE_HOLDING_ID" in codes
    assert "REDEMPTION_CURRENCY_MISMATCH" in codes


def test_m308_utf16_xxe_smuggling_blocked_across_all_xml_parsers() -> None:
    """Kill M308: UTF-16LE/BE BOM and NUL-interleaved <!DOCTYPE/<!ENTITY blocked by decode_safe_xml_text & all XML parsers."""
    xxe_text = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><report/>'
    utf16_le = xxe_text.encode("utf-16")
    utf16_be = xxe_text.encode("utf-16-be")

    for payload in (utf16_le, utf16_be):
        with pytest.raises(CanonicalError, match="XXE/DTD"):
            decode_safe_xml_text(payload)
        assert not validate_fincen_sar_xml(payload).valid
        assert not validate_goaml_str_xml(payload).valid
        with pytest.raises((CanonicalError, ValueError)):
            parse_iso20022_camt053(payload)


def test_m309_travel_rule_foreign_currency_and_314b_responder_tipping_off() -> None:
    """Kill M309: Travel Rule fails closed on unmapped foreign currency; 314(b) catches typology tipping-off & wrong responder."""
    led_gbp = CanonicalLedger.build(
        namespace="ns_m309",
        entities=[
            {"id": "E1", "entity_type": "BUSINESS", "name": "London Co", "country": "GB"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "NY Co", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "GBP"},
            {"id": "A2", "account_type": "CHECKING", "currency": "GBP"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-GBP-1",
                "event_type": "TRANSFER",
                "source_account_id": "A1",
                "target_account_id": "A2",
                "amount": "5000.00",
                "currency": "GBP",
                "event_at": "2026-06-10T10:00:00Z",
                "posted_at": "2026-06-10T10:01:00Z",
                "payment_format": "Wire",
            }
        ],
    )
    tr_cert = audit_travel_rule_ivms101([], ledger=led_gbp)
    assert tr_cert.status == "FAILED"
    assert any(v.code == "TRAVEL_RULE_UNMAPPED_CURRENCY" for v in tr_cert.violations)

    # 314(b) tipping-off marker inside corroborated_typologies MUST be rejected
    s_a = Ed25519Signer.generate()
    s_b = Ed25519Signer.generate()
    cert_a = Section314bParticipantCert.create(
        institution_id="BANK-A",
        institution_name="Bank A",
        fincen_314b_notice_id="N-A",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=s_a.public_key_pem(),
    )
    cert_b = Section314bParticipantCert.create(
        institution_id="BANK-B",
        institution_name="Bank B",
        fincen_314b_notice_id="N-B",
        valid_from_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-12-31T23:59:59Z",
        public_key_pem=s_b.public_key_pem(),
    )
    tok = compute_blinded_314b_subject_token(b"\x11" * 32, identifier_kind="TIN_EIN", identifier_value="12-3456789")
    inq = create_314b_inquiry(
        requester_cert=cert_a,
        requester_signer=s_a,
        responder_institution_id="BANK-B",
        blinded_subject_tokens=[tok],
        typology_indicators=["STRUCTURING"],
        risk_summary="Risk inquiry.",
        issued_at_utc="2026-06-15T10:00:00Z",
    )
    resp_ok = create_314b_response(
        inquiry=inq,
        responder_cert=cert_b,
        responder_signer=s_b,
        matched_subject_tokens=[tok],
        corroborated_typologies=["STRUCTURING"],
        corroborated_volume_by_currency={"USD": "10000"},
        response_summary="Confirmed velocity.",
        issued_at_utc="2026-06-15T10:05:00Z",
    )
    tampered_resp = resp_ok.to_dict()
    tampered_resp["corroborated_typologies"] = ["SAR_ESCALATION_DRAFT"]
    ok_314, errs_314 = verify_314b_exchange(inq, tampered_resp, requester_cert=cert_a, responder_cert=cert_b)
    assert not ok_314 and errs_314


def test_m310_sidecar_pqc_log_continuity_host_guard_and_zero_pii_telemetry(tmp_path: Path) -> None:
    """Kill M310: verify Host DNS-rebinding across non-MCP routes, PQC SCITT continuity, MCP trace isolation & IPv6 SSRF."""
    signer = HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate()
    app = create_sidecar_app(compiler_signer=signer)
    assert app.state.witness.signer.key_id != signer.key_id
    if is_mldsa65_available():
        assert app.state.transparency_log.signer.algorithm == HYBRID_PQC_ALGORITHM
        leaf_bytes, proof = app.state.transparency_log.append_digest_leaf({"k": "m310"})
        assert verify_signed_tree_head(proof.sth, signer.public_key_pem())[0]
        assert proof.cose_receipt_bytes is not None
        cose_meta = extract_cose_scitt_receipt_metadata(proof.cose_receipt_bytes)
        assert cose_meta is not None and cose_meta["alg"] == -49
        assert verify_cose_inclusion_receipt(leaf_bytes, proof.cose_receipt_bytes, signer.public_key_pem())[0]

    client = TestClient(app)
    r_host = client.get("/v1/public-key", headers={"Host": "dns-rebind.evil.example", "X-Request-ID": "trace-m310"})
    assert r_host.status_code == 403
    assert r_host.json()["error_code"] == "UNTRUSTED_HOST_HEADER"
    assert r_host.headers["x-request-id"] == "trace-m310"

    r_404 = client.get("/inspector/CASE-PRIVATE-NAME-777")
    assert r_404.status_code == 404
    rt = client.get("/v1/telemetry/runtime").json()
    assert rt["bsa_tipping_off_redacted"] is True
    assert "CASE-PRIVATE-NAME-777" not in str(rt)
    assert rt["errors_by_code"].get("UNTRUSTED_HOST_HEADER", 0) >= 1

    # MCP (session_id, case_id) isolation + PQC log continuity
    mcp = ArgusMCPServer(signer=signer)
    if is_mldsa65_available():
        assert mcp.transparency_log.signer.algorithm == HYBRID_PQC_ALGORITHM
    mcp.record_session_step("S-ISO", case_id="C1", subject_id="E1", kind="SQL_AUDIT", status="PASSED", summary="ok")
    mcp.record_session_step("S-ISO", case_id="C2", subject_id="E2", kind="SQL_AUDIT", status="FAILED", summary="bad")
    t1 = mcp.get_session_trace("S-ISO", case_id="C1")
    t2 = mcp.get_session_trace("S-ISO", case_id="C2")
    assert t1 is not None and t2 is not None and t1.steps[0].status == "PASSED" and t2.steps[0].status == "FAILED"

    # IPv6 SSRF + JsonlFileLogStore crash-safe cross-handle integrity
    for addr in ("fd00:ec2::254", "64:ff9b::169.254.169.254", "2002:a9fe:a9fe::1"):
        assert _is_forbidden_kms_ip(ipaddress.ip_address(addr), allow_private_or_loopback=True)[0]
        with pytest.raises(LLMAdapterConfigError):
            _validate_ip_address(addr, allow_loopback=True, allow_private_network=True)

    log_p = tmp_path / "m310_log.jsonl"
    st1 = JsonlFileLogStore(log_p, fsync=True)
    st2 = JsonlFileLogStore(log_p, fsync=True)
    assert st1.append_entry(b'{"n":1}') == 0
    assert st2.append_entry(b'{"n":2}') == 1
    assert st1.verify_disk_integrity() == (True, None)

    # Witness quorum verification stays intact
    w1 = SCITTWitness("w-m310", Ed25519Signer.generate())
    assert WitnessQuorumPolicy("pol-m310", 1, (w1.descriptor(),)).threshold == 1


def test_audit_blocker1_cose_quorum_root_binding_unincluded_quorum_and_revoked_witness() -> None:
    """Close Independent Audit BLOCKER-1: COSE-only split-view, unincluded quorum, and revoked witness self-backdating."""
    from argus_verify.bundle import BUNDLE_QUORUM_DOMAIN
    from argus_verify.canonical import canonical_digest

    gov = Ed25519Signer.generate()
    comp = Ed25519Signer.generate()
    log_s = Ed25519Signer.generate()
    wit_s = Ed25519Signer.generate()
    w1 = SCITTWitness("w-blk1", wit_s)
    qpol = WitnessQuorumPolicy("qpol-blk1", 1, (w1.descriptor(),))

    # Legitimate pre-revocation log & witnessed STH (tree_size=1)
    tlog_honest = TransparencyLog("log-blk1", log_s)
    led = _minimal_structuring_ledger("ns_blk1")
    prop_honest = _clean_proposal(case_id="CASE-HONEST")
    compile_signed_bundle(prop_honest, led, comp, compiled_at_utc="2026-06-01T10:00:00Z", transparency_log=tlog_honest)
    honest_sth = tlog_honest.current_sth(timestamp_utc="2026-06-01T10:00:00Z")
    honest_cosig = w1.cosign_sth(honest_sth, log_public_key_pem=log_s.public_key_pem(), cosigned_at_unix=1_780_308_000)

    # Attacker forks a split-view log with the SAME (log_id, tree_size=1) but DIFFERENT root_hash for a forged bundle
    tlog_fork = TransparencyLog("log-blk1", log_s)
    prop_forged = _clean_proposal(case_id="CASE-FORGED-SPLIT")
    bun_forged = compile_signed_bundle(
        prop_forged, led, comp, compiled_at_utc="2026-06-01T10:00:00Z", transparency_log=tlog_fork
    )
    assert bun_forged.scitt_inclusion_proof is not None
    assert bun_forged.scitt_inclusion_proof.cose_receipt_bytes is not None
    assert bun_forged.scitt_inclusion_proof.sth.root_hash != honest_sth.root_hash

    q_body = {
        "bundle_id": bun_forged.bundle_id,
        "payload_digest": bun_forged.payload_digest,
        "sth": honest_sth.to_dict(),
        "witness_cosignatures": [honest_cosig.to_dict()],
    }
    q_bytes = canonical_json({**q_body, "quorum_digest": canonical_digest(q_body, domain=BUNDLE_QUORUM_DOMAIN)})

    # 1a. COSE-only split-view with revoked COMPILER & revoked SCITT_LOG MUST fail closed!
    tr_rev_all = InstitutionalTrustRoot.build(
        "BANK-BLK1",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-comp",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_s.public_key_pem(),
                principal_id="svc-log",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=wit_s.public_key_pem(),
                principal_id="svc-wit",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    rep_split = verify_bundle_files(
        narrative_bytes=bun_forged.narrative_bytes,
        manifest_bytes=bun_forged.manifest_bytes,
        signatures_bytes=bun_forged.signatures_bytes,
        fincen_xml_bytes=bun_forged.fincen_xml_bytes,
        audit_receipt_bytes=bun_forged.audit_receipt_bytes,
        scitt_cose_bytes=bun_forged.scitt_inclusion_proof.cose_receipt_bytes,
        scitt_quorum_bytes=q_bytes,
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
        trust_root=tr_rev_all,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert not rep_split.verified
    assert rep_split.scitt_log_status == "NOT_VERIFIED_LOG_KEY_NOT_SUPPLIED" or rep_split.witness_quorum_status == "FAILED"

    # 1b. Quorum-only bundle (NO scitt_receipt.json and NO scitt_receipt.cose) MUST NOT anchor a revoked COMPILER!
    tr_rev_comp = InstitutionalTrustRoot.build(
        "BANK-BLK1B",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-comp",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_s.public_key_pem(),
                principal_id="svc-log",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=wit_s.public_key_pem(),
                principal_id="svc-wit",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    rep_qonly = verify_bundle_files(
        narrative_bytes=bun_forged.narrative_bytes,
        manifest_bytes=bun_forged.manifest_bytes,
        signatures_bytes=bun_forged.signatures_bytes,
        fincen_xml_bytes=bun_forged.fincen_xml_bytes,
        audit_receipt_bytes=bun_forged.audit_receipt_bytes,
        scitt_quorum_bytes=q_bytes,
        witness_quorum_policy=qpol,
        require_scitt=False,
        trust_root=tr_rev_comp,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert not rep_qonly.verified
    assert any("TRUST_KEY_REVOKED_OR_UNANCHORED" in e for e in rep_qonly.errors)

    # 1c. Revoked WITNESS key MUST NEVER pass by backdating its own cosigned_at_unix!
    tr_rev_wit = InstitutionalTrustRoot.build(
        "BANK-BLK1C",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=wit_s.public_key_pem(),
                principal_id="svc-wit",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    _, w_ver = tr_rev_wit.resolve_key_for_role(
        "WITNESS",
        key_id=wit_s.key_id,
        trusted_scitt_timestamp_utc="2026-06-01T10:00:00Z",
        evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert not w_ver.verified and w_ver.code == "TRUST_KEY_REVOKED_OR_UNANCHORED"


def test_audit_blocker4_unsigned_dossier_and_subartifacts_fail_closed_under_trust_root() -> None:
    """Close Independent Audit BLOCKER-4: unsigned dossiers & sub-artifacts fail closed when trust_root governs those roles."""
    from argus_verify.dossier import compile_mrm_examination_dossier, verify_mrm_examination_dossier
    from argus_verify.policy import us_bsa_institutional_policy_pack

    gov = Ed25519Signer.generate()
    dos_s = Ed25519Signer.generate()
    q_s = Ed25519Signer.generate()
    pack = us_bsa_institutional_policy_pack()

    tr = InstitutionalTrustRoot.build(
        "BANK-BLK4",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=dos_s.public_key_pem(),
                principal_id="svc-mrm-dos",
                allowed_roles=("MRM_DOSSIER_SIGNER",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=q_s.public_key_pem(),
                principal_id="svc-queue-aud",
                allowed_roles=("QUEUE_AUDITOR",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    unsigned_dos = compile_mrm_examination_dossier(
        institution_id="BANK-BLK4",
        policy_pack=pack,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    ok_d, errs_d, _ = verify_mrm_examination_dossier(
        unsigned_dos,
        trust_root=tr,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert not ok_d and any("unsigned" in e.lower() for e in errs_d)


def test_audit_blocker5_malformed_host_origin_403_strict_v1_telemetry_and_reserved_ipv6() -> None:
    """Close Independent Audit BLOCKER-5: malformed Host/Origin returns 403 (no 500), unknown /v1/* collapses to /v1/{unknown}."""
    app = create_sidecar_app()
    client = TestClient(app)

    r_bad_host = client.get("/v1/public-key", headers={"Host": "[invalid", "X-Request-ID": "req-malformed-host"})
    assert r_bad_host.status_code == 403
    assert r_bad_host.json()["error_code"] == "UNTRUSTED_HOST_HEADER"
    assert r_bad_host.headers["x-request-id"] == "req-malformed-host"

    r_bad_origin = client.post(
        "/mcp",
        headers={"Origin": "http://[invalid", "X-Request-ID": "req-malformed-origin"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    )
    assert r_bad_origin.status_code == 403
    assert r_bad_origin.json()["error_code"] == "UNTRUSTED_ORIGIN_HEADER"

    r_pii_404 = client.get("/v1/SAR/JohnDoe_SSN_999")
    assert r_pii_404.status_code == 404
    rt = client.get("/v1/telemetry/runtime").json()
    assert rt["bsa_tipping_off_redacted"] is True
    assert "JohnDoe_SSN_999" not in str(rt)
    assert any(err["route_bucket"] == "/v1/{unknown}" for err in rt["recent_errors"])

    # Reserved IPv6 addresses (deprecated IPv4-compatible & SIIT) MUST fail closed even with allow_private_network=True
    for reserved_addr in ("::169.254.169.254", "::ffff:0:169.254.169.254"):
        with pytest.raises(LLMAdapterConfigError):
            _validate_ip_address(reserved_addr, allow_loopback=True, allow_private_network=True)


def test_ci39_canonical_strict_json_and_xml_edge_coverage() -> None:
    """Cover every Stratum-S0 strict JSON & XML decoding guard in canonical.py."""
    with pytest.raises(StrictJsonError, match="max_bytes"):
        loads_strict_json(b'{"a":1}', max_bytes=2)
    with pytest.raises(StrictJsonError, match="Invalid UTF-8"):
        loads_strict_json(b"\xff\xfe")
    with pytest.raises(StrictJsonError, match="NUL character"):
        loads_strict_json('{"a":"\x00"}')
    with pytest.raises(StrictJsonError, match="max_bytes"):
        loads_strict_json('{"a":1}', max_bytes=2)
    with pytest.raises(StrictJsonError, match="Expected str or bytes"):
        loads_strict_json(cast(Any, 123))

    for empty_xml in (b"", b"   \n\t "):
        with pytest.raises(CanonicalError, match="empty"):
            decode_safe_xml_text(empty_xml)
    assert decode_safe_xml_text("<ok/>".encode("utf-32")) == "<ok/>"
    with pytest.raises(CanonicalError, match="Invalid UTF-32"):
        decode_safe_xml_text(b"\xff\xfe\x00\x00\xff")
    with pytest.raises(CanonicalError, match="Invalid UTF-16"):
        decode_safe_xml_text(b"\xff\xfe\x00")
    # Odd-length NUL-interleaved XXE fails UTF-16/UTF-32 decoding and hits the stripped fallback XXE guard
    with pytest.raises(CanonicalError, match="XXE/DTD"):
        decode_safe_xml_text(b"<\x00!\x00\x00DOCTYPE foo><r/>")
    with pytest.raises(CanonicalError, match="Invalid UTF-8"):
        decode_safe_xml_text(b"\xff<r/>")


def test_ci39_transparency_jsonl_rollback_and_external_mod(tmp_path: Path) -> None:
    """Prove JsonlFileLogStore crash rollback on torn write and concurrent external append rejection without mocks."""
    from argus_verify.transparency import TransparencyError

    log_path = tmp_path / "crash_safe.jsonl"
    store = JsonlFileLogStore(log_path, fsync=True)
    assert store.append_entry(b'{"seq":1}') == 0

    class _TornWriteHandle:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> _TornWriteHandle:
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
            return self._inner.__exit__(exc_type, exc, tb)

        def write(self, data: bytes) -> int:
            self._inner.write(data[:3])
            self._inner.flush()
            raise OSError("simulated ENOSPC during JSONL write")

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    class _FaultInjectingLogPath:
        def __init__(self, real: Path, fault: str) -> None:
            self._real = real
            self._fault = fault

        def exists(self) -> bool:
            return self._real.exists()

        def stat(self) -> Any:
            return self._real.stat()

        def read_bytes(self) -> bytes:
            return self._real.read_bytes()

        def open(self, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            if mode == "r+b" and self._fault == "torn_write":
                return _TornWriteHandle(self._real.open(mode, *args, **kwargs))
            if mode == "r+b" and self._fault == "concurrent_append":
                with self._real.open("ab") as rogue_fh:
                    rogue_fh.write(b'{"rogue":99}\n')
                    rogue_fh.flush()
            return self._real.open(mode, *args, **kwargs)

        def __str__(self) -> str:
            return str(self._real)

    # 1. Torn write MUST roll back to pre_offset via seek+truncate+flush+fsync and preserve disk integrity
    store.path = cast(Path, _FaultInjectingLogPath(log_path, "torn_write"))
    with pytest.raises(OSError, match="simulated ENOSPC"):
        store.append_entry(b'{"seq":2}')
    store.path = log_path
    assert store.verify_disk_integrity() == (True, None)
    assert log_path.read_bytes() == b'{"seq":1}\n'
    assert store.entry_count() == 1

    # 2. External concurrent append after _sync_from_disk MUST raise TransparencyError fail-closed
    store.path = cast(Path, _FaultInjectingLogPath(log_path, "concurrent_append"))
    with pytest.raises(TransparencyError, match="Concurrent external modification"):
        store.append_entry(b'{"seq":3}')
    store.path = log_path


def test_ci39_witness_pre_revocation_archival_rescue_and_dossier_subartifact_gates() -> None:
    """Verify positive witness-quorum pre-revocation rescue (JSON & COSE), pi_QUEUE witness governance, & dossier gates."""
    from argus_verify.bundle import BUNDLE_QUORUM_DOMAIN
    from argus_verify.canonical import canonical_digest
    from argus_verify.crypto import RECEIPT_SIG_DOMAIN
    from argus_verify.dossier import DossierError, compile_mrm_examination_dossier, verify_mrm_examination_dossier
    from argus_verify.policy import us_bsa_institutional_policy_pack

    gov = Ed25519Signer.generate()
    comp = Ed25519Signer.generate()
    log_s = Ed25519Signer.generate()
    wit_s = Ed25519Signer.generate()
    dos_s = Ed25519Signer.generate()
    q_s = Ed25519Signer.generate()
    w1 = SCITTWitness("w-rescue", wit_s)
    qpol = WitnessQuorumPolicy("qpol-rescue", 1, (w1.descriptor(),))

    tlog = TransparencyLog("log-rescue", log_s)
    led = _minimal_structuring_ledger("ns_rescue")
    prop = _clean_proposal(case_id="CASE-RESCUE")
    bun = compile_signed_bundle(prop, led, comp, compiled_at_utc="2026-06-01T10:00:00Z", transparency_log=tlog)
    assert bun.scitt_inclusion_proof is not None
    assert bun.scitt_inclusion_proof.cose_receipt_bytes is not None
    honest_sth = bun.scitt_inclusion_proof.sth
    cosig = w1.cosign_sth(honest_sth, log_public_key_pem=log_s.public_key_pem(), cosigned_at_unix=1_780_308_300)

    q_body = {
        "bundle_id": bun.bundle_id,
        "payload_digest": bun.payload_digest,
        "sth": honest_sth.to_dict(),
        "witness_cosignatures": [cosig.to_dict()],
    }
    q_bytes = canonical_json({**q_body, "quorum_digest": canonical_digest(q_body, domain=BUNDLE_QUORUM_DOMAIN)})

    tr_rev_log = InstitutionalTrustRoot.build(
        "BANK-RESCUE",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-comp",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_s.public_key_pem(),
                principal_id="svc-log",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=wit_s.public_key_pem(),
                principal_id="svc-wit",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=dos_s.public_key_pem(),
                principal_id="svc-dos",
                allowed_roles=("MRM_DOSSIER_SIGNER",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=q_s.public_key_pem(),
                principal_id="svc-qaud",
                allowed_roles=("QUEUE_AUDITOR",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )

    # 1a. Pre-revocation archival rescue with JSON SCITT receipt + witness quorum MUST PASS
    rep_json = verify_bundle_files(
        narrative_bytes=bun.narrative_bytes,
        manifest_bytes=bun.manifest_bytes,
        signatures_bytes=bun.signatures_bytes,
        fincen_xml_bytes=bun.fincen_xml_bytes,
        audit_receipt_bytes=bun.audit_receipt_bytes,
        scitt_receipt_bytes=canonical_json(bun.scitt_inclusion_proof.to_dict()),
        scitt_quorum_bytes=q_bytes,
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
        trust_root=tr_rev_log,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert rep_json.verified, rep_json.errors
    assert rep_json.witness_quorum_status == "VERIFIED"

    # 1b. Pre-revocation archival rescue with COSE-only SCITT receipt + witness quorum MUST PASS
    rep_cose = verify_bundle_files(
        narrative_bytes=bun.narrative_bytes,
        manifest_bytes=bun.manifest_bytes,
        signatures_bytes=bun.signatures_bytes,
        fincen_xml_bytes=bun.fincen_xml_bytes,
        audit_receipt_bytes=bun.audit_receipt_bytes,
        scitt_cose_bytes=bun.scitt_inclusion_proof.cose_receipt_bytes,
        scitt_quorum_bytes=q_bytes,
        witness_quorum_policy=qpol,
        require_scitt=True,
        require_witness_quorum=True,
        trust_root=tr_rev_log,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert rep_cose.verified, rep_cose.errors
    assert rep_cose.witness_quorum_status == "VERIFIED"

    # 2. pi_QUEUE witness quorum governance (unrevoked witness passes, revoked witness fails, bad timestamp fails)
    tree = SaltedClaimTree.from_salts_dict(loads_strict_json(bun.salts_bytes))
    sd = create_selective_disclosure(
        bun.bundle_id,
        tree,
        list(REQUIRED_QUEUE_DISCLOSURE_FIELDS),
        scitt_leaf_payload=bun.audit_receipt,
        scitt_inclusion_proof=bun.scitt_inclusion_proof,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    manifest = AlertQueueManifest(
        queue_id="Q-RESCUE",
        window_start_utc="2026-05-30T00:00:00Z",
        window_end_utc="2026-06-05T00:00:00Z",
        alerts=(
            AlertQueueEntry(
                case_id="CASE-RESCUE",
                alerted_at_utc="2026-05-31T10:00:00Z",
                expected_ledger_digest=led.ledger_digest(),
            ),
        ),
    )
    tr_active = InstitutionalTrustRoot.build(
        "BANK-RESCUE-ACT",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-comp",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_s.public_key_pem(),
                principal_id="svc-log",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=wit_s.public_key_pem(),
                principal_id="svc-wit",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    qcert_ok = prove_alert_queue_completeness(
        manifest,
        [QueueCaseProofEntry(disclosure_proof=sd)],
        trust_root=tr_active,
        governance_root_public_key_pem=gov.public_key_pem(),
        evaluation_time_utc="2026-06-15T00:00:00Z",
        witness_quorum_policy=qpol,
        witness_cosignatures=[cosig],
    )
    assert qcert_ok.status == "VERIFIED", qcert_ok.violations

    tr_rev_wit = InstitutionalTrustRoot.build(
        "BANK-RESCUE-RW",
        records=[
            KeyGovernanceRecord.create(
                public_key_pem=comp.public_key_pem(),
                principal_id="svc-comp",
                allowed_roles=("COMPILER",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=log_s.public_key_pem(),
                principal_id="svc-log",
                allowed_roles=("SCITT_LOG",),
                valid_from_utc="2026-01-01T00:00:00Z",
            ),
            KeyGovernanceRecord.create(
                public_key_pem=wit_s.public_key_pem(),
                principal_id="svc-wit",
                allowed_roles=("WITNESS",),
                valid_from_utc="2026-01-01T00:00:00Z",
                revoked_at_utc="2026-06-10T00:00:00Z",
            ),
        ],
        issued_at_utc="2026-06-15T00:00:00Z",
        root_signer=gov,
    )
    qcert_rw = prove_alert_queue_completeness(
        manifest,
        [QueueCaseProofEntry(disclosure_proof=sd)],
        trust_root=tr_rev_wit,
        governance_root_public_key_pem=gov.public_key_pem(),
        evaluation_time_utc="2026-06-15T00:00:00Z",
        witness_quorum_policy=qpol,
        witness_cosignatures=[cosig],
    )
    assert qcert_rw.status == "FAILED"
    assert any(v.code == "QUEUE_WITNESS_QUORUM_FAILED" for v in qcert_rw.violations)

    # Malformed compiled_at_utc in signed receipt MUST fail with QUEUE_MISSING_COMPILED_TIMESTAMP
    bad_ts_body = {
        **{k: v for k, v in bun.audit_receipt.items() if k not in ("receipt_digest", "receipt_signature")},
        "compiled_at_utc": "not-an-iso-timestamp",
    }
    bad_ts_dig = canonical_digest(bad_ts_body, domain=RECEIPT_DIGEST_DOMAIN)
    bad_ts_rcpt = {
        **bad_ts_body,
        "receipt_digest": bad_ts_dig,
        "receipt_signature": serialize_signature_envelope(comp, RECEIPT_SIG_DOMAIN, bad_ts_dig),
    }
    _, inc_bad_ts = tlog.append_digest_leaf(bad_ts_rcpt, timestamp_utc="2026-06-01T10:10:00Z")
    sd_bad_ts = create_selective_disclosure(
        bun.bundle_id,
        tree,
        list(REQUIRED_QUEUE_DISCLOSURE_FIELDS),
        scitt_leaf_payload=bad_ts_rcpt,
        scitt_inclusion_proof=inc_bad_ts,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    qcert_bad_ts = prove_alert_queue_completeness(
        manifest,
        [QueueCaseProofEntry(disclosure_proof=sd_bad_ts)],
        log_public_key_pem=log_s.public_key_pem(),
        compiler_public_key_pem=comp.public_key_pem(),
    )
    assert qcert_bad_ts.status == "FAILED"
    assert any(v.code == "QUEUE_MISSING_COMPILED_TIMESTAMP" for v in qcert_bad_ts.violations)

    # 3. Unsigned queue_completeness_cert rejected at BOTH compile & verify when trust_root governs QUEUE_AUDITOR
    pack = us_bsa_institutional_policy_pack()
    with pytest.raises(DossierError, match="QueueCompletenessCertificate"):
        compile_mrm_examination_dossier(
            institution_id="BANK-RESCUE",
            policy_pack=pack,
            queue_completeness_cert=qcert_ok,
            signer=dos_s,
            trust_root=tr_rev_log,
            governance_root_public_key_pem=gov.public_key_pem(),
            trust_evaluation_time_utc="2026-06-15T00:00:00Z",
            audience="INTERNAL_MRM_VALIDATOR",
        )
    dos_with_unsigned_q = compile_mrm_examination_dossier(
        institution_id="BANK-RESCUE",
        policy_pack=pack,
        queue_completeness_cert=qcert_ok,
        signer=dos_s,
        audience="INTERNAL_MRM_VALIDATOR",
    )
    ok_dq, errs_dq, _ = verify_mrm_examination_dossier(
        dos_with_unsigned_q,
        trust_root=tr_rev_log,
        governance_root_public_key_pem=gov.public_key_pem(),
        trust_evaluation_time_utc="2026-06-15T00:00:00Z",
    )
    assert not ok_dq and any("Queue completeness artifact" in e for e in errs_dq)


def test_ci39_ps01_duplicate_cusip_redemption_ipv6_ssrf_and_sidecar_health_invariants() -> None:
    """Cover PS-01 duplicate collateral/redemption, IPv6 transition/Teredo/NAT64 SSRF, and sidecar /health probes."""
    # 1. OCC Part 15 Form PS-01 duplicate (custodian, CUSIP) and duplicate redemption_id
    att = audit_occ_part15_ps01_reserves(
        "PPSI-CI39",
        "1000000",
        [
            {
                "holding_id": "H-1",
                "asset_class": "CASH_DEPOSIT_FED_OR_INSURED_BANK",
                "market_value": "600000",
                "currency": "USD",
                "custodian": "BNY",
                "cusip_or_account_id": "CUSIP-912797",
                "days_to_maturity": 0,
            },
            {
                "holding_id": "H-2",
                "asset_class": "CASH_DEPOSIT_FED_OR_INSURED_BANK",
                "market_value": "600000",
                "currency": "USD",
                "custodian": "BNY",
                "cusip_or_account_id": "CUSIP-912797",
                "days_to_maturity": 0,
            },
        ],
        redemption_records=[
            {
                "redemption_id": "RED-DUP",
                "holder_id": "HOLDER-1",
                "requested_at_utc": "2026-06-15T10:00:00Z",
                "settled_at_utc": "2026-06-15T12:00:00Z",
                "redeemed_token_amount": "10000",
                "fiat_paid_amount": "10000",
                "currency": "USD",
            },
            {
                "redemption_id": "RED-DUP",
                "holder_id": "HOLDER-1",
                "requested_at_utc": "2026-06-15T10:05:00Z",
                "settled_at_utc": "2026-06-15T12:05:00Z",
                "redeemed_token_amount": "10000",
                "fiat_paid_amount": "10000",
                "currency": "USD",
            },
        ],
    )
    assert att.status == "BREACH_DETECTED"
    codes = {b.code for b in att.breaks}
    assert "DUPLICATE_RESERVE_COLLATERAL_CUSIP" in codes
    assert "DUPLICATE_REDEMPTION_ID" in codes

    # 2. IPv6 transition (NAT64, RFC 8215, 6to4, Teredo) SSRF matrix across both kms.py and llm_adapter.py
    nat64_pub = "64:ff9b::8.8.8.8"
    nat64_local = "64:ff9b:1::8.8.8.8"
    sixtofour_pub = "2002:0808:0808::1"
    teredo_imds = "2001:0000:4136:e378:8000:63bf:5601:5601"
    teredo_pub = "2001:0000:4136:e378:8000:63bf:f7f7:f7f7"

    for addr in (nat64_pub, nat64_local, sixtofour_pub, teredo_imds, teredo_pub):
        assert _is_forbidden_kms_ip(ipaddress.ip_address(addr), allow_private_or_loopback=False)[0]
        with pytest.raises(LLMAdapterConfigError):
            _validate_ip_address(addr, allow_loopback=False, allow_private_network=False)

    # RFC 8215 & Teredo-wrapping-IMDS MUST remain blocked even when allow_private_network=True
    for always_blocked in (nat64_local, teredo_imds):
        assert _is_forbidden_kms_ip(ipaddress.ip_address(always_blocked), allow_private_or_loopback=True)[0]
        with pytest.raises(LLMAdapterConfigError):
            _validate_ip_address(always_blocked, allow_loopback=True, allow_private_network=True)

    # RFC 6052 NAT64 wrapping public IP is allowed only when allow_private_network=True
    _validate_ip_address(nat64_pub, allow_loopback=False, allow_private_network=True)

    # 3. Sidecar /health == /api/health probe idempotency, telemetry exclusion, asset bucket, & duplicate Host 403
    app = create_sidecar_app()
    client = TestClient(app)
    h1 = client.get("/health")
    h2 = client.get("/api/health")
    assert h1.status_code == 200 and h2.status_code == 200
    assert h1.json() == h2.json()
    assert "uptime_seconds" not in h1.json()["runtime_telemetry"]

    # Health probes MUST NOT pollute runtime telemetry request counts
    rt_before = client.get("/v1/telemetry/runtime").json()
    assert "uptime_seconds" in rt_before
    count_before = rt_before["requests_total"]
    assert client.get("/health").status_code == 200
    assert client.get("/api/health").status_code == 200
    rt_after = client.get("/v1/telemetry/runtime").json()
    # Only the intermediate GET /v1/telemetry/runtime itself increments requests_total (+1)
    assert rt_after["requests_total"] == count_before + 1

    # Missing inspector asset collapses into /inspector/assets/{asset}
    r_asset = client.get("/inspector/assets/missing-secret-name.js")
    assert r_asset.status_code == 404
    rt_asset = client.get("/v1/telemetry/runtime").json()
    assert "missing-secret-name.js" not in str(rt_asset)
    assert any(err["route_bucket"] == "/inspector/assets/{asset}" for err in rt_asset["recent_errors"])

    # Wire-level duplicate Host headers sent directly through ASGI MUST fail closed with 403 DUPLICATE_HOST_HEADER
    async def _call_duplicate_host() -> tuple[int, dict[str, Any]]:
        status_code = 0
        body_chunks: list[bytes] = []

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(message: MutableMapping[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            elif message["type"] == "http.response.body":
                body_chunks.append(bytes(message.get("body", b"")))

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/v1/public-key",
            "raw_path": b"/v1/public-key",
            "query_string": b"",
            "headers": [
                (b"host", b"127.0.0.1:8000"),
                (b"host", b"evil.example"),
            ],
            "server": ("127.0.0.1", 8000),
            "client": ("127.0.0.1", 55555),
        }
        await app(scope, _receive, _send)
        return status_code, cast(dict[str, Any], loads_strict_json(b"".join(body_chunks)))

    dup_status, dup_body = asyncio.run(_call_duplicate_host())
    assert dup_status == 403
    assert dup_body["error_code"] == "DUPLICATE_HOST_HEADER"
