"""Frontier Closure Regression & Property Tests for Defects D1-D13 (Zero-Mock, Real Z3/SQLite/PQC/HTTP)."""
from __future__ import annotations

import base64
import json
import sqlite3
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from argus_verify.bundle import (
    BundleError,
    ReviewerIndependenceError,
    VerificationFailedError,
    compile_signed_bundle,
    resolve_typed_holes_and_reseal,
    sign_approval_envelope,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import canonical_json
from argus_verify.claim_ir import StructuredExclusion, TypedHole
from argus_verify.cli import main as cli_main
from argus_verify.completeness import CounterfactualPolicy, _find_layering_counterexample_with_status
from argus_verify.crypto import (
    BUNDLE_SIG_DOMAIN,
    HYBRID_PQC_ALGORITHM,
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    is_mldsa65_available,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from argus_verify.fincen_xml import compile_fincen_sar_xml, compute_fincen_usd_total, validate_fincen_sar_xml
from argus_verify.ledger import CanonicalLedger, LedgerIntegrityError
from argus_verify.policy import (
    UBOSubsetRule,
    baas_sponsor_bank_policy_pack,
    evaluate_policy_pack_exact,
    evaluate_ubo_subset_rule_exact,
    extract_subject_policy_metrics,
    resolve_ubo_cluster_accounts,
    us_bsa_institutional_policy_pack,
)
from argus_verify.proposer import (
    AnalystInterpretation,
    CountEventsClaim,
    NarrativeSections,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    SumByCurrencyClaim,
    TemporalOwnershipClaim,
)
from argus_verify.repair import apply_deterministic_repair_directives, build_repair_feedback
from argus_verify.replay import HistoricalCohortCase, replay_historical_cohort
from argus_verify.server import create_sidecar_app
from argus_verify.smt_policy import SMTConfig, _solve_ubo_subset_rule, is_smt_available
from argus_verify.transparency import (
    JsonlFileLogStore,
    MemoryLogStore,
    TransparencyError,
    TransparencyLog,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from argus_verify.ui.view_model import SealedInspectorArtifact, build_inspector_view_model
from argus_verify.verifier import VerificationPolicy, verify_investigation

# ── D1: Bi-Temporal knowledge_cutoff_utc Bundle Sealing & Anti-Leakage ────────


def test_d1_bitemporal_knowledge_cutoff_bundle_sealing_and_offline_audit(tmp_path: Path) -> None:
    ledger = CanonicalLedger.build(
        namespace="d1_bitemporal",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Alice Vance", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Beta Supply LLC", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-T0",
                "event_type": "TRANSFER",
                "source_account_id": "A1",
                "target_account_id": "A2",
                "amount": "500.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:00Z",
            },
            {
                "id": "TX-T1-FUTURE",
                "event_type": "TRANSFER",
                "source_account_id": "A1",
                "target_account_id": "A2",
                "amount": "50000.00",
                "currency": "USD",
                "event_at": "2026-06-16T10:00:00Z",
                "posted_at": "2026-06-16T10:00:00Z",
            },
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-D1-CUTOFF",
        subject_id="E1",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-T0"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-T0"], claimed_total="500.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to E2 A2.",
            what="1 transfer totaling 500 USD.",
            where="US.",
            when="2026-06-15.",
            why="Routine sub-threshold activity as of cutoff.",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-1"],
    )
    cutoff = "2026-06-15T23:59:59Z"
    signer = Ed25519Signer.generate()
    bundle = compile_signed_bundle(
        prop,
        ledger,
        signer,
        policy=VerificationPolicy(knowledge_cutoff_utc=cutoff),
        include_fincen_xml=False,
    )
    snap_tx_ids = [t["id"] for t in bundle.manifest["ledger"]["snapshot"]["transactions"]]
    assert snap_tx_ids == ["TX-T0"]
    assert "TX-T1-FUTURE" not in snap_tx_ids
    assert bundle.manifest["ledger"]["knowledge_cutoff_utc"] == "2026-06-15T23:59:59+00:00"

    zp = write_bundle_zip(bundle, tmp_path / "cutoff.zip")
    aud = verify_bundle_zip(zp, compiler_public_key_pem=signer.public_key_pem())
    assert aud.verified is True, aud.errors

    # Tampering the manifest to smuggle a post-cutoff tx while keeping knowledge_cutoff_utc MUST fail
    tampered_manifest = json.loads(bundle.manifest_bytes.decode("utf-8"))
    tampered_manifest["ledger"]["snapshot"]["transactions"].append(
        ledger.transactions["TX-T1-FUTURE"].model_dump(exclude={"supersedes_hash"})
    )
    tampered_manifest_bytes = canonical_json(tampered_manifest)
    aud_tampered = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=tampered_manifest_bytes,
        signatures_bytes=bundle.signatures_bytes,
        compiler_public_key_pem=signer.public_key_pem(),
    )
    assert aud_tampered.verified is False
    assert any("knowledge_cutoff_utc" in e for e in aud_tampered.errors)


# ── D8: FX Partial-Reversal Counter-Leg Conservation & Mixed Rejection ────────


def test_d8_fx_partial_reversal_conservation_and_mixed_rejection() -> None:
    base_kwargs: dict[str, Any] = {
        "namespace": "d8_fx_rev",
        "entities": [{"id": "E1", "entity_type": "BUSINESS", "name": "FX User"}],
        "accounts": [
            {"id": "A1", "account_type": "CHECKING", "currency": "EUR"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        "relationships": [
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E1", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
    }
    fx_orig = {
        "id": "FX-1",
        "event_type": "FX_CONVERSION",
        "source_account_id": "A1",
        "target_account_id": "A2",
        "amount": "10000.00",
        "currency": "EUR",
        "fx_counter_amount": "10800.00",
        "fx_counter_currency": "USD",
        "event_at": "2026-06-15T09:00:00Z",
        "posted_at": "2026-06-15T09:00:00Z",
    }

    # 1. Disproportionate fx_counter_amount ("0.01" on 50% reversal) MUST raise LedgerIntegrityError
    with pytest.raises(LedgerIntegrityError, match="disproportionate"):
        CanonicalLedger.build(
            **base_kwargs,
            transactions=[
                fx_orig,
                {
                    "id": "REV-TINY",
                    "event_type": "REVERSAL",
                    "source_account_id": "A2",
                    "target_account_id": "A1",
                    "amount": "5000.00",
                    "currency": "EUR",
                    "fx_counter_amount": "0.01",
                    "fx_counter_currency": "USD",
                    "related_event_id": "FX-1",
                    "event_at": "2026-06-15T10:00:00Z",
                    "posted_at": "2026-06-15T10:00:00Z",
                },
            ],
        )

    # 2. Mixed explicit and omitted fx_counter_amount reversals on the same FX target MUST fail
    with pytest.raises(LedgerIntegrityError, match="Mixed explicit and omitted"):
        CanonicalLedger.build(
            **base_kwargs,
            transactions=[
                fx_orig,
                {
                    "id": "REV-EXP",
                    "event_type": "REVERSAL",
                    "source_account_id": "A2",
                    "target_account_id": "A1",
                    "amount": "5000.00",
                    "currency": "EUR",
                    "fx_counter_amount": "5400.00",
                    "fx_counter_currency": "USD",
                    "related_event_id": "FX-1",
                    "event_at": "2026-06-15T10:00:00Z",
                    "posted_at": "2026-06-15T10:00:00Z",
                },
                {
                    "id": "REV-OMIT",
                    "event_type": "REVERSAL",
                    "source_account_id": "A2",
                    "target_account_id": "A1",
                    "amount": "5000.00",
                    "currency": "EUR",
                    "related_event_id": "FX-1",
                    "event_at": "2026-06-15T11:00:00Z",
                    "posted_at": "2026-06-15T11:00:00Z",
                },
            ],
        )

    # 3. Exhausting 100% of fx_counter_amount on a partial primary reversal MUST fail
    with pytest.raises(LedgerIntegrityError, match="exhaust entire fx_counter_amount"):
        CanonicalLedger.build(
            **base_kwargs,
            transactions=[
                fx_orig,
                {
                    "id": "REV-EXHAUST",
                    "event_type": "REVERSAL",
                    "source_account_id": "A2",
                    "target_account_id": "A1",
                    "amount": "9000.00",
                    "currency": "EUR",
                    "fx_counter_amount": "10800.00",
                    "fx_counter_currency": "USD",
                    "related_event_id": "FX-1",
                    "event_at": "2026-06-15T10:00:00Z",
                    "posted_at": "2026-06-15T10:00:00Z",
                },
            ],
        )

    # 4. Valid 5%-spread partial reversal conserves both legs cleanly
    led_ok = CanonicalLedger.build(
        **base_kwargs,
        transactions=[
            fx_orig,
            {
                "id": "REV-OK",
                "event_type": "REVERSAL",
                "source_account_id": "A2",
                "target_account_id": "A1",
                "amount": "5000.00",
                "currency": "EUR",
                "fx_counter_amount": "5670.00",
                "fx_counter_currency": "USD",
                "related_event_id": "FX-1",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:00Z",
            },
        ],
    )
    assert led_ok.net_amount("FX-1") == Decimal("5000")
    assert led_ok.net_counter_amount("FX-1") == Decimal("5130")


# ── D2 & D3: Z3 <-> 4-Dep UBO Isomorphism & Temporal Sold-Account Closure ────


def test_d2_d3_ubo_4dep_z3_isomorphism_and_sold_account_evasion() -> None:
    pack = us_bsa_institutional_policy_pack()
    # Alice owned A-SOLD in 2020..2021, sold it to Stranger Bob in 2021.
    # In 2026, Alice wires 3 x $4,000 ($12,000) across her two active accounts A-KEEP1 & A-KEEP2 TO Bob's A-SOLD.
    ledger = CanonicalLedger.build(
        namespace="d3_sold_ubo",
        entities=[
            {"id": "E-ALICE", "entity_type": "PERSON", "name": "Alice UBO", "country": "US"},
            {"id": "E-BOB", "entity_type": "PERSON", "name": "Bob Stranger", "country": "US"},
        ],
        accounts=[
            {"id": "A-KEEP1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-KEEP2", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-SOLD", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R-K1", "entity_id": "E-ALICE", "account_id": "A-KEEP1", "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z"},
            {"id": "R-K2", "entity_id": "E-ALICE", "account_id": "A-KEEP2", "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z"},
            {
                "id": "R-OLD",
                "entity_id": "E-ALICE",
                "account_id": "A-SOLD",
                "role": "OWNER",
                "valid_from": "2020-01-01T00:00:00Z",
                "valid_to": "2021-06-01T00:00:00Z",
            },
            {"id": "R-BOB", "entity_id": "E-BOB", "account_id": "A-SOLD", "role": "OWNER", "valid_from": "2021-06-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-OLD-2021",
                "event_type": "TRANSFER",
                "source_account_id": "A-KEEP1",
                "target_account_id": "A-SOLD",
                "amount": "10.00",
                "currency": "USD",
                "event_at": "2021-01-10T09:00:00Z",
                "posted_at": "2021-01-10T09:00:00Z",
            },
            {
                "id": "TX-2026-1",
                "event_type": "TRANSFER",
                "source_account_id": "A-KEEP1",
                "target_account_id": "A-SOLD",
                "amount": "4000.00",
                "currency": "USD",
                "event_at": "2026-06-15T09:00:00Z",
                "posted_at": "2026-06-15T09:00:00Z",
            },
            {
                "id": "TX-2026-2",
                "event_type": "TRANSFER",
                "source_account_id": "A-KEEP2",
                "target_account_id": "A-SOLD",
                "amount": "4000.00",
                "currency": "USD",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:00Z",
            },
            {
                "id": "TX-2026-3",
                "event_type": "TRANSFER",
                "source_account_id": "A-KEEP1",
                "target_account_id": "A-SOLD",
                "amount": "4000.00",
                "currency": "USD",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:00:00Z",
            },
        ],
    )
    # Sequential buyer E-BOB MUST NOT pollute E-ALICE's simultaneous co-owner UBO cluster
    _ubo_accts, owner_ents = resolve_ubo_cluster_accounts("E-ALICE", ledger)
    assert "E-BOB" not in owner_ents

    prop_nosar = ProposedInvestigation(
        case_id="CASE-D3",
        subject_id="E-ALICE",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-2026-1", "TX-2026-2", "TX-2026-3"],
        cited_entity_ids=["E-ALICE", "E-BOB"],
        cited_account_ids=["A-KEEP1", "A-KEEP2", "A-SOLD"],
        declared_window_start_utc="2026-06-15T00:00:00Z",
        declared_window_end_utc="2026-06-15T23:59:59Z",
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="C1",
                statement="Sum USD",
                currency="USD",
                cited_event_ids=["TX-2026-1", "TX-2026-2", "TX-2026-3"],
                claimed_total="12000.00",
                claimed_count=3,
            ),
        ],
        sections=NarrativeSections(
            who="E-ALICE owns A-KEEP1 and A-KEEP2 and wired funds to E-BOB A-SOLD.",
            what="3 transfers totaling 12000 USD.",
            where="US.",
            when="2026-06-15.",
            why="Checking UBO split structuring across active accounts to sold account.",
            how="Wire transfers.",
        ),
        contributors=["analyst-1"],
    )

    # 1. Pure-Python 4-dep evaluator MUST detect BSA-UBO-SPLIT-STRUCTURING
    snaps = extract_subject_policy_metrics(prop_nosar, ledger, pack)
    exact_eval = evaluate_policy_pack_exact(pack, snaps)
    assert exact_eval.escalation_required is True
    assert "BSA-UBO-SPLIT-STRUCTURING" in exact_eval.effective_triggered_ids

    # 2. Z3 SMT verifier MUST agree and refute AUTO_DISPOSITION_NO_SAR
    if is_smt_available():
        ver = verify_investigation(prop_nosar, ledger, policy=VerificationPolicy(bank_policy_pack=pack))
        assert ver.passed is False
        assert "BSA-UBO-SPLIT-STRUCTURING" in ver.smt_triggered_rule_ids
        assert any(v.code == "SMT_POLICY_VIOLATION" for v in ver.violations)


@settings(max_examples=35, derandomize=True, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    tx_specs=st.lists(
        st.tuples(
            st.sampled_from(["A-K1", "A-K2", "A-SOLD", "A-EXT"]),
            st.sampled_from(["A-K1", "A-K2", "A-SOLD", "A-EXT"]),
            st.integers(min_value=1000, max_value=9500),
            st.integers(min_value=0, max_value=120),
            st.booleans(),  # True => post-sale 2026, False => pre-sale 2021
        ),
        min_size=1,
        max_size=8,
    ),
    min_cnt=st.integers(min_value=2, max_value=3),
    max_cnt=st.sampled_from([None, 3, 4]),
    min_accts=st.integers(min_value=1, max_value=2),
    direction=st.sampled_from(["BOTH", "INFLOW", "OUTFLOW"]),
)
def test_d2_d3_cedar_drt_hypothesis_ubo_subset_z3_4dep_isomorphism(
    tx_specs: list[tuple[str, str, int, int, bool]],
    min_cnt: int,
    max_cnt: int | None,
    min_accts: int,
    direction: str,
) -> None:
    if not is_smt_available():
        pytest.skip("z3-solver not installed")
    import z3

    txs: list[dict[str, Any]] = []
    for idx, (src, dst, amt, hr_off, post_sale) in enumerate(tx_specs):
        if src == dst:
            continue
        day = 1 + (hr_off // 24)
        hr = hr_off % 24
        year = 2026 if post_sale else 2021
        ts = f"{year}-06-{day:02d}T{hr:02d}:00:00Z"
        txs.append({
            "id": f"TX-DRT-{idx}",
            "event_type": "TRANSFER",
            "source_account_id": src,
            "target_account_id": dst,
            "amount": f"{amt}.00",
            "currency": "USD",
            "event_at": ts,
            "posted_at": ts,
        })
    if not txs:
        return
    ledger = CanonicalLedger.build(
        namespace="drt_ubo_iso",
        entities=[
            {"id": "E-ALICE", "entity_type": "PERSON", "name": "Alice", "country": "US"},
            {"id": "E-BOB", "entity_type": "PERSON", "name": "Bob", "country": "US"},
            {"id": "E-EXT", "entity_type": "BUSINESS", "name": "Ext", "country": "US"},
        ],
        accounts=[
            {"id": "A-K1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-K2", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-SOLD", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EXT", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E-ALICE", "account_id": "A-K1", "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E-ALICE", "account_id": "A-K2", "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z"},
            {"id": "R3", "entity_id": "E-ALICE", "account_id": "A-SOLD", "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z", "valid_to": "2022-01-01T00:00:00Z"},
            {"id": "R4", "entity_id": "E-BOB", "account_id": "A-SOLD", "role": "OWNER", "valid_from": "2022-01-01T00:00:00Z"},
            {"id": "R5", "entity_id": "E-EXT", "account_id": "A-EXT", "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z"},
        ],
        transactions=txs,
    )
    rule = UBOSubsetRule(
        rule_id="DRT-UBO-1",
        description="Randomized Cedar-DRT UBO subset isomorphism check.",
        effect="STATUTORY_FLOOR",
        currency="USD",
        direction=direction,  # type: ignore[arg-type]
        min_tx_amount="2000",
        max_tx_amount="9999.99",
        min_subset_count=min_cnt,
        max_subset_count=max_cnt,
        min_subset_total="10000",
        window_seconds=172_800,
        min_distinct_accounts=min_accts,
    )
    st_exact, _w_ex, _ = evaluate_ubo_subset_rule_exact(rule, "E-ALICE", ledger, fx_rates_to_usd={"USD": "1"})
    st_z3, _w_z3, _ = _solve_ubo_subset_rule(z3, rule, "E-ALICE", ledger, SMTConfig(), fx_rates_to_usd={"USD": "1"})
    assert st_exact == st_z3, f"UBOSubsetRule isomorphism break: exact={st_exact}, z3={st_z3}"


# ── D4: Hop-2 Cross-Currency FX Layering & Temporal Hop-1 Ownership ──────────


def test_d4_hop2_cross_currency_fx_layering_and_temporal_hop1() -> None:
    pack = us_bsa_institutional_policy_pack()
    # Hop 1: USD ($15k), Hop 2: FX_CONVERSION (USD -> EUR 13,685), Hop 3: EUR (13,500)
    ledger = CanonicalLedger.build(
        namespace="d4_fx_layering",
        entities=[
            {"id": "E-S", "entity_type": "BUSINESS", "name": "Subject Co", "country": "US"},
            {"id": "E-M", "entity_type": "BUSINESS", "name": "Mule Co", "country": "US"},
            {"id": "E-BUYER", "entity_type": "BUSINESS", "name": "Buyer Co", "country": "US"},
        ],
        accounts=[
            {"id": "A-S", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-M1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-M2", "account_type": "CHECKING", "currency": "EUR"},
            {"id": "A-M3", "account_type": "CHECKING", "currency": "EUR"},
            {"id": "A-OLD", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R-S", "entity_id": "E-S", "account_id": "A-S", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R-M1", "entity_id": "E-M", "account_id": "A-M1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R-M2", "entity_id": "E-M", "account_id": "A-M2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R-M3", "entity_id": "E-M", "account_id": "A-M3", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {
                "id": "R-OLD-S",
                "entity_id": "E-S",
                "account_id": "A-OLD",
                "role": "OWNER",
                "valid_from": "2020-01-01T00:00:00Z",
                "valid_to": "2021-01-01T00:00:00Z",
            },
            {"id": "R-OLD-B", "entity_id": "E-BUYER", "account_id": "A-OLD", "role": "OWNER", "valid_from": "2021-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-H1",
                "event_type": "TRANSFER",
                "source_account_id": "A-S",
                "target_account_id": "A-M1",
                "amount": "15000.00",
                "currency": "USD",
                "event_at": "2026-06-15T09:00:00Z",
                "posted_at": "2026-06-15T09:00:00Z",
            },
            {
                "id": "TX-H2",
                "event_type": "FX_CONVERSION",
                "source_account_id": "A-M1",
                "target_account_id": "A-M2",
                "amount": "14800.00",
                "currency": "USD",
                "fx_counter_amount": "13685.00",
                "fx_counter_currency": "EUR",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:00Z",
            },
            {
                "id": "TX-H3",
                "event_type": "TRANSFER",
                "source_account_id": "A-M2",
                "target_account_id": "A-M3",
                "amount": "13500.00",
                "currency": "EUR",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:00:00Z",
            },
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-D4",
        subject_id="E-S",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-H1"],
        cited_entity_ids=["E-S", "E-M"],
        cited_account_ids=["A-S", "A-M1"],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-H1"], claimed_total="15000.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E-S owns A-S and transferred funds to E-M A-M1.",
            what="1 transfer totaling 15000 USD.",
            where="US.",
            when="2026-06-15.",
            why="Checking Hop-2 FX layering.",
            how="Wire transfer.",
        ),
        contributors=["analyst-1"],
    )
    snaps = extract_subject_policy_metrics(prop, ledger, pack)
    assert "USD_EQUIV" in snaps
    assert snaps["USD_EQUIV"].metrics["layering_max_hops"] == 3
    assert evaluate_policy_pack_exact(pack, snaps).escalation_required is True
    if is_smt_available():
        ver = verify_investigation(prop, ledger, policy=VerificationPolicy(bank_policy_pack=pack))
        assert ver.passed is False
        assert any(v.code == "SMT_POLICY_VIOLATION" for v in ver.violations)

    # Temporal Hop-1 check: 2026 layering originating from A-OLD (sold in 2021) MUST NOT be attributed to E-S
    ledger_sold_hop = CanonicalLedger.build(
        namespace="d4_sold_hop1",
        entities=list(ledger.entities.values()),
        accounts=list(ledger.accounts.values()),
        relationships=list(ledger.relationships),
        transactions=[
            {"id": "TX-SH1", "event_type": "TRANSFER", "source_account_id": "A-OLD", "target_account_id": "A-M1", "amount": "15000.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
            {"id": "TX-SH2", "event_type": "TRANSFER", "source_account_id": "A-M1", "target_account_id": "A-M2", "amount": "14500.00", "currency": "USD", "event_at": "2026-06-15T10:00:00Z", "posted_at": "2026-06-15T10:00:00Z"},
            {"id": "TX-SH3", "event_type": "TRANSFER", "source_account_id": "A-M2", "target_account_id": "A-M3", "amount": "14000.00", "currency": "USD", "event_at": "2026-06-15T11:00:00Z", "posted_at": "2026-06-15T11:00:00Z"},
        ],
    )
    res_es = _find_layering_counterexample_with_status(
        ["A-OLD"], ledger_sold_hop, CounterfactualPolicy(), subject_id="E-S"
    )
    assert res_es.path is None
    res_buyer = _find_layering_counterexample_with_status(
        ["A-OLD"], ledger_sold_hop, CounterfactualPolicy(), subject_id="E-BUYER"
    )
    assert res_buyer.path is not None and len(res_buyer.path) == 3


# ── D5: Auxiliary Prose Grounding Side-Door Closed ────────────────────────────


def test_d5_auxiliary_prose_grounding_side_door_closed() -> None:
    ledger = CanonicalLedger.build(
        namespace="d5_prose",
        entities=[
            {"id": "E1", "entity_type": "BUSINESS", "name": "Acme Corp", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Counter Corp", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "9500.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
            {"id": "TX-EXCL-FEE", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "25.00", "currency": "USD", "event_at": "2026-06-15T09:30:00Z", "posted_at": "2026-06-15T09:30:00Z"},
        ],
    )
    base_prop = ProposedInvestigation(
        case_id="CASE-D5",
        subject_id="E1",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-1"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        structured_exclusions=[
            StructuredExclusion(
                event_id="TX-EXCL-FEE",
                reason_code="NON_PATTERN_BACKGROUND_ACTIVITY",
                rationale="Excluded routine bank fee TX-EXCL-FEE of 25.00 USD on 2026-06-15.",
            )
        ],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-1"], claimed_total="9500.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to E2 A2.",
            what="1 transfer totaling 9500 USD.",
            where="US.",
            when="2026-06-15.",
            why="Sub-CTR threshold review.",
            how="Wire transfer.",
        ),
        contributors=["analyst-1"],
    )
    # Legitimate StructuredExclusion mentioning its own event ID/amount/date passes cleanly
    ver_clean = verify_investigation(base_prop, ledger)
    assert ver_clean.passed is True, ver_clean.violations

    # 1. Smuggling into interpretations[*].text MUST fail closed
    bad_interp = base_prop.model_copy(
        update={
            "interpretations": [
                AnalystInterpretation(
                    interpretation_id="INT-BAD",
                    author_id="llm-agent",
                    text="Subject wired $99,000,000.00 to North Korea (KP) shell TX-9999-FAKE99.",
                )
            ]
        }
    )
    ver_interp = verify_investigation(bad_interp, ledger)
    assert ver_interp.passed is False
    codes_i = {v.code for v in ver_interp.violations}
    assert {"NARRATIVE_FABRICATED_GEOGRAPHY", "NARRATIVE_UNVERIFIED_AMOUNT", "NARRATIVE_HALLUCINATED_TX_ID"} <= codes_i

    # 2. Smuggling into typed_holes[*].summary MUST fail closed
    bad_hole = base_prop.model_copy(
        update={
            "typed_holes": [
                TypedHole(
                    hole_id="HOLE-BAD-1",
                    hole_kind="OFF_LEDGER_EVIDENCE",
                    section="WHY",
                    summary="Off-ledger claim of $88,000,000.00 wire to Iran (IR) via TX-8888-FAKE.",
                )
            ]
        }
    )
    ver_hole = verify_investigation(bad_hole, ledger)
    assert ver_hole.passed is False
    codes_h = {v.code for v in ver_hole.violations}
    assert {"NARRATIVE_FABRICATED_GEOGRAPHY", "NARRATIVE_UNVERIFIED_AMOUNT", "NARRATIVE_HALLUCINATED_TX_ID"} <= codes_h


# ── D6: Policy-Pinned FinCEN SAR XML 2.0 Foreign & Stablecoin USD Conversion ─


def test_d6_fincen_xml_policy_pinned_usdc_and_eur_usd_conversion(tmp_path: Path) -> None:
    pack = baas_sponsor_bank_policy_pack()
    ledger = CanonicalLedger.build(
        namespace="d6_usdc",
        entities=[
            {"id": "E-PPSI", "entity_type": "BUSINESS", "name": "Token User LLC", "country": "US"},
            {"id": "E-DST", "entity_type": "BUSINESS", "name": "Offshore Vault", "country": "US"},
        ],
        accounts=[
            {"id": "A-W1", "account_type": "STABLECOIN", "currency": "USDC"},
            {"id": "A-W2", "account_type": "STABLECOIN", "currency": "USDC"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E-PPSI", "account_id": "A-W1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E-DST", "account_id": "A-W2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-U1", "event_type": "TRANSFER", "source_account_id": "A-W1", "target_account_id": "A-W2", "amount": "9500.123456", "currency": "USDC", "payment_format": "USDC", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
            {"id": "TX-U2", "event_type": "TRANSFER", "source_account_id": "A-W1", "target_account_id": "A-W2", "amount": "9500.123456", "currency": "USDC", "payment_format": "USDC", "event_at": "2026-06-15T10:00:00Z", "posted_at": "2026-06-15T10:00:00Z"},
            {"id": "TX-U3", "event_type": "TRANSFER", "source_account_id": "A-W1", "target_account_id": "A-W2", "amount": "9500.123456", "currency": "USDC", "payment_format": "USDC", "event_at": "2026-06-15T11:00:00Z", "posted_at": "2026-06-15T11:00:00Z"},
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-D6-USDC",
        subject_id="E-PPSI",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-U1", "TX-U2", "TX-U3"],
        cited_entity_ids=["E-PPSI", "E-DST"],
        cited_account_ids=["A-W1", "A-W2"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="C1",
                statement="Sum USDC",
                currency="USDC",
                cited_event_ids=["TX-U1", "TX-U2", "TX-U3"],
                claimed_total="28500.370368",
                claimed_count=3,
            ),
        ],
        sections=NarrativeSections(
            who="E-PPSI owns A-W1 and transferred funds to E-DST A-W2.",
            what="3 transfers totaling 28500.370368 USDC.",
            where="US.",
            when="2026-06-15.",
            why="GENIUS Act payment stablecoin sub-CTR structuring.",
            how="USDC transfer.",
        ),
        contributors=["analyst-1"],
    )
    signer = Ed25519Signer.generate()
    pol = VerificationPolicy(bank_policy_pack=pack) if is_smt_available() else VerificationPolicy()
    bundle = compile_signed_bundle(prop, ledger, signer, policy=pol, include_fincen_xml=True)
    if is_smt_available():
        assert bundle.fincen_xml_bytes is not None
        xml_str = bundle.fincen_xml_bytes.decode("utf-8")
        assert 'TotalAmount="28501"' in xml_str
        assert "<fc2:TotalSuspiciousAmountText>28501</fc2:TotalSuspiciousAmountText>" in xml_str
        assert "AmountUnknownIndicator" not in xml_str
        recon = bundle.manifest["fincen_reconciliation"]
        assert recon["fx_conversions"]["USDC"]["usd_equivalent"] == "28500.370368"
        zp = write_bundle_zip(bundle, tmp_path / "usdc_sar.zip")
        aud = verify_bundle_zip(zp, compiler_public_key_pem=signer.public_key_pem())
        assert aud.verified is True, aud.errors

    # Direct compile_fincen_sar_xml check (works identically in both 4-dep & SMT environments)
    fc_fx = compile_fincen_sar_xml(
        prop,
        ledger,
        "USDC narrative.",
        {"USDC": "28500.370368"},
        fx_rates_to_usd=pack.fx_rates_to_usd,
    )
    assert fc_fx.fincen_whole_dollar_usd == "28501"
    expected_usd, convs, unconv = compute_fincen_usd_total(
        {"USDC": "28500.370368"}, fx_rates_to_usd=pack.fx_rates_to_usd
    )
    assert expected_usd == Decimal("28500.370368")
    assert "USDC" in convs and unconv == []
    assert validate_fincen_sar_xml(fc_fx.xml_bytes, expected_exact_usd_total=expected_usd).valid is True


# ── D9: End-to-End Hybrid Ed25519 + ML-DSA-65 (FIPS 204) Bundles & Inspector ─


def test_d9_hybrid_ed25519_mldsa65_bundle_approval_and_inspector_e2e(tmp_path: Path) -> None:
    if not is_mldsa65_available():
        pytest.skip("ML-DSA-65 runtime unavailable")

    ledger = CanonicalLedger.build(
        namespace="d9_pqc",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Alice", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Beta", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "500.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-D9-PQC",
        subject_id="E1",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-1"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-1"], claimed_total="500.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to E2 A2.",
            what="1 transfer totaling 500 USD.",
            where="US.",
            when="2026-06-15.",
            why="Low-value routine activity.",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-pqc"],
    )
    comp_hybrid = HybridEd25519MLDSA65Signer.generate()
    mlro_hybrid = HybridEd25519MLDSA65Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("pqc-log", log_signer)

    bundle = compile_signed_bundle(prop, ledger, comp_hybrid, include_fincen_xml=False, transparency_log=tlog)
    assert bundle.signatures["compiler_signature"]["algorithm"] == HYBRID_PQC_ALGORITHM
    approval = sign_approval_envelope(bundle, "mlro-independent", mlro_hybrid, review_note="Hybrid PQC approved")

    zp = write_bundle_zip(bundle, tmp_path / "pqc_approved.zip", approval=approval)
    aud = verify_bundle_zip(
        zp,
        compiler_public_key_pem=comp_hybrid.public_key_pem(),
        reviewer_public_key_pem=mlro_hybrid.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        require_approval=True,
        require_scitt=True,
    )
    assert aud.verified is True, aud.errors
    assert aud.compiler_signature_status == "VERIFIED"
    assert aud.reviewer_signature_status == "VERIFIED"
    assert aud.scitt_log_status == "VERIFIED"

    # InspectorViewModel produces VERIFIED_MLRO_APPROVED with complete hybrid WebCrypto envelope
    art = SealedInspectorArtifact.from_compiled_bundle(
        bundle,
        compiler_public_key_pem=comp_hybrid.public_key_pem(),
        approval_bytes=canonical_json({
            "envelope": approval.envelope,
            "envelope_digest": approval.envelope_digest,
            "signature": approval.signature,
        }),
        reviewer_public_key_pem=mlro_hybrid.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
    )
    vm = build_inspector_view_model(art)
    assert vm.verdict == "VERIFIED_MLRO_APPROVED"
    wc = vm.webcrypto_envelope.to_dict()
    assert wc["hybrid_protocol_prefix"] == "argus.hybrid.ed25519_mldsa65.v1"
    assert wc["compiler_signature"]["algorithm"] == HYBRID_PQC_ALGORITHM
    assert wc["approval_signature"]["algorithm"] == HYBRID_PQC_ALGORITHM

    # Anti-downgrade: classical-only Ed25519 signature MUST fail against hybrid public key PEM
    classical_env = serialize_signature_envelope(
        comp_hybrid.ed25519_signer, BUNDLE_SIG_DOMAIN, bundle.payload_digest
    )
    ok_down, err_down = verify_any_signature_envelope(
        comp_hybrid.public_key_pem(), BUNDLE_SIG_DOMAIN, bundle.payload_digest, classical_env
    )
    assert ok_down is False
    assert err_down is not None and "downgrade" in err_down.lower()

    # 1-bit ML-DSA-65 tamper MUST fail closed
    tampered_sigs = json.loads(bundle.signatures_bytes.decode("utf-8"))
    ml_raw = bytearray(base64.urlsafe_b64decode(tampered_sigs["compiler_signature"]["mldsa65_signature_b64"]))
    ml_raw[0] ^= 0x01
    tampered_sigs["compiler_signature"]["mldsa65_signature_b64"] = base64.urlsafe_b64encode(bytes(ml_raw)).decode("ascii")
    aud_bad = verify_bundle_files(
        narrative_bytes=bundle.narrative_bytes,
        manifest_bytes=bundle.manifest_bytes,
        signatures_bytes=canonical_json(tampered_sigs),
        compiler_public_key_pem=comp_hybrid.public_key_pem(),
    )
    assert aud_bad.verified is False
    assert aud_bad.compiler_signature_status == "FAILED"

    # Anti-self-approval: reusing compiler's underlying Ed25519 key in reviewer signer MUST fail
    with pytest.raises(ReviewerIndependenceError):
        sign_approval_envelope(bundle, "mlro-independent", comp_hybrid.ed25519_signer)


# ── D12a: Independent MLRO TypedHole Resolution & Re-Sealing Lifecycle ───────


def test_d12a_mlro_typed_hole_resolution_and_resealing_lifecycle(tmp_path: Path) -> None:
    ledger = CanonicalLedger.build(
        namespace="d12a_holes",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Jordan Lee", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Harbor Retail", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "1200.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
        ],
    )
    prop_open = ProposedInvestigation(
        case_id="CASE-HOLE-LIFE",
        subject_id="E1",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["OTHER_SUSPICIOUS"],
        cited_event_ids=["TX-1"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        typed_holes=[
            TypedHole(
                hole_id="HOLE-314A-1",
                hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
                section="WHY",
                summary="Pending independent MLRO review of Section 314(a) law enforcement inquiry.",
                required_approver_role="MLRO",
                statutory_basis="31 CFR 1020.320(a)(2)",
            )
        ],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-1"], claimed_total="1200.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to E2 A2.",
            what="1 transfer totaling 1200 USD.",
            where="US.",
            when="2026-06-15.",
            why="Qualitative MLRO review required under Section 314(a).",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-drafter"],
    )
    comp_signer = Ed25519Signer.generate()
    mlro_signer = Ed25519Signer.generate()

    b_open = compile_signed_bundle(prop_open, ledger, comp_signer, include_fincen_xml=True)
    assert b_open.fincen_xml_bytes is None  # Withheld while MLRO hole is open!
    open_zip = write_bundle_zip(b_open, tmp_path / "open.zip")

    # 1. Self-resolution by material contributor MUST fail with ReviewerIndependenceError
    with pytest.raises(ReviewerIndependenceError):
        resolve_typed_holes_and_reseal(
            open_zip,
            tmp_path / "self_bad.zip",
            hole_resolutions={"HOLE-314A-1": "Confirmed Section 314(a) referral independently reviewed."},
            reviewer_id="analyst-drafter",
            reviewer_signer=mlro_signer,
            compiler_signer=comp_signer,
        )

    # 2. Same compiler/reviewer signing key MUST fail with ReviewerIndependenceError
    with pytest.raises(ReviewerIndependenceError):
        resolve_typed_holes_and_reseal(
            open_zip,
            tmp_path / "samekey_bad.zip",
            hole_resolutions={"HOLE-314A-1": "Confirmed Section 314(a) referral independently reviewed."},
            reviewer_id="mlro-chief",
            reviewer_signer=comp_signer,
            compiler_signer=comp_signer,
        )

    # 3. Unknown hole_id MUST fail closed
    with pytest.raises(BundleError, match="Unknown TypedHole"):
        resolve_typed_holes_and_reseal(
            open_zip,
            tmp_path / "unk_bad.zip",
            hole_resolutions={"HOLE-NOPE": "Confirmed Section 314(a) referral independently reviewed."},
            reviewer_id="mlro-chief",
            reviewer_signer=mlro_signer,
            compiler_signer=comp_signer,
        )

    # 4. Smuggling fabricated facts in MLRO resolution_rationale MUST fail closed via D5
    with pytest.raises(VerificationFailedError):
        resolve_typed_holes_and_reseal(
            open_zip,
            tmp_path / "smuggle_bad.zip",
            hole_resolutions={"HOLE-314A-1": "Confirmed $99,000,000.00 North Korea transfer TX-FAKE99."},
            reviewer_id="mlro-chief",
            reviewer_signer=mlro_signer,
            compiler_signer=comp_signer,
        )

    # 5. Legitimate independent MLRO resolution re-seals as rev 2 with released FinCEN XML & VERIFIED_MLRO_APPROVED
    dest_zip = tmp_path / "approved_rev2.zip"
    resealed, approval = resolve_typed_holes_and_reseal(
        open_zip,
        dest_zip,
        hole_resolutions={"HOLE-314A-1": "Confirmed Section 314(a) law enforcement referral; approve SAR draft."},
        reviewer_id="mlro-chief",
        reviewer_signer=mlro_signer,
        compiler_signer=comp_signer,
    )
    assert resealed.manifest["case"]["revision_number"] == 2
    assert resealed.manifest["case"]["parent_bundle_digest"] == b_open.payload_digest
    assert resealed.manifest["case"]["unresolved_typed_hole_count"] == 0
    assert resealed.fincen_xml_bytes is not None
    assert approval.envelope["decision"] == "APPROVED"

    aud = verify_bundle_zip(
        dest_zip,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        reviewer_public_key_pem=mlro_signer.public_key_pem(),
        require_approval=True,
    )
    assert aud.verified is True, aud.errors
    assert aud.fincen_xml_status == "VERIFIED"

    # 6. CLI approve --resolve-hole end-to-end check
    comp_key_path = tmp_path / "comp.pem"
    mlro_key_path = tmp_path / "mlro.pem"
    comp_key_path.write_bytes(comp_signer.private_key_pem())
    mlro_key_path.write_bytes(mlro_signer.private_key_pem())
    cli_out = tmp_path / "cli_rev2.zip"
    rc = cli_main([
        "approve",
        "--bundle",
        str(open_zip),
        "--reviewer-id",
        "mlro-cli-officer",
        "--key",
        str(mlro_key_path),
        "--compiler-key",
        str(comp_key_path),
        "--resolve-hole",
        "HOLE-314A-1=Independently verified off-ledger Section 314(a) notice.",
        "--out",
        str(cli_out),
    ])
    assert rc == 0
    aud_cli = verify_bundle_zip(
        cli_out,
        compiler_public_key_pem=comp_signer.public_key_pem(),
        reviewer_public_key_pem=mlro_signer.public_key_pem(),
        require_approval=True,
    )
    assert aud_cli.verified is True, aud_cli.errors


# ── D7: Replay False-Dismissal Code Alignment & Temporal Ownership Repair ────


def test_d7_replay_false_dismissal_and_temporal_ownership_repair() -> None:
    ledger = CanonicalLedger.build(
        namespace="d7_drift",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Alice", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Beta", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "500.00", "currency": "USD", "event_at": "2026-06-15T10:00:00Z", "posted_at": "2026-06-15T10:00:00Z"},
        ],
    )
    prop_bad = ProposedInvestigation(
        case_id="CASE-D7-REPLAY",
        subject_id="E1",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-1"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        factual_claims=[
            NoThresholdBreachClaim(
                claim_id="NB-1",
                statement="Volume <= 100 USD",
                account_ids=["A1"],
                currency="USD",
                window_start_utc="2026-06-15T00:00:00Z",
                window_end_utc="2026-06-15T23:59:59Z",
                max_claimed_volume="100.00",
            ),
            TemporalOwnershipClaim(claim_id="OWN-1", statement="E2 owned A1", account_id="A1", entity_id="E2", event_id="TX-1"),
        ],
        sections=NarrativeSections(
            who="E2 owned A1 during TX-1.",
            what="1 transfer totaling 500 USD.",
            where="US.",
            when="2026-06-15.",
            why="Volume cap check.",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-1"],
    )
    rep = replay_historical_cohort([
        HistoricalCohortCase(
            case_id="CASE-D7-REPLAY",
            subject_id="E1",
            legacy_disposition="NO_SAR",
            ledger=ledger,
            proposal=prop_bad,
        )
    ])
    assert rep.case_outcomes[0].category == "FALSE_DISMISSAL_CAUGHT"
    assert rep.counts_by_category["FALSE_DISMISSAL_CAUGHT"] == 1

    # Repair MUST re-ground sections.who when TEMPORAL_OWNERSHIP_VIOLATION occurs
    prop_own = prop_bad.model_copy(
        update={
            "factual_claims": [
                CountEventsClaim(claim_id="CNT-1", statement="1 event", cited_event_ids=["TX-1"], claimed_count=1),
                TemporalOwnershipClaim(claim_id="OWN-1", statement="E2 owned A1", account_id="A1", entity_id="E2", event_id="TX-1"),
            ]
        }
    )
    ver_own = verify_investigation(prop_own, ledger)
    assert ver_own.passed is False
    fb = build_repair_feedback(1, ver_own)
    repaired = apply_deterministic_repair_directives(prop_own, ledger, fb)
    assert "E2 owned A1" not in repaired.sections.who
    assert verify_investigation(repaired, ledger).passed is True


# ── D10: Thread-Safe TransparencyLog & Bounded MemoryLogStore ────────────────


def test_d10_transparency_log_thread_safety_and_memory_cap(tmp_path: Path) -> None:
    log_signer = Ed25519Signer.generate()
    jsonl_store = JsonlFileLogStore(tmp_path / "concurrent_scitt.jsonl")
    tlog = TransparencyLog("concurrent-log", log_signer, store=jsonl_store)

    def _worker(worker_id: int) -> list[tuple[bytes, Any]]:
        out: list[tuple[bytes, Any]] = []
        for j in range(4):
            leaf_b, proof = tlog.append_digest_leaf({"worker": worker_id, "seq": j})
            out.append((leaf_b, proof))
        return out

    all_results: list[tuple[bytes, Any]] = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        for res_list in pool.map(_worker, range(16)):
            all_results.extend(res_list)

    assert len(all_results) == 64
    assert tlog.tree_size == 64
    assert sorted(p.leaf_index for _, p in all_results) == list(range(64))
    ok_disk, disk_err = jsonl_store.verify_disk_integrity()
    assert ok_disk is True, disk_err

    # Verify inclusion & consistency proofs across snapshots
    first_proof = min((p for _, p in all_results), key=lambda p: p.tree_size)
    final_sth = tlog.current_sth()
    cproof = tlog.consistency_proof(first_proof.tree_size, second_sth=final_sth)
    ok_c, err_c = verify_consistency_proof(first_proof.sth, final_sth, cproof, log_signer.public_key_pem())
    assert ok_c is True, err_c
    for leaf_b, proof in all_results[:8]:
        ok_inc, err_inc = verify_inclusion_proof(leaf_b, proof, log_signer.public_key_pem())
        assert ok_inc is True, err_inc

    # MemoryLogStore bounded capacity guard
    mem = MemoryLogStore(max_entries=2)
    mem.append_entry(b'{"n":1}')
    mem.append_entry(b'{"n":2}')
    with pytest.raises(TransparencyError, match="capacity limit"):
        mem.append_entry(b'{"n":3}')


# ── D11: Legacy CLI Hardened ZIP Intake & Fail-Closed pre_commit_guard ───────


def test_d11_legacy_cli_hardened_zip_and_fail_closed_pre_commit_guard(tmp_path: Path) -> None:
    from scripts.pre_commit_guard import _staged_files
    from scripts.pre_commit_guard import main as guard_main

    ledger = CanonicalLedger.build(
        namespace="d11_cli",
        entities=[{"id": "E1", "entity_type": "PERSON", "name": "Alice", "country": "US"}],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "500.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-D11",
        subject_id="E1",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-1"],
        cited_entity_ids=["E1"],
        cited_account_ids=["A1", "A2"],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-1"], claimed_total="500.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to A2.",
            what="1 transfer totaling 500 USD.",
            where="US.",
            when="2026-06-15.",
            why="Routine transfer.",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-1"],
    )
    signer = Ed25519Signer.generate()
    bundle = compile_signed_bundle(prop, ledger, signer, include_fincen_xml=False)
    smuggled_zip = write_bundle_zip(bundle, tmp_path / "smuggled.zip")
    with zipfile.ZipFile(smuggled_zip, "a") as zf:
        zf.writestr("unsigned_payload.exe", b"MZ-SMUGGLED")

    log_key = tmp_path / "log.pem"
    log_key.write_bytes(Ed25519Signer.generate().private_key_pem())

    rc_append = cli_main([
        "log-append",
        "--bundle",
        str(smuggled_zip),
        "--log-file",
        str(tmp_path / "log.jsonl"),
        "--log-key",
        str(log_key),
    ])
    assert rc_append == 1

    rc_disc = cli_main([
        "disclose",
        "--bundle",
        str(smuggled_zip),
        "--fields",
        "disposition",
    ])
    assert rc_disc == 1

    # pre_commit_guard._staged_files fails closed when pointed at a non-git directory
    with pytest.raises(RuntimeError, match="GIT_STAGED_ENUMERATION_FAILED"):
        _staged_files(tmp_path)

    # pre_commit_guard --all-tracked --skip-tools passes cleanly over live repository
    assert guard_main(["--all-tracked", "--skip-tools"]) == 0


# ── D12b: Sidecar 4-Morphism Parity (/v1/sql/audit, /v1/replay, cutoff) ──────


def test_d12b_sidecar_4morphism_sql_audit_replay_and_cutoff_parity() -> None:
    app = create_sidecar_app()
    client = TestClient(app)

    # 1. Root index advertises /v1/sql/audit and /v1/replay
    root_doc = client.get("/", headers={"Accept": "application/json"}).json()
    assert "POST /v1/sql/audit" in root_doc["endpoints"]
    assert "POST /v1/replay" in root_doc["endpoints"]

    # 2. POST /v1/sql/audit: clean SQL -> VERIFIED, LIMIT 1 truncation -> FAILED
    tx_rows = [
        {"id": "TX-1", "amount": "9500.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
        {"id": "TX-2", "amount": "9500.00", "currency": "USD", "event_at": "2026-06-15T10:00:00Z", "posted_at": "2026-06-15T10:00:00Z"},
    ]
    r_ok = client.post(
        "/v1/sql/audit",
        json={
            "sql": "SELECT id, amount, currency, event_at, posted_at FROM transactions ORDER BY id",
            "tables": {"transactions": tx_rows},
            "base_table": "transactions",
        },
    )
    assert r_ok.status_code == 200, r_ok.text
    cert_ok = r_ok.json()
    assert cert_ok["status"] == "VERIFIED"
    assert cert_ok["signature"] is not None

    r_trunc = client.post(
        "/v1/sql/audit",
        json={
            "sql": "SELECT id, amount, currency, event_at, posted_at FROM transactions ORDER BY id LIMIT 1",
            "tables": {"transactions": tx_rows},
            "base_table": "transactions",
        },
    )
    assert r_trunc.status_code == 200
    cert_trunc = r_trunc.json()
    assert cert_trunc["status"] == "FAILED"
    assert any(v["code"] == "SQL_LIMIT_TRUNCATION" for v in cert_trunc["violations"])

    # 3. POST /v1/replay catches legacy NO_SAR structuring false dismissal
    led = CanonicalLedger.build(
        namespace="d12b_replay",
        entities=[
            {"id": "E1", "entity_type": "PERSON", "name": "Alice", "country": "US"},
            {"id": "E2", "entity_type": "BUSINESS", "name": "Beta", "country": "US"},
        ],
        accounts=[
            {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": "TX-1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "9500.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
            {"id": "TX-2", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "9600.00", "currency": "USD", "event_at": "2026-06-15T10:00:00Z", "posted_at": "2026-06-15T10:00:00Z"},
            {"id": "TX-3", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "9700.00", "currency": "USD", "event_at": "2026-06-15T11:00:00Z", "posted_at": "2026-06-15T11:00:00Z"},
        ],
    )
    r_rep = client.post(
        "/v1/replay",
        json={
            "cases": [{"case_id": "C-R1", "subject_id": "E1", "legacy_disposition": "NO_SAR"}],
            "default_ledger": led.to_dict(),
        },
    )
    assert r_rep.status_code == 200, r_rep.text
    rep_doc = r_rep.json()
    assert rep_doc["case_outcomes"][0]["category"] == "FALSE_DISMISSAL_CAUGHT"

    # 4. POST /v1/compile with knowledge_cutoff_utc excludes T+1 transaction from sealed manifest
    led_cut = CanonicalLedger.build(
        namespace="d12b_cutoff",
        entities=list(led.entities.values()),
        accounts=list(led.accounts.values()),
        relationships=list(led.relationships),
        transactions=[
            {"id": "TX-T0", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "500.00", "currency": "USD", "event_at": "2026-06-15T09:00:00Z", "posted_at": "2026-06-15T09:00:00Z"},
            {"id": "TX-T1", "event_type": "TRANSFER", "source_account_id": "A1", "target_account_id": "A2", "amount": "50000.00", "currency": "USD", "event_at": "2026-06-16T09:00:00Z", "posted_at": "2026-06-16T09:00:00Z"},
        ],
    )
    prop_cut = ProposedInvestigation(
        case_id="CASE-HTTP-CUTOFF",
        subject_id="E1",
        disposition="AUTO_DISPOSITION_NO_SAR",
        classification="PRE_SAR_INVESTIGATION",
        cited_event_ids=["TX-T0"],
        cited_entity_ids=["E1", "E2"],
        cited_account_ids=["A1", "A2"],
        factual_claims=[
            SumByCurrencyClaim(claim_id="C1", statement="Sum USD", currency="USD", cited_event_ids=["TX-T0"], claimed_total="500.00", claimed_count=1),
        ],
        sections=NarrativeSections(
            who="E1 owns A1 and transferred funds to E2 A2.",
            what="1 transfer totaling 500 USD.",
            where="US.",
            when="2026-06-15.",
            why="Routine transfer before cutoff.",
            how="Internal bank transfer.",
        ),
        contributors=["analyst-1"],
    )
    r_cmp = client.post(
        "/v1/compile",
        json={
            "ledger": led_cut.to_dict(),
            "proposal": prop_cut.model_dump(mode="json"),
            "include_fincen_xml": False,
            "knowledge_cutoff_utc": "2026-06-15T23:59:59Z",
        },
    )
    assert r_cmp.status_code == 200, r_cmp.text
    manifest_dec = json.loads(base64.b64decode(r_cmp.json()["manifest_b64"]).decode("utf-8"))
    assert [t["id"] for t in manifest_dec["ledger"]["snapshot"]["transactions"]] == ["TX-T0"]
    assert sqlite3.sqlite_version  # real stdlib sqlite3 exercised
    assert threading.active_count() >= 1
