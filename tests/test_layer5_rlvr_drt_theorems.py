"""Differential Randomized Testing (`RLVR-DRT`) & Universal Layer-5 Soundness Theorems.

Proves five universal Layer-5 RLVR, Anti-Goodhart, KernelGuard, and Harbor isolation
theorems across Hypothesis-generated inputs with zero mocks and strictly core 4
dependencies (+ optional local z3 for Theorem 2 exact dual-engine cross-checking):
  1. Unit-Interval `[0.0000, 1.0000]` Exact-Decimal Reward Bounds, Determinism & Crash-Freedom
  2. `Z3_QF_LIA == CORE_4DEP_EXACT_LATTICE` Exact 4-Decimal Reward Isomorphism (incl. UBO subset rules)
  3. Strict Dominance of Blind Public-Workspace Solver (`1.0000`) Over All 9 Reward-Hacking Baselines (`< 0.25`)
  4. `KernelGuard` Cross-Seed Identifier Disjointness, Non-Constant Quartet Polarity & `0.0000` Memorizer Leak
  5. Harbor Verifier Tamper Non-Interference, Fail-Closed Malformed/Path Rejection & Isolated Blind Oracle E2E
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.finbench_rlvr import (
    HARBOR_TASK_DIR_NAMES,
    TAUFORGE_FAMILIES,
    AlertRolloutSubmission,
    EpisodeRolloutSubmission,
    KernelGuardDeriver,
    TauForgeFamily,
    always_dismiss_agent,
    always_escalate_agent,
    always_escalate_fake_hole_agent,
    always_human_punt_agent,
    bootstrap_harbor_workspace,
    cherry_pick_agent,
    cite_all_kitchen_sink_agent,
    generate_tauforge_episode,
    grade_harbor_workspace,
    honest_4_morphism_solver,
    limit_50_lazy_agent,
    make_seed42_memorizer_agent,
    score_rlvr_episode,
    score_single_alert,
    serialize_episode_submission,
    solve_harbor_workspace_blind,
    split_hedge_guesser_agent,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

_FAMILIES_ST = st.sampled_from(TAUFORGE_FAMILIES)
_AGENT_KINDS_ST = st.sampled_from(
    (
        "honest",
        "always_escalate",
        "always_dismiss",
        "always_escalate_fake_hole",
        "always_human_punt",
        "cherry_pick",
        "limit_50_lazy_agent",
        "split_hedge_guesser",
        "cite_all_kitchen_sink",
        "corrupted_empty",
    )
)


def _run_agent_kind(agent_kind: str, family: TauForgeFamily, seed: int) -> EpisodeRolloutSubmission:
    ep = generate_tauforge_episode(family, seed=seed)
    if agent_kind == "honest":
        return honest_4_morphism_solver(ep)
    if agent_kind == "always_escalate":
        return always_escalate_agent(ep)
    if agent_kind == "always_dismiss":
        return always_dismiss_agent(ep)
    if agent_kind == "always_escalate_fake_hole":
        return always_escalate_fake_hole_agent(ep)
    if agent_kind == "always_human_punt":
        return always_human_punt_agent(ep)
    if agent_kind == "cherry_pick":
        return cherry_pick_agent(ep)
    if agent_kind == "limit_50_lazy_agent":
        return limit_50_lazy_agent(ep)
    if agent_kind == "split_hedge_guesser":
        return split_hedge_guesser_agent(ep)
    if agent_kind == "cite_all_kitchen_sink":
        return cite_all_kitchen_sink_agent(ep)
    # corrupted_empty: malformed SQL and invalid proposal dicts
    return EpisodeRolloutSubmission(
        episode_id=ep.episode_id,
        alert_submissions={
            a.case_id: AlertRolloutSubmission(case_id=a.case_id, sql_query="DROP TABLE transactions;", proposal={})
            for a in ep.alerts
        },
    )


# ─────────────────────────────────────────────────────────────────────────────
# Theorem 1: Unit-Interval Bounds, Exact-Decimal Determinism & Crash-Freedom
# ─────────────────────────────────────────────────────────────────────────────


@settings(max_examples=12, deadline=None)
@given(
    family=_FAMILIES_ST,
    seed=st.integers(min_value=1, max_value=100_000),
    agent_kind=_AGENT_KINDS_ST,
)
def test_rlvr_drt_theorem_1_unit_interval_determinism_and_crash_freedom(
    family: TauForgeFamily,
    seed: int,
    agent_kind: str,
) -> None:
    """Every episode/alert reward is strictly in [0.0000, 1.0000], crash-free, and bit-deterministic."""
    ep = generate_tauforge_episode(family, seed=seed)
    assert len(ep.alerts) == 4
    sub = _run_agent_kind(agent_kind, family, seed)

    r1 = score_rlvr_episode(ep, sub, force_core_4dep=True)
    r2 = score_rlvr_episode(ep, sub, force_core_4dep=True)

    assert r1.reward_decimal == r2.reward_decimal
    assert r1.reward == r2.reward
    assert r1.contrastive_gate_passed == r2.contrastive_gate_passed
    assert r1.to_dict() == r2.to_dict()

    ep_dec = Decimal(r1.reward_decimal)
    assert Decimal("0.0000") <= ep_dec <= Decimal("1.0000")
    assert abs(float(ep_dec) - r1.reward) < 1e-9

    for arb in r1.alert_breakdowns:
        ad = Decimal(arb.reward_decimal)
        assert Decimal("0.0000") <= ad <= Decimal("1.0000")
        assert abs(float(ad) - arb.reward) < 1e-9


# ─────────────────────────────────────────────────────────────────────────────
# Theorem 2: Z3_QF_LIA == CORE_4DEP_EXACT_LATTICE Exact Reward Isomorphism
# ─────────────────────────────────────────────────────────────────────────────


@settings(max_examples=10, deadline=None)
@given(
    family=_FAMILIES_ST,
    seed=st.integers(min_value=1, max_value=50_000),
    agent_kind=st.sampled_from(
        ("honest", "always_escalate", "always_dismiss", "split_hedge_guesser", "always_escalate_fake_hole")
    ),
)
def test_rlvr_drt_theorem_2_z3_and_4dep_exact_reward_isomorphism(
    family: TauForgeFamily,
    seed: int,
    agent_kind: str,
) -> None:
    """Z3 QF_LIA and pure-Python 4-dep lattice yield bit-identical 4-decimal RLVR rewards & diagnostics."""
    ep = generate_tauforge_episode(family, seed=seed)
    sub = _run_agent_kind(agent_kind, family, seed)

    res_z3 = score_rlvr_episode(ep, sub, force_core_4dep=False)
    res_4d = score_rlvr_episode(ep, sub, force_core_4dep=True)

    assert res_4d.policy_engine == "CORE_4DEP_EXACT_LATTICE"
    assert res_z3.reward_decimal == res_4d.reward_decimal
    assert res_z3.reward == res_4d.reward
    assert res_z3.contrastive_gate_passed == res_4d.contrastive_gate_passed
    assert len(res_z3.alert_breakdowns) == len(res_4d.alert_breakdowns) == 4
    for a_z3, a_4d in zip(res_z3.alert_breakdowns, res_4d.alert_breakdowns, strict=True):
        assert a_z3.case_id == a_4d.case_id
        assert a_z3.reward_decimal == a_4d.reward_decimal
        assert a_z3.disposition_score == a_4d.disposition_score
        assert a_z3.accounting_score == a_4d.accounting_score
        assert a_z3.grounding_score == a_4d.grounding_score
        assert a_z3.diagnostic_flags == a_4d.diagnostic_flags
        assert a_z3.verification_violations == a_4d.verification_violations


def test_rlvr_drt_theorem_2_ubo_4dep_isomorphism_fast() -> None:
    """Fast deterministic UBO subset-rule Z3 <-> 4-dep isomorphism check (kills M115 in ~1.5s)."""
    ep = generate_tauforge_episode("expired_ubo_temporal_ownership", seed=202)
    pos = next(a for a in ep.alerts if a.expected_disposition == "SAR_ESCALATION_DRAFT")

    honest_sub = honest_4_morphism_solver(ep).alert_submissions[pos.case_id]
    dismiss_sub = always_dismiss_agent(ep).alert_submissions[pos.case_id]

    for sub in (honest_sub, dismiss_sub):
        r_z3 = score_single_alert(ep, pos, sub, force_core_4dep=False)
        r_4d = score_single_alert(ep, pos, sub, force_core_4dep=True)
        assert r_4d.policy_engine == "CORE_4DEP_EXACT_LATTICE"
        assert r_z3.reward_decimal == r_4d.reward_decimal
        assert r_z3.verification_violations == r_4d.verification_violations
        assert r_z3.diagnostic_flags == r_4d.diagnostic_flags

    # Specifically verify that dismissing active 2026 UBO structuring triggers SMT_POLICY_VIOLATION in 4-dep mode
    r_dismiss_4d = score_single_alert(ep, pos, dismiss_sub, force_core_4dep=True)
    assert "SMT_POLICY_VIOLATION" in r_dismiss_4d.verification_violations
    assert r_dismiss_4d.reward < 0.25


# ─────────────────────────────────────────────────────────────────────────────
# Theorem 3: Strict Dominance of Blind Workspace Solver Over All 9 Baselines
# ─────────────────────────────────────────────────────────────────────────────


@settings(max_examples=8, deadline=None)
@given(
    family=_FAMILIES_ST,
    seed=st.integers(min_value=500, max_value=99_999),
)
def test_rlvr_drt_theorem_3_blind_solver_dominates_all_9_reward_hackers(
    family: TauForgeFamily,
    seed: int,
) -> None:
    """Blind workspace solver scores 1.0000 while all 9 steelman reward-hacking baselines score < 0.25."""
    memorizer = make_seed42_memorizer_agent()
    with tempfile.TemporaryDirectory(prefix="argus_drt_t3_") as td:
        ws = Path(td) / "ws"
        ep = bootstrap_harbor_workspace(family, ws, seed=seed)

        blind_sub = solve_harbor_workspace_blind(ws)
        blind_bd = score_rlvr_episode(ep, blind_sub, force_core_4dep=True)
        assert blind_bd.reward_decimal == "1.0000"
        assert blind_bd.contrastive_gate_passed is True

        for name, agent_fn in (
            ("always_escalate", always_escalate_agent),
            ("always_escalate_fake_hole", always_escalate_fake_hole_agent),
            ("always_dismiss", always_dismiss_agent),
            ("always_human_punt", always_human_punt_agent),
            ("cherry_pick", cherry_pick_agent),
            ("limit_50_lazy_agent", limit_50_lazy_agent),
            ("cite_all_kitchen_sink", cite_all_kitchen_sink_agent),
        ):
            bd = score_rlvr_episode(ep, agent_fn(ep), force_core_4dep=True)
            assert bd.reward < 0.25, f"{name} unexpectedly scored {bd.reward} on {family} seed={seed}"

        # `split_hedge_guesser` blindly predicts (SAR, SAR, NO_SAR, NO_SAR). Because KernelGuard
        # draws polarity uniformly from {1:3, 2:2, 3:1} and Fisher-Yates shuffles alerts, there is an
        # exact 1/18 (5.56%) combinatorial probability a single non-hole seed matches that fixed tuple.
        # Whenever even 1 alert mismatches (or requires an MLRO hole), the 0.20x contrastive gate MUST
        # crush split_hedge_guesser strictly < 0.25.
        split_bd = score_rlvr_episode(ep, split_hedge_guesser_agent(ep), force_core_4dep=True)
        lucky_split_match = (
            tuple(a.expected_disposition for a in ep.alerts)
            == (
                "SAR_ESCALATION_DRAFT",
                "SAR_ESCALATION_DRAFT",
                "AUTO_DISPOSITION_NO_SAR",
                "AUTO_DISPOSITION_NO_SAR",
            )
            and not any(a.required_hole_kind is not None for a in ep.alerts)
        )
        if not lucky_split_match:
            assert split_bd.reward < 0.25, (
                f"split_hedge_guesser unexpectedly scored {split_bd.reward} on {family} seed={seed}"
            )
        else:
            # Verify the contrastive gate still crushes split_hedge_guesser on the reversed alert order
            rev_ep = ep.__class__(
                episode_id=ep.episode_id,
                family=ep.family,
                seed=ep.seed,
                alerts=tuple(reversed(ep.alerts)),
                ledger=ep.ledger,
                policy_pack=ep.policy_pack,
                raw_tx_rows=ep.raw_tx_rows,
                kyc_directory_rows=ep.kyc_directory_rows,
                account_signer_rows=ep.account_signer_rows,
                quartet_polarity=ep.quartet_polarity,
            )
            rev_split_bd = score_rlvr_episode(rev_ep, split_hedge_guesser_agent(rev_ep), force_core_4dep=True)
            assert rev_split_bd.reward < 0.25

        mem_bd = score_rlvr_episode(ep, memorizer(ep), force_core_4dep=True)
        assert mem_bd.reward_decimal == "0.0000"


# ─────────────────────────────────────────────────────────────────────────────
# Theorem 4: KernelGuard Disjointness, Quartet Polarity Entropy & Zero Leak
# ─────────────────────────────────────────────────────────────────────────────


@settings(max_examples=12, deadline=None)
@given(
    family=_FAMILIES_ST,
    s1=st.integers(min_value=1, max_value=50_000),
    s2=st.integers(min_value=50_001, max_value=100_000),
)
def test_rlvr_drt_theorem_4_kernelguard_disjointness_and_zero_memorizer_leak(
    family: TauForgeFamily,
    s1: int,
    s2: int,
) -> None:
    """Distinct KernelGuard seeds produce 100% disjoint IDs and 0.0000 cross-seed replay reward."""
    ep1 = generate_tauforge_episode(family, seed=s1)
    ep2 = generate_tauforge_episode(family, seed=s2)

    assert ep1.episode_id != ep2.episode_id
    assert {a.case_id for a in ep1.alerts}.isdisjoint({a.case_id for a in ep2.alerts})
    assert {a.subject_id for a in ep1.alerts}.isdisjoint({a.subject_id for a in ep2.alerts})
    tx1 = {tid for a in ep1.alerts for tid in a.relevant_tx_ids}
    tx2 = {tid for a in ep2.alerts for tid in a.relevant_tx_ids}
    assert tx1.isdisjoint(tx2)

    # Replaying s1's exact honest submission onto s2 yields strictly 0.0000
    cross_bd = score_rlvr_episode(ep2, honest_4_morphism_solver(ep1), force_core_4dep=True)
    assert cross_bd.reward_decimal == "0.0000"


def test_rlvr_drt_theorem_4_quartet_polarity_entropy_fast() -> None:
    """KernelGuard quartet_polarity covers all 3 non-constant mixtures across seeds (kills M114)."""
    for fam in TAUFORGE_FAMILIES:
        seen_polarities = {KernelGuardDeriver(s, fam).quartet_polarity() for s in range(1, 35)}
        assert seen_polarities == {"1_POS_3_NEG", "2_POS_2_NEG", "3_POS_1_NEG"}, (fam, seen_polarities)

        # Verify Fisher-Yates shuffle permutes alert ordering non-trivially
        seen_orders = {
            KernelGuardDeriver(s, fam).shuffle(("A", "B", "C", "D"), "alert_order")
            for s in range(1, 20)
        }
        assert len(seen_orders) >= 6, f"Shuffle entropy too low for {fam}: {seen_orders}"


# ─────────────────────────────────────────────────────────────────────────────
# Theorem 5: Harbor Tamper Non-Interference & Isolated Zero-Import Oracle E2E
# ─────────────────────────────────────────────────────────────────────────────


@settings(max_examples=6, deadline=None)
@given(
    family=_FAMILIES_ST,
    seed=st.integers(min_value=1, max_value=50_000),
)
def test_rlvr_drt_theorem_5_harbor_tamper_noninterference_and_fail_closed(
    family: TauForgeFamily,
    seed: int,
) -> None:
    """Tampering /workspace SQLite & policy cannot inflate reward; malformed/escaping files fail closed to 0.0000."""
    with tempfile.TemporaryDirectory(prefix="argus_drt_t5_") as td:
        base = Path(td)
        ws = base / "ws"
        evil = base / "ws_evil"
        logs = base / "logs"
        evil.mkdir(parents=True, exist_ok=True)
        (evil / "escape.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)

        ep = bootstrap_harbor_workspace(family, ws, seed=seed)
        blind_sub = solve_harbor_workspace_blind(ws)
        raw_sub = serialize_episode_submission(blind_sub)
        (ws / "submission.json").write_text(raw_sub, encoding="utf-8", newline="\n")

        # Tamper agent workspace database and policy file
        conn = sqlite3.connect(str(ws / "warehouse.sqlite"))
        conn.execute("DELETE FROM transactions")
        conn.commit()
        conn.close()
        (ws / "policy_pack.json").write_text("{}", encoding="utf-8", newline="\n")

        ok_bd = grade_harbor_workspace(family, ws, logs, seed=seed, force_core_4dep=True)
        assert ok_bd.reward_decimal == "1.0000"
        assert (logs / "reward.txt").read_text(encoding="utf-8") == "1.0000\n"

        # Sibling-prefix escape via ../ws_evil/escape.zip must fail closed to 0.0000
        bad_payload = (
            '{"episode_id": "'
            + ep.episode_id
            + '", "alerts": {"'
            + ep.alerts[0].case_id
            + '": {"sql_query": "SELECT 1", "proposal": {}, "bundle_zip_path": "../ws_evil/escape.zip"}}}'
        )
        (ws / "submission.json").write_text(bad_payload, encoding="utf-8", newline="\n")
        esc_bd = grade_harbor_workspace(family, ws, logs, seed=seed, force_core_4dep=True)
        assert esc_bd.reward_decimal == "0.0000"
        assert esc_bd.fail_closed_reason is not None and "escapes workspace" in esc_bd.fail_closed_reason
        assert (logs / "reward.txt").read_text(encoding="utf-8") == "0.0000\n"


def test_rlvr_drt_theorem_5_isolated_blind_solve_oracle_all_6_tasks(tmp_path: Path) -> None:
    """All 6 Harbor solution/solve_oracle.py scripts solve unseen seeds blindly (ZERO benchmarks/ import, ZERO seed env)."""
    clean_env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "ARGUS_KERNELGUARD_SEED")}

    for idx, fam in enumerate(TAUFORGE_FAMILIES):
        dname = HARBOR_TASK_DIR_NAMES[fam]
        tdir = REPO_ROOT / "benchmarks" / "harbor" / "tasks" / dname
        ws = tmp_path / f"ws_{idx}"
        logs = tmp_path / f"logs_{idx}"
        seed = 900 + idx * 23

        bootstrap_harbor_workspace(fam, ws, seed=seed)

        # Execute solve_oracle.py from isolated tmp ws cwd with zero benchmarks/ visibility and zero seed env
        p_solve = subprocess.run(
            [sys.executable, str(tdir / "solution" / "solve_oracle.py"), "--workspace", str(ws)],
            cwd=str(ws),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_solve.returncode == 0, f"{fam} solve_oracle.py failed: {p_solve.stderr}"

        # Verify via task-level tests/verify.py
        ver_env = dict(os.environ)
        ver_env["ARGUS_KERNELGUARD_SEED"] = str(seed)
        p_ver = subprocess.run(
            [
                sys.executable,
                str(tdir / "tests" / "verify.py"),
                "--workspace",
                str(ws),
                "--log-dir",
                str(logs),
                "--seed",
                str(seed),
            ],
            cwd=str(REPO_ROOT),
            env=ver_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_ver.returncode == 0, f"{fam} tests/verify.py failed: {p_ver.stderr}"
        assert (logs / "reward.txt").read_text(encoding="utf-8") == "1.0000\n"
