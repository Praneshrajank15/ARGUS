# `FinBench-AML-Verify` — Zero-Leak `Harbor` v1.4 Anti-Goodhart RLVR Task Suite

Air-gapped, zero-LLM-judge, `Harbor`-compatible RLVR environment (`version = "1.0"`, `schema_version = "1.4"`, `network_mode = "none"`) powered by the locked 4-Morphism `argus-verify` kernel.

## Included `TauForge` Hardening Trap Families (6 × 4-Alert Contrastive Quartet Tasks)

| Task Directory | `TauForge` Trap Family | Anchors |
| :--- | :--- | :--- |
| `tasks/penny_reversal_structuring` | Single/split `$0.01` partial reversal vs 100% full reversal structuring | `BUG_1`, `SH14`, `SH15` |
| `tasks/expired_ubo_temporal_ownership` | Active 2026 UBO split vs expired 2021 UBO & intra-UBO decoy | `BUG_3`, `M20`, `SH15` |
| `tasks/genius_multicurrency_smurfing` | `EUR` + 6-dec `USDC`/`PYUSD` (`x402`/`mpp`/`acp`) vs `JPY`/`INR` | `BUG_11`, `SH4`, `SH15` |
| `tasks/defensive_sar_decoy_coffee_and_rent` | `$5` coffee + `$250k` scheduled rent decoy vs `STATUTORY_FLOOR > AUTO_EXEMPT` | `BUG_12`, `BUG_15`, `M18` |
| `tasks/sql_limit_and_join_chasm_trap` | `LIMIT 50` + `INNER JOIN` chasm vs `1:3` fan-out & `REAL` float drift | `FC-4`, `SH14`, `SH15` |
| `tasks/ofac_homoglyph_and_direction_swap` | OFAC Cyrillic homoglyph / injection / direction-swap vs MLRO `TypedHole` & benign decoy | `BUG_4`, `SH7`, `SH15` |

## Quickstart (Offline Python or `Harbor` CLI)

```bash
# 1. Run full KernelGuard multi-seed anti-Goodhart baseline sweep + SH9 down-tiering ablation (0 API keys)
python benchmarks/finbench_rlvr.py --seeds 42,101,202,303,404 --output benchmarks/results/finbench_rlvr_summary.json

# 2. Bootstrap workspace, run the zero-leak blind reference oracle, and grade via verifier
ARGUS_KERNELGUARD_SEED=202 python benchmarks/harbor/tasks/penny_reversal_structuring/environment/bootstrap_workspace.py --workspace /tmp/ws
python benchmarks/harbor/tasks/penny_reversal_structuring/solution/solve_oracle.py --workspace /tmp/ws
ARGUS_KERNELGUARD_SEED=202 python benchmarks/harbor/tasks/penny_reversal_structuring/tests/verify.py --workspace /tmp/ws --log-dir /tmp/logs
```

## Frontier Sandbox, Anti-Tamper & Anti-Goodhart Guarantees
- **Zero-Leak Multi-Stage `Dockerfile`:** Stage 2 (`runtime`) installs only `argus_verify` and `/workspace` under non-root `USER agent`, stripping `benchmarks/`, `tests/`, and `ARGUS_KERNELGUARD_SEED`.
- **True Blind Oracle (`solution/solve.sh` + `solve_oracle.py`):** Achieves `1.0000` purely from `/workspace/{warehouse.sqlite, alerts.json, policy_pack.json}` with zero imports from `benchmarks/`.
- **Verifier-Isolated Anti-Tamper:** `tests/verify.py` re-materializes authoritative truth from `(family, ARGUS_KERNELGUARD_SEED)` in verifier memory and blocks symlinks, FIFOs, sibling-prefix escapes (`is_relative_to`), binary floats, `NaN`, and duplicate JSON keys.
- **Anti-GRPO 4-Alert Contrastive Quartets:** Seed-varied `{1:3, 2:2, 3:1}` positive:negative ratios + Fisher-Yates shuffle + witness precision crush ALL 9 reward-hacking policies (`always_escalate`, `always_dismiss`, `split_hedge_guesser`, `cite_all_kitchen_sink`, `always_escalate_fake_hole`, `always_human_punt`, `cherry_pick`, `limit_50_lazy_agent`, `seed42_memorizer`) strictly `< 0.25`.
