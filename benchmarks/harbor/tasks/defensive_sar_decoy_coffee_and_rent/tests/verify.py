#!/usr/bin/env python3
"""Harbor verifier-isolated deterministic grader for `defensive_sar_decoy_coffee_and_rent` (zero LLM calls)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[4]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from benchmarks.finbench_rlvr import grade_harbor_workspace

    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, default=Path("/workspace"))
    parser.add_argument("--log-dir", type=Path, default=Path("/logs/verifier"))
    parser.add_argument(
        "--seed",
        type=int,
        default=int(os.environ.get("ARGUS_KERNELGUARD_SEED", "42")),
    )
    parser.add_argument("--force-core-4dep", action="store_true")
    args = parser.parse_args(argv)
    breakdown = grade_harbor_workspace(
        "defensive_sar_decoy_coffee_and_rent",
        args.workspace,
        args.log_dir,
        seed=args.seed,
        force_core_4dep=args.force_core_4dep,
    )
    print(json.dumps(breakdown.to_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
