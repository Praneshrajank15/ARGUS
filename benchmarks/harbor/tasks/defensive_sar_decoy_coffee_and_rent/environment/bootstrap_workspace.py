#!/usr/bin/env python3
"""Harbor workspace bootstrapper for `defensive_sar_decoy_coffee_and_rent` (zero ground-truth labels)."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[4]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from benchmarks.finbench_rlvr import bootstrap_harbor_workspace

    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, default=Path("/workspace"))
    parser.add_argument(
        "--seed",
        type=int,
        default=int(os.environ.get("ARGUS_KERNELGUARD_SEED", "42")),
    )
    args = parser.parse_args(argv)
    bootstrap_harbor_workspace("defensive_sar_decoy_coffee_and_rent", args.workspace, seed=args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
