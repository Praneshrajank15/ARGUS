"""Pure-Stdlib Differential Patch Coverage & Per-Module Floor Auditor (`scripts/check_diff_coverage.py`).

Consumes `coverage.py` JSON output (`--cov-report=json:<path>`) plus `git diff --unified=0` to enforce:
  1. Aggregate package statement coverage (`--min-total-coverage`, default `90.0%`);
  2. Differential patch coverage (`--min-diff-coverage`, default `90.0%`) on every newly added or
     modified executable line in `argus_verify/**/*.py`, preventing localized coverage erosion
     from silently accumulating across PRs;
  3. Per-module minimum statement coverage floor (`--min-module-coverage`, default `90.0%`) across
     every module in `argus_verify/**/*.py` so no individual module rots into a low-coverage blind spot.

Zero third-party dependencies. Deterministic JSON stdout summary, exit code `0` on pass, `1` on fail.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

_DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_ZERO_SHA_RE = re.compile(r"^0+$")


@dataclass(frozen=True)
class CoverageAuditReport:
    """Structured result emitted by `evaluate_coverage_report`."""

    passed: bool
    base_ref: str | None
    total_coverage_pct: float
    min_total_coverage: float
    diff_executable_lines: int
    diff_covered_lines: int
    diff_coverage_pct: float
    min_diff_coverage: float
    min_module_coverage: float
    module_count: int
    modules_above_90: int
    below_floor_modules: tuple[dict[str, Any], ...]
    missed_diff_lines: tuple[str, ...]
    failures: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "base_ref": self.base_ref,
            "total_coverage_pct": round(self.total_coverage_pct, 2),
            "min_total_coverage": round(self.min_total_coverage, 2),
            "diff_executable_lines": self.diff_executable_lines,
            "diff_covered_lines": self.diff_covered_lines,
            "diff_coverage_pct": round(self.diff_coverage_pct, 2),
            "min_diff_coverage": round(self.min_diff_coverage, 2),
            "min_module_coverage": round(self.min_module_coverage, 2),
            "module_count": self.module_count,
            "modules_above_90": self.modules_above_90,
            "below_floor_modules": list(self.below_floor_modules),
            "missed_diff_lines": list(self.missed_diff_lines),
            "failures": list(self.failures),
        }


def _normalize_repo_relpath(raw_path: str, *, package_prefix: str = "argus_verify/") -> str:
    norm = raw_path.replace("\\", "/").lstrip("./")
    idx = norm.find(package_prefix)
    if idx != -1:
        return norm[idx:]
    return norm


def parse_git_diff_added_lines(
    diff_text: str,
    *,
    package_prefix: str = "argus_verify/",
) -> dict[str, set[int]]:
    """Parse `git diff --unified=0` output into `{repo_relpath: {added_1based_line_numbers}}`."""
    added: dict[str, set[int]] = {}
    current_file: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            m_file = _DIFF_FILE_RE.match(line)
            if m_file:
                rel = _normalize_repo_relpath(m_file.group(1), package_prefix=package_prefix)
                current_file = rel if rel.startswith(package_prefix) and rel.endswith(".py") else None
            else:
                current_file = None
            continue
        if current_file is None:
            continue
        m_hunk = _DIFF_HUNK_RE.match(line)
        if m_hunk:
            start = int(m_hunk.group(1))
            count = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            if count <= 0:
                continue
            bucket = added.setdefault(current_file, set())
            for ln in range(start, start + count):
                bucket.add(ln)
    return added


def _git_ref_exists(repo_root: Path, ref: str) -> bool:
    if not ref or _ZERO_SHA_RE.fullmatch(ref):
        return False
    proc = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def resolve_diff_base(repo_root: Path, explicit_base: str | None = None) -> str | None:
    """Resolve the comparison base commit cleanly across PRs, pushes, and local runs."""
    candidates: list[str] = []
    if explicit_base:
        candidates.append(explicit_base.strip())

    env_base = os.environ.get("ARGUS_DIFF_BASE", "").strip()
    if env_base:
        candidates.append(env_base)

    gh_base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base_ref:
        candidates.append(f"origin/{gh_base_ref}")
        candidates.append(gh_base_ref)

    candidates.append("HEAD~1")

    for ref in candidates:
        if not _git_ref_exists(repo_root, ref):
            continue
        mb = subprocess.run(
            ["git", "merge-base", ref, "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if mb.returncode == 0 and mb.stdout.strip():
            return mb.stdout.strip()
        return ref
    return None


def collect_git_diff_added_lines(
    repo_root: Path,
    base_ref: str | None,
    *,
    package_prefix: str = "argus_verify/",
) -> dict[str, set[int]]:
    """Run `git diff --unified=0 <base_ref>..HEAD` and extract added Python lines in `package_prefix`."""
    if not base_ref:
        return {}
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.quotePath=false",
            "diff",
            "--unified=0",
            f"{base_ref}..HEAD",
            "--",
            package_prefix.rstrip("/"),
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"git diff failed for base_ref={base_ref!r}: {detail}")
    return parse_git_diff_added_lines(proc.stdout, package_prefix=package_prefix)


def evaluate_coverage_report(
    coverage_data: Mapping[str, Any],
    *,
    added_lines_by_file: Mapping[str, set[int]],
    base_ref: str | None = None,
    min_diff_coverage: float = 90.0,
    min_module_coverage: float = 90.0,
    min_total_coverage: float = 90.0,
    package_prefix: str = "argus_verify/",
) -> CoverageAuditReport:
    """Audit aggregate, differential patch, and per-module coverage floors from `coverage.json`."""
    raw_files = coverage_data.get("files")
    if not isinstance(raw_files, Mapping):
        raise ValueError("coverage.json missing 'files' mapping")

    totals = coverage_data.get("totals")
    if not isinstance(totals, Mapping) or "percent_covered" not in totals:
        raise ValueError("coverage.json missing 'totals.percent_covered'")
    total_pct = float(totals["percent_covered"])

    normalized_files: dict[str, Mapping[str, Any]] = {}
    for raw_key, fentry in raw_files.items():
        if not isinstance(fentry, Mapping):
            continue
        rel = _normalize_repo_relpath(str(raw_key), package_prefix=package_prefix)
        if rel.startswith(package_prefix) and rel.endswith(".py"):
            normalized_files[rel] = fentry

    failures: list[str] = []
    if total_pct + 1e-9 < min_total_coverage:
        failures.append(
            f"TOTAL_COVERAGE_BELOW_MIN: observed={total_pct:.2f}% < required={min_total_coverage:.2f}%"
        )

    below_floor: list[dict[str, Any]] = []
    module_count = 0
    modules_above_90 = 0
    for rel_path in sorted(normalized_files):
        fentry = normalized_files[rel_path]
        summary = fentry.get("summary")
        if not isinstance(summary, Mapping):
            continue
        num_stmts = int(summary.get("num_statements", 0))
        if num_stmts <= 0:
            continue
        module_count += 1
        pct = float(summary.get("percent_covered", 0.0))
        if pct + 1e-9 >= 90.0:
            modules_above_90 += 1
        if pct + 1e-9 < min_module_coverage:
            below_floor.append(
                {
                    "file": rel_path,
                    "percent_covered": round(pct, 2),
                    "num_statements": num_stmts,
                    "missing_lines": int(summary.get("missing_lines", 0)),
                }
            )

    if below_floor:
        names = ", ".join(f"{m['file']}={m['percent_covered']:.2f}%" for m in below_floor)
        failures.append(
            f"MODULE_COVERAGE_BELOW_FLOOR(<{min_module_coverage:.1f}%): {names}"
        )

    diff_exec = 0
    diff_hit = 0
    missed_diff: list[str] = []
    for rel_path in sorted(added_lines_by_file):
        added_set = added_lines_by_file[rel_path]
        fentry = normalized_files.get(rel_path)
        if fentry is None or not added_set:
            continue
        executed = {int(x) for x in fentry.get("executed_lines", ())}
        missing = {int(x) for x in fentry.get("missing_lines", ())}
        executable = executed | missing
        touched_exec = sorted(added_set & executable)
        for ln in touched_exec:
            diff_exec += 1
            if ln in executed:
                diff_hit += 1
            else:
                missed_diff.append(f"{rel_path}:{ln}")

    diff_pct = 100.0 if diff_exec == 0 else (100.0 * diff_hit / diff_exec)
    if diff_exec > 0 and diff_pct + 1e-9 < min_diff_coverage:
        sample = ", ".join(missed_diff[:25])
        suffix = f" (+{len(missed_diff) - 25} more)" if len(missed_diff) > 25 else ""
        failures.append(
            f"DIFF_COVERAGE_BELOW_MIN: {diff_hit}/{diff_exec} ({diff_pct:.2f}%) "
            f"< required={min_diff_coverage:.2f}%; missed: {sample}{suffix}"
        )

    return CoverageAuditReport(
        passed=len(failures) == 0,
        base_ref=base_ref,
        total_coverage_pct=total_pct,
        min_total_coverage=min_total_coverage,
        diff_executable_lines=diff_exec,
        diff_covered_lines=diff_hit,
        diff_coverage_pct=diff_pct,
        min_diff_coverage=min_diff_coverage,
        min_module_coverage=min_module_coverage,
        module_count=module_count,
        modules_above_90=modules_above_90,
        below_floor_modules=tuple(below_floor),
        missed_diff_lines=tuple(missed_diff),
        failures=tuple(failures),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce differential patch coverage and per-module coverage floors from coverage.json."
    )
    parser.add_argument(
        "--coverage-json",
        required=True,
        help="Path to JSON coverage report emitted by `pytest --cov-report=json:<path>`.",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional git base commit/branch for diff calculation (auto-detected from CI env or HEAD~1).",
    )
    parser.add_argument(
        "--min-diff-coverage",
        type=float,
        default=90.0,
        help="Minimum statement coverage percentage on added/modified executable lines (default: 90.0).",
    )
    parser.add_argument(
        "--min-module-coverage",
        type=float,
        default=90.0,
        help="Minimum statement coverage percentage for every individual module in argus_verify/ (default: 90.0).",
    )
    parser.add_argument(
        "--min-total-coverage",
        type=float,
        default=90.0,
        help="Minimum aggregate statement coverage percentage (default: 90.0).",
    )
    args = parser.parse_args(argv)

    cov_path = Path(args.coverage_json)
    if not cov_path.is_file():
        print(f"ERROR: coverage JSON not found: {cov_path}", file=sys.stderr)
        return 2
    cov_data = json.loads(cov_path.read_text(encoding="utf-8"))
    base_ref = resolve_diff_base(REPO_ROOT, args.base_ref)
    added_lines = collect_git_diff_added_lines(REPO_ROOT, base_ref)
    report = evaluate_coverage_report(
        cov_data,
        added_lines_by_file=added_lines,
        base_ref=base_ref,
        min_diff_coverage=float(args.min_diff_coverage),
        min_module_coverage=float(args.min_module_coverage),
        min_total_coverage=float(args.min_total_coverage),
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
