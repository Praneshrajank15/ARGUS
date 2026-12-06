"""Deterministic Exit-Code-2 Pre-Commit Guardrail (`scripts/pre_commit_guard.py`).

Invoked by `.githooks/pre-commit` or directly in CI/tests. Fails deterministically with
exit code `2` on any non-negotiable `CLAUDE.md` architectural or hygiene violation:
  1. Any staged/checked path inside `archive/` (CodeCourt dead-code resurrection guard);
  2. CRLF (`\\r\\n`) or lone CR (`\\r`) line endings in checked text/code files;
  3. Staged/checked secret material (private key PEM/PGP headers, OpenAI/Anthropic/Google/
     GitHub/AWS tokens, `salts.json`, `.pem`, `.key`);
  4. `unittest.mock` imports in `tests/*.py` (zero-mock test law);
  5. Blanket `# type: ignore` without explicit `[error-code]` in Python modules;
  6. `CLAUDE.md` exceeding the `< 80`-line concise agent constitution budget;
  7. Core 4-dependency drift in `pyproject.toml`;
  8. `ruff check` lint violation or `mypy --strict` static typing violation.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_CORE_DEPS: tuple[str, ...] = (
    "cryptography>=43.0.0",
    "pydantic>=2.9.0",
    "rfc8785>=0.1.4",
    "tzdata>=2024.1",
)

CLAUDE_MD_MAX_LINES: int = 79

TEXT_SUFFIXES: frozenset[str] = frozenset({
    ".py",
    ".md",
    ".html",
    ".css",
    ".js",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
    ".sh",
    ".cfg",
    ".ini",
    ".txt",
    ".xml",
    ".csv",
    ".bicep",
    ".bicepparam",
    ".ps1",
    ".example",
})

FORBIDDEN_FILENAMES: frozenset[str] = frozenset({"salts.json"})
FORBIDDEN_SUFFIXES: frozenset[str] = frozenset({".pem", ".key"})

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----")),
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AZURE_STORAGE_KEY", re.compile(r"AccountKey=[A-Za-z0-9+/=]{60,}")),
    ("AZURE_SAS_TOKEN", re.compile(r"SharedAccessSignature\s+sr=")),
)

_UNITTEST_MOCK_RE = re.compile(r"(?m)^\s*(?:from\s+unittest(?:\.mock)?\s+import|import\s+unittest\.mock)\b")
_BLANKET_TYPE_IGNORE_RE = re.compile(r"#\s*type:\s*ignore(?!\[[A-Za-z0-9_,\s-]+\])")
_FORECAST_BLOCK_RE = re.compile(
    r"<!--\s*ARGUS-FORECASTS-JSON-START\s*-->\s*```json\s*(.*?)\s*```\s*<!--\s*ARGUS-FORECASTS-JSON-END\s*-->",
    re.DOTALL,
)
_VALID_EPISTEMIC_LABELS: frozenset[str] = frozenset({
    "ALREADY_TRUE",
    "TREND_WITH_EVIDENCE",
    "REASONED_BET",
    "PREFERENCE",
    "HYPE_REJECTED",
})
_VALID_FORECAST_STATUSES: frozenset[str] = frozenset({"ACTIVE", "CONFIRMED", "FALSIFIED", "RETIRED"})


def _check_forecasts_md_schema(text: str, path: Path) -> list[str]:
    match = _FORECAST_BLOCK_RE.search(text)
    if match is None:
        return [f"FORECASTS_MD_INVALID: {path} missing ARGUS-FORECASTS-JSON block"]
    try:
        parsed = json.loads(match.group(1))
    except Exception as exc:
        return [f"FORECASTS_MD_INVALID: {path} malformed JSON ({exc})"]
    if not isinstance(parsed, list) or not parsed:
        return [f"FORECASTS_MD_INVALID: {path} registry must be a non-empty JSON list"]
    errs: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            errs.append(f"FORECASTS_MD_INVALID: {path} entry[{idx}] is not an object")
            continue
        fid = str(item.get("forecast_id") or "").strip()
        if not fid or fid in seen:
            errs.append(f"FORECASTS_MD_INVALID: {path} invalid/duplicate forecast_id {fid!r}")
        seen.add(fid)
        if str(item.get("epistemic_label") or "") not in _VALID_EPISTEMIC_LABELS:
            errs.append(f"FORECASTS_MD_INVALID: {path} {fid} invalid epistemic_label")
        if str(item.get("status") or "") not in _VALID_FORECAST_STATUSES:
            errs.append(f"FORECASTS_MD_INVALID: {path} {fid} invalid status")
        for req in ("statement", "evidence", "failure_condition", "justified_change"):
            if len(str(item.get(req) or "").strip()) < 10:
                errs.append(f"FORECASTS_MD_INVALID: {path} {fid} missing/short {req}")
        rev = str(item.get("review_by_utc") or "").strip()
        try:
            datetime.fromisoformat(rev.replace("Z", "+00:00"))
        except Exception:
            errs.append(f"FORECASTS_MD_INVALID: {path} {fid} invalid review_by_utc {rev!r}")
    return errs


def _is_archive_path(path: Path) -> bool:
    try:
        rel_parts = path.resolve().relative_to(REPO_ROOT.resolve()).parts
    except ValueError:
        rel_parts = path.parts
    return any(part.lower() == "archive" for part in rel_parts)


def check_files_hygiene(
    files: Sequence[Path],
    *,
    pyproject_path: Path | None = None,
) -> list[str]:
    """Validate strict LF, zero secrets/archive resurrection/mocks/blanket ignores, and 4-dep purity."""
    violations: list[str] = []
    self_resolved = Path(__file__).resolve()

    for path in files:
        if _is_archive_path(path):
            violations.append(f"FORBIDDEN_ARCHIVE_PATH: {path}")
        if not path.exists() or not path.is_file():
            continue

        name_lower = path.name.lower()
        if name_lower in FORBIDDEN_FILENAMES:
            violations.append(f"FORBIDDEN_SECRET_FILE: {path}")
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            violations.append(f"FORBIDDEN_KEY_FILE: {path}")

        is_text = path.suffix.lower() in TEXT_SUFFIXES or path.name in (
            "LICENSE",
            "Dockerfile",
            "pre-commit",
            ".gitignore",
            ".dockerignore",
            ".coveragerc",
        )
        if not is_text:
            continue

        raw = path.read_bytes()
        if b"\r\n" in raw:
            violations.append(f"CRLF_LINE_ENDINGS: {path}")
        elif b"\r" in raw:
            violations.append(f"LONE_CR_LINE_ENDINGS: {path}")

        text = raw.decode("utf-8", errors="replace")

        if path.name == "CLAUDE.md" and len(text.splitlines()) > CLAUDE_MD_MAX_LINES:
            violations.append(
                f"CLAUDE_MD_LINE_BUDGET_EXCEEDED: {path} has {len(text.splitlines())} lines (max {CLAUDE_MD_MAX_LINES})"
            )
        if path.name == "FORECASTS.md":
            violations.extend(_check_forecasts_md_schema(text, path))

        # Skip this guardrail module's own regex definitions when scanning source patterns
        if path.resolve() != self_resolved:
            for label, pat in SECRET_PATTERNS:
                if pat.search(text):
                    violations.append(f"SECRET_LEAK_{label}: {path}")

            if path.suffix.lower() == ".py":
                if _BLANKET_TYPE_IGNORE_RE.search(text):
                    violations.append(f"BLANKET_TYPE_IGNORE_FORBIDDEN: {path}")
                is_test_file = path.name.startswith("test_") or any(p.lower() == "tests" for p in path.parts)
                if is_test_file and _UNITTEST_MOCK_RE.search(text):
                    violations.append(f"MOCK_FORBIDDEN_IN_TESTS: {path}")

    if pyproject_path is not None and pyproject_path.exists():
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        deps = tuple(data.get("project", {}).get("dependencies", ()))
        if deps != REQUIRED_CORE_DEPS:
            violations.append(
                f"CORE_4DEP_PURITY_DRIFT: expected {list(REQUIRED_CORE_DEPS)}, got {list(deps)}"
            )

    return violations


_FALLBACK_EXCLUDED_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "archive",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".hypothesis",
    "dist",
    "build",
    "data",
    "node_modules",
})


def _staged_files(repo_root: Path) -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"GIT_STAGED_ENUMERATION_FAILED: {exc}") from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"GIT_STAGED_ENUMERATION_FAILED: {detail}")
    return [repo_root / ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def _walk_project_files_fallback(repo_root: Path) -> list[Path]:
    """Deterministic pruned os.walk fallback enumerating project source/config files when git is unavailable."""
    found: list[Path] = []
    for root, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in _FALLBACK_EXCLUDED_DIRS and not d.lower().endswith(".egg-info")
        )
        root_path = Path(root)
        for fn in sorted(filenames):
            found.append(root_path / fn)
    return found


def _all_tracked_files(repo_root: Path) -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false", "ls-files"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return _walk_project_files_fallback(repo_root)
    if proc.returncode != 0:
        return _walk_project_files_fallback(repo_root)
    return [repo_root / ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Exit-Code-2 pre-commit guardrail for argus-verify."
    )
    parser.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="Explicit file paths to inspect (defaults to staged git files).",
    )
    parser.add_argument(
        "--all-tracked",
        action="store_true",
        help="Inspect all git-tracked files across the repository (for CI hygiene checks).",
    )
    parser.add_argument(
        "--pyproject",
        default=str(REPO_ROOT / "pyproject.toml"),
        help="Path to pyproject.toml for 4-dep purity check.",
    )
    parser.add_argument(
        "--skip-tools",
        action="store_true",
        help="Skip ruff & mypy tool invocations (file hygiene check only).",
    )
    args = parser.parse_args(argv)

    try:
        if args.files is not None:
            target_files = [Path(f) for f in args.files]
        elif args.all_tracked:
            target_files = _all_tracked_files(REPO_ROOT)
            if not target_files:
                raise RuntimeError("ALL_TRACKED_EMPTY: enumerated 0 repository files (refusing fail-open pass)")
        else:
            target_files = _staged_files(REPO_ROOT)
    except RuntimeError as exc:
        print("PRE-COMMIT GUARDRAIL BLOCKED (Exit Code 2):", file=sys.stderr)
        print(f"  - {exc}", file=sys.stderr)
        return 2
    pyproject_path = Path(args.pyproject) if args.pyproject else None
    violations = check_files_hygiene(target_files, pyproject_path=pyproject_path)

    if not args.skip_tools:
        ruff_proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", "argus_verify", "benchmarks", "tests", "scripts"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if ruff_proc.returncode != 0:
            violations.append(f"RUFF_CHECK_FAILED:\n{ruff_proc.stdout.strip() or ruff_proc.stderr.strip()}")

        mypy_proc = subprocess.run(
            [sys.executable, "-m", "mypy", "--strict", "argus_verify", "benchmarks", "tests", "scripts"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if mypy_proc.returncode != 0:
            violations.append(f"MYPY_STRICT_FAILED:\n{mypy_proc.stdout.strip() or mypy_proc.stderr.strip()}")

    if violations:
        print("PRE-COMMIT GUARDRAIL BLOCKED (Exit Code 2):", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
