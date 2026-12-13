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
import ast
import collections
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Canonical architectural strata S0 (foundation) -> S6 (root PEP 562 gateway & CLI).
# Every runtime import (top-level or function-scoped, excluding TYPE_CHECKING) MUST satisfy
# `MODULE_STRATA[src] >= MODULE_STRATA[dst]` AND form zero Tarjan SCCs > 1 (strict DAG).
MODULE_STRATA: dict[str, int] = {
    # Stratum 0: Sovereign Foundation (version, canonical math, confidentiality, crypto, envelopes, transparency)
    "argus_verify._version": 0,
    "argus_verify.canonical": 0,
    "argus_verify.confidentiality": 0,
    "argus_verify.crypto": 0,
    "argus_verify.kms": 0,
    "argus_verify.cose_scitt": 0,
    "argus_verify.transparency": 0,
    "argus_verify.selective_disclosure": 0,
    "argus_verify.proof_envelopes": 0,
    "argus_verify.trust_root": 0,
    # Stratum 1: Bi-Temporal Ledger, Cohort Types, Intake Adapters & Upstream Rail Provers
    "argus_verify.cohort_types": 1,
    "argus_verify.ledger": 1,
    "argus_verify.adapters.csv_intake": 1,
    "argus_verify.adapters.iso20022": 1,
    "argus_verify.adapters.tms_intake": 1,
    "argus_verify.adapters.amlworld": 1,
    "argus_verify.adapters": 1,
    "argus_verify.sql_proof": 1,
    "argus_verify.settlement_anchor": 1,
    "argus_verify.reconciliation": 1,
    "argus_verify.interbank": 1,
    # Stratum 2: Deterministic Verification Core, IR Types/Compiler, Policy/Z3 & Regulatory Compilers
    "argus_verify.ir_types": 2,
    "argus_verify.ir_compiler": 2,
    "argus_verify.proposer": 2,
    "argus_verify.prose_ast": 2,
    "argus_verify.trajectory": 2,
    "argus_verify.completeness": 2,
    "argus_verify.policy": 2,
    "argus_verify.smt_policy": 2,
    "argus_verify.policy_compiler": 2,
    "argus_verify.verifier": 2,
    "argus_verify.repair": 2,
    "argus_verify.claim_ir": 2,
    "argus_verify.fincen_xml": 2,
    "argus_verify.goaml_xml": 2,
    "argus_verify.federation": 2,
    # Stratum 3: Archival Bundles, Population Queue, Longitudinal, Replay, Drift & Canary
    "argus_verify.bundle": 3,
    "argus_verify.queue_completeness": 3,
    "argus_verify.longitudinal": 3,
    "argus_verify.replay": 3,
    "argus_verify.drift": 3,
    "argus_verify.canary": 3,
    # Stratum 4: Shared Application Kernel, Dual-Surface Proof Inspector & MRM Dossier
    "argus_verify.ui.security": 4,
    "argus_verify.ui.negotiation": 4,
    "argus_verify.ui.spans": 4,
    "argus_verify.ui.demo_seeds": 4,
    "argus_verify.ui.view_model": 4,
    "argus_verify.ui.html_renderer": 4,
    "argus_verify.ui.markdown_renderer": 4,
    "argus_verify.ui.showcase": 4,
    "argus_verify.ui": 4,
    "argus_verify.dossier": 4,
    "argus_verify.kernel": 4,
    # Stratum 5: External Transport Surfaces & Demo Showcase
    "argus_verify.demo": 5,
    "argus_verify.mcp_server": 5,
    "argus_verify.llm_adapter": 5,
    "argus_verify.server": 5,
    # Stratum 6: Root PEP 562 Gateway & CLI Dispatcher
    "argus_verify.cli": 6,
    "argus_verify": 6,
}

_SPLIT_CONFIDENTIALITY_TABLE_RE = re.compile(r"(?m)^_FORBIDDEN_(?:SALT|PUBLIC)_KEYS\b")

REQUIRED_CORE_DEPS: tuple[str, ...] = (
    "cryptography>=43.0.0",
    "pydantic>=2.9.0",
    "rfc8785>=0.1.4",
    "tzdata>=2024.1",
)

CLAUDE_MD_MAX_LINES: int = 79
MAX_FUNCTION_LOC: int = 600
KERNEL_SURFACES: tuple[str, ...] = (
    "argus_verify",
    "argus_verify.cli",
    "argus_verify.server",
    "argus_verify.mcp_server",
)
FORBIDDEN_SURFACE_COERCION_HELPERS: frozenset[str] = frozenset({
    "_resolve_proposal",
    "_resolve_sidecar_proposal",
    "_resolve_pack",
})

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
_PYTHON_C_START_RE = re.compile(r"\bpython(?:3(?:\.\d+)?)?\s+(?:-[A-Za-z]+\s+)*-c\s+")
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


def _discover_tuple_bool_functions(repo_root: Path = REPO_ROOT) -> frozenset[str]:
    """AST-discover `argus_verify` functions returning `tuple[bool, ...]`."""
    pkg_dir = repo_root / "argus_verify"
    if not pkg_dir.is_dir():
        return frozenset()
    names: set[str] = set()
    for py_path in sorted(pkg_dir.rglob("*.py")):
        try:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.returns is None:
                continue
            ret = node.returns
            if (
                isinstance(ret, ast.Subscript)
                and isinstance(ret.value, ast.Name)
                and ret.value.id in ("tuple", "Tuple")
                and isinstance(ret.slice, ast.Tuple)
                and ret.slice.elts
                and isinstance(ret.slice.elts[0], ast.Name)
                and ret.slice.elts[0].id == "bool"
            ):
                names.add(node.name)
    return frozenset(names)


def _extract_embedded_python_snippets(text: str) -> list[str]:
    collapsed = re.sub(r"\\\r?\n", "", text)
    snippets: list[str] = []
    for match in _PYTHON_C_START_RE.finditer(collapsed):
        pos = match.end()
        if pos >= len(collapsed):
            continue
        quote = collapsed[pos]
        if quote not in ('"', "'"):
            continue
        pos += 1
        buf: list[str] = []
        while pos < len(collapsed):
            ch = collapsed[pos]
            if quote == '"' and ch == "\\" and pos + 1 < len(collapsed):
                nxt = collapsed[pos + 1]
                if nxt in ('"', "\\", "$", "`"):
                    buf.append(nxt)
                else:
                    buf.append("\\")
                    buf.append(nxt)
                pos += 2
                continue
            if ch == quote:
                snippets.append("".join(buf))
                break
            buf.append(ch)
            pos += 1
    return snippets


def _vacuous_tuple_bool_hits(expr: ast.AST, tuple_bool_fns: frozenset[str]) -> list[str]:
    hits: list[str] = []
    if isinstance(expr, ast.Call):
        fn_name: str | None = None
        if isinstance(expr.func, ast.Name):
            fn_name = expr.func.id
        elif isinstance(expr.func, ast.Attribute):
            fn_name = expr.func.attr
        if fn_name is not None and fn_name in tuple_bool_fns:
            hits.append(fn_name)
        elif fn_name == "bool" and len(expr.args) == 1:
            hits.extend(_vacuous_tuple_bool_hits(expr.args[0], tuple_bool_fns))
    elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        hits.extend(_vacuous_tuple_bool_hits(expr.operand, tuple_bool_fns))
    elif isinstance(expr, ast.BoolOp):
        for val in expr.values:
            hits.extend(_vacuous_tuple_bool_hits(val, tuple_bool_fns))
    return hits


def _scan_ast_for_vacuous_tuple_bool(
    source_code: str,
    *,
    label: str,
    tuple_bool_fns: frozenset[str],
) -> list[str]:
    if not tuple_bool_fns:
        return []
    try:
        tree = ast.parse(source_code, filename=label)
    except SyntaxError:
        return []
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assert, ast.If, ast.IfExp)):
            for fn_name in _vacuous_tuple_bool_hits(node.test, tuple_bool_fns):
                found.append(
                    f"VACUOUS_TUPLE_BOOL_CHECK: {label} evaluates tuple[bool, ...] function "
                    f"{fn_name}() directly as bool (always True); unpack `(ok, ...)` explicitly"
                )
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "bool"
            and len(node.args) == 1
        ):
            for fn_name in _vacuous_tuple_bool_hits(node.args[0], tuple_bool_fns):
                found.append(
                    f"VACUOUS_TUPLE_BOOL_CHECK: {label} wraps tuple[bool, ...] function "
                    f"{fn_name}() in bool() (always True)"
                )
    return found


def check_files_hygiene(
    files: Sequence[Path],
    *,
    pyproject_path: Path | None = None,
) -> list[str]:
    """Validate strict LF, zero secrets/archive resurrection/mocks/blanket ignores, and 4-dep purity."""
    violations: list[str] = []
    self_resolved = Path(__file__).resolve()
    tuple_bool_fns: frozenset[str] | None = None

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
                if not is_test_file:
                    if tuple_bool_fns is None:
                        tuple_bool_fns = _discover_tuple_bool_functions(REPO_ROOT)
                    violations.extend(
                        _scan_ast_for_vacuous_tuple_bool(text, label=str(path), tuple_bool_fns=tuple_bool_fns)
                    )
                if is_test_file and _UNITTEST_MOCK_RE.search(text):
                    violations.append(f"MOCK_FORBIDDEN_IN_TESTS: {path}")
                if (
                    "argus_verify" in path.parts
                    and path.name != "confidentiality.py"
                    and _SPLIT_CONFIDENTIALITY_TABLE_RE.search(text)
                ):
                    violations.append(
                        f"SINGLE_CONFIDENTIALITY_AUTHORITY_VIOLATION: ad-hoc salt/key guard table in {path} "
                        "(use argus_verify.confidentiality)"
                    )
            elif path.name == "Dockerfile" or (
                path.suffix.lower() in (".yml", ".yaml")
                and any(p.lower() == "workflows" for p in path.parts)
            ):
                if tuple_bool_fns is None:
                    tuple_bool_fns = _discover_tuple_bool_functions(REPO_ROOT)
                for idx, snippet in enumerate(_extract_embedded_python_snippets(text), start=1):
                    violations.extend(
                        _scan_ast_for_vacuous_tuple_bool(
                            snippet,
                            label=f"{path}:python-c#{idx}",
                            tuple_bool_fns=tuple_bool_fns,
                        )
                    )

    if pyproject_path is not None and pyproject_path.exists():
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        deps = tuple(data.get("project", {}).get("dependencies", ()))
        if deps != REQUIRED_CORE_DEPS:
            violations.append(
                f"CORE_4DEP_PURITY_DRIFT: expected {list(REQUIRED_CORE_DEPS)}, got {list(deps)}"
            )

    return violations


def _module_name_for_path(path: Path, repo_root: Path) -> str:
    rel = path.resolve().relative_to(repo_root.resolve()).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    if isinstance(test, ast.BoolOp):
        return any(_is_type_checking_guard(v) for v in test.values)
    return False


def _walk_runtime_imports(
    nodes: list[ast.stmt],
    *,
    me: str,
    pkg_parts: tuple[str, ...],
    known_modules: frozenset[str],
    adj: dict[str, set[str]],
) -> None:
    stack: list[list[ast.stmt]] = [nodes]
    while stack:
        cur = stack.pop()
        for node in cur:
            if isinstance(node, ast.If) and _is_type_checking_guard(node.test):
                continue
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("argus_verify") and alias.name != me:
                        adj[me].add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level > 0:
                    rel_parts = pkg_parts[: -(node.level - 1)] if node.level > 1 else pkg_parts
                    full = ".".join((*rel_parts, base) if base else rel_parts)
                else:
                    full = base
                if full.startswith("argus_verify"):
                    for alias in node.names:
                        cand = f"{full}.{alias.name}"
                        target = cand if cand in known_modules else full
                        if target != me:
                            adj[me].add(target)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack.append(node.body)
            else:
                for attr in ("body", "orelse", "finalbody", "handlers"):
                    child_list = getattr(node, attr, None)
                    if isinstance(child_list, list) and child_list:
                        if attr == "handlers":
                            for h in child_list:
                                if isinstance(h, ast.ExceptHandler) and h.body:
                                    stack.append(h.body)
                        else:
                            stack.append(child_list)


def _tarjan_sccs(graph: dict[str, set[str]]) -> list[list[str]]:
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    result: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph.get(v, ())):
            if w not in graph:
                continue
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                result.append(sorted(comp))

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)
    return result


def check_architecture_invariants(
    repo_root: Path = REPO_ROOT,
    *,
    preparsed: Mapping[Path, tuple[str, ast.Module]] | None = None,
) -> list[str]:
    """Enforce zero-cycle S0..S6 DAG, single confidentiality authority, and SDK export bijection."""
    pkg_root = repo_root / "argus_verify"
    if not pkg_root.is_dir():
        return []
    violations: list[str] = []
    adj: dict[str, set[str]] = collections.defaultdict(set)
    bypasses: list[str] = []

    resolved_root = repo_root.resolve()
    py_files = sorted(pkg_root.rglob("*.py"))
    file_entries: list[tuple[Path, str, tuple[str, ...]]] = []
    for py_file in py_files:
        rel = py_file.resolve().relative_to(resolved_root)
        parts = list(rel.with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        me = ".".join(parts)
        file_entries.append((py_file, me, tuple(rel.parent.parts)))
    known_modules = frozenset(me for _, me, _ in file_entries)

    for py_file, me, pkg_parts in file_entries:
        adj.setdefault(me, set())
        cached = preparsed.get(py_file) if preparsed is not None else None
        if cached is not None:
            src, tree = cached
        else:
            src = py_file.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py_file))
        _walk_runtime_imports(
            tree.body,
            me=me,
            pkg_parts=pkg_parts,
            known_modules=known_modules,
            adj=adj,
        )
        if py_file.name != "confidentiality.py" and _SPLIT_CONFIDENTIALITY_TABLE_RE.search(src):
            violations.append(
                f"SINGLE_CONFIDENTIALITY_AUTHORITY_VIOLATION: ad-hoc salt/key guard table in {py_file}"
            )
        # Single-pass AST walk for complexity ceiling, forbidden surface clones, and dynamic import bypasses
        check_dyn_import = me != "argus_verify" and "import_module" in src
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
                fn_loc = node.end_lineno - node.lineno + 1
                if fn_loc >= MAX_FUNCTION_LOC:
                    violations.append(
                        f"AST_FUNCTION_LOC_CEILING_EXCEEDED: {me}::{node.name} is {fn_loc} LOC (must be < {MAX_FUNCTION_LOC})"
                    )
                if me in ("argus_verify.server", "argus_verify.mcp_server") and node.name in FORBIDDEN_SURFACE_COERCION_HELPERS:
                    violations.append(
                        f"HEXAGONAL_KERNEL_COERCION_CLONE_FORBIDDEN: {me}::{node.name} must delegate to argus_verify.kernel"
                    )
            elif (
                check_dyn_import
                and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and (
                    node.args[0].value.startswith("argus_verify")
                    or node.args[0].value.startswith(".")
                )
            ):
                bypasses.append(f"{me}:{node.lineno} dynamic import_module({node.args[0].value!r})")
        # ADR-014: Single-owner TRAJECTORY_VIOLATION_CODES in trajectory.py (no duplicate literal in bundle.py)
        if me == "argus_verify.bundle" and "_trace_viol_codes" in src:
            violations.append(
                "SINGLE_OWNER_TRAJECTORY_CODES_VIOLATION: argus_verify.bundle must import TRAJECTORY_VIOLATION_CODES from .trajectory"
            )

    for bp in bypasses:
        violations.append(f"AST_DAG_BYPASS_FORBIDDEN: {bp}")

    # ADR-013: All 4 delivery surfaces MUST depend on Stratum-S4 argus_verify.kernel
    for surf in KERNEL_SURFACES:
        if surf in adj and "argus_verify.kernel" not in adj[surf]:
            violations.append(
                f"FOUR_SURFACE_KERNEL_ADOPTION_VIOLATION: {surf} does not import argus_verify.kernel"
            )

    unclassified = sorted(m for m in adj if m not in MODULE_STRATA)
    if unclassified:
        violations.append(f"AST_DAG_UNCLASSIFIED_MODULES: {unclassified}")

    sccs = _tarjan_sccs(adj)
    if sccs:
        violations.append(f"AST_DAG_RUNTIME_CYCLE_DETECTED: {sccs}")

    for src_mod, targets in sorted(adj.items()):
        if src_mod not in MODULE_STRATA:
            continue
        for dst_mod in sorted(targets):
            if dst_mod in MODULE_STRATA and MODULE_STRATA[src_mod] < MODULE_STRATA[dst_mod]:
                violations.append(
                    f"AST_DAG_UPWARD_IMPORT: S{MODULE_STRATA[src_mod]} {src_mod} -> "
                    f"S{MODULE_STRATA[dst_mod]} {dst_mod}"
                )

    init_py = pkg_root / "__init__.py"
    if init_py.is_file():
        init_tree = ast.parse(init_py.read_text(encoding="utf-8"), filename=str(init_py))
        tc_exports: set[str] = set()
        lazy_exports: set[str] = set()
        primary_fns: set[str] = set()
        all_exports: set[str] = set()
        for node in init_tree.body:
            if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.unparse(node.test):
                for stmt in node.body:
                    if isinstance(stmt, ast.ImportFrom) and stmt.level >= 1:
                        for alias in stmt.names:
                            if alias.asname == alias.name:
                                tc_exports.add(alias.name)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                if node.target.id == "_LAZY_MODULE_EXPORTS" and isinstance(node.value, ast.Dict):
                    for v_node in node.value.values:
                        if isinstance(v_node, ast.Tuple):
                            for elt in v_node.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    lazy_exports.add(elt.value)
                elif node.target.id == "PRIMARY_SDK_EXPORTS" and isinstance(node.value, ast.Tuple):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            primary_fns.add(elt.value)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "__all__" and isinstance(node.value, ast.List):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                all_exports.add(elt.value)
        missing_tc = sorted(lazy_exports - tc_exports - primary_fns)
        if missing_tc:
            violations.append(f"SDK_EXPORT_BIJECTION_MISSING_TYPE_CHECKING: {missing_tc[:10]}")
        orphan_tc = sorted(tc_exports - lazy_exports - all_exports - primary_fns)
        if orphan_tc:
            violations.append(f"SDK_EXPORT_BIJECTION_ORPHAN_TYPE_CHECKING: {orphan_tc[:10]}")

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
    touches_pkg = args.all_tracked or any("argus_verify" in p.parts for p in target_files)
    if touches_pkg:
        violations.extend(check_architecture_invariants(REPO_ROOT))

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
