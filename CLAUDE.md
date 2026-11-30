# CLAUDE.md — `argus-verify` v2.0 Agent & Contributor Guardrails

## 1. Architectural Law (Untrusted Proposer -> Trusted 4-Morphism Verifier)
`argus-verify` is a deterministic, zero-LLM formal compliance verification firewall:

`Warehouse -> [pi_SQL] -> CanonicalLedger -> [pi_Z3] -> Bidirectional Disposition -> [pi_IR] -> ClaimIR + TypedHoles + FinCEN XML -> [pi_COSE] -> RFC 9942 COSE SCITT .zip`

- **Zero runtime LLM calls** inside verification (`argus_verify/`). Untrusted models stay isolated behind `argus_verify/llm_adapter.py` (stdlib only, socket-pinned anti-SSRF, zero redirects, monotonic wall-clock deadline, `<= 256 KiB` cap, no duplicate JSON keys, subject-ID binding).
- **4-Dep Core Purity:** `[project].dependencies` in `pyproject.toml` MUST remain strictly `["cryptography>=43.0.0", "pydantic>=2.9.0", "rfc8785>=0.1.4", "tzdata>=2024.1"]`. `z3-solver` (`[smt]`) and `fastapi`/`uvicorn` (`[sidecar]`) are optional and lazy-imported.

## 2. Non-Negotiable Engineering Invariants
- **Exact Money & Canonicalization:** Plain decimal strings only (zero binary `float`s), dynamic `Decimal` `exact_sum`, RFC 8785 JCS, NUL-delimited domain SHA-256, pure-stdlib RFC 9562 `UUID v7`.
- **Fail-Closed Everywhere:** Never silently bypass Z3 `unknown`, DFS budget exhaustion, invalid SQL, ZIP polyglots/bombs/smuggled members, salt leaks (`31 U.S.C. 5318(g)(2)`), or subject-ID swaps.
- **PEP 561 & PEP 562 Lazy Loading:** Keep `argus_verify/py.typed` intact, `__all__` curated (`18` Tier-1 symbols), `argus_verify/__init__.py` (`< 60 ms` cold import, `0` eager submodules), and `argus_verify/cli.py` (`< 150 ms` `--help`).
- **Line Endings & Hygiene:** Strict `LF` (`\n`, zero `\r\n`). Zero `unittest.mock` in `tests/` (use real Z3, SQLite, Ed25519, and loopback `ThreadingHTTPServer`). Zero blanket `# type: ignore`. Never read or re-track `archive/`.

## 3. Public Surfaces (5 MECE CLI Verbs & 5-Line Python SDK)
- **CLI (`argus` / `argus-verify`):** `demo`, `verify` (with positional auto-detect & `-` stdin), `audit-sql` (`-` stdin), `replay`, `serve`, plus `--schema` & `--version` (14 legacy verbs remain hidden 400-day aliases).
- **Python SDK (`import argus_verify`):** `verify(ledger, proposal)`, `audit_sql(sql, warehouse)`, `compile_policy(source)`, `seal(ledger, proposal)`, `replay(cases, ledger=...)`.
- **Module Map:** See `FEATURE_MAP.md` and `SPEC.md` (Clause-to-Proof Statutory Matrix).
- **Pre-Commit Hook:** Run `git config core.hooksPath .githooks` to arm the self-enforcing `Exit Code 2` guardrail (`scripts/pre_commit_guard.py`).

## 4. Mandatory 5-Command Verification Gate
Run lightweight targeted checks locally (or full matrix on CI runners) before closing a milestone:
```bash
.venv/Scripts/python.exe -m mypy --strict argus_verify benchmarks tests scripts
.venv/Scripts/python.exe -m ruff check argus_verify benchmarks tests scripts
.venv/Scripts/python.exe -m pytest tests/ --cov=argus_verify --cov-report=term-missing --cov-fail-under=90.0 -v
.venv/Scripts/python.exe -B scripts/mutation_gate.py
.venv/Scripts/argus.exe demo --format json
```
Every gate must pass with `0` type errors, `0` lint issues, `>= 90.0%` coverage, `100.0%` mutants killed (`154/154`, `0` survivors, `0` incompetent), `scripts/generate_sbom.py --check`, `scripts/verify_deployment.py --audit-iac`, and `argus demo` in `<= 2.0s` (`rc=0`).
