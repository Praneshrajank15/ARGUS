# CLAUDE.md — `argus-verify` v2.4 Agent & Contributor Guardrails

## 1. Architectural Law (Untrusted Proposer -> Trusted 6-Morphism Verifier + Federated Witness Quorum)
`argus-verify` is a deterministic, zero-LLM formal compliance verification firewall:

`Vendor TMS -> [pi_INTAKE] -> External Settlement -> [pi_SETTLE] -> Warehouse -> [pi_SQL] -> CanonicalLedger -> [pi_Z3] -> Bidirectional Disposition -> [pi_IR] -> ClaimIR + TypedHoles + FinCEN XML -> [pi_COSE] -> RFC 9942 COSE SCITT .zip + C2SP k-of-n Witness Quorum`

- **Zero runtime LLM calls** inside verification (`argus_verify/`). Untrusted models stay isolated behind `argus_verify/llm_adapter.py` (stdlib only, socket-pinned anti-SSRF, zero redirects, monotonic wall-clock deadline, `<= 256 KiB` cap, no duplicate JSON keys, subject-ID binding).
- **4-Dep Core Purity:** `[project].dependencies` in `pyproject.toml` MUST remain strictly `["cryptography>=43.0.0", "pydantic>=2.9.0", "rfc8785>=0.1.4", "tzdata>=2024.1"]`. `z3-solver` (`[smt]`) and `fastapi`/`uvicorn` (`[sidecar]`) are optional and lazy-imported.

## 2. Non-Negotiable Engineering Invariants
- **Exact Money & Canonicalization:** Plain decimal strings only (zero binary `float`s), dynamic `Decimal` `exact_sum`, RFC 8785 JCS, NUL-delimited domain SHA-256, pure-stdlib RFC 9562 `UUID v7`.
- **Fail-Closed Everywhere:** Never silently bypass Z3 `unknown`, DFS budget exhaustion, invalid SQL/settlement/intake certs, unresolved MLRO `TypedHole`s, `STATUTORY_FLOOR` BTL/federated regressions, ZIP polyglots/bombs/smuggled members, `31 U.S.C. 5318(g)(2)` tipping-off/salt leaks (`DisclosureAudience`), MCP `Origin`/`Host` DNS rebinding, KMS/witness IMDS SSRF, Hybrid PQC downgrade, SCITT split-view/Sybil witness reuse, revoked `314(b)` notices, or subject-ID swaps.
- **PEP 561 & PEP 562 Lazy Loading:** Keep `argus_verify/py.typed` intact, `__all__` curated (`18` Tier-1 symbols), `argus_verify/__init__.py` (`< 60 ms` cold import, `0` eager submodules), and `argus_verify/cli.py` (`< 150 ms` `--help`).
- **Line Endings & Hygiene:** Strict `LF` (`\n`, zero `\r\n`). Zero `unittest.mock` in `tests/` (use real Z3, SQLite, Ed25519/ML-DSA-65, and loopback `ThreadingHTTPServer`). Zero blanket `# type: ignore`. Never read or re-track `archive/`.

## 3. Public Surfaces (5 MECE CLI Verbs, Zero-Dep MCP Firewall & 5-Line Python SDK)
- **CLI (`argus` / `argus-verify`):** `demo`, `verify` (`--intake-map`, `--intake-pub`, `--kms-uri`, `--travel-rule`, `--314b-exchange`, `--federated-proof`, `--quorum-policy`, `--min-tree-size`, `--audience`, `--claim-ir`, `--canary`, positional auto-detect & `-` stdin), `audit-sql` (`-` stdin), `replay` (`--intake-map`, `--baseline-policy`, `--kms-uri`, `--export-workpaper`), `serve` (`--mcp-stdio` 9-tool MCP `2025-06-18` firewall, `--kms-uri`), plus `--schema` & `--version` (14 hidden 400-day aliases).
- **Python SDK (`import argus_verify`):** `verify`, `audit_sql`, `compile_policy`, `seal`, `replay` + lazy `SCITTWitness`, `WitnessQuorumPolicy`, `RemoteHTTPWitnessClient`, `FederatedComplianceDirectory`, `verify_federated_314b_exchange`, `verify_federated_statutory_floors`, `SplitCustodyHybridSigner`, `AWSKMSSigner`, `AzureKeyVaultSigner`, `verify_314b_exchange`, `audit_travel_rule_ivms101`, `ArgusMCPServer`, `compare_cohort_policies_btl`.
- **Module Map:** See `FEATURE_MAP.md` and `SPEC.md` (Clause-to-Proof Statutory Matrix).
- **Pre-Commit Hook:** Run `git config core.hooksPath .githooks` to arm the self-enforcing `Exit Code 2` guardrail (`scripts/pre_commit_guard.py`).

## 4. Verification Split: Lightweight Local vs. Heavy GitHub Actions CI/CD
**Hardware Policy (Permanent):** Development runs on a **14 GB RAM / NVIDIA RTX 3050** laptop. **NEVER run heavy CI/CD locally** (no full `pytest tests/` + `--cov`, no full `scripts/mutation_gate.py` sweep or `--workers > 2`, no local Docker/Harbor builds, no full benchmark sweeps). Offload all heavy verification & release pipelines to **GitHub Actions** (`.github/workflows/test.yml`, `.github/workflows/release-and-deploy.yml`).

- **Local (lightweight targeted checks only):**
```bash
.venv/Scripts/python.exe -m ruff check <changed_files>
.venv/Scripts/python.exe -m mypy --strict <changed_files>
.venv/Scripts/python.exe -m pytest tests/<target_file>.py::<test_name> -q
.venv/Scripts/python.exe -B scripts/verify_e2e_journeys.py --prove-checks-can-fail
.venv/Scripts/python.exe -B scripts/pre_commit_guard.py --files <changed_files> --skip-tools
```
- **GitHub Actions CI/CD (full heavy gate on push/PR/workflow dispatch):** full `pytest tests/ --cov=argus_verify --cov-fail-under=90.0`, full `scripts/mutation_gate.py` (`240/240`, `0` survivors, `0` incompetent), `scripts/verify_e2e_journeys.py --prove-checks-can-fail --runs 2` (`20/20`), `scripts/generate_sbom.py --check` (`41` AST domains, `6` CBOM primitives), `scripts/verify_deployment.py --audit-iac`, reproducible wheel/Docker/SCITT builds, and `argus demo` (`<= 2.0s`, `rc=0`).
