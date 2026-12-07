# Architecture Decision Records (`ARCHITECTURE.md`) — `argus-verify`

> Canonical architectural record of the structural invariants, stratified module DAG (`S0..S6`), single-authority boundaries, and revisit conditions governing `argus-verify`. All structural rules recorded here are machine-enforced on every commit by `scripts/pre_commit_guard.py` (`Exit Code 2`), `tests/test_architecture_invariants.py`, and `scripts/mutation_gate.py` (`288/288`).

---

## Stratified Dependency DAG (`S0` -> `S6`, 0 Runtime Cycles)

Every runtime import inside `argus_verify/` (top-level and function-scoped, excluding `if TYPE_CHECKING:`) MUST satisfy `STRATUM[src] >= STRATUM[dst]` and form zero Tarjan strongly connected components of size `> 1`.

```text
S6 Gateway & CLI      argus_verify/__init__.py (PEP 562 lazy, 0 eager), argus_verify/cli.py (declarative dispatch)
         │
S5 Delivery Surfaces  argus_verify/server.py, argus_verify/mcp_server.py, argus_verify/llm_adapter.py, argus_verify/demo.py
         │
S4 Kernel & Inspector argus_verify/kernel.py (<500 LOC), argus_verify/dossier.py, argus_verify/ui/{security,negotiation,spans,demo_seeds,view_model,html_renderer,markdown_renderer,showcase}
         │
S3 Archival & Replay  argus_verify/bundle.py, queue_completeness.py, longitudinal.py, replay.py, drift.py, canary.py
         │
S2 Core Verification  argus_verify/ir_types.py -> proposer.py -> completeness.py / ir_compiler.py -> verifier.py -> claim_ir.py
                      policy.py -> smt_policy.py -> policy_compiler.py | prose_ast.py | trajectory.py | repair.py | fincen_xml.py | goaml_xml.py | federation.py
         │
S1 Ledger & Intake    argus_verify/cohort_types.py, ledger.py, adapters/{csv_intake,iso20022,tms_intake,amlworld}.py, sql_proof.py, settlement_anchor.py, reconciliation.py, interbank.py
         │
S0 Foundation         argus_verify/_version.py, canonical.py, confidentiality.py, crypto.py, kms.py, cose_scitt.py, transparency.py, selective_disclosure.py, proof_envelopes.py
```

---

## ADR-001: Stratified Zero-Cycle DAG (`S0..S6`) With Zero Deferred-Import Cycles

- **Status:** Accepted & Enforced (`scripts/pre_commit_guard.py::check_architecture_invariants`, `tests/test_architecture_invariants.py`)
- **Context & Evidence:** Baseline AST inspection of `HEAD` (`341ef9b`) revealed `0` top-level cycles masked by `103` runtime deferred-import cycles forming `2` Tarjan SCCs (`24` modules in `SCC-1` and `4` UI modules in `SCC-2`) and `89` upward cross-stratum imports across just `7` feedback edges (`ledger -> {sql_proof, settlement_anchor, tms_intake}`, `tms_intake -> replay`, `claim_ir <-> {proposer, completeness, verifier}`, `replay -> __init__`, `ui/view_model <-> ui/showcase`, `drift/replay -> canary`, `cli -> __init__`).
- **Decision:** Extract pure Stratum-`S0`/`S1`/`S2`/`S4` data/envelope modules (`_version.py`, `confidentiality.py`, `proof_envelopes.py`, `cohort_types.py`, `ir_types.py`, `ir_compiler.py`, `ui/demo_seeds.py`), move shared canonical primitives (`wilson_score_interval`, `compute_result_set_digest`) to `canonical.py`, move `replay_cohort_auto` into `replay.py`, and preserve 100% legacy import paths via explicit `from ... import X as X` re-exports.
- **Rejected Alternatives:**
  1. *Keep deferred function-scoped imports:* hides real coupling from `mypy` and Python import-time checks, causing circular state mutations and fragile refactor blast radii.
  2. *Split into multi-package monorepo / PyPI workspace:* violates single-wheel 4-dep air-gapped deployment simplicity and adds packaging/CI overhead without solving intra-kernel seams.
- **Sacrifice:** Adds `8` focused modules (`_version`, `confidentiality`, `proof_envelopes`, `cohort_types`, `ir_types`, `ir_compiler`, `ui/demo_seeds`, `kernel`) and requires registering new modules in `MODULE_STRATA` in `scripts/pre_commit_guard.py`.
- **Condition for Revisiting:** Revisit only if `argus-verify` is deliberately split into independently versioned PyPI distributions (e.g., separate verifier core vs. sidecar package).

---

## ADR-002: Single `31 U.S.C. § 5318(g)(2)` Confidentiality & Secret-Leak Authority (`confidentiality.py`)

- **Status:** Accepted & Enforced (`M123`, `M216`, `M268`, `M285`, `SINGLE_CONFIDENTIALITY_AUTHORITY` check)
- **Context & Evidence:** Privileged salt, private-key PEM, and restricted SAR tipping-off guards were previously duplicated across 5 separate modules (`mcp_server.py`, `ui/view_model.py`, `ui/showcase.py`, `ui/html_renderer.py`, `dossier.py`) with diverging key sets (`salts_b64` and `signing_key_pem` blocked in MCP but missing in UI; `salt_hex` blocked in UI but missing in MCP).
- **Decision:** Consolidate all forbidden key sets, workpaper text markers, PEM checks, and restricted-audience tipping-off tokens into Stratum-`S0` `argus_verify/confidentiality.py` (`ConfidentialityViolationError`, `assert_zero_privileged_material`, `assert_zero_privileged_text`, `assert_public_pem_has_no_private_key`, `find_restricted_audience_token_violations`), and forbid ad-hoc `_FORBIDDEN_SALT_KEYS` / `_FORBIDDEN_PUBLIC_KEYS` tables outside `confidentiality.py`.
- **Rejected Alternatives:** Keeping per-surface allowlists/denylists synchronized by code review convention (empirically proven to drift).
- **Sacrifice:** Any new restricted field key applies uniformly across all public surfaces (UI, MCP, workpaper, dossier), preventing per-surface exceptions without an explicit audience-scoped API.
- **Condition for Revisiting:** Revisit if a future statutory regime requires distinct per-jurisdiction redaction vocabularies (e.g., EU AMLA vs. FinCEN) beyond `FORBIDDEN_RESTRICTED_SAR_TOKENS`.

---

## ADR-003: End-to-End `pi_TRACE` Continuity Across MLRO `rev + 1` Reseal, Offline Audit & 8th-Domain WebCrypto

- **Status:** Accepted & Enforced (`M283`, `M284`, `tests/test_architecture_invariants.py`)
- **Context & Evidence:** Prior to this change, `resolve_typed_holes_and_reseal()` silently dropped `manifest["case"]["agent_trace"]` when advancing an `MLRO_HOLE_OPEN` (`rev 1`) bundle to `VERIFIED_MLRO_APPROVED` (`rev 2`), omitted `scitt_quorum.json` / `intake_public_key_pem` / `agent_trace_public_key_pem` on pre-reseal verification, and `OfflineAuditReport`, `InspectorViewModel`, `derive_verdict_lattice`, and browser `inspector.js` had no `agent_trace_status` or 8th-domain `argus.agent.trace.sig.v1` verification.
- **Decision:** Pin `agent_trace_digest` (and `agent_trace_status`) in `signatures.json`, `audit_receipt.json`, and `OfflineAuditReport` whenever `agent_trace` is present (keeping unpinned bundles byte-identical); preserve `embedded_trace` across `resolve_typed_holes_and_reseal`; fail closed in `derive_verdict_lattice` on `agent_trace_status == "FAILED"`; conditionally emit the `pi_TRACE` morphism step in `_derive_morphism_chain`; and verify `argus.agent.trace.sig.v1` in native browser `SubtleCrypto` (`inspector.js`).
- **Rejected Alternatives:** Emitting `pi_TRACE` unconditionally even on unpinned bundles (would break backward-compatible 5/6-morphism expectations on legacy bundles without traces).
- **Sacrifice:** Bundles carrying a signed `agent_trace` now add two extra digest fields to `signatures.json` and `audit_receipt.json` and require `agent_trace_public_key_pem` for full `"VERIFIED"` status (falling back cleanly to `"PINNED_NOT_RECHECKED"` when unkeyed).
- **Condition for Revisiting:** Revisit when `pi_TRACE` becomes mandatory on all autonomous agent submissions (`require_agent_trace=True` default in a future major wire version `argus-pc-sar-v2.0`).

---

## ADR-004: Stratum-`S4` Shared Application Kernel (`kernel.py`) & Surface Parity

- **Status:** Accepted & Enforced (`tests/test_architecture_invariants.py`, `< 500` LOC cap on `kernel.py`, `< 200` LOC cap on `_cmd_verify`)
- **Context & Evidence:** Release git history (`v2.1`–`v2.8`) showed median `29` files touched per feature release with the top 6 co-changing file pairs all surface-to-surface (`cli <-> server`, `__init__ <-> cli`, `__init__ <-> server`). Meanwhile `argus_verify/cli.py::_cmd_verify` had grown to `1,463 LOC`, `server.py` hardcoded a stale 36-item `GET /` endpoint list missing 7 live `/v1/*` routes, `VerifyBundleRequest` omitted `scitt_quorum_b64` and `agent_trace_public_key_pem`, and `ArgusMCPServer._session_traces` was an unbounded `dict`.
- **Decision:** Extract Stratum-`S4` `argus_verify/kernel.py` (`< 500` LOC) as the single coercion & orchestration service behind thin PEP 562 lazy delegates in `__init__.py` (preserving `0` eager submodules and `< 60 ms` cold import); decompose `_cmd_verify` (`1,463 LOC` -> `135 LOC`) into declarative `_VerifyModeHandlers` + `_VERIFY_MODE_DISPATCH`; derive sidecar `GET /` endpoints dynamically from `app.routes`; close `VerifyRequest`/`CompileRequest`/`ApproveBundleRequest`/`VerifyBundleRequest` schema parity; and bound `ArgusMCPServer._session_traces` with a thread-safe `OrderedDict` LRU (`max_session_traces=256`, fail-closed `max_steps_per_session=128`).
- **Rejected Alternatives:**
  1. *Adding a sibling `__init__.pyi` stub:* causes `mypy` to stop type-checking `__init__.py`'s implementation body, weakening static safety.
  2. *Putting `kernel.py` into a giant god-service:* capped strictly at `< 500` LOC by automated test so it stays a thin orchestrator rather than a new monolith.
- **Sacrifice:** Sidecar `GET /` endpoint list is now alphabetically sorted from live FastAPI routes rather than hand-ordered.
- **Condition for Revisiting:** Revisit if `server.py::create_sidecar_app` warrants decomposing into FastAPI `APIRouter` domain sub-modules once HTTP route count exceeds 50 endpoints.

---

## ADR-005: Keep 4-Dep Core Purity, Locked `argus-pc-sar-v1.1` Wire Contract & PEP 562 Lazy Boundary

- **Status:** Preserved & Enforced (`pre_commit_guard.py`, `M92`, `test_architecture_invariants.py`)
- **Context & Evidence:** Regulated bank VPCs and air-gapped examiners require minimal supply-chain surface (`4` core PyPI deps: `cryptography`, `pydantic`, `rfc8785`, `tzdata`), instant CLI/SDK cold start (`< 60 ms` import, `< 150 ms` `--help`), and 400-day wire compatibility (`ALLOWED_BUNDLE_MEMBERS == 12`, `argus-pc-sar-v1.1`).
- **Decision:** Retain all four invariants verbatim. `__init__.py` keeps literal `__version__` (cross-checked equal to `_version.__version__`) so `0` eager submodules load on `import argus_verify`.
- **Rejected Alternatives:** Eagerly importing `_version` inside `__init__.py` (violates `0` eager submodules invariant `M92`).
- **Sacrifice:** Version bumps update `_version.py`, `__init__.py`, and `pyproject.toml` (guarded by automated equality test).
- **Condition for Revisiting:** Revisit only on a major breaking wire protocol transition (`argus-pc-sar-v2.0`).

---

## ADR-006: Static Mutant Competence Gate & Hardware-Aware Verification Split

- **Status:** Accepted & Enforced (`tests/test_architecture_invariants.py::test_all_compliance_mutants_statically_competent`, `AGENTS.md`, `.github/workflows/test.yml`)
- **Context & Evidence:** Baseline inspection caught pre-existing incompetent mutant `M160` in `HEAD` (broken after a variable rename in `bundle.py` went undetected locally because full `mutation_gate.py` is too heavy for a 14 GB RAM laptop).
- **Decision:** Enforce a `< 0.3s` static competence test over all `288` `MUTANTS` (`count == 1` + valid `ast.parse` on mutated source) inside `pytest`, run only targeted lightweight checks locally (`ruff`, `mypy --strict`, targeted `pytest`, `pre_commit_guard.py`, 1–3 `--workers 1 --only MXX` spot checks), and execute the full `pytest --cov`, `288/288` mutation gate, `30/30` E2E journeys, and container/wheel builds in GitHub Actions CI/CD.
- **Rejected Alternatives:** Skipping mutant checks locally altogether (allows silent target drift like `M160`) or running full mutation sweeps locally (overloads 14 GB RAM workstation).
- **Sacrifice:** Static competence verifies unique target match and AST validity locally, while dynamic kill proof (`rc == 1`) for all 288 mutants completes asynchronously in GitHub Actions (with local single-worker `--only` spot checks for newly added/edited mutants).
- **Condition for Revisiting:** Revisit if a dedicated CI runner or higher-memory workstation replaces the 14 GB laptop constraint.

---

## ADR-007: Two-Tier 4-Dep Core vs. `[smt]` Z3 Policy Evaluation Contract

- **Status:** Accepted & Enforced (`tests/test_architecture_invariants.py::test_4dep_core_policy_fallback_across_cli_kernel_and_reseal_without_z3`, `tests/test_policy_dsl_and_smt.py`, `scripts/verify_e2e_journeys.py::J27`)
- **Context & Evidence:** CI runs both `verify-core-4deps` (pure 4-dep install, zero `z3-solver`) and `verify-smt-z3` (with `z3-solver`). Previously, `argus_verify/cli.py`, `argus_verify/kernel.py`, `argus_verify/bundle.py::resolve_typed_holes_and_reseal`, and `argus_verify/demo.py::materialize_starter_workspace` constructed `VerificationPolicy(bank_policy_pack=...)` with the low-level default `allow_exact_policy_fallback=False`, causing 4-dep CLI onboarding (`J27`), high-level SDK `verify`/`seal`, and MLRO `rev + 1` reseal to crash with `SMTUnavailableError` whenever `z3` was not installed.
- **Decision:** Establish an explicit two-tier contract:
  1. **Low-level formal-methods & sidecar APIs stay strictly fail-closed without Z3:** `VerificationPolicy(bank_policy_pack=...)` default (`allow_exact_policy_fallback=False`), `verify_policy_pack_smt`, `compile_policy_from_*` with `require_smt_audit=True`, `replay_historical_cohort`, Sidecar `POST /v1/compile` (HTTP `503`), and `argus verify --require-smt` (`rc=2`).
  2. **High-level user-facing surfaces run Z3 when installed and the Cedar-DRT-proven exact `Decimal` lattice when Z3 is absent:** `argus verify --policy-pack` (unless `--require-smt` is passed), `kernel.verify`/`seal` (`coerce_verification_policy` for `BankPolicyPack | Path | str`), `resolve_typed_holes_and_reseal`, and `materialize_starter_workspace`.
- **Rejected Alternatives:** Flipping `VerificationPolicy.allow_exact_policy_fallback` default globally to `True` (would silently downgrade callers explicitly invoking low-level formal verification or sidecar SMT endpoints expecting fail-closed `SMTUnavailableError` / HTTP `503`).
- **Sacrifice:** Maintainers adding new user-facing entrypoints must opt into `allow_exact_policy_fallback=True` (or reuse `kernel.coerce_verification_policy`) and verify behavior under a `no-Z3` subprocess guard.
- **Condition for Revisiting:** Revisit if `z3-solver` is ever promoted into core dependencies (currently forbidden by `ADR-005` air-gapped 4-dep purity).

---

## ADR-008: Stratum-`S0` Cross-OS Polymorphic Path-vs-Payload Boundary Unification (`canonical.py`)

- **Status:** Accepted & Enforced (`M286`, `tests/test_per_module_90_closure_and_mcp_pinning.py`)
- **Context & Evidence:** Placing `safe_existing_file` inside Stratum-`S4` (`kernel.py`) prevented lower strata (`S1` `tms_intake`, `S2` `policy_compiler`, `S3` `replay`/`drift`, `S4` `dossier`) from reusing it under `ADR-001`. Lower-stratum `isinstance(x, Path)` branches broke `argus.replay("cohort.csv")`, `audit_forecast_registry("FORECASTS.md")`, and `compile_sop_policy("sop.yaml")` for `str` paths, while raw `Path(str).is_dir()`/`is_file()` raised `WinError 123` on Windows (`<>:"|?*`) and `Errno 36` (`ENAMETOOLONG`) on Linux CPython `3.11`–`3.13` (`> 255`-byte segments).
- **Decision:** Promote `is_plausible_os_path_str`, `safe_existing_file`, and `safe_existing_dir` to Stratum-`S0` (`argus_verify/canonical.py`, re-exported in `kernel.py`), deterministically rejecting NUL/CR/LF, `> 1024`-char payloads, `> 255`-byte POSIX `NAME_MAX` path components, and Windows reserved characters uniformly across all OSes, and route `S1..S4` polymorphic `Path | str` consumers through `S0`.
- **Rejected Alternatives:** Catching `OSError` ad-hoc in each module (still leaves `str`-path bugs in `replay.py`/`drift.py`/`policy_compiler.py` and OS-specific drift across Python versions).
- **Sacrifice:** Paths containing non-drive colons or segments `> 255` UTF-8 bytes are treated uniformly as inline payloads rather than OS filenames.
- **Condition for Revisiting:** Revisit only if a future POSIX/Windows filesystem lifts `NAME_MAX=255` across all supported CI platforms.

---

## ADR-009: OWASP `MCP03:2025` Signed Tool-Manifest Pinning & Embedded-Python Sovereignty AST Guard

- **Status:** Accepted & Enforced (`M287`, `M288`, `scripts/verify_deployment.py`, `scripts/pre_commit_guard.py`, `scripts/check_diff_coverage.py`)
- **Context & Evidence:** Unchecked embedded `python -c` assertions in `Dockerfile:80` hid a vacuous `assert verify_hybrid_ed25519_mldsa65_signature(...)` tuple-truthiness check outside `mypy --strict`, while `ArgusMCPServer` had no RFC-8785 cryptographic pin defending `tools/list` against OWASP `MCP03:2025` Tool Poisoning / Rug-Pull proxy mutations, and aggregate-only coverage allowed localized cold-spot drift.
- **Decision:** (1) Enforce AST parsing of embedded `python -c` blocks in `Dockerfile` and `.github/workflows/*.yml` (plus `.py` modules) rejecting bare truthiness checks on any `tuple[bool, ...]` verifier, paired with a contrastive positive + negative FIPS 204 ML-DSA-65 check in `Dockerfile` and a pre-push `--read-only` container loopback gate (`verify_only` input) + tag-gated `publish-github-release` job in `release-and-deploy.yml`; (2) Pin all 10 MCP tools via RFC-8785 `b"argus.mcp.tools.manifest.v1"` + signed `b"argus.mcp.tools.manifest.sig.v1"` (`compute_mcp_tool_manifest_digest`, `build_signed_mcp_tool_manifest`, `verify_mcp_tool_manifest`) across `initialize`, `argus://manifest/tools`, `argus --schema mcp`, and pure-stdlib `verify_deployment.py` `POST /mcp` probes; (3) Enforce `>= 90.0%` differential patch coverage + strict `>= 90.0%` per-module coverage floor across all `58/58` modules (`scripts/check_diff_coverage.py`) and PEP 669 `COVERAGE_CORE=sysmon` on Python `3.12+`.
- **Rejected Alternatives:** Relying solely on static code review for `Dockerfile` shell assertions or pinning only MCP tool names without descriptions/annotations/`inputSchema`.
- **Sacrifice:** Any intentional change to an MCP tool schema deterministically changes `toolManifestDigest`, requiring pinned gateways to update their expected digest on release upgrades.
- **Condition for Revisiting:** Revisit if MCP standardizes a native server-signed tool-manifest protocol header replacing `serverInfo.toolManifestDigest` + `argus://manifest/tools`.

---

## ADR-010: Immutable Environment-Scoped Azure OIDC (`production`) & Two-Layer Revision-Identity Convergence

- **Status:** Accepted & Enforced (`scripts/verify_deployment.py`, `.github/workflows/release-and-deploy.yml`, `Dockerfile`, `argus_verify/server.py`)
- **Context & Evidence:** Live `v2.8.1` release deployment uncovered two cloud control-plane/data-plane failure modes: (1) Microsoft Entra ID Federated Identity Credentials reject wildcard tag subjects (`refs/tags/v*` -> `AADSTS700213`) when only a `refs/heads/main` FIC is registered; (2) `az containerapp update` returns before Azure Container Apps' Envoy ingress switches traffic from the outgoing revision, allowing the old revision to answer `200` on `/health` and cause false-negative/stale-revision verification.
- **Decision:** (1) Target a branch/tag-restricted GitHub `production` environment (`main` + `v*` only) bound to an immutable Entra ID FIC (`repo:<owner>@<owner_id>/<repo>@<repo_id>:environment:production`), unifying secretless OIDC across `main` dispatches and `v*` tags while blocking untrusted branches at the OIDC issuer; (2) Stamp `ARG ARGUS_BUILD_SHA` late in `Dockerfile` (preserving wheel/Z3 layer caches), expose sanitized non-secret `revision` (`CONTAINER_APP_REVISION`) and `build_sha` (`ARGUS_BUILD_SHA`) on `/health`, enforce a control-plane `latestReadyRevisionName == latestRevisionName` barrier in `deploy-azure-aca`, and require data-plane convergence (`--expected-revision` + `--expected-build-sha`) inside `scripts/verify_deployment.py`, audited statically via `audit_release_workflow_policy` under `--audit-iac`.
- **Rejected Alternatives:** Sleeping an arbitrary fixed duration (`sleep 60`) after `az containerapp update` (flaky under cold pulls and incapable of proving which revision served the probes) or registering per-tag Entra ID FICs manually on every release.
- **Sacrifice:** `/health` adds two non-secret deployment identifier keys (`revision`, `build_sha`), sanitized to `[A-Za-z0-9._:@/-]{1,128}` (`None` if unset/invalid).
- **Condition for Revisiting:** Revisit only if Azure Container Apps introduces a native synchronous `--wait-for-traffic-cutover` flag guaranteeing data-plane Envoy cutover before CLI exit.
