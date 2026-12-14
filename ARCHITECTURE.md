# Architecture Decision Records (`ARCHITECTURE.md`) — `argus-verify`

> Canonical architectural record of the structural invariants, stratified module DAG (`S0..S6`), single-authority boundaries, and revisit conditions governing `argus-verify`. All structural rules recorded here are machine-enforced on every commit by `scripts/pre_commit_guard.py` (`Exit Code 2`), `tests/test_architecture_invariants.py`, and `scripts/mutation_gate.py` (`295/295`).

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
S0 Foundation         argus_verify/_version.py, canonical.py, confidentiality.py, crypto.py, trust_root.py, kms.py, cose_scitt.py, transparency.py, selective_disclosure.py, proof_envelopes.py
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
- **Decision:** Enforce a `< 0.3s` static competence test over all `295` `MUTANTS` (`count == 1` + valid `ast.parse` on mutated source) inside `pytest`, run only targeted lightweight checks locally (`ruff`, `mypy --strict`, targeted `pytest`, `pre_commit_guard.py`, 1–3 `--workers 1 --only MXX` spot checks), and execute the full `pytest --cov`, `295/295` mutation gate, `30/30` E2E journeys, and container/wheel builds in GitHub Actions CI/CD.
- **Rejected Alternatives:** Skipping mutant checks locally altogether (allows silent target drift like `M160`) or running full mutation sweeps locally (overloads 14 GB RAM workstation).
- **Sacrifice:** Static competence verifies unique target match and AST validity locally, while dynamic kill proof (`rc == 1`) for all 295 mutants completes asynchronously in GitHub Actions (with local single-worker `--only` spot checks for newly added/edited mutants).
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
- **Decision:** (1) Enforce AST parsing of embedded `python -c` blocks in `Dockerfile` and `.github/workflows/*.yml` (plus `.py` modules) rejecting bare truthiness checks on any `tuple[bool, ...]` verifier, paired with a contrastive positive + negative FIPS 204 ML-DSA-65 check in `Dockerfile` and a pre-push `--read-only` container loopback gate (`verify_only` input) + tag-gated `publish-github-release` job in `release-and-deploy.yml`; (2) Pin all 10 MCP tools via RFC-8785 `b"argus.mcp.tools.manifest.v1"` + signed `b"argus.mcp.tools.manifest.sig.v1"` (`compute_mcp_tool_manifest_digest`, `build_signed_mcp_tool_manifest`, `verify_mcp_tool_manifest`) across `initialize`, `argus://manifest/tools`, `argus --schema mcp`, and pure-stdlib `verify_deployment.py` `POST /mcp` probes; (3) Enforce `>= 90.0%` differential patch coverage + strict `>= 90.0%` per-module coverage floor across all `59/59` modules (`scripts/check_diff_coverage.py`) and PEP 669 `COVERAGE_CORE=sysmon` on Python `3.12+`.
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

---

## ADR-011: Stratum-`S0` Sovereign Offline Temporal Key-Authority & SCITT Anti-Backdating (`trust_root.py`)

- **Status:** Accepted & Enforced (`M289`, `M290`, `M291`, `tests/test_phase2_trust_root_and_transport.py`, `FORECASTS.md` `FC-16`)
- **Context & Evidence:** Regulated financial archives (`31 CFR § 1020.320(d)`, `EU AMLR` Art. 76, `EU AI Act` Art. 12, `SR 11-7`/`SR 26-2`) must verify `100%` offline across 5–10 years spanning annual HSM/KMS key rotations, PQC upgrades, and emergency revocations. Raw per-role PEM parameters (`compiler_public_key_pem`, `reviewer_public_key_pem`, etc.) lacked role-capability binding (allowing lateral key escalation), lacked structural 1st/2nd-line Separation of Duties across roles, and lacked Sigstore/SCITT temporal anti-backdating.
- **Decision:** Introduce Stratum-`S0` `argus_verify/trust_root.py` (`InstitutionalTrustRoot`, `KeyGovernanceRecord`, `11` explicit `KeyRole`s, `TrustVerificationVerdict`, `verify_institutional_trust_root`, `load_institutional_trust_root`) and `compute_any_public_key_id` in `crypto.py` (Ed25519 + pure/Hybrid FIPS 204 ML-DSA-65). Enforce: (1) strict role-capability authorization (`TRUST_KEY_ROLE_UNAUTHORIZED`); (2) 1st/2nd-line Separation of Duties (`SOD_PRINCIPAL_CONFLICT` forbidding any `principal_id` or `key_id` from holding `COMPILER` + `MLRO_REVIEWER` or `COMPILER` + `MRM_DOSSIER_SIGNER`); and (3) Sigstore/SCITT anti-backdating (`TRUST_KEY_REVOKED_OR_UNANCHORED`, `TRUST_KEY_EXPIRED_UNANCHORED`) requiring an independent SCITT timestamp `T_SCITT` strictly inside `[valid_from_utc, min(valid_until, revoked_at))` to validate rotated or revoked historical keys. Wire `trust_root` across `bundle.py`, `queue_completeness.py`, `dossier.py`, `kernel.py`, `cli.py` (`--trust-root`), `server.py`, and `mcp_server.py` while keeping all raw-PEM legacy paths 100% backward-compatible.
- **Rejected Alternatives:** Embedding an X.509 PKIX certificate chain parser with online OCSP/CRL checks (breaks air-gapped offline determinism, expands ASN.1 attack surface, and fails when CAs expire after 10 years).
- **Sacrifice:** Adds `2` new AST-locked SHA-256 domains (`argus.trust.root.v1`, `argus.trust.root.sig.v1`, bringing total to `74`) and requires institutions using `--trust-root` to publish an updated signed `InstitutionalTrustRoot` JSON alongside annual HSM rotations or emergency revocations.
- **Condition for Revisiting:** Revisit if IETF SCITT standardizes a formal CBOR/COSE `TrustedRoot` wire schema superseding RFC-8785 JSON trust roots.

---

## ADR-012: Zero-Tipping-Off `pi_QUEUE` Finalization, `pi_TRACE` Verification Transport & In-Memory `pi_DOSSIER` Verification

- **Status:** Accepted & Enforced (`M292`, `M293`, `M294`, `M295`, `tests/test_phase2_trust_root_and_transport.py`)
- **Context & Evidence:** End-to-end compositional proof inspection uncovered 3 remaining cross-morphism seams: (1) `pi_QUEUE` verified `verification_status == "PASSED"` on `audit_receipt.json` without checking whether MLRO `TypedHole`s remained open, allowing alerts to be parked indefinitely in rev-1 `MLRO_HOLE_OPEN` drafts to evade the 30-day `31 CFR § 1020.320(b)(3)` clock; (2) `pi_TRACE` (`trajectory.py`) checked step hash chains and ledger digests without enforcing PCAA Verification Transport between `SQL_AUDIT` / `INTAKE_INGEST` / `SETTLEMENT_PROVE` `artifact_digest`s and `ledger.reconciliation`; and (3) `verify_mrm_examination_dossier` verified `VERIFIED_BUNDLE_ZIP` artifacts only when `dossier_root is not None`, silently skipping cryptographic bundle audit on in-memory dossiers, while `export_salt_redacted_bundle_zip` / `extract_verified_fincen_xml` / `extract_verified_goaml_xml` omitted `agent_trace_public_key_pem`.
- **Decision:** (1) Seal zero-tipping-off integer `"unresolved_typed_hole_count"` (`0` SAR bits, leaving 14-leaf `SaltedClaimTree` untouched) into `audit_receipt.json`, cross-verify it against `manifest.json` in `bundle.py` (`M295`), and enforce `require_finalized_decisions=True` in `queue_completeness.py` (`QUEUE_DECISION_UNRESOLVED_TYPED_HOLE`, `M292`); (2) Enforce PCAA Verification Transport (`TRACE_UPSTREAM_PROOF_SWAP`, `M293`) in `trajectory.py` binding trace `artifact_digest`s to `ledger.reconciliation`; (3) Extend `read_hardened_bundle_zip` and `verify_bundle_zip` to accept `Path | bytes | bytearray | BytesIO`, verify `VERIFIED_BUNDLE_ZIP` both on-disk AND in-memory in `dossier.py` (`M294`), and forward `agent_trace_public_key_pem` + `trust_root` across all bundle extractors and CLI/Sidecar handlers.
- **Rejected Alternatives:** Exposing `disposition` or `SAR_ESCALATION_DRAFT` inside `audit_receipt.json` (strictly forbidden by `31 U.S.C. § 5318(g)(2)` tipping-off law).
- **Sacrifice:** Legacy receipts created before `v2.8` omitting `unresolved_typed_hole_count` require opting into `allow_legacy_unfinalized_receipts=True` when audited under `pi_QUEUE`.
- **Condition for Revisiting:** Revisit if a future wire version (`argus-pc-sar-v2.0`) moves finalization state into a dedicated COSE SCITT receipt header.

---

## ADR-013: 4-Surface Hexagonal Kernel Unification (`SDK`, `CLI`, `Sidecar`, `MCP`)

- **Status:** Accepted & Enforced (`scripts/pre_commit_guard.py::FOUR_SURFACE_KERNEL_ADOPTION_VIOLATION`, `HEXAGONAL_KERNEL_COERCION_CLONE_FORBIDDEN`, `tests/test_architecture_invariants.py`)
- **Context & Evidence:** Direct inspection of all 4 delivery surfaces revealed diverging proposal and policy-pack coercion logic: `kernel.py::coerce_proposal` accepted `ProposedInvestigation`, `ClaimIRSubmission`, and bare `ClaimIR`, whereas `server.py::_resolve_sidecar_proposal` rejected bare `ClaimIR` inside `proposal`, `mcp_server.py::_resolve_proposal` rejected both `ClaimIRSubmission` and bare `ClaimIR` inside `proposal`, and `cli.py` duplicated inline coercion. Meanwhile `server.py::create_sidecar_app` had grown to `2,048 LOC` with a single `496-LOC` approval handler.
- **Decision:** Consolidate `coerce_surface_proposal`, `coerce_policy_pack`, and `load_optional_trust_root` in Stratum-`S4` `argus_verify/kernel.py` (`< 500` LOC); delete private `_resolve_proposal`, `_resolve_sidecar_proposal`, and `_resolve_pack` clones; rewire all 4 delivery surfaces (`__init__.py`, `cli.py`, `server.py`, `mcp_server.py`) through `.kernel`; expose `trust_root` and `trust_evaluation_time_utc` uniformly across CLI, Sidecar, and MCP; and decompose `server.py::create_sidecar_app` (`2,048` -> `~125` LOC) via explicit `_SidecarRuntime`, 3 approval pipeline helpers, and 5 modular route-group registrars.
- **Rejected Alternatives:** Keeping per-surface coercion helpers synchronized by convention or splitting `server.py` into 6 tiny FastAPI sub-modules (preserving single-file `server.py` avoids packaging/import churn while cutting max function LOC from `2,048` to `360`).
- **Sacrifice:** Every new delivery surface added in the future MUST depend on Stratum-`S4` `argus_verify.kernel` and is statically forbidden from defining private proposal/policy coercion clones.
- **Condition for Revisiting:** Revisit splitting `server.py` into FastAPI `APIRouter` sub-modules if HTTP route count exceeds 50 endpoints.

---

## ADR-014: AST Function Complexity Ceiling (`MAX_FUNCTION_LOC = 800`, 0 Exemptions) & Single-Owner `TRAJECTORY_VIOLATION_CODES`

- **Status:** Accepted & Enforced (`scripts/pre_commit_guard.py::AST_FUNCTION_LOC_CEILING_EXCEEDED`, `SINGLE_OWNER_TRAJECTORY_CODES_VIOLATION`, `tests/test_architecture_invariants.py`)
- **Context & Evidence:** Five core functions had accreted past `1,100 LOC` (`server.py::create_sidecar_app` `2,048`, `canary.py::_build_all_canary_results` `1,275`, `sql_proof.py::audit_sql_query` `1,181`, `bundle.py::verify_bundle_files` `1,161`, `verifier.py::verify_investigation` `1,147`), and `bundle.py` duplicated `trajectory.py`'s violation code set as a local `_trace_viol_codes` literal, risking silent drift whenever new trajectory violations (`TRACE_UPSTREAM_PROOF_SWAP`) were added.
- **Decision:** Decompose all 5 mega-functions in-place into cohesive stage helpers with typed state containers (`_BundleAuditState`, `_SQLAuditContext`, `_SidecarRuntime`), export canonical `TRAJECTORY_VIOLATION_CODES` from `trajectory.py` (imported by `bundle.py` and `__init__.py`), and enforce a strict AST fitness ceiling of **`MAX_FUNCTION_LOC = 800`** (`0` exemptions) across `100%` of `argus_verify/**/*.py` in both `scripts/pre_commit_guard.py` and `tests/test_architecture_invariants.py`.
- **Rejected Alternatives:** Setting a soft lint warning or exempting legacy mega-functions (allowlists permanently normalize complexity erosion).
- **Sacrifice:** New multi-stage verification logic must be factored into cohesive typed helper stages (`< 800` LOC each) rather than appended onto existing orchestrators.
- **Condition for Revisiting:** Consider tightening `MAX_FUNCTION_LOC` further (e.g., to `600` LOC) once `settlement_anchor.py::prove_upstream_settlement_completeness` (`777` LOC) and `ui/view_model.py::build_inspector_view_model` (`732` LOC) are decomposed. *(Condition met in `v2.9`; superseded by `ADR-018`.)*

---

## ADR-015: Unified Strict JSON Boundary & Decadal `InstitutionalTrustRoot` Archival Semantics

- **Status:** Accepted & Enforced (`M296`–`M300`, `J31`, `tests/test_v29_frontier_closure.py`, `argus_verify/{canonical,cose_scitt,trust_root,bundle,dossier}.py`)
- **Context & Evidence:** Direct boundary tracing exposed five cryptographic and archival defects: (1) raw `json.loads` across bundle, SCITT, trust-root, ledger, and dossier parsers silently dropped duplicate object keys and accepted IEEE-754 floats; (2) unanchored `InstitutionalTrustRoot` verification allowed callers to pass backdated `evaluation_time_utc` prior to `trust_root.issued_at_utc` to resurrect expired keys; (3) rotated non-revoked `SCITT_LOG` keys failed 5–10 year archival audit at STH timestamps, and witness-quorum cosignatures were not consulted for pre-revocation survival; (4) `InstitutionalTrustRoot` SoD only checked primary composite `key_id` rather than constituent Ed25519/ML-DSA-65 SPKI sub-keys (`matchable_key_ids()`); and (5) unsigned embedded subproofs (`pi_SQL`/`pi_SETTLE`/`pi_INTAKE`) could bypass `trust_root` role governance.
- **Decision:** Centralize Stratum-`S0` `loads_strict_json` / `StrictJsonError` (rejecting duplicate keys, `float`, `NaN`/`Infinity`, and NUL bytes) and Stratum-`S0` `extract_cose_scitt_receipt_metadata`; enforce causal `max(evaluation_time_utc, trust_root.issued_at_utc)` expiry floors, rotated `SCITT_LOG` STH-anchored survival, witness-quorum pre-revocation survival, SPKI-component SoD over `matchable_key_ids()`, fail-closed rejection of unsigned embedded subproofs under governed `trust_root` roles, explicit `verification_scope` in `dossier.py`, and trust-root key propagation to `ui/view_model.py` & `inspector.js`.
- **Rejected Alternatives:** Maintaining per-module `_reject_float` / duplicate-key wrappers (causes parser drift) or relaxing unanchored expiry checks for legacy archives (opens silent backdating).
- **Sacrifice:** Any JSON input carrying duplicate object keys or raw floating-point numbers is rejected fail-closed at Stratum `S0`.
- **Condition for Revisiting:** Revisit only if Python stdlib introduces a native RFC 8259 strict-object-hook / no-float JSON parser guaranteeing identical semantics.

---

## ADR-016: Two-Tier Cryptographic `TypedHole` Law, Anti-Window-Truncation & Exact Rail/XML Soundness

- **Status:** Accepted & Enforced (`M301`–`M309`, `J32`, `tests/test_v29_frontier_closure.py`)
- **Context & Evidence:** Eight live exploit probes proved critical soundness gaps: (1) untrusted proposers could forge `resolved_by` + `resolution_rationale` on `rev=1` `TypedHole`s to suppress `pi_TRACE` red flags without `approval.json`; (2) narrow/out-of-window or inverted `declared_window` intervals hid subject structuring (`WINDOW_TRUNCATION_OMISSION`, `INVALID_DECLARED_WINDOW`); (3) collapsed `PAIRED` double-entry rows skipped SQL-to-Ledger amount parity; (4) `pi_QUEUE` permitted omitted `compiled_at_utc` or backdated compilation relative to overdue SCITT STHs; (5) `pi_SQL` allowed `INTERSECT` omissions and broke on `#`/`?` SQLite filenames; (6) one EVM Transfer log could anchor multiple ledger rows; (7) `Form PS-01` allowed duplicate holding IDs/CUSIPs and redemption currency mismatches; (8) UTF-16/UTF-32/NUL XML payloads bypassed ASCII XXE checks; and (9) Travel Rule skipped unmapped foreign currencies while `314(b)` lacked typology/responder tipping-off guards.
- **Decision:** Enforce Two-Tier Cryptographic `TypedHole` verification (non-cryptographic `resolved_by` NEVER discharges `pi_TRACE` red flags; any bundle carrying `TypedHole`s requires cryptographic `approval.json` with `resolved_by == reviewer_id`); enforce `INVALID_DECLARED_WINDOW` + unwindowed `WINDOW_TRUNCATION_OMISSION` with safe inverted-window account resolution; enforce exact `PAIRED` currency parity (`2x` SQL row parity), mandatory `compiled_at_utc` + `max(compiled_at, sth_timestamp)` 30-day SLA, `SQL_SET_INTERSECT_OMISSION` + RFC 3986 URI percent-encoding, 1:1 EVM `(chain_id, block_number, tx_index, log_index)` replay protection + amount-free `pacs.002`, `DUPLICATE_RESERVE_HOLDING_ID` + `REDEMPTION_CURRENCY_MISMATCH`, unified Stratum-`S0` `decode_safe_xml_text` across FinCEN/goAML/ISO 20022, `TRAVEL_RULE_UNMAPPED_CURRENCY`, and `314(b)` typology/responder checks.
- **Rejected Alternatives:** Treating proposer-supplied `TypedHole.resolved_by` as advisory metadata (defeats `SR 26-2` independent MLRO sign-off) or patching XXE regexes independently per XML parser.
- **Sacrifice:** Bundles carrying resolved `TypedHole`s can no longer verify without a matching cryptographic `approval.json` envelope (`rev >= 2`).
- **Condition for Revisiting:** Revisit if a future `argus-pc-sar-v2.0` embeds per-hole detached MLRO COSE signatures inside `manifest.json`.

---

## ADR-017: Sidecar/MCP PQC SCITT Continuity, Crash-Safe Enclave/Log & 3 a.m. Zero-PII Telemetry

- **Status:** Accepted & Enforced (`M310`, `J33`, `tests/test_v29_frontier_closure.py`, `argus_verify/{server,mcp_server,cli,transparency,bundle,kms,llm_adapter}.py`)
- **Context & Evidence:** Runtime and operational audits revealed silent PQC downgrade (`TransparencyLog` falling back to Ed25519 when initialized with Hybrid `ML-DSA-65`), default Sidecar witness sharing the compiler's signing key, event-loop stalls on `POST /mcp`, Host DNS-rebinding limited to `/mcp`, enclave `salts.json` written after SCITT log append (crash window), MCP `_session_traces` keyed only by `session_id` (cross-case bleed), cross-handle `JsonlFileLogStore` corruption without advisory file locks, IPv6 transitional SSRF (`6to4`, `Teredo`, NAT64 `64:ff9b::/96`, AWS IPv6 IMDS `fd00:ec2::/32`), and opaque HTTP failures lacking request IDs or zero-PII telemetry.
- **Decision:** Preserve full `AnySigner` (Hybrid `Ed25519 + ML-DSA-65` / RFC 9964 COSE `alg=-49`) on `TransparencyLog` across Sidecar, MCP, and CLI; decouple default `SCITTWitness` key from compiler/log keys; offload `POST /mcp` to `run_in_threadpool`; cache `/inspector/canary`; extend Host DNS-rebinding defense across all non-health routes when loopback-bound or `ARGUS_ALLOWED_HOSTS` is configured; persist enclave `salts.json` atomically (`O_EXCL`, `0o600`, `fsync`) via `on_salts_sealed` BEFORE `tlog.append_digest_leaf`; isolate MCP traces by `(session_id, case_id)`; add companion `.lock` advisory locking + `seek`/`truncate` rollback in `JsonlFileLogStore`; block IPv6 transitional/NAT64/AWS-IMDS SSRF + shared socket deadlines in `kms.py` and `llm_adapter.py`; and expose `X-Request-ID`, structured `error_code`, and zero-PII `_RuntimeTelemetry` on `GET /v1/telemetry/runtime` & `GET /health` (`bsa_tipping_off_redacted=True`).
- **Rejected Alternatives:** Emitting raw request paths or case IDs into telemetry logs (violates `31 U.S.C. § 5318(g)(2)` tipping-off law) or adding external Prometheus/OpenTelemetry packages (violates 4-dep purity).
- **Sacrifice:** Cross-process concurrent writers to a shared JSONL transparency log serialize on a sibling `.lock` file.
- **Condition for Revisiting:** Revisit if multi-replica Sidecar deployments introduce a dedicated external RFC 9162 witness-backed log backend.

---

## ADR-018: Ratcheted `MAX_FUNCTION_LOC = 600`, 18x Faster Static Invariants & Single-Build Wheel-to-OCI Promotion with Exercised Rollback

- **Status:** Accepted & Enforced (`scripts/{pre_commit_guard,generate_sbom,verify_deployment}.py`, `Dockerfile`, `.github/workflows/{test,release-and-deploy}.yml`, `tests/{test_architecture_invariants,test_layer7_release_sovereignty}.py`)
- **Context & Evidence:** Decomposition of `settlement_anchor.py::prove_upstream_settlement_completeness` (`803 -> ~125 LOC`), `ui/view_model.py::build_inspector_view_model` (`748 -> ~165 LOC`), and `cli.py::build_parser` (`617 -> ~35 LOC`) satisfied `ADR-014`'s tightening trigger. Meanwhile `tests/test_architecture_invariants.py` took `42.16s` due to full-module reparsing per mutant (`22.26s`), `Dockerfile` rebuilt a fresh wheel instead of promoting the SLSA-attested reproducible wheel, `release-and-deploy.yml` rebuilt OCI images twice without separated exposure or automated rollback, and release provenance defaulted to classical Ed25519 SCITT logs.
- **Decision:** (1) Ratchet `MAX_FUNCTION_LOC = 600` (`0` exemptions) across `scripts/pre_commit_guard.py` and `tests/test_architecture_invariants.py`; (2) Cache parsed package ASTs and parse top-level AST slices per mutant (cutting `test_all_compliance_mutants_statically_competent` from `22.26s` to `1.18s`, `18.9x` faster) while adding a negative `SyntaxError` self-test; (3) Promote the exact SLSA-attested wheel via BuildKit `wheel-builder` context + `ARG EXPECTED_WHEEL_SHA256` verification in `Dockerfile`, eliminate duplicate OCI rebuilds via tag-and-push of the loopback-verified image, gate release on CI status (`verify-ci-gate`), separate rollout from production exposure (`expose_production`), add `rollback_to_image` + automatic `PRIOR_IMAGE` rollback + re-probe on failure, upgrade release SCITT logs to Hybrid `Ed25519 + ML-DSA-65` (`alg=-49`), and prove rollback via a live loopback fault-injected Uvicorn drill (`execute_verified_rollout_with_rollback`).
- **Rejected Alternatives:** Running duplicate `docker/build-push-action` invocations (breaks build-once/verify-exact-digest provenance) or treating rollback as an untested manual runbook.
- **Sacrifice:** Release image builds require passing `EXPECTED_WHEEL_SHA256` when promoting a prebuilt wheel context, and CI enforces the stricter `600`-LOC ceiling on every new function.
- **Condition for Revisiting:** Revisit tightening `MAX_FUNCTION_LOC` to `450` LOC once remaining `500`–`590` LOC orchestrators are further decomposed.

---

## ADR-019: System-of-Truth Crash-Consistent Enclave Commit Protocol, Idempotency Algebra, $O(\log N)$ Merkle Frontier & Cross-Process Witness Monotonicity

- **Status:** Accepted & Enforced (`M311`–`M318`, `tests/test_v30_system_of_truth_durability.py`, `argus_verify/{canonical,transparency,federation,queue_completeness,selective_disclosure,bundle,dossier,longitudinal,replay,policy_compiler,kms,server,mcp_server,cli,ui/view_model}.py`)
- **Context & Evidence:** Six live failure-injection probes against `HEAD` (`72e671a`) exposed backend system-of-truth gaps: (1) HTTP `/v1/*` routes accepted duplicate JSON keys and binary IEEE-754 floats (`HTTP 200`), and bare `json.loads` calls remained in persistence/boundary modules; (2) retrying `compile_signed_bundle` with identical `(compiled_at_utc, payload)` appended a second SCITT leaf and silently overwrote `<bundle_id>.salts.json`, destroying leaf `#0`'s selective disclosure salts; (3) Sidecar `POST /v1/compile` wrote `0` `.zip` files to `bundle_store_dir` (`HTTP 404` after restart), `/v1/approve` appended to SCITT *before* persisting rev-2 salts and rejected `scitt_quorum_b64` (`HTTP 422`); (4) `POST /v1/transparency/append` accepted forged `argus-audit-receipt-v1.1` leaves and unkeyed `prove_alert_queue_completeness` + `MCP argus_replay_cohort` certified dummy `"AAAA"` compiler signatures as `VERIFIED`; (5) two `SCITTWitness` processes sharing `witness_state.json` cosigned an equivocating `3 -> 2` rollback, while torn `JsonlFileLogStore` tails wedged permanently with `fsync=False` default; and (6) `TransparencyLog` suffered $O(N^2)$ append scaling (`8,379 ms` for `1,600` leaves).
- **Decision:** (1) Consolidate crash-consistent `atomic_write_bytes`, `atomic_write_secret_bytes` (`0o600` + `fsync` + POSIX parent-dir `fsync` + `os.link`/`O_EXCL` write-once), and bounded jittered `cross_process_file_lock` in Stratum `S0` (`canonical.py`); (2) Upgrade `TransparencyLog` to an $O(\log N)$ cached dyadic interior-node RFC 9162 Merkle tree (DRT-proven bit-identical to `compute_merkle_root`, `36x` faster on `1,600` appends), default `JsonlFileLogStore(fsync=True)`, and add STH-verified anti-rollback `recover_torn_tail` (`argus verify --recover-log-tail`); (3) Enforce cross-process locked disk reload on `SCITTWitness.cosign_sth`, fail-closed `COMPILER` signature verification in `prove_alert_queue_completeness` + `HTTP 403 FORGED_AUDIT_RECEIPT_REJECTED` on `/v1/transparency/append`, single-read TOCTOU-free `.zip` verification, manifest-last atomic C2SP/MRM dossier exports, and `0o600` refuse-overwrite `argus keygen`; (4) Enforce Stratum-`S0` `loads_strict_json` across HTTP `/v1/*` (`HTTP 400 STRICT_JSON_VIOLATION`), write-once `CustodianSaltConflictError` (`HTTP 409`), disk-backed `Idempotency-Key` journal + per-bundle supersession CAS (`HTTP 409 BUNDLE_ALREADY_SUPERSEDED`), atomic salt-redacted `.zip` persistence in `InspectorBundleStore` for cold-restart convergence, `on_salts_sealed` pre-SCITT sealing on `/v1/approve`, bounded compute backpressure (`HTTP 503 COMPUTE_BACKPRESSURE` + `Retry-After: 1`), and zero-PII catch-all `KMSError`/`TransparencyError` HTTP 503 envelopes. Untracked legacy `v1.0.0` `outputs/` and `results/` artifacts remain explicitly outside the authoritative Stratum-`S0` boundary.
- **Rejected Alternatives:** Replacing plain JCS JSONL + `.zip` artifacts with an embedded SQLite state engine (breaks air-gapped C2SP static inspectability and Azure NFS lock semantics) or silently auto-truncating torn JSONL tails on startup (risks undetected SCITT rollback equivocation).
- **Sacrifice:** Durable `JsonlFileLogStore` defaults to `fsync=True`, HTTP `/v1/*` rejects non-canonical duplicate keys and IEEE-754 floats, and `prove_alert_queue_completeness` requires `compiler_public_key_pem` or `trust_root` unless `allow_unverified_compiler_signatures=True` is explicitly opted in.
- **Condition for Revisiting:** Revisit if multi-replica active-active Sidecar deployments adopt a Raft/Spanner-backed remote C2SP `tlog-tiles` log backend instead of single-writer/advisory-locked local volumes.

### ADR-020: Crash-Convergent Enclave WAL, C2SP `VerifiableSupersessionIndex` & Legal-Hold-Gated Crypto-Shredding (`M319`–`M326`, `J34`)
- **Status:** Accepted & Enforced (`test_v30_system_of_truth_durability.py`, `verify_e2e_journeys.py::J34`, `mutation_gate.py::M319..M326`)
- **Context:** Empirical failure injection on `0af9e0f` reproduced four remaining split-authority seams: (1) a process crash after `<bundle_id>.salts.json` + SCITT append and before `.zip`/journal commit permanently wedged `Idempotency-Key` retries with `HTTP 409 CUSTODIAN_SALT_CONFLICT`; (2) concurrent Sidecar workers booted before peer writes failed to observe each other's committed idempotency entries, `rev 1 -> rev 2` supersessions, or in-place approvals; (3) `audit_receipt.json` lacked zero-PII revision lineage and C2SP tiles lacked a signed supersession index, enabling offline stale-revision presentation and rejecting rotated `InstitutionalTrustRoot` `COMPILER` receipts on `/v1/transparency/append`; and (4) custodian `.salts.json` files had no 5-year BSA/EU AMLR retention floor (`31 CFR § 1010.430` / `Reg (EU) 2024/1624` Art. 76–77), signed `LegalHoldRecord` guard, or verifiable post-retention crypto-shredding certificate.
- **Decision:**
  1. Derive deterministic enclave idempotency `salt_seed = HMAC-SHA256(K_enclave, "argus.sd.idem_seed.v1" || ...)` + claim-verified existing-salt recovery + write-ahead `PREPARED -> COMMITTED` journal intents + opt-in cross-process `JsonlFileLogStore.append_entry_idempotent` (`deduplicate_identical_leaf=True`), plus $O(\Delta)$ cross-process byte-offset journal/supersession sync and `InspectorBundleStore` disk stat freshness checks.
  2. Commit zero-PII `revision_number`, `parent_bundle_digest`, and `supersedes_bundle_id` inside `argus-audit-receipt-v1.1` (cross-checked against `manifest.json`), publish an STH-bound signed `VerifiableSupersessionIndex` (`supersession_index.json` pinned in C2SP `tile_manifest.json`) enforced fail-closed in `verify_bundle_zip` / `verify_c2sp_tile_inclusion` / CLI `--supersession-index`, and honor server-configured or `GOVERNANCE_ROOT`-signed `InstitutionalTrustRoot` rotated `COMPILER` keys on `/v1/transparency/append`.
  3. Add pure-stdlib Stratum-`S0` `CustodianVaultManager` (`1,825`-day statutory floor, signed `LegalHoldRecord`, wall-clock anti-manipulation guard, fail-closed `PrematureCryptoShredError`), zero-overwrite + `fsync` + `unlink` post-retention salt destruction emitting SCITT-anchorable zero-PII `CryptoShreddingCertificate`, `/v1/vault/{legal-hold,shred,verify-shred}`, and `HTTP 410 CUSTODIAN_SALTS_CRYPTO_SHREDDED` on `/v1/disclose` while keeping historical SCITT Merkle trees unbroken.
- **Condition for Revisiting:** Revisit if hardware HSM/KMS per-bundle key-wrapping (envelope KEK deletion) replaces local encrypted-volume zero-overwrite for physical flash sanitization.
