# Changelog (`argus-verify`)

All notable engineering milestones for `argus-verify` are documented here.
The package and wire protocol maintain backward-compatible SemVer **`1.1.0`** (`argus-pc-sar-v1.1`) across the **v2.0 8-Layer Architecture Release** to honor the 400-day wire-compatibility guarantee.

---

## [v2.0 Release Lock — Layer 7: Proving the Prover] — 2026-11-30

### Added
- **Zero-Burn `$0.00/mo` Azure Always Free IaC (`infra/azure/`):** Added `main.bicep` (`Microsoft.Web/staticSites@2023-12-01` Free SKU with validated `@allowed` SWA regions, `Microsoft.App/managedEnvironments@2024-03-01` with `appLogsConfiguration` omitted per live ARM `2024-03-01` preflight and explicit `'Consumption'` profile, `Microsoft.App/containerApps@2024-03-01` with `activeRevisionsMode: 'Single'`, `minReplicas: 0`, `maxReplicas: 1`, `0.25 vCPU / 0.5 GiB`, `allowInsecure: false`, `@secure()` `secretRef` keys/tokens/optional GHCR pull auth, `ghcr.io` default pull with zero ACR, conditional `$1.00/mo` `Microsoft.Consumption/budgets@2023-05-01`, and opt-in `enableCosmosFreeTier = false`), `main.bicepparam.example`, and `argv`-clean PowerShell `deploy.ps1` (owner-ACL temporary parameter file deleted in `finally`, zero local Node/npm).
- **Unified CycloneDX `1.6` `SBOM + CBOM` & Cross-OS Reproducible Wheel Builder (`scripts/generate_sbom.py`, `sbom.cdx.json`):** Pure-stdlib generator cataloging all `4` core runtime wheels (`pkg:pypi/...`) and all `5` cryptographic primitives (`Ed25519`, `SHA-256` with `19` `argus.*` domains, `SHA-384`, `HMAC-SHA256`, `COSE_Sign1`) with NIST post-quantum `nistQuantumSecurityLevel` ratings (`0`, `2`, `4`, `2`, `0`), plus isolated-temp `SOURCE_DATE_EPOCH` bit-reproducible wheel builds.
- **Typed Live/Loopback Deployment & IaC Verifier (`scripts/verify_deployment.py`):** Pure-stdlib verifier auditing Bicep FinOps, Dockerfile hardening, and live HTTP/HTTPS sidecar & SWA targets (W3C CSP3 + Trusted Types `'none'`, `Cache-Control: no-store`, live `sha384` SRI byte-hash matching, 3 contrastive cases, `/md` Spotlighting + `CaMeL`, `/llms.txt`, RFC 9110 `Accept` negotiation, `401`, `403`, `413`, and `0` salt/key leakage).
- **SLSA v1.0 Keyless Sigstore CI/CD (`.github/workflows/release-and-deploy.yml`):** Keyless OIDC `actions/attest-build-provenance@v4` + `actions/attest-sbom@v4` for reproducible wheels and hardened GHCR OCI images, plus zero-Node Azure SWA upload (`skip_app_build: true`) and secretless OIDC Azure Container Apps CD.
- **Layer-7 Verification & Governance:** Added `tests/test_layer7_release_sovereignty.py`, `14` compliance mutants (`M141`–`M154` -> `154 / 154` total), `SECURITY.md`, and `CHANGELOG.md`.

### Changed & Hardened
- **`Dockerfile` & `.dockerignore`:** Multi-stage build pinned to verified multi-arch `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`, non-root `USER appuser` (`1000:1000`), `--read-only` rootfs compatibility (`HOME=/tmp`, `TMPDIR=/tmp`), pure-Python `HEALTHCHECK` (removing `curl`), OCI labels, `--timeout-keep-alive 5`, `--limit-max-requests 10000`, and loopback-default `--forwarded-allow-ips="${ARGUS_FORWARDED_ALLOW_IPS:-127.0.0.1}"` (closing wildcard `'*'` proxy-header spoofing).
- **`pyproject.toml`:** Updated `[build-system].requires` to `["setuptools>=70.1"]` and excluded `benchmarks.harbor*` from wheel discovery (eliminating 77 Harbor task-container files and Windows `MAX_PATH` build overflows while retaining `argus-verify benchmark` and `benchmarks.finbench_rlvr`).
- **`scripts/pre_commit_guard.py`:** Extended strict `LF` and secret scanning to `.bicep`, `.bicepparam`, `.ps1`, `.example`, and Azure storage `AccountKey=` secrets.
- **`argus_verify/ui/showcase.py`:** Added explicit `/inspector` -> `/inspector/index.html` SWA route rewrite (`staticwebapp.config.json <= 20,480` bytes).
- **Documentation Sync:** Reconciled `README.md`, `SPEC.md` (`§8e` & `§9`), `FEATURE_MAP.md` (Layer 7), and `CLAUDE.md` (`--cov-fail-under=90.0`).

### Removed
- Retired legacy v1.1 `render.yaml` blueprint.

---

## [Layers 0–6 — Core Kernel, SQL Proofs, COSE SCITT, DX, Engine 2 RLVR & Dual-Surface Inspector] — 2026-11

- **Layer 6 (`argus_verify/ui/`, `DESIGN.md`, `server.py`):** Zero-build Archival Swiss-Ledger Glass Proof Inspector, W3C `SubtleCrypto` `Ed25519` browser re-verification under `trusted-types 'none'` + `sha384` SRI, OWASP `LLM01:2025` `CaMeL` + 128-bit CSPRNG Spotlighting `/md`, poison-proof `/llms.txt`, Azure SWA exporter (`argus demo --export-ui`), Pure-ASGI hardened perimeter (`10 MiB` `413`, RFC 9112 `TE-CL`/`CL-CL` `400`, `Sec-Fetch-Site` `403`, constant-time bearer `401`), `6` `UI-SIDE-DRT` theorems, and `M117`–`M140`.
- **Layer 5 (`benchmarks/finbench_rlvr.py`, `benchmarks/harbor/`):** Anti-Dieselgate `FinBench-AML-Verify` RLVR (`6 x 4`-alert contrastive `TauForge` quartets, `KernelGuard` HMAC-SHA256 seed randomization defeating all `9` reward-hacking baselines `< 0.25` while blind solver scores `1.0000`), zero-leak multi-stage `Harbor v1.4` tasks, `SH9` 3-tier down-tiering ablation, `5.07M`-row Kaggle `HI-Small` `benign_ego_laundering_edge_overlap == 0` proof, `5` `RLVR-DRT` theorems, and `M101`–`M116`.
- **Layer 4 (`__init__.py`, `cli.py`, `demo.py`, `llm_adapter.py`, `pre_commit_guard.py`):** 5 visible MECE CLI verbs (`< 150 ms` `--help`, `14` hidden 400-day aliases), `<= 2.0s` zero-key `argus demo`, PEP 561/562 `< 60 ms` lazy SDK (`18`-symbol `__all__`), pure-stdlib anti-SSRF/zero-redirect `ProposerAdapter`, `archive/` purge, `Exit Code 2` pre-commit guard, dual licensing (`LICENSE` + `COMMERCIAL-LICENSE.md`), and `M85`–`M100`.
- **Layer 3 (`cose_scitt.py`, `transparency.py`, `selective_disclosure.py`, `bundle.py`, `replay.py`):** `<200`-LOC pure-stdlib RFC 8949/9052/9942/9943 `COSE_Sign1` SCITT receipts, PKWARE `[0..EOF]` hardened deterministic `.zip` (`CVE-2025-8291`), `31 U.S.C. § 5318(g)(2)` zero-salt `/v1/compile` + enclave `/v1/disclose`, `<2`-hr shadow replay + MLRO override flywheel, `5` `CBOR-COSE-ZIP-DRT` theorems, and `M61`–`M84`.
- **Layer 2 (`sql_proof.py`):** Pure-Python SQL lexer/AST, 5-layer read-only SQLite sandbox, 6 shadow counter-query provers, Ed25519 `SQLCompletenessCertificate`, `SQL-DRT` theorems, and `M41`–`M60`.
- **Layers 0–1 (`canonical.py`, `crypto.py`, `ledger.py`, `policy.py`, `policy_compiler.py`, `smt_policy.py`, `claim_ir.py`, `completeness.py`, `prose_ast.py`, `verifier.py`, `repair.py`, `fincen_xml.py`, `reconciliation.py`, `adapters/`):** 4-dep pure-Python core, exact `Decimal` bi-temporal ledger with conserved reversals & FX, 6-decimal `GENIUS Act` (`Pub. L. 119-27`) rails, ISO 20022 / Proposed FDIC Part 375 3-way FBO reconciliation, FinCEN SAR XML 2.0, Zero-Token Policy-Compiler, optional `[smt]` `QF_LIA` Z3 engine with `Cedar-DRT` isomorphism, `ClaimIR` + $\square_{\text{MLRO}}$ `TypedHoles`, UTS #39 Unicode & 3-frame prose auditing, `ACID` stateful PBT, and `M01`–`M40`.
