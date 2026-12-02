# `FEATURE_MAP.md` — `argus-verify` v2.1 Topological Layer & Module Map

> Authoritative map of every active module in `argus-verify` ordered by topological dependency layer (`Layers 0–7` + v2.1 Three Survival Pillars). See [SPEC.md](SPEC.md) for wire protocols, domain-separation prefixes, and the Clause-to-Proof Statutory Traceability Matrix.

---

## Compositional 5-Morphism Proof Chain

```text
External Rails (camt.053 / pacs.008 / pacs.004 / Fedwire IMAD / EVM EIP-2718 MPT)
       │
  [pi_SETTLE]
       ▼
Warehouse ──[pi_SQL]──> CanonicalLedger ──[pi_Z3]──> Bidirectional Disposition
                                                              │
RFC 9942 COSE SCITT .zip <──[pi_COSE]── ClaimIR + TypedHoles + FinCEN XML <──[pi_IR]──┘
```

---

## Layer 0 — Canonical Arithmetic, Bi-Temporal Multi-Currency Ledger, FinCEN XML & Financial Rails

| Module | Role & Key Public Entrypoints | Cryptographic / Standards Anchor | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `argus_verify/canonical.py` | Float-forbidding RFC 8785 JCS (`canonical_json`, `canonical_digest`), NUL-delimited `domain_sha256`, dynamic-precision `exact_sum`, pure-stdlib monotonic RFC 9562 `uuid7` / `uuid7_from_digest`. | `RFC 8785`, `RFC 9562 §6.2` | `tests/test_canonical_and_ledger.py` |
| `argus_verify/crypto.py` | RFC 8032 Ed25519 `Ed25519Signer`, KMS/HSM `Signer` protocol, domain-separated `verify_ed25519_signature`, raw COSE byte verifier `verify_ed25519_raw_bytes`. | `RFC 8032`, `argus.ed25519.v1` | `tests/test_crypto_and_bundles.py` |
| `argus_verify/ledger.py` | `CanonicalLedger`, exact/partial reversal conservation (`net_amount`), paired/single-row conserved `FX_CONVERSION`, 6-decimal `GENIUS Act` rails, bi-temporal `as_of()` / `owners_at()` / `active_relationships_in_window()`, SQL parity binding. | `argus.ledger.snapshot.v1`, `GENIUS Act Pub. L. 119-27` | `tests/test_canonical_and_ledger.py`, `tests/test_acid_bank_stateful_pbt.py` |
| `argus_verify/fincen_xml.py` | FinCEN BSA E-Filing SAR XML Schema 2.0 compiler & XXE-safe validator (`compile_fincen_sar_xml`, `validate_fincen_sar_xml`, `fincen_whole_dollar_ceiling`). | `FinCEN SARX 2.0`, `91 FR 18704` | `tests/test_fincen_xml.py` |
| `argus_verify/reconciliation.py` | 3-way custodial FBO (`PROPOSED_FDIC_12_CFR_PART_375_FBO`) & `GENIUS Act` 1:1 reserve (`GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE`) reconciler (`reconcile_custodial_fbo`, `verify_fbo_attestation`). | `89 FR 80135`, `12 CFR Part 15`, `argus.fbo.reconciliation.v1` | `tests/test_iso20022_and_fbo_reconciliation.py` |
| `argus_verify/adapters/csv_intake.py` | 400-day forward-compatible canonical CSV loader (`load_canonical_csv_dir`, `load_canonical_csv_bytes`) with `50 MB` / `250k`-row / `4,096`-char DoS guards. | Additive schema tolerance | `tests/test_canonical_and_ledger.py` |
| `argus_verify/adapters/iso20022.py` | XXE-safe `parse_iso20022_pacs008` and `parse_iso20022_camt053` with `OPBD + CRDT - DBIT == CLBD` balance conservation and dynamic `valid_from`. | `ISO 20022 pacs.008 / camt.053` | `tests/test_iso20022_and_fbo_reconciliation.py` |
| `argus_verify/adapters/amlworld.py` | Bounded-RAM (`~171 MB` RSS on 5.07M rows) streaming IBM AMLworld slicer (`stream_extract_amlworld_cases`), zero benign-laundering overlap, synthetic suite generator. | 8 AMLworld topologies | `tests/test_amlworld_streaming_slicer.py` |

---

## Layer 1 — Zero-Token Policy-Compiler, Bidirectional Z3 SMT, `ClaimIR` ($\square_{\text{MLRO}}$) & Semantic Prose

| Module | Role & Key Public Entrypoints | Cryptographic / Standards Anchor | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `argus_verify/proposer.py` | Untrusted `ProposedInvestigation` Pydantic v2 schema (`extra="forbid"`), 8 discriminated `FactualClaim` types, `AgentDelegation` (`AI-Agent-ID`), `AnalystInterpretation`. | Proposer-Verifier boundary | `tests/test_proposer_verifier.py` |
| `argus_verify/policy.py` | Pure-Python `BankPolicyPack` AST, bounded recursive-descent `parse_policy_expr` (zero `eval`), 17-currency FX scaling, FIFO rapid pass-through conservation, exact oracle `evaluate_policy_pack_exact`. | `argus.policy.pack.v1`, `31 CFR § 1020.320` | `tests/test_policy_dsl_and_smt.py`, `tests/test_cedar_drt_and_claim_ir_theorems.py` |
| `argus_verify/policy_compiler.py` | Zero-Token SOP Policy-Compiler (`compile_policy_from_json`, `compile_policy_from_csv`, `compile_policy_from_yaml`, `compile_sop_policy`) with atomic Z3 static audit & regression diff. | `$0.00` runtime tokens | `tests/test_claim_ir_and_policy_compiler.py` |
| `argus_verify/smt_policy.py` | Optional `[smt]` `10^10`-scaled `QF_LIA` Z3 engine (`verify_policy_pack_smt`, `check_policy_regression_smt`, `verify_proposal_with_policy_smt`), 3-tier lattice, exact MUS, 0-1 UBO witness, fail-closed `rlimit`/`timeout`. | `31 U.S.C. § 5324`, `Cedar-DRT` | `tests/test_policy_dsl_and_smt.py`, `tests/test_cedar_drt_and_claim_ir_theorems.py` |
| `argus_verify/claim_ir.py` | Hallucination-impossible `ClaimIR`, Cyrus Omar `TypedHole` ($\square_{\text{MLRO}}$), `StructuredExclusion`, deterministic compiler `compile_claim_ir_to_proposal`. | `RLVR` vs. `RLSF` boundary | `tests/test_claim_ir_and_policy_compiler.py`, `tests/test_cedar_drt_and_claim_ir_theorems.py` |
| `argus_verify/completeness.py` | Anti-cherry-picking `check_material_completeness`, fail-closed `10,000`-expansion layering search, bidirectional `verify_disposition_claims_and_counterfactuals`. | `31 CFR § 1020.320` | `tests/test_completeness_and_counterfactual.py` |
| `argus_verify/prose_ast.py` | UTS #39 Unicode smuggling defense (`Cf`/Tag/Variation-Selector/confusables), 3-frame directional attribution, spelled numbers, `compile_grounded_prose`. | `UTS #39`, `31 CFR Ch. V` | `tests/test_prose_ast_and_repair.py` |
| `argus_verify/verifier.py` | Main zero-LLM verification orchestrator (`verify_investigation`, `VerificationPolicy`, `VerificationResult`). | `SR 26-2` Footnote 3 | `tests/test_proposer_verifier.py`, `tests/test_claim_ir_and_policy_compiler.py` |
| `argus_verify/repair.py` | Bounded self-healing loop (`verify_and_repair`, `max_retries=3`), `build_repair_feedback`, directive-driven `apply_deterministic_repair_directives`. | Bounded MUS repair | `tests/test_prose_ast_and_repair.py` |

---

## Layer 2 — Compositional SQL-to-Ledger Completeness Prover ($\pi_{\text{SQL}}$)

| Module | Role & Key Public Entrypoints | Cryptographic / Standards Anchor | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `argus_verify/sql_proof.py` | Pure-Python SQL lexer/AST, 5-layer read-only SQLite sandbox (`?mode=ro`, `query_only`, `DEFENSIVE`, C-level authorizer, VDBE step cap), 6 shadow counter-query provers (`LIMIT`, join chasm/fan-out, float drift, 3VL `NULL`, `DISTINCT`/`HAVING`, `"Clean Too Good"`), Ed25519 `SQLCompletenessCertificate`, relational oracle `evaluate_relational_spec_exact`. | `argus.sql.proof.v1`, `argus.sql.resultset.v1`, `SQL-DRT` | `tests/test_sql_proof.py`, `tests/test_sql_drt_theorems.py` |
| `argus_verify/settlement_anchor.py` | Pure-Python 4-way external multi-rail settlement prover (`pi_SETTLE`): Ethereum Keccak-256 (`0x01` pad), canonical RLP, `EIP-2718` Receipt MPT (`receiptsRoot`) `ERC-20 Transfer` verifier, Fedwire 22-char `IMAD`/`OMAD` sequence continuity (`audit_fedwire_imad_continuity`), ISO 20022 `camt.053`/`pacs.008`/`pacs.004` return-mislabeling & ETL-drop prover (`prove_upstream_settlement_completeness`), Ed25519/Hybrid `SettlementAnchorCertificate`. | `argus.settlement.anchor.v1`, `argus.settlement.anchor.sig.v1`, `EIP-2718`, `ISO 20022` | `tests/test_v21_claim_ir_settlement_canary_ui.py` |
| `argus_verify/canary.py` | Dual-sided operational false-rejection & adversarial canary telemetry gate (`run_canary_evaluation`, `wilson_score_interval`): 64 live cases across 10 slices (benign messy KYC diacritics/multi-script, US postal homonyms, FinCEN Form 111 citations, ClaimIR compilations, paired adversaries & `pi_SETTLE` attacks) enforcing `FP == 0 & FN == 0` with 95%/99% Wilson Score CIs. | `argus.canary.telemetry.v1` | `tests/test_v21_claim_ir_settlement_canary_ui.py` |

---

## Layer 3 — Sovereign Non-Repudiation ($\pi_{\text{COSE}}$), Tipping-Off Isolation & `<2`-Hr Shadow Replay

| Module | Role & Key Public Entrypoints | Cryptographic / Standards Anchor | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `argus_verify/cose_scitt.py` | `<200`-LOC pure-stdlib RFC 8949 Core Deterministic CBOR + RFC 9052 `COSE_Sign1` (`EdDSA -8`) + RFC 9942 VDS `1` receipts + RFC 9943 `394` Transparent Statements. | `RFC 8949`, `RFC 9052`, `RFC 9942`, `RFC 9943` | `tests/test_cose_scitt_and_replay.py`, `tests/test_layer3_drt_theorems.py` |
| `argus_verify/transparency.py` | RFC 9162 `0x00`/`0x01` Merkle tree, inclusion & consistency proofs, crash-safe $O(1)$ `JsonlFileLogStore` (`verify_disk_integrity`), `.cose` + `.json` dual receipt verification. | `RFC 9162`, `argus.scitt.sth.v1` | `tests/test_scitt_transparency_and_disclosure.py`, `tests/test_cose_scitt_and_replay.py` |
| `argus_verify/selective_disclosure.py` | 256-bit salted HMAC-SHA256 `SaltedClaimTree`, bound `total_committed_fields`, duplicate disclosure & split-brain rejection (`create_selective_disclosure`, `verify_selective_disclosure`). | `31 U.S.C. § 5318(g)(2)`, `argus.sd.field.v1` | `tests/test_scitt_transparency_and_disclosure.py`, `tests/test_cose_scitt_and_replay.py` |
| `argus_verify/bundle.py` | Hardened bit-deterministic `.zip` compiler/verifier (`compile_signed_bundle`, `write_bundle_zip`, `read_hardened_bundle_zip`, `verify_bundle_zip`, `add_approval_to_bundle_zip`, `resolve_typed_holes_and_reseal`) with PKWARE `[0..EOF]` framing, ZIP-bomb caps, bi-temporal `knowledge_cutoff_utc` snapshot sealing, Hybrid `Ed25519 + ML-DSA-65` support, embedded full ledger + `policy_pack.json`, and MLRO independence. | `CVE-2025-8291`, `FIPS 204`, `argus.bundle.payload.v1` | `tests/test_crypto_and_bundles.py`, `tests/test_cose_scitt_and_replay.py`, `tests/test_layer3_drt_theorems.py`, `tests/test_frontier_closure_d1_d13.py` |
| `argus_verify/server.py` | Optional `[sidecar]` stateless FastAPI server (`create_sidecar_app`) with zero-salt-leak `/v1/compile`, enclave zero-salt-transit `/v1/disclose`, `/v1/sql/audit`, `/v1/replay`, `knowledge_cutoff_utc` parity, and persistent env key/log bindings. | `31 U.S.C. § 5318(g)(2)` | `tests/test_amlworld_cli_sidecar.py`, `tests/test_cose_scitt_and_replay.py`, `tests/test_frontier_closure_d1_d13.py` |
| `argus_verify/replay.py` | Read-only `<2`-hr historical cohort shadow auditor (`replay_historical_cohort`, `load_historical_cohort_csv`), signed MLRO override exporter (`export_mlro_override_fixture`), and live regression runner (`replay_override_fixtures`). | `argus.replay.report.v1`, `argus.replay.override.v1` | `tests/test_cose_scitt_and_replay.py` |

---

## Layer 4 — Developer Experience, 5-Verb CLI, PEP 562 SDK, Swappable Adapter & Governance

| Module / File | Role & Key Public Entrypoints | Invariant / Gate | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `argus_verify/__init__.py` + `argus_verify/py.typed` | PEP 561 typed marker + curated `18`-symbol `__all__` + PEP 562 lazy `__getattr__` (`< 60 ms` cold import, `215+` lazy exports) + 5-line primary SDK (`verify`, `audit_sql`, `compile_policy`, `seal`, `replay`). | `0` eager submodules on import (`M92`) | `tests/test_layer4_cli_sdk_demo_adapter.py` |
| `argus_verify/cli.py` | 5 visible MECE verbs (`demo`, `verify`, `audit-sql`, `replay`, `serve`), `--schema`, `--version`, positional `verify <file>` auto-detect, bounded `-` stdin, structured `rc=2` errors, + 14 hidden 400-day aliases. | `< 150 ms` `--help`, zero legacy leak, fail-closed `rc=1/2` (`M87`–`M89`, `M97`–`M98`) | `tests/test_layer4_cli_sdk_demo_adapter.py`, `tests/test_amlworld_cli_sidecar.py` |
| `argus_verify/demo.py` | `<= 2.0s` zero-key live 4-Morphism showcase (`run_demo`, `DemoReport`, `DemoIntegrityError`) running SQLite + Z3/Exact + `ClaimIR` + `TypedHole` ($\square_{\text{MLRO}}$) + FinCEN XML 2.0 + COSE SCITT + `unsigned_payload.exe` tamper check. | Zero canned strings; works with & without Z3 (`M85`–`M86`, `M99`) | `tests/test_layer4_cli_sdk_demo_adapter.py` |
| `argus_verify/llm_adapter.py` | Pure-stdlib socket-pinned `ProposerAdapter` (`OpenAICompatibleAdapter`, `AnthropicAdapter`, `GeminiAdapter`, `OllamaAdapter`, `CallableProposerAdapter`, `propose_with_repair`). | `0` extra deps, anti-SSRF/IMDS/DNS-rebinding, zero redirects, Slowloris deadline, `<= 256 KiB`, no dup JSON keys, subject-ID binding (`M90`–`M91`, `M93`–`M96`) | `tests/test_layer4_cli_sdk_demo_adapter.py` |
| `scripts/mutation_gate.py` | Isolated in-memory `MetaPathFinder` compliance mutation gate (`M01`–`M205`, zero disk/`.pyc` writes). | `205 / 205` (`100.0%`) KILLED | `python -B scripts/mutation_gate.py` |
| `scripts/pre_commit_guard.py` + `.githooks/pre-commit` | Self-enforcing pre-commit guardrail blocking `archive/` resurrection, CRLF/CR, secrets/PEMs/`salts.json`, `unittest.mock` in `tests/`, blanket `# type: ignore`, `CLAUDE.md >= 80L`, 4-dep drift, `ruff`, and `mypy --strict`. | Deterministic `Exit Code 2` on violation (`M100`) | `tests/test_layer4_cli_sdk_demo_adapter.py` |
| `CLAUDE.md`, `LICENSE`, `COMMERCIAL-LICENSE.md` | Agent constitution (`< 80` lines), Apache-2.0 open-core license, and `tldraw`-style enterprise commercial boundary. | Open protocol + enterprise boundary | `tests/test_layer4_cli_sdk_demo_adapter.py` |

---

## Layer 5 — Anti-Dieselgate `FinBench-AML-Verify`, `Harbor` v1.4 RLVR & `TauForge` Traps (`Engine 2`)

| Module / Directory | Role & Key Public Entrypoints | Invariant / Gate | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `benchmarks/finbench_rlvr.py` | Zero-LLM-judge symmetric anti-Goodhart 4-Alert Contrastive Quartet RLVR environment (`KernelGuardDeriver`, `generate_tauforge_episode`, `solve_harbor_workspace_blind`, `discover_outbound_layering_chain`, sandboxed `_execute_agent_sql_rows`, `score_single_alert`, `score_rlvr_episode`, `run_finbench_baseline_comparison`, `run_sh9_down_tiering_ablation`, `evaluate_proposer_adapter_on_finbench`, `bootstrap_harbor_workspace`, `grade_harbor_workspace`, `materialize_harbor_suite`) with bit-identical Z3 & 4-dep isomorphism. | All 9 reward hackers `< 0.25` (incl. `split_hedge_guesser=0.1231`, `cite_all_kitchen_sink=0.0150`), `limit_50_lazy_agent == 0.0`, `seed42_memorizer_held_out == 0.0`, blind `honest_4_morphism_solver == 1.0000`, `SH9` 3-tier `0.0%` leakage (`M101`–`M107`, `M109`–`M116`) | `tests/test_layer5_rlvr_drt_theorems.py`, `tests/test_finbench_rlvr_and_anti_dieselgate.py` |
| `benchmarks/harbor/` | Air-gapped zero-leak multi-stage `Harbor` (`v1.0` + `v1.4`) RLVR task suite (`suite_manifest.json`, top-level `verify.py`, and 6 contrastive `TauForge` Hardening Trap packages with standalone blind `solution/{solve.sh, solve_oracle.py}` oracles and Stage-2 non-root `USER agent` `Dockerfile`s). | `version = "1.0"`, `schema_version = "1.4"`, `network_mode = "none"`, zero `benchmarks/`/`tests/`/seed leak, `lstat`/`S_ISREG`/`is_relative_to`, blind oracle `1.0000`, strict `LF` (`M112`–`M113`, `M116`) | `tests/test_layer5_rlvr_drt_theorems.py`, `tests/test_finbench_rlvr_and_anti_dieselgate.py` |
| `benchmarks/amlworld_benchmark.py` | Truthful IBM AMLworld + 20-class adversarial + ISO 20022/FBO/`GENIUS Act` + multi-seed `KernelGuard` sweep + stdlib `ProposerAdapter` (`SH9`) benchmark harness. | `0` tautological clean-return shortcuts, `0` `httpx`, strict `LF` JSON, fail-closed `benign_ego_laundering_edge_overlap == 0` (`M108`) | `tests/test_finbench_rlvr_and_anti_dieselgate.py`, `tests/test_amlworld_cli_sidecar.py`, `tests/test_amlworld_streaming_slicer.py` |
| `benchmarks/results/*.json` | Strict-`LF` empirical result artifacts (`adversarial_benchmark.json`, `kaggle_amlworld_benchmark.json` from 5.07M-row `HI-Small`, `finbench_rlvr_summary.json` with 10-agent quartet + 3-tier `SH9` ablation). | `0` `\r\n`, `benign_ego_laundering_edge_overlap == 0`, verified 9-baseline anti-Goodhart separation | `tests/test_finbench_rlvr_and_anti_dieselgate.py` |

---

## Layer 6 — Human & Agent Dual-Surface Glass Proof Inspector & Hardened Sidecar (`SH5`, `SH12`, `SH18`)

| Module / File | Role & Key Public Entrypoints | Invariant / Gate | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `DESIGN.md` + `argus_verify/ui/assets/{inspector.css,inspector.js}` | Machine-enforced Archival Swiss-Ledger design spec, zero-CDN stylesheet (`3` font sizes, `400`/`500` weights, `tabular-nums`, 4 non-color verdict borders, `forced-colors: active`, No-JS `:target`), and `"use strict"` bidirectional `Defractor` + native W3C `SubtleCrypto` `Ed25519` zero-trust JS re-verifier. | `0` gradients/`backdrop-filter`/CDNs/raw HTML sinks; `trusted-types 'none'` + `sha384` SRI; verified in real headless Chromium & built `.whl` | `tests/test_dual_surface_inspector.py` |
| `argus_verify/ui/security.py` | W3C CSP3 + Trusted Types `'none'` (`SIDECAR_STRICT_CSP`, `HTML_META_CSP`, `SECURITY_RESPONSE_HEADERS`), `compute_sri_sha384`, `validate_inspector_id`, `make_safe_dom_id`, `neutralize_invisible_and_bidi_controls`, `escape_html_text`, `dumps_html_safe_json`, CSPRNG `generate_spotlighting_nonce`, `sanitize_untrusted_markdown_text`, `sanitize_inline_markdown_code`, `spotlight_untrusted_text`. | `0` `unsafe-inline`, `trusted-types 'none'`, `sha384` SRI, WHATWG JSON-in-HTML, CommonMark `\\[` + `&amp;` + `\$` + `\~` + `[SLASH2]` + `![` (`M117`–`M120`, `M126`, `M129`, `M133`–`M134`, `M137`) | `tests/test_dual_surface_inspector.py`, `tests/test_layer6_ui_sidecar_drt.py` |
| `argus_verify/ui/negotiation.py` | Pure-stdlib RFC 9110 §12.5.1 `negotiate_representation` (`Accept` quality + specificity + deterministic default tie-breaking) and `estimate_markdown_tokens`. | Preserves `GET /` `*/*` -> JSON while negotiating HTML & `/md` (`M128`) | `tests/test_dual_surface_inspector.py`, `tests/test_layer6_ui_sidecar_drt.py` |
| `argus_verify/ui/spans.py` | 2-tier deterministic `Defractor` span-to-source resolver (`resolve_section_proof_spans`, `ResolvedProofSpan`, `SectionSegment`) across all 6 SAR narrative sections. | Total non-overlapping character-offset partition (`UI-SIDE-DRT` Theorem 4); 100% backward-compatible with legacy `.zip`s | `tests/test_dual_surface_inspector.py`, `tests/test_layer6_ui_sidecar_drt.py` |
| `argus_verify/ui/view_model.py` | Single-source immutable `InspectorViewModel`, 4-Morphism chain (`MorphismStepVM`), strict 4-state verdict lattice (`derive_verdict_lattice`), `CaMeL` `trusted_verdict_commitment_sha256`, public `WebCryptoEnvelopeVM`, zero-salt `SealedInspectorArtifact`, `_resolve_safe_store_zip_path`, and bounded thread-safe `InspectorBundleStore`. | Zero raw-manifest trust, `0` salts/`PRIVATE KEY` (`31 U.S.C. § 5318(g)(2)`), `lstat`/`S_ISREG`/`is_relative_to`, pinned showcase slugs (`M121`–`M123`, `M127`, `M136`, `M138`–`M139`) | `tests/test_dual_surface_inspector.py`, `tests/test_layer6_ui_sidecar_drt.py` |
| `argus_verify/ui/html_renderer.py` & `markdown_renderer.py` | Dual-surface renderers (`render_inspector_html`, `render_inspector_overview_html`, `render_openapi_docs_html`, `render_inspector_markdown`, `render_inspector_overview_markdown`, `render_llms_txt`) driven identically by `InspectorViewModel`. | Exact HTML $\leftrightarrow$ `/md` digest & verdict parity, `sha384` SRI, `_safe_relative_href` blocking `//` & `/\` (`M130`), `CaMeL` Spotlighting & poison-proof `/llms.txt` (`M140`) | `tests/test_dual_surface_inspector.py`, `tests/test_layer6_ui_sidecar_drt.py` |
| `argus_verify/ui/showcase.py` | Live-computed 3-case contrastive showcase (`build_showcase_artifacts`: `demo`, `demo-hole-open`, `demo-tampered`) and Azure Static Web Apps exporter (`export_static_inspector_bundle`, wired to `argus demo --export-ui`). | Zero canned strings; emits strict-`LF` relative HTML/MD/CSS/JS + `llms.txt` + `staticwebapp.config.json` + `manifest.json` | `tests/test_dual_surface_inspector.py` |
| `argus_verify/server.py` | Pure-ASGI `_HardenedSidecarASGIMiddleware` + Dual-Surface routes (`/`, `/docs`, `/llms.txt`, `/inspector`, `/inspector/{id}`, `/inspector/{id}/md`, `/inspector/assets/*`) + salt-free `/v1/compile` indexing. | $O(1)$-RAM `10 MiB` streaming `413` (`M124`), RFC 9112 `TE-CL`/`CL-CL` `400` (`M131`), `Sec-Fetch-Site` `403` (`M135`), SHA-256 + `hmac.compare_digest` bearer auth rejecting dup `Authorization` (`M125`, `M132`) | `tests/test_dual_surface_inspector.py`, `tests/test_amlworld_cli_sidecar.py` |

---

## Layer 7 — Zero-Burn Sovereign Cloud (`$0.00/mo`), SLSA/CBOM Supply-Chain & v2.0 Release Lock

| Module / File | Role & Key Public Entrypoints | Invariant / Gate | Primary Test Suites |
| :--- | :--- | :--- | :--- |
| `pyproject.toml`, `Dockerfile`, `.dockerignore` | PEP 639 `setuptools>=77.0.3` packaging (`license = "Apache-2.0"`, `license-files`, `0` build warnings, excluding `benchmarks.harbor*`, `4` core deps), multi-stage `@sha256:`-pinned `python:3.12-slim` image, Stage-2 Z3 + FIPS 204 `ML-DSA-65` + SRI self-test, `USER appuser` (`1000:1000`), `HOME=/tmp` & `TMPDIR=/tmp`, `--no-server-header`, loopback-default `--forwarded-allow-ips="${ARGUS_FORWARDED_ALLOW_IPS:-127.0.0.1}"`, retired `render.yaml`. | `0` floating `FROM`, `0` wildcard `'*'` proxy trust, `0` Harbor bloat, `0` PEP 639 warnings, `4` core `Requires-Dist` (`M143`, `M146`) | `tests/test_layer7_release_sovereignty.py` |
| `infra/azure/{main.bicep, main.bicepparam.example, deploy.ps1}` | Zero-burn `$0.00/mo` post-trial Azure Always Free IaC (SWA `'Free'` in `@allowed` SWA region, ACA Consumption `activeRevisionsMode: 'Single'`, `minReplicas: 0`, `maxReplicas: 1`, `appLogsConfiguration` omitted per live ARM `2024-03-01` validation, `0` ACR, `@secure()` `secretRef` keys/tokens/optional GHCR pull auth, conditional `$1.00/mo` `Microsoft.Consumption/budgets`, opt-in `enableCosmosFreeTier = false`) + PS `5.1`/`7+` `argv`-clean owner-ACL `deploy.ps1`. | `az bicep build` + live ARM `what-if` `0` errors, PS `5.1` `-DryRun` green, `$0.00/mo` idle math, zero `argv` secrets, zero local Node/npm (`M144`, `M145`, `M152`, `M153`) | `tests/test_layer7_release_sovereignty.py` |
| `argus_verify/crypto.py` (Hybrid PQC) + `scripts/generate_sbom.py` + `sbom.cdx.json` | Strongly Non-Separable NIST `FIPS 204` `HybridEd25519MLDSA65Signer` (`Q=3`, `0` extra deps), AST-locked deterministic CycloneDX `1.6` unified `SBOM + CBOM` (`4` core `pkg:pypi/...` + `6` crypto assets + `21` AST-discovered `argus.*` SHA-256 domains), cross-OS `SOURCE_DATE_EPOCH` `build_reproducible_wheel`, and self-referential `RFC 9943` SCITT (`.scitt.cose`) + `FIPS 204` Hybrid (`.pqc.json`) `seal_release_provenance` / `verify_release_provenance`. | Identical wheel SHA-256, `ML-DSA-65 Q=3`, AST domain bijection, Hypothesis SNS PQC theorem (`M141`–`M143`, `M156`–`M158`) | `tests/test_layer7_release_sovereignty.py` |
| `scripts/verify_deployment.py` & `argus_verify/ui/{security,showcase}.py` | Pure-stdlib dual-surface live/loopback HTTPS & IaC verifier (`audit_bicep_zero_burn_policy`, `audit_dockerfile_hardening_policy`, `verify_live_or_local_target`) validating CSP3 + Trusted Types `'none'`, HSTS (`max-age=63072000`), `no-store`, honest RFC 3986 base-URI live `sha384` SRI byte matching (with SWA `/assets/*` rewrites), 3 contrastive cases, `/md` Spotlighting + `CaMeL`, `/llms.txt`, `401`/`403`/`413`, and `0` salt leaks. | Fails closed on any CSP/HSTS/SRI/cache/auth/CSRF/salt/FinOps break (`M144`–`M151`, `M154`, `M155`, `M159`) | `tests/test_layer7_release_sovereignty.py` |
| `.github/workflows/{test.yml, release-and-deploy.yml}`, `SECURITY.md`, `CHANGELOG.md` | 9-job Python `3.11`–`3.14` CI matrix (`185/185` mutants) + self-referential `RFC 9943` SCITT / `FIPS 204` Hybrid release provenance + keyless OIDC Sigstore SLSA v1.0 attestations, GHCR image push, zero-Node SWA deploy (`skip_app_build: true`), OIDC ACA CD, and 400-day security/release governance docs. | `9/9` CI green, `185/185` mutants killed, verified `.scitt.cose` + `.pqc.json`, `SECURITY.md` FIPS 204 posture | `tests/test_layer7_release_sovereignty.py`, `tests/test_frontier_closure_d1_d13.py` |
