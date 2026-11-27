# Session 4 · Deliverable 3: The 18-Test Crucible Matrix (`SH1`–`SH18`), Quantitative 100-Point Verdict & Topologically Locked 8-Session Blueprint (`Sessions 5–12`)

> **Audit Date:** November 2026 (`Session 4` of 12 — Deep First-Principles Edition · Zero Application Code Modified)  
> **Governing Rubric:** [knowledge_base/synthesis/decision_rubric_whats_worth_building.md](file:///c:/Users/Pranesh/OneDrive/Music/ARGUS%20Agentic%20Graph%20Forensics%20for%20Autonomous%20AML%20Investigation%20%26%20SAR%20Generation/knowledge_base/synthesis/decision_rubric_whats_worth_building.md)  
> **Baseline Codebase Score (`argus-verify` v1.1.0):** **`65.0 / 100` + `1` Active Curable Veto (`V6`: Tautological `return _clean` Benchmark / `42.9%` [`6/14`] Source-Level Mutant Kill Rate / `15` Forensic Defects `BUG_1`–`BUG_15`)**  
> **Binding Strategic Verdict:** **`NARROW / REFOCUS`** -> Execute Granola's `50%` surface prune (`15 -> 5` MECE CLI verbs, remove the `283` Git-tracked `archive/` files [`~2.30 MB`] from `HEAD` and clear `805.64 MiB` of gitignored local `.venv`/`node_modules` debris), remediate all `15` forensic defects (`BUG_1`–`BUG_15`), restore the **`Zero-Token Policy-Compiler` (`SH13`/`T6`/`Law 24`)**, and **unify Candidate B (`argus audit-sql`) + Candidate C (`FinBench-AML-Verify` Anti-Goodhart `Harbor` RLVR) into the Compositional 4-Morphism `argus-verify` v2.0**, elevating the architecture score to **`94.5 / 100` with `0` Active Vetoes** across **Sessions 5–12** within our **`$130` solo envelope** (`$20/mo` Claude Pro + `$10/mo` separate API buffer + `$100` Azure Free Trial -> `$0.00/mo` post-trial Azure Always Free)!

---

## 0. First-Principles Architectural Unification: The 4-Morphism Compositional Proof Chain

Every failure of AI in regulated finance—whether silent `LIMIT 50` SQL truncation (`15.08`), `$0.01` reversal accounting erasure (`BUG_1`), false alert dismissal, `$5.00` defensive-SAR over-filing (`BUG_12`), hallucinated entity/OFAC narratives (`BUG_4`), or un-auditable black-box approvals (`12.05`)—is a break in a single **4-stage compositional provenance pipeline**:

$$\mathcal{W}_{\text{Warehouse}} \xrightarrow{\;\pi_{\text{SQL}}\;} \mathcal{L}_{\text{Bi-Temporal Ledger}} \xrightarrow{\;\pi_{\text{Z3}}\;} \mathcal{D}_{\text{Bidirectional Disposition + MUS}} \xrightarrow{\;\pi_{\text{IR}}\;} \mathcal{N}_{\text{ClaimIR + }\square_{\text{MLRO}}\text{ + FinCEN XML}} \xrightarrow{\;\pi_{\text{COSE}}\;} \mathcal{R}_{\text{RFC 9942/9943 SCITT}}$$

1. **$\pi_{\text{SQL}}$ (`argus audit-sql` — Warehouse-to-Slice Completeness):** Proves zero silent `LIMIT`/`TOP` truncation, zero `INNER JOIN` chasm row drops, zero `1:N` fan-out sum inflation, zero float drift, and zero `"Clean Too Good"` (`07.08`) empty-feed anomalies—binding `SQLCompletenessCertificate` directly into `CanonicalLedger.upstream_digest`.
2. **$\pi_{\text{Z3}}$ (`smt_policy` + `policy_compiler` — Bidirectional Statutory Soundness):** Evaluates multi-currency/6-decimal stablecoin (`GENIUS Act` `Pub. L. 119-27`) snapshots under `QF_LIA` to block **both** unsafe `NO_SAR` dismissals **and** ungrounded `$5.00` defensive `FILE_SAR` escalations (`BUG_12`), ensuring RLVR agents in Engine 2 cannot reward-hack by escalating everything.
3. **$\pi_{\text{IR}}$ (`claim_ir` + `fincen_xml` — Hallucination-Impossible Rendering with Typed Holes):** Replaces cat-and-mouse prose regexes with materialized `ClaimIR` bindings over eligible ledger events plus explicit **Cyrus Omar Typed Verification Holes ($\square_{\text{MLRO}}$, `Law 16`)** isolating human subjective judgment (`RLSF` vs. `RLVR`, `T7`) for licensed MLRO sign-off.
4. **$\pi_{\text{COSE}}$ (`bundle` + `cose_scitt` + `selective_disclosure` — Sovereign Non-Repudiation):** Seals the entire chain (including the embedded canonical `BankPolicyPack` AST) into a deterministic, ZIP-bomb-hardened `.argus` archive attested by a binary **`RFC 9942` / `RFC 9943` CBOR/COSE `COSE_Sign1` Receipt** and `31 U.S.C. § 5318(g)(2)` salted field commitments.

---

## 1. Master Crucible Audit Matrix (`SH1`–`SH18` Against `argus-verify` v1.1.0)

**Summary Tally:** **`2 PASS` · `9 PARTIAL` · `7 FAIL`**

| Test ID | Master Crucible Test (`Sessions 1–3`) | Verdict | Exact Codebase & Live Market Evidence (`file:Lxx`) | Target Fix Session |
| :---: | :--- | :---: | :--- | :---: |
| **`SH1`** | **`AlphaProof Code` & Layer-2 Formal Kernel Audit** | **`PARTIAL`** | Real zero-mock `10^10`-scaled `Z3 QF_LIA` (`smt_policy.py:310–357`), `RFC 8785` JCS (`canonical.py:67`), `Ed25519` (`crypto.py:44–53`), and `RFC 9162` Merkle math (`transparency.py:42–51`). *Defects:* `BUG_1` (`$0.01` reversal wipes `$95k`), `BUG_2` (regression blindspot & dead `AUTO_EXEMPT`), `BUG_3` (expired `valid_to`), `BUG_4` (`prose_ast` bypasses), `BUG_8` (JSON vs. COSE SCITT), `BUG_11` (non-USD currency blindspot), `BUG_12` (`$5` coffee `FILE_SAR`), `BUG_15` (`10x` pass-through inflation). | **Sessions 5, 6, 8** |
| **`SH2`** | **Oppenheimer's 6-Item Falsifiable Claim Ledger & 12-Point BSA/OCC Insider Laugh Test** | **`PARTIAL`** | Real BSA CFR anchors (`31 CFR § 1020.320`, `§ 1010.314`, `§ 1010.230`, `31 U.S.C. § 5318(g)(2)`). *Defects:* `FIN-2026-A001` Healthcare Fraud hallucination (`policy.py:1034, 1044`), `SR 26-2` Footnote 3 GenAI carve-out reversal (`README.md:16`, `SPEC.md:10`), `FDIC Part 375` NPRM mislabeled as law (`README.md:20`), FinCEN `<SuspiciousActivity>` tag inversion (`BUG_5`), and `"100.0% Pass@2"` mock (`README.md:198`). | **Sessions 5, 6, 10** |
| **`SH3`** | **3-Pillar Post-Bedrock Moat & `10x` Down-Tiering Arbitrage** | **`PASS`** | Verified live across 14 players (`02_live_market_and_regulatory_verification.md` §2): neither Bedrock Automated Reasoning (`$0.17/1k` cloud prose), Imandra (capital-markets FIX), PANW/Portkey, Cisco, nor CrabTrap offers air-gapped multi-hop Decimal/SQL/FinCEN/COSE-SCITT verification; `GENIUS Act` (`Pub. L. 119-27`) + `Bretton`/`Sardine`/`Hummingbird`/`Unit21` create immediate 2-tier buyer pull. | **Preserve (`S5–S12`)** |
| **`SH4`** | **Cross-Rail Agentic Payment Forensics (`ACP`/`MPP`/`x402`/UPI/`USDC`) & Delegation Receipts** | **`PARTIAL`** | `policy.py:118–126` recognizes 7 EFT formats + `iso20022.py:287` + `agent_key != reviewer_key` (`bundle.py:678–681`). *Gaps:* Drops all `72,170` `FX_CONVERSION` rows (`ledger.py:231–232`), skips non-USD structuring (`BUG_11`), lacks `GENIUS Act` 6-decimal `USDC`/`x402`/`MPP`/`ACP`/UPI rails, and lacks scoped `AI-Agent-ID` delegation metadata. | **Sessions 5, 6, 8** |
| **`SH5`** | **Pre-Commit Guardrails & Ryo Lu "Glass UI" 2D Proof Inspector** | **`FAIL`** | Active repo has zero 2D Glass Proof Inspector (`SQL -> Ledger -> Statutory Clause -> Z3 Witness -> COSE Receipt`) and zero `Exit Code 2` pre-commit developer hooks. | **Sessions 9, 11** |
| **`SH6`** | **Hermetic Air-Gapped Benchmark Integrity & `dont.build` Pruning** | **`FAIL`** | **Triggers Curable Veto `V6`:** Hardcoded `if attempt == 1: return _broken; return _clean` Pass@2 repair tautology (`amlworld_benchmark.py:772–783, 1592–1602`), `benign_ego_laundering_edge_overlap: 6` (`kaggle_amlworld_benchmark.json:681`), and `283` Git-tracked legacy `archive/` files (`~2.30 MB` tracked; `805.64 MiB` on disk). | **Sessions 5, 9, 10** |
| **`SH7`** | **Typed Verification Holes ($\square_{\text{MLRO}}$), Bounded $\Delta\text{clues}$ Repair (`<= 3` Rounds) & Red-Team Suite** | **`FAIL`** | `repair.py:143` bounds `max_retries=3`, *but* lacks `TypedHole` ($\square_{\text{MLRO}}$) AST nodes, mocks repair in `amlworld_benchmark.py`, and failed our red-team injection (`BUG_4`: OFAC `KP`/`IR`/`SY`/`MM` + `WHO` counts/dates + entity-name wire swap -> `passed=True`!). | **Session 6** |
| **`SH8`** | **`"Clean Too Good"` Monitor, Bi-Temporal Causality, Zero-Lyapunov Determinism & `CodeCourt` Purge** | **`PARTIAL`** | `ledger.py:119–120` tracks `event_at` vs. `posted_at` and `canonical.py` enforces RFC 8785 JCS, *but* `completeness.py:97–105` & `policy.py:704–717` ignore `valid_from`/`valid_to` (`BUG_3`), `write_bundle_zip` fails `.zip` byte determinism (`BUG_8`), `"Clean Too Good"` monitor is absent, and `archive/` is unpurged. | **Sessions 5, 6, 7, 8, 9** |
| **`SH9`** | **`GAVEL` Down-Tiering, `Kita` Boundary, 24-Hr Swappable Adapter & Cohort-Sliced Eval Flywheel** | **`PARTIAL`** | Clean `proposer_fn` boundary (`repair.py:140`) + `httpx` multi-provider benchmark helper, *missing* a zero-dep SDK `ProposerAdapter` inside `argus_verify/` and honest multi-model down-tiering benchmark. | **Sessions 9, 10** |
| **`SH10`** | **Rob Snyder `PULL`, Sajith 4-Step Hierarchy, Non-Invasive Sidecar & Involuntary $K > 1$ SCITT Loop** | **`PASS`** | Strictly read-only CSV/ISO 20022 intake + stateless verification sidecar + free offline bundle/disclosure verification overlays `Actimize`, `Bretton AI`, `Hummingbird`, `Unit21`, and `Sardine` cleanly (`V5` satisfied; amplified in `S7–S8`). | **Amplify (`S7–S8`)** |
| **`SH11`** | **Peter Deng 5-Atom Schema, Synthetic Principals, Tipping-Off Severance & Sovereign Air-Gap** | **`PARTIAL`** | Binds slice, report, XML, salted commitments, and `agent_key != reviewer_key`, *violated by* `/v1/compile` leaking `salts` (`BUG_9`), `verify_bundle_files` omitting full snapshot digest (`BUG_8`) and canonical `BankPolicyPack` AST (`BUG_13`), unsigned ZIP smuggling (`BUG_13`), and unbound `total_committed_fields` (`BUG_14`). | **Session 8** |
| **`SH12`** | **Granola `50%` Prune, Halligan `"NO Hat"` (`<= 8` Milestones), `Code Mode` CLI & `Defractor` Proof Tour** | **`FAIL`** | `cli.py` exposes `15` fragmented subcommands (`--help` `~0.57s–1.1s`), lacks `DESIGN.md` and `Defractor` Narrative Proof Tours, and forces a 15-command setup ceremony in `README.md:137–169`. | **Sessions 9, 11** |
| **`SH13`** | **Jeff Dean `0%–1%` Veto, Authority-vs-Intelligence Firewall, Fail-Closed Interlock & `Policy-Compiler`** | **`PARTIAL`** | Core kernel stays in the `0%–1%` formal zone with fail-closed Z3 `rlimit`/timeout, *undermined by* fail-open DFS at `10,000` expansions (`BUG_7`), one-sided `$5.00` `FILE_SAR` rubber-stamping (`BUG_12`), competing `CounterfactualPolicy` vs. `BankPolicyPack` engines, **missing `Zero-Token Policy-Compiler` (`16.07`)**, and `57` `mypy --strict` errors (`126` with `tests/`). | **Sessions 5, 6** |
| **`SH14`** | **Anti-Dieselgate Randomization, `100%` Compliance Mutation Gate, ACID Bank PBT & Anti-`LIMIT 50` SQL** | **`FAIL`** | Source-level compliance mutation kill rate is **`42.9%` (`6/14` killed; `8` survived)**; zero `Hypothesis` ACID Bank stateful PBT; fixed synthetic seeds; and **zero Anti-`LIMIT 50` SQL Completeness Verifier (`argus audit-sql`)**. | **Sessions 6, 7, 10** |
| **`SH15`** | **Dual-Engine `FinBench-AML-Verify` (`Harbor`-Compatible Anti-Goodhart RLVR Environment)** | **`FAIL`** | Zero `Harbor` task specs, zero `TauForge` Hardening Traps, zero symmetric anti-Goodhart RLVR scorer (`BUG_12`), and existing `amlworld_benchmark.py` uses hardcoded `return _clean` closures (`BUG_10`). | **Session 10** |
| **`SH16`** | **Existing-Budget GTM (`SR 26-2` / `GENIUS Act`), `argus replay` `<2`-Hr Shadow Audits & Traceability Matrix** | **`PARTIAL`** | Aligns with bank MRM/BSA QA + `GENIUS Act` PPSI budgets, *missing* `argus replay` `<2`-hr shadow-audit CLI, `SPEC.md` Clause-to-Proof Statutory Traceability Matrix (`18.11`), MLRO override-to-eval fixture generator, and accurate `SR 26-2` Footnote 3 framing. | **Sessions 5, 8, 9** |
| **`SH17`** | **Unowned Open Standards, `5`-Sec TTV, Minimal-Dep Supply Chain, Dual-Licensing & 14-Player Matrix** | **`PARTIAL`** | Minimal `4`-dep wheel + `0` `ruff B006` errors, *missing* `argus demo` (`rc=2`), `UUID v7`, `400`-day additive CSV column tolerance (`csv_intake.py:95`), `RFC 9942` CBOR/COSE receipts (`BUG_8`), `<150 ms` lazy CLI imports, and explicit **tldraw Dual-License (`14.12`)** docs. | **Sessions 5, 8, 9** |
| **`SH18`** | **De-Slopped Bento `MVQP`, Dual-Surface HTML + `/md` Injection Defense, ASCII Priming & `$0/mo` Azure** | **`FAIL`** | Zero De-Slopped Dual-Surface (`HTML` + injection-delimited `/md`) Glass Proof Inspector, ephemeral container keys/log lost on cold start (`server.py:131–132`), and `render.yaml` targets Render instead of zero-burn **Microsoft Azure (`V18.07`)**. | **Sessions 11, 12** |

---

## 2. Stage 1 Vetoes (`V1`–`V7`), Stage 2 100-Point Comparative Matrix & Final Verdict

### 2.1 Stage 1 — The 7 Hard Disqualification Vetoes (`V1`–`V7`)

| Veto ID | Kill Switch Name | Baseline v1.1.0 | Cand. B (`sql-proof`) | Cand. C (`FinRL`) | **Sharpened v2.0 (`A+B+C` Compositional)** | Evidence & Cure Summary |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **`V1`** | **Jeff Dean's `20%+` Lab-Absorption Veto** | `PASS` | `PASS` | `PASS` | **`PASS`** | `100%` of core value sits in the `0%–1%` formal zone (SQL completeness, Z3 QF_LIA bidirectional proofs, COSE SCITT). Zero LLM prose-writing bloat. |
| **`V2`** | **Tom Blomfield's `"No Hard Bit"` Veto** | `PASS` | `PASS` | `PASS` | **`PASS`** | Compositional `SQL -> Bi-Temporal Multi-Currency Ledger -> Bidirectional Z3 -> ClaimIR -> RFC 9942 COSE SCITT` + FinCEN/ISO/FBO/`GENIUS` edge cases cannot be weekend-cloned. |
| **`V3`** | **Two-Nines / Probabilistic-Authority Veto** | `PASS` *(fix `BUG_7`)* | `PASS` | `PASS` | **`PASS`** | Zero runtime LLM calls (`$0.00` runtime tokens); `Session 6` closes the `10,000`-DFS fail-open corner (`completeness.py:284`). |
| **`V4`** | **Single-Vendor Dependency Lock-In Veto** | `PASS` | `PASS` | `PASS` | **`PASS`** | Runs `100%` air-gapped offline with `4` pure open-source wheel deps (`cryptography`, `pydantic`, `rfc8785`, `tzdata`) + optional local `z3-solver`. |
| **`V5`** | **Unavoidable `PULL` / 6–12-Month Delay Veto** | `PASS` | `PASS` | `PASS` | **`PASS`** | Dual regulatory clock: enacted **`GENIUS Act` (`Pub. L. 119-27`)** stablecoin BSA/1:1 reserve mandates + **`SR 26-2` Footnote 3** leaving bank AI agents (`Bretton`, `Sardine`, `Hummingbird`, `Unit21`) without MRM safe harbor. |
| **`V6`** | **Anti-Dieselgate / Tautological-Test Veto** | **`FAIL` (Curable)** | `PASS` | `PASS` | **`PASS` *(Cured S6/S10)*** | **Baseline v1.1.0 FAILS `V6`:** hardcoded `return _clean` Pass@2 repair (`amlworld_benchmark.py:772, 1592`), `6` overlapping laundering edges, `$5.00` defensive-SAR reward-hacking hole (`BUG_12`), and `42.9%` (`6/14`) mutant kill rate. Cured in `Sessions 5, 6 & 10`. |
| **`V7`** | **`$130` Solo-Budget & Post-Trial Azure Survivability Veto** | `PASS` *(swap Render->Azure)* | `PASS` | `PASS` | **`PASS`** | Topologically layered `Sessions 5–12` fit cleanly inside `$20/mo` Claude Pro + `$10/mo` separate API buffer + `$100` Azure Free Trial, surviving permanently at **`$0.00/mo`** on Azure Always Free (`Session 12`). |

---

### 2.2 Stage 2 — 100-Point Quantitative Comparative Scoring Matrix

| Sub-Criterion (Max Points) | Baseline `argus-verify` v1.1.0 | Candidate B: Pure `argus-sql-proof` | Candidate C: Pure `FinRL-Verifiers` | **Sharpened v2.0 (Compositional `A+B+C` Dual-Engine)** | Evidence-Backed Scoring Justification |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **1A. Formal Systems & Cryptographic Depth** (`8`) | `5.0` | `6.0` | `6.5` | **`8.0`** | v1.1.0 has real Z3/JCS/Ed25519/RFC 9162 (`5.0`) but suffers `BUG_1`–`BUG_15`. v2.0 delivers the **4-Morphism Compositional Proof Chain** ($\pi_{\text{COSE}} \circ \pi_{\text{IR}} \circ \pi_{\text{Z3}} \circ \pi_{\text{SQL}}$), bidirectional Z3 proofs, `ClaimIR` + `TypedHoles` ($\square_{\text{MLRO}}$), `RFC 9942` CBOR/COSE receipts, ZIP-hardened embedded-policy bundles, and `UUID v7` (`8.0`). |
| **1B. Adversarial & Anti-Dieselgate Rigor** (`6`) | `3.5` | `5.0` | `6.0` | **`6.0`** | v1.1.0 kills `6/14` (`42.9%`) source-level mutants and mocks `return _clean` (`3.5`). v2.0 enforces a **`100%` (`30/30`) Source-Level Mutation Gate**, `Hypothesis` ACID Bank Stateful PBT, and anti-Goodhart randomized `FinBench-AML-Verify` (`6.0`). |
| **1C. Architectural Restraint, Cleanliness & Craft** (`6`) | `4.0` | `5.0` | `5.0` | **`5.5`** | v1.1.0 has `57` `mypy --strict` errors (`126` with `tests/`), `15` CLI verbs, and `283` Git-tracked legacy `archive/` files (`~2.30 MB` tracked; `805.64 MiB` incl. gitignored local debris) (`4.0`). v2.0 hits `0` `mypy --strict` errors, `5` MECE CLI verbs, purged `archive/`, ASCII-primed `SPEC.md`, and a De-Slopped Dual-Surface Bento `MVQP` (`5.5`). |
| **Subtotal — Dim 1: Axis A Career Signal (`20`)** | **`12.5`** *(62.5%)* | **`16.0`** *(80.0%)* | **`17.5`** *(87.5%)* | **`19.5` *(97.5%)*** | *Baseline `< 65%` floor (`62.5%`); Compositional v2.0 reaches Principal/IC9 bar (`97.5%`).* |
| **2A. `0%–1%` Zone & Post-Bedrock 3-Pillar White Space** (`9`) | `7.5` | `7.0` | `7.0` | **`9.0`** | Verified across **14** late-2026 players (`Bedrock`, `Imandra`, `PANW/Portkey`, `Cisco`, `Bretton`, `Hummingbird`, `Sardine`, `Unit21`, `Halluminate`): zero products verify `SQL -> Multi-Currency Ledger -> Symmetric Z3 -> FinCEN/ISO/GENIUS -> COSE SCITT` (`9.0`). |
| **2B. Unowned Open Standards & $K > 1$ Viral Loop** (`8`) | `5.5` | `5.5` | `5.5` | **`7.5`** | Binary **`RFC 9942`/`9943` COSE receipts** + self-contained embedded-policy `.argus` bundles + `FinCEN XML 2.0` + `ISO 20022` + **tldraw Dual-License (`14.12`)** drive involuntary auditor/sponsor-bank $K > 1$ spread (`7.5`). |
| **2C. Dual-Engine Optionality & Strategic M&A Fit** (`8`) | `4.5` | `5.0` | `6.0` | **`7.5`** | One deterministic kernel powers **Engine 1** (`GENIUS Act` fintechs + bank MRM firewall over `Bretton`/`Sardine`/`Unit21`) AND **Engine 2** (`Harbor` RLVR for frontier labs) (`7.5`). |
| **Subtotal — Dim 2: Structural Defensibility (`25`)** | **`17.5`** *(70.0%)* | **`17.5`** *(70.0%)* | **`18.5`** *(74.0%)* | **`24.0` *(96.0%)*** | *Outscores single-engine pivots by `+5.5` to `+6.5` points.* |
| **3A. 12-Point BSA/OCC Laugh Test & Fidelity** (`8`) | `4.0` | `5.5` | `4.5` | **`7.5`** | Cures all 12 insider laugh-test failures (`SR 26-2` Footnote 3, `FIN-2026-A001`, `Part 375` NPRM, `GENIUS Act` `Pub. L. 119-27`, Wolfsberg 2025/2026, FinCEN XSD sequence, bidirectional anti-defensive-SAR, Clause-to-Proof Matrix) (`7.5`). |
| **3B. Existing CFO Budget & Quantifiable ROI** (`6`) | `4.5` | `5.0` | `4.5` | **`5.5`** | Attaches directly to `Post-SR 26-2 AI Governance / BSA QA`, `GENIUS Act PPSI Compliance`, and `Data/SQL Reliability` budgets with `10x` down-tiering ROI (`5.5`). |
| **3C. Non-Invasive Read-Only & `<2`-Hr Shadow Wedge** (`6`) | `3.5` | `5.5` | `4.5` | **`5.5`** | Combines `60s` `argus audit-sql` + `<2`-hr `argus replay` + **`Zero-Token Policy-Compiler` (`policy_compiler.py`)** + `400`-day forward-compatible schemas (`5.5`). |
| **Subtotal — Dim 3: Buyer `PULL` & Realism (`20`)** | **`12.0`** *(60.0%)* | **`16.0`** *(80.0%)* | **`13.5`** *(67.5%)* | **`18.5` *(92.5%)*** | *Unlocks fast `GENIUS Act` fintech closes + institutional channel pull.* |
| **4A. Reduction in False Dismissals & Friction** (`8`) | `4.5` | `6.0` | `6.5` | **`7.5`** | Baseline docked to `4.5` for `BUG_11` (`EUR`/`BTC` blindspot), `BUG_12` (`$5` coffee SAR), and `BUG_15` (`10x` pass-through). v2.0 stops both illicit smurfing/SQL drops *and* defensive-SAR noise (`7.5`). |
| **4B. Examiner Trust & Tipping-Off Safety** (`7`) | `4.5` | `4.5` | `5.5` | **`6.5`** | `Defractor` Narrative Proof Tours + `TypedHoles` ($\square_{\text{MLRO}}$) + scrubbed `/v1/compile` salts + bound `total_committed_fields` (`6.5`). |
| **Subtotal — Dim 4: Axis C Real-World Impact (`15`)** | **`9.0`** *(60.0%)* | **`10.5`** *(70.0%)* | **`12.0`** *(80.0%)* | **`14.0` *(93.3%)*** | *Simultaneously stops laundering AND protects innocent depositors from defensive de-banking.* |
| **5A. `5`-Sec Time-to-Value & Agent-First DX** (`8`) | `4.5` | `7.5` | `7.0` | **`7.5`** | `5` MECE CLI verbs (`demo`, `verify`, `audit-sql`, `replay`, `serve`), `<150 ms` `--help`, `<= 2.0s` zero-key `argus demo`, `<= 5`-line SDK (`7.5`). |
| **5B. `$130` Budget & `$0/mo` Post-Trial Azure** (`6`) | `5.0` | `5.5` | `5.5` | **`5.5`** | `$0.00` runtime LLM cost; Azure Container Apps Consumption (`minReplicas: 0`) + Static Web Apps Free + Cosmos DB Free Tier / SQLite WAL (`$0.00/mo` post-trial) (`5.5`). |
| **5C. 8-Session Realism (Topological Layering)** (`6`) | `4.5` | `5.5` | `5.5` | **`5.5`** | Topologically ordered Layers `0–7` across `Sessions 5–12` (eliminating 20-file session thrash) (`5.5`). |
| **Subtotal — Dim 5: Solo `$130` Ship Probability (`20`)** | **`14.0`** *(70.0%)* | **`18.5`** *(92.5%)* | **`18.0`** *(90.0%)* | **`18.5` *(92.5%)*** | *Cleanly executable inside 5-hour Claude Pro windows.* |
| **GRAND TOTAL (`100` Points) & Active Vetoes** | **`65.0 / 100`**<br/>**`1 FAIL (V6)`** | **`78.5 / 100`**<br/>`0 Vetoes` | **`79.5 / 100`**<br/>`0 Vetoes` | **`94.5 / 100`**<br/>**`0 Vetoes` (`WINNER`)** | **Binding Rubric Band: `NARROW / REFOCUS` (`65.0` + `V6`) -> Compositional Dual-Engine v2.0 (`94.5 / 100`, `0` Vetoes)!** |

### 2.3 Binding Strategic Verdict: **`NARROW / REFOCUS`** (Into Compositional Dual-Engine `argus-verify` v2.0)
- **Why Not Raw `GO`?** Baseline `v1.1.0` scores **`65.0 / 100`** (with `Dim 1 = 62.5%`, `Dim 3 = 60.0%`, `Dim 4 = 60.0%`, all `< 65%`) and **fails Curable Veto `V6`** (`return _clean` Pass@2 tautology, `42.9%` mutant kill rate, and `15` concrete defects `BUG_1`–`BUG_15`).
- **Why Not Destructive `PIVOT` to Pure B (`78.5`) or Pure C (`79.5`)?** Discarding `Z3 QF_LIA`, `RFC 8785` JCS, `Ed25519`, `RFC 9162` Merkle trees, `ISO 20022`/FBO, and `FinCEN XML 2.0` surrenders `+15.0` to `+16.0` points of Regulatory `"Hard Bit"` (`V2`), $K > 1$ auditor virality, and Dual-Engine M&A optionality.
- **The Winning Move (`94.5 / 100`, `0` Vetoes):** Prune `50%` of CLI/archive sprawl, cure all `15` defects (`BUG_1`–`BUG_15`), restore the `Zero-Token Policy-Compiler`, and chain `argus audit-sql` ($\pi_{\text{SQL}}$) $\to$ `CanonicalLedger` $\to$ Bidirectional `Z3` ($\pi_{\text{Z3}}$) $\to$ `ClaimIR` + $\square_{\text{MLRO}}$ ($\pi_{\text{IR}}$) $\to$ `RFC 9942` COSE SCITT ($\pi_{\text{COSE}}$) powering both **Engine 1 (`GENIUS Act` & Bank AI Firewall)** and **Engine 2 (`FinBench-AML-Verify` `Harbor` RLVR)** under **Apache-2.0 Open Core + `tldraw` Enterprise Dual-Licensing (`14.12`)**.

---

## 3. Topologically Locked 8-Session Production Blueprint (`Sessions 5–12`)

To prevent 20-file context thrash inside Claude Pro's 5-hour rolling window (`V3.01`), `Sessions 5–12` are ordered strictly along **8 self-contained topological dependency layers (`Layers 0–7`)**. Every session begins with a **15-line ASCII architecture/state diagram (`17.15`)** and ends with deterministic CPU exit gates (`$0` tokens).

---

### Session 5 (Milestone 1 of 8 · Layer 0) — Canonical `UUID v7`, Bi-Temporal Multi-Currency/`GENIUS` Ledger, FinCEN/FBO Fixes, Regulatory Truth & `mypy --strict = 0`
*Closes: `BUG_1`, `BUG_3` (ledger/ISO temporal foundation), `BUG_5` (incl. `<SuspiciousActivity>` sequence), `BUG_6`, `BUG_10a` (benign overlap `0`), `SH2` (citations), `SH4` (FX + 6-dec rails), `SH16` (Clause-to-Proof Matrix), `SH17` (`UUID v7` + 400-day CSV), `126 -> 0` `mypy --strict` errors.*

```text
+-----------------------+   400-Day CSV / ISO    +-------------------------+
| Raw CSV / ISO 20022 / | ---------------------> | CanonicalLedger v2      |
| 6-Dec USDC/x402/MPP   |   + Single/Dual FX     | UUIDv7 + Exact/Partial  |
+-----------------------+                        | Reversals + OwnersAt(t) |
                                                 +------------+------------+
        +-----------------------------------------------------+
        v                                                     v
+-------+--------------------+                 +--------------+------------+
| FinCEN SAR XML 2.0 (Fixed) |                 | Custodial FBO & GENIUS    |
| Exact @PartyCount + Strict |                 | 1:1 Reserve Reconciler    |
| From->To->TotalAmount Seq  |                 | + Duplicate UETR Break    |
+----------------------------+                 +---------------------------+
| Repo-Wide Gate: mypy --strict (126 -> 0 errs) + SPEC Clause-Proof Matrix |
+--------------------------------------------------------------------------+
```

- **Focused File Scope (Layer 0 Only — Zero Z3/`ClaimIR` Thrash):**
  - *Edit Core Data/Schema Modules:* `argus_verify/canonical.py` (stdlib RFC 9562 `uuid7()`, fix `Decimal.as_tuple().exponent` `mypy` typing), `argus_verify/ledger.py` (`BUG_1` exact amount + reversed-endpoint check for full reversals, residual net exposure for partial reversals, conserved `FX_CONVERSION` across both paired dual-leg postings and single-row `fx_counter_amount`/`fx_counter_currency` records, `GENIUS Act` 6-decimal `usdc`/`x402`/`mpp`/`acp`/`upi`/`rtp` rail normalization), `argus_verify/fincen_xml.py` (`BUG_5` compute `@PartyCount` after deduplicating `subject_id`, fix `<fc2:SuspiciousActivity>` XSD sequence `FromDateText -> ToDateText -> TotalSuspiciousAmountText -> SuspiciousActivityClassification`, validate `@PartyCount`/`@ActivityCount`/`@TotalAmount`, decouple dead XSD URL), `argus_verify/reconciliation.py` (`BUG_6` `DUPLICATE_STATEMENT_REFERENCE` break + Proposed `FDIC Part 375` / `GENIUS Act` `Pub. L. 119-27` 1:1 reserve attestation labeling), `argus_verify/adapters/csv_intake.py` (`400`-day forward-compatible additive CSV column tolerance `16.03`), `argus_verify/adapters/iso20022.py` (derive `valid_from` dynamically instead of hardcoded `"2020-01-01"`), `argus_verify/adapters/amlworld.py` (capture `Amount Received` `parts[5]` on `72,170` FX rows + prune laundering neighbors from benign controls so `benign_ego_laundering_edge_overlap == 0`).
  - *Static Typing & Regulatory Docs:* Resolve all remaining `mypy --strict` annotations across `argus_verify/`, `benchmarks/`, and `tests/` (`126 -> 0` errors); fix `FIN-2026-A001` Healthcare Fraud citation in `policy.py:1034, 1044`; update `SPEC.md` & `README.md` (`SR 26-2` Footnote 3 GenAI carve-out, Proposed `Part 375` `89 FR 80135`, enacted `GENIUS Act` `Pub. L. 119-27`, and **Clause-to-Proof Statutory Traceability Matrix**); wire `mypy --strict` into `pyproject.toml` & `.github/workflows/test.yml`; replace flaky `assert p99 < 5.0` (`test_policy_dsl_and_smt.py:883`) and add `M06`/`M10`/`M11` regression tests.
- **Automated Exit Gate:** `.venv\Scripts\python.exe -m mypy --strict argus_verify benchmarks tests` (`0` errors) && `ruff check argus_verify benchmarks tests` (`0` errors) && `pytest tests/ -q` (`100%` pass, `>60` tests).

---

### Session 6 (Milestone 2 of 8 · Layer 1) — Bidirectional Z3 Kernel, Multi-Currency Scaling, `Zero-Token Policy-Compiler`, `ClaimIR` ($\square_{\text{MLRO}}$) & `100%` Mutation Gate
*Closes: `BUG_2`, `BUG_3` (UBO/subject temporal resolvers), `BUG_4`, `BUG_7`, `BUG_11`, `BUG_12`, `BUG_15`, `V6` (`100%` mutant kill rate), `SH1`, `SH7`, `SH13` (`Policy-Compiler` + engine unification), `SH14` (ACID Bank PBT).*

```text
+----------------------+   policy_compiler.py    +-------------------------+
| Bank SOP YAML/CSV    | ----------------------> | Verified BankPolicyPack |
| ($0 Runtime Tokens!) |   + Z3 Static Audit     | + FX Reference Scaling  |
+----------------------+                         +------------+------------+
                                                              |
        +-----------------------------------------------------+
        v                                                     v
+-------+--------------------+                   +------------+------------+
| Bidirectional Z3 Kernel    |                   | ClaimIR + TypedHoles    |
| Blocks Unsafe NO_SAR AND   |                   | [MLRO_ID] + Full OFAC   |
| Ungrounded $5 FILE_SAR!    |                   | + All-Sec Counts/Dates  |
+----------------------------+                   +-------------------------+
| Gate: scripts/mutation_gate.py (30/30 = 100% KILLED) + Hypothesis PBT    |
+--------------------------------------------------------------------------+
```

- **Files to Create / Edit (Layer 1 Formal Reasoning & Prose IR):**
  - *Create:* `argus_verify/policy_compiler.py` (**`Zero-Token Policy-Compiler` [`SH13`/`T6`/`Law 24`]:** compiles structured bank SOP YAML/CSV/JSON threshold & safe-harbor tables into deterministic `BankPolicyPack` ASTs, automatically running `verify_policy_pack_smt` + `check_policy_regression_smt` before emission at `$0` runtime tokens), `argus_verify/claim_ir.py` (`ClaimIR`, **Cyrus Omar `TypedHole` $\square_{\text{MLRO}}$**, enumerated `ExclusionReasonCode`), `scripts/mutation_gate.py` (`30` source-level `MetaPathFinder` compliance mutants covering `M01`–`M14` + `BUG_1`–`BUG_15`), `tests/test_claim_ir_and_policy_compiler.py`, `tests/test_acid_bank_stateful_pbt.py` (`Hypothesis` `RuleBasedStateMachine`).
  - *Edit:* `argus_verify/policy.py` & `argus_verify/smt_policy.py` (`BUG_2` full pack-param/UBO/exemption regression diff + runtime `AUTO_EXEMPT` subordinate to `STATUTORY_FLOOR` + missing `total_inflow==0`/`tx_count==1` axioms + internal UBO transfer fix; `BUG_3` temporal `[window_start, window_end]` UBO/subject/counterparty filtering; `BUG_11` currency-scoped & FX-reference-scaled evaluation so `EUR 9,500 × 3` & `BTC 0.95` are caught while `JPY 9,500` [`~$63`] is scaled accurately; `BUG_12` **bidirectional Z3 gate** rejecting `SAR_ESCALATION_DRAFT` when `triggered_rules == []` and no `<$5k` exception `TypedHole` $\square_{\text{MLRO}}$ is present; `BUG_15` FIFO `rapid_pass_through_outflow <= total_inflow` conservation), `argus_verify/completeness.py` (`BUG_7` mandatory explicit/ledger window, typed exclusions, fail-closed `10,000`-DFS cap), `argus_verify/prose_ast.py` & `argus_verify/verifier.py` (`BUG_4` OFAC `KP`/`IR`/`SY`/`CU`/`MM`/FATF across all 5 sections, all-section counts/dates, multi-word `EntityRecord.name` flow direction check, `ledger.eligibility` in `compile_grounded_prose`, unified `BankPolicyPack` precedence over `CounterfactualPolicy`), `argus_verify/repair.py` (deterministic AST/directive repair operator).
- **Automated Exit Gate:** `.venv\Scripts\python.exe scripts/mutation_gate.py` -> **`100.0%` (`30/30` KILLED, `0` survivors)** && `mypy --strict argus_verify benchmarks tests` (`0` errors) && `pytest tests/ -q` (`100%` pass).

---

### Session 7 (Milestone 3 of 8 · Layer 2) — Compositional `argus-sql-proof` (`argus audit-sql`): Anti-`LIMIT 50`, Join Fan-Out & `"Clean Too Good"` Monitor
*Closes: $\pi_{\text{SQL}}$ Compositional Link, `FC-4`, `SH8` (`"Clean Too Good"` monitor), `SH14` (Anti-`LIMIT 50` SQL Completeness Verifier).*

```text
+-----------------------+      Zero-Copy Read      +----------------------+
| Agent SQL Query +     | -----------------------> | SQLite / DuckDB /    |
| Read-Only Warehouse   |                          | CSV / Parquet Slice  |
+-----------+-----------+                          +----------+-----------+
            |                                                 |
            v                                                 v
+-----------+-------------------------------------------------+-----------+
| argus_verify/sql_proof.py (Deterministic AST + Shadow Counter-Query)    |
|  [1] Silent LIMIT / TOP / FETCH / OFFSET Material Truncation Proof      |
|  [2] INNER JOIN Chasm Row Drop & 1:N Fan-Out Sum Inflation Proof        |
|  [3] IEEE-754 REAL/FLOAT SUM Drift vs. Integer-Cent Exact Conservation  |
|  [4] WHERE NULL / Temporal Cut-Off Drop + "Clean Too Good" 0-Row Alert  |
+-------------------------------------------------------------------------+
| Output: Signed SQLCompletenessCertificate -> CanonicalLedger.upstream!  |
+-------------------------------------------------------------------------+
```

- **Files to Create / Edit:**
  - *Create:* `argus_verify/sql_proof.py` (pure-Python deterministic SQL dialect/AST analyzer + read-only `sqlite3` / optional `duckdb` shadow counter-query prover generating signed `SQLCompletenessCertificate`s with exact omitted row counts and omitted cent totals + Jane Street `"Clean Too Good"` [`07.08`] epistemic anomaly detector for zero-row/stale-feed collapses), `tests/test_sql_proof.py` (`25+` adversarial SQL traps).
  - *Edit:* `argus_verify/ledger.py` & `argus_verify/bundle.py` (bind `SQLCompletenessCertificate` digest directly into `CanonicalLedger.reconciliation` / `manifest.json` so $\pi_{\text{SQL}} \to \mathcal{L}$ provenance is cryptographically unbroken).
- **Automated Exit Gate:** `pytest tests/test_sql_proof.py -v` (`100%` recall across all `25+` SQL truncation/fan-out/`"Clean Too Good"` traps in `< 2.0s` with `0` new mandatory wheel deps).

---

### Session 8 (Milestone 4 of 8 · Layer 3) — `RFC 9942`/`9943` CBOR/COSE SCITT Receipts, Hardened Self-Contained `.zip`, Salt Scrub & `<2`-Hr `argus replay`
*Closes: `BUG_8`, `BUG_9`, `BUG_13`, `BUG_14`, `FC-5`, `SH8` (`.zip` determinism), `SH11`, `SH16` (`argus replay`), `SH17` (`RFC 9942`/`9943`).*

```text
+------------------------+   ZIP-Bomb + Member    +------------------------+
| Full Ledger Digest +   |   Allowlist + Fixed    | Self-Contained .zip    |
| Embedded Policy AST +  | ---------------------> | Deterministic SHA-256  |
| TypedHole MLRO SignOff |   ZipInfo (1980-01-01) | policy_status=VERIFIED |
+-----------+------------+                        +-----------+------------+
            |                                                 |
            v                                                 v
+-----------+------------+                        +-----------+------------+
| RFC 9942 / RFC 9943    |                        | Hardened Sidecar &     |
| Pure-Stdlib CBOR +     |                        | argus replay (<2-hr    |
| COSE_Sign1 (EdDSA -8,  |                        | Historical Cohort Diff |
| VDS=1 RFC 9162 Proofs) |                        | + Bug-to-Eval Export!) |
+------------------------+                        +------------------------+
| /v1/compile: ZERO Salt Bytes Leaked + Bound total_committed_fields!     |
+-------------------------------------------------------------------------+
```

- **Files to Create / Edit:**
  - *Create:* `argus_verify/cose_scitt.py` (`<180` LOC pure-stdlib RFC 8949 Core Deterministic CBOR encoder/decoder + RFC 9052 `COSE_Sign1` `EdDSA` alg `-8` + `RFC 9942` VDS `1` RFC 9162 inclusion/consistency receipts — **`0` new PyPI dependencies**), `argus_verify/replay.py` (`<2`-hr read-only historical batch shadow auditor diffing legacy CSV/SAR dispositions against `argus-verify` + exporting MLRO overrides as permanent regression fixtures `17.09`, `18.22`), `tests/test_cose_scitt_and_replay.py`.
  - *Edit:* `argus_verify/transparency.py` (`O(1)` append-only JSONL/WAL persistence + `RFC 9942` `.cose` receipt export/verify with `400`-day JSON read compatibility), `argus_verify/selective_disclosure.py` (`BUG_14`: bind `total_committed_fields` inside `audit_receipt.json` & reject duplicate `(index, field_name)` disclosures), `argus_verify/bundle.py` (`BUG_8` + `BUG_13`: deterministic `ZipInfo` timestamps/permissions/order, enforce max uncompressed `50 MB` / `20:1` compression-ratio ZIP-bomb guard, reject duplicate archive entry names & any unsigned non-manifest member such as `unsigned_payload.exe`, embed canonical `policy_pack.json` verified against `policy_digest` so default offline `verify_bundle_zip` achieves `policy_status == 'VERIFIED'`, verify full `embedded_ledger` digest, bind `AI-Agent-ID` delegation metadata), `argus_verify/server.py` (`BUG_9`: scrub `salts` from `/v1/compile`; wire persistent key/log env vars).
- **Automated Exit Gate:** `pytest tests/test_cose_scitt_and_replay.py tests/test_crypto_and_bundles.py tests/test_amlworld_cli_sidecar.py -v` (`.zip` SHA-256 identical across `2s`; `unsigned_payload.exe` & ZIP bombs rejected; `policy_status == 'VERIFIED'` offline; valid binary `RFC 9942` `COSE_Sign1`; `0` leaked salts).

---

### Session 9 (Milestone 5 of 8 · Layer 4) — Granola `50%` CLI Prune (`5` MECE Verbs), `<= 2s` `argus demo`, `5`-Line SDK, 24-Hr Adapter & `CodeCourt` `archive/` Purge
*Closes: `SH6` (`archive/` purge), `SH9` (24-hr swappable adapter), `SH12` (CLI prune), `SH17` (`<= 5s` TTV, `<150 ms` CLI, Dual-License docs).*

```text
  $ pip install argus-verify && argus demo   [Cold TTV <= 2.0s, 0 Keys!]
                 |
   +-------------+-------------+-------------+-------------+
   v             v             v             v             v
+------+    +--------+   +-----------+  +--------+    +-------+
| demo |    | verify |   | audit-sql |  | replay |    | serve |
+------+    +--------+   +-----------+  +--------+    +-------+
  (5 MECE Verbs; PEP 562 Lazy Imports -> `argus --help` < 150ms!)
+-----------------------------------------------------------------------+
| Python SDK (<=5 Lines): report = argus_verify.verify(ledger, proposal)|
| Repo Hygiene: git rm -r archive/ (283 tracked files removed from HEAD)|
| Governance: CLAUDE.md (<80L) + FEATURE_MAP.md + LICENSE Dual-Boundary |
+-----------------------------------------------------------------------+
```

- **Files to Create / Edit / Delete:**
  - *Delete from Git `HEAD` (`CodeCourt` `10.04`):* `git rm -r archive/` (`283` tracked legacy files removed from `HEAD` while preserved in Git history; add `archive/` to `.gitignore` and `.dockerignore`).
  - *Create:* `argus_verify/demo.py` (`<= 2.0s` zero-key terminal showcase executing the full 4-Morphism chain: [1] `audit-sql` `LIMIT 50` catch, [2] Z3 `$9,950` structuring + `$5` coffee defensive-SAR catch, and [3] `RFC 9942` COSE SCITT receipt verification), `argus_verify/llm_adapter.py` (24-hr swappable stdlib `urllib` JSON-schema proposer adapter for Anthropic/OpenAI/Gemini/local Ollama with `0` extra deps), `CLAUDE.md` (`<80` lines), `FEATURE_MAP.md`, `.githooks/pre-commit` (`Exit Code 2` deterministic guardrail), `LICENSE` (Apache-2.0) + `COMMERCIAL-LICENSE.md` (`tldraw` enterprise boundary).
  - *Edit:* `argus_verify/cli.py` (`<150 ms` lazy imports; **5 MECE verbs** `demo`, `verify`, `audit-sql`, `replay`, `serve` with `--format json` agent output + hidden 400-day deprecated legacy aliases), `argus_verify/__init__.py` (PEP 562 lazy `__getattr__` + clean top-level `verify()`, `audit_sql()`, `compile_policy()`, `seal()`), `pyproject.toml` (add `argus = "argus_verify.cli:main"`).
- **Automated Exit Gate:** `argus --help` `< 150 ms` && `argus demo` `<= 2.0s` (`rc=0`) && `git ls-files archive/` returns `0` tracked files && all CLI tests pass.

---

### Session 10 (Milestone 6 of 8 · Layer 5) — Anti-Dieselgate `FinBench-AML-Verify` & Anti-Goodhart `Harbor` RLVR Environment (`Engine 2`)
*Closes: `BUG_10`, `V6` (benchmark integrity), `FC-6`, `SH6`, `SH9`, `SH14` (`KernelGuard` randomization), `SH15` (`Harbor` RLVR).*

```text
+-------------------------+   KernelGuard Seeds   +-----------------------+
| Parameterized SQL + AML | --------------------> | Zero-Overlap Slices   |
| World Generator (v2)    |   + Multi-Currency    | (0 Laundering Leak!)  |
+------------+------------+                       +-----------+-----------+
             |                                                |
             v                                                v
+------------+------------+                       +-----------+-----------+
| Real AST/Directive      |                       | benchmarks/harbor/    |
| Proposer + Repair Loop  |                       | Harbor Task Manifests |
| (ZERO `return _clean`!) |                       | + TauForge Traps +    |
+-------------------------+                       | Anti-Goodhart Symm.   |
                                                  | Z3 Reward R in [0..1] |
                                                  +-----------------------+
```

- **Files to Create / Edit:**
  - *Create:* `benchmarks/finbench_rlvr.py` (**symmetric anti-Goodhart RLVR reward function $R \in [0.0, 1.0]$** combining $\pi_{\text{SQL}}$ completeness, bidirectional $\pi_{\text{Z3}}$ disposition accuracy [penalizing *both* missed laundering and ungrounded `$5` defensive SARs!], exact Decimal conservation, and `ClaimIR` grounding — zero LLM-judge calls), `benchmarks/harbor/` (`Harbor`-compatible containerized task specs + `TauForge` Hardening Traps: `$0.01` penny reversals, expired 2021 owners, `EUR`/`USDC` 6-decimal smurfing, `$250k` treasury rent pass-through decoys, `LIMIT 50` SQL traps, and OFAC homoglyphs), `tests/test_finbench_rlvr_and_anti_dieselgate.py`.
  - *Edit:* `benchmarks/amlworld_benchmark.py` (**delete every `return _clean` closure**; evaluate genuine `DeterministicClaimIRProposer` + `ASTDirectiveRepairAdapter` across randomized `KernelGuard` seeds and regenerate truthful `benchmarks/results/*.json`).
- **Automated Exit Gate:** `rg "return _clean" benchmarks/ tests/` returns `0` matches && `benign_ego_laundering_edge_overlap == 0` && `always_escalate` & `always_dismiss` baseline agents both score `< 0.25` on `FinBench-AML-Verify`.

---

### Session 11 (Milestone 7 of 8 · Layer 6) — `DESIGN.md` + De-Slopped Dual-Surface (`HTML` + `/md`) Glass Proof Inspector & Hardened Sidecar
*Closes: `SH5` (Glass Proof Inspector), `SH12` (`DESIGN.md` + `Defractor` Narrative Proof Tour), `SH18` (De-Slop + Dual-Surface `HTML`/`/md` + Zero Gaslighting).*

```text
+-------------------------------------------------------------------------+
| GET /inspector/{bundle_id} (Human MLRO Bento MVQP — De-Slopped HTML)    |
|  +-------------------+ +-----------------------+ +--------------------+ |
|  | 1. SQL -> Ledger  | | 2. Clause-to-Proof    | | 3. Bidirectional Z3| |
|  | Lineage Subgraph  | | Statutory Matrix      | | MUS & TypedHole UI | |
|  +-------------------+ +-----------------------+ +--------------------+ |
|  | 4. Defractor Narrative Proof Tour (Click Amount -> Raw Ledger Row) | |
|  | 5. Verified RFC 9942 COSE Receipt Status (Zero Unverified Badges!) | |
|  +--------------------------------------------------------------------+ |
+-------------------------------------------------------------------------+
| GET /inspector/{bundle_id}/md (Agent Surface — Injection-Delimited MD)  |
+-------------------------------------------------------------------------+
```

- **Files to Create / Edit:**
  - *Create:* `DESIGN.md` (`<= 3` font sizes, `400–500` weights, `tabular-nums`, high-contrast Swiss ledger aesthetic, zero neon gradients, zero fake green badges `16.04`), `argus_verify/ui/` (zero-build static Bento `MVQP` Proof Inspector served by FastAPI and exportable to `Azure Static Web Apps`, with `Defractor` click-to-source raw row lineage + MLRO `TypedHole` sign-off), `tests/test_dual_surface_inspector.py`.
  - *Edit:* `argus_verify/server.py` (HTML/JSON content negotiation on `/`, `GET /inspector/{case_id}` + `GET /inspector/{case_id}/md` prompt-injection-delimited agent surface `17.16`, `10 MB` request body-size cap, optional `ARGUS_API_TOKEN` bearer auth, `CSP`/`X-Content-Type-Options` security headers).
- **Automated Exit Gate:** `pytest tests/test_dual_surface_inspector.py -v` (`100%` pass on De-Slop DOM rules, click-to-source bindings, `/md` injection escaping, and payload size/auth guards).

---

### Session 12 (Milestone 8 of 8 · Layer 7 — FINAL SESSION) — Zero-Burn Microsoft Azure Deployment (`$0.00/mo` Post-Trial Survival), SBOM & Final Release Lock
*Closes: `V7`, `SH18` (`$0/mo` Post-Trial Azure Persistence), `Dockerfile`/`render.yaml` debt, Final End-to-End Verification (Stops Cleanly at Deployment).*

```text
                 Internet / Bank VPC / AI Agent Traffic
           +------------------------+------------------------+
           v                                                 v
+----------+-------------------+          +------------------+------------+
| Azure Static Web Apps (FREE) |          | Azure Container Apps          |
| Global SSL + 100GB/mo BW     | -------> | Consumption Plan (MinReplicas |
| Glass Proof Inspector UI +   |   HTTPS  | = 0 -> $0.00 Idle; 180k vCPU-s|
| Interactive Demo Bundles     |          | / 360k GiB-s / 2M Req FREE!)  |
+------------------------------+          +------------------+------------+
                                                             v
                                          +------------------+------------+
                                          | Persistent Key + SCITT Store  |
                                          | Env-Bound Ed25519 Secret +    |
                                          | Cosmos DB Free / SQLite WAL   |
                                          +-------------------------------+
```

- **Files to Create / Edit / Retire:**
  - *Delete / Replace:* `git rm render.yaml` -> *Create:* `infra/azure/main.bicep`, `infra/azure/deploy.ps1` (`Azure Container Apps` Consumption `minReplicas: 0, maxReplicas: 2` inside lifetime Always Free `180,000 vCPU-s + 360,000 GiB-s + 2M req/mo`, `Azure Static Web Apps` Free tier, Container Apps Secret for stable Ed25519 key identity across cold starts, `Azure Cosmos DB` Free Tier `1,000 RU/s + 25 GB` [lifetime Always Free `$0.00/mo`] + local `SQLite` WAL fallback, and hard Azure Cost Management `$1.00` budget alert).
  - *Edit:* `Dockerfile` (pin `python:3.12-slim` SHA-256 digest, wire persistent `ARGUS_SIGNING_KEY_PEM` / `ARGUS_LOG_STORE_PATH`, `/health` check), `.github/workflows/test.yml` + `.github/workflows/azure-deploy.yml` (`4-dep core`, `Z3 + mypy --strict`, `100% mutation_gate.py`, `pip-audit` + CycloneDX SBOM, Azure CD), `README.md` (verified falsifiable benchmarks, `<= 2.0s` `argus demo` quickstart, live Azure URLs).
- **Automated Exit Gate (End of Project Scope):**
  1. `pytest tests/ -q` (`100%` pass) && `mypy --strict argus_verify benchmarks tests` (`0` errors) && `python scripts/mutation_gate.py` (`100.0%` killed) && `argus demo` (`<= 2.0s`).
  2. Live Azure HTTPS `/health`, `/v1/compile` (`0` salt bytes), `/inspector/{id}`, `/inspector/{id}/md`, and `RFC 9942` COSE receipt verification returning `HTTP 200` under `minReplicas: 0` zero-burn configuration. **Execution stops cleanly here.**

---

## 4. Solo `$130` Budget & Claude Pro Token-Conservation Protocol (`V3.01`, `V18.07`)

| Resource Bucket | Hard Cap | Exact Operational Rule Across `Sessions 5–12` |
| :--- | :---: | :--- |
| **1. Claude Pro Subscription** | **`$20.00 / mo`** | Unified rolling 5-hour window + weekly cap (`V3.01`). **Conservation Rules:** (a) Topological Layer `0–7` scoping keeps every session confined to `4–8` cohesive modules; (b) never read `archive/` or `C:\Documentation`; (c) run `pytest`, `mypy --strict`, `Hypothesis`, and `mutation_gate.py` `100%` locally on CPU (`$0` tokens). |
| **2. Separate API Buffer** | **`$10.00 / mo`** | Strictly separate API key (`V3.01` — cannot top up Claude Pro). Used **only in `Session 9` & `Session 10`** for live smoke-testing `llm_adapter.py` and baseline frontier-model calibration (`<= 50` compact calls = `< $2.50` actual spend). Core `argus-verify` runtime consumes **`$0.00` LLM tokens forever**. |
| **3. Microsoft Azure Free Trial + Always Free** | **`$100.00` Credit -> `$0.00 / mo`** | Provision **only** permanent lifetime `$0/mo` Always Free resources (`Azure Container Apps` Consumption `minReplicas: 0`, `Azure Static Web Apps` Free, `Azure Cosmos DB` Free Tier `1,000 RU/s + 25 GB` or local `SQLite` WAL — zero Azure SQL, zero NAT Gateways, zero paid AKS/Redis, zero reliance on 12-month-expiring Blob tiers) with a `$1.00` Azure Cost Alert armed before deployment. |
| **TOTAL SOLO ENVELOPE** | **`$130.00` Max** | **`$30` AI + `$100` Azure Credit (`$0.00/mo` recurring cloud burn after day 30).** |
