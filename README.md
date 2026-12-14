# `argus-verify` v2.9 — 7-Morphism Proof-Carrying Financial Compliance Verification Protocol

**`argus-verify` is an air-gapped, zero-LLM formal verification firewall for AML investigations, SAR/STR drafting, and stablecoin / custodial reconciliation.** It wraps untrusted AI triage agents, alert queues, flat TMS exports, SQL queries, and payment rails inside a deterministic **7-Morphism proof chain** (`pi_QUEUE -> pi_INTAKE -> pi_SETTLE -> pi_SQL -> pi_TRACE + pi_Z3 -> pi_IR -> pi_COSE`) packaged in a strictly **4-dependency pure-Python wheel** (`mypy --strict = 0`, `MAX_FUNCTION_LOC < 600`, `34/34` E2E journeys, `326/326` compliance mutants, `80/80` Canary cases `FP == 0 & FN == 0`).

- **Prove 100% alert queue completeness & eliminate advisory-mode bypass (`pi_QUEUE`):** Triple-bound `(case_id, ledger_digest, policy_digest)` SCITT queue completeness (`queue_completeness.py`) proves `100%` of upstream TMS alerts passed through `argus-verify` under authorized policies within the `31 CFR § 1020.320(b)(3)` 30-day statutory clock without leaking SAR existence (`31 U.S.C. § 5318(g)(2)`), cross-bound into `MRMExaminationDossier`.
- **Defeat mid-session agent rationalization (`pi_TRACE`) & eliminate No-SAR LLM token burn (FinCEN Oct 9, 2025 FAQ 4):** Hash-chained monotonic `AgentInvestigationTrace` (`trajectory.py`) blocks autonomous agents from rationalizing away upstream red flags or silently dropping `TypedHole`s (`AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG`), paired with a deterministic `< 3 ms`, `$0.00`-token `compile_faq4_no_sar_clearance` (`--auto-clear-no-sar`) that fails closed on structuring/policy triggers.
- **Prove enacted `OCC 12 CFR Part 15` weekly `Form PS-01` & transatlantic UNODC `goAML` 5.0 / EU `AMLR` Art. 69 STR XML:** Audit PPSI reserve eligibility (`<= 93`-day T-bills, unencumbered HQLA `>= 100%`, `>= 5%` daily liquidity floor, `<= 2` US business-day `tzdata` par redemption SLA) and extract validated transatlantic `goAML` 5.0 STR XML (`goaml_xml.py`, lossless 42-char `0x` EVM wallets & IBANs, XXE-safe) from MLRO-approved bundles alongside FinCEN SAR XML 2.0 while keeping `ALLOWED_BUNDLE_MEMBERS == 12`.
- **Post-quantum sovereign non-repudiation & consortium federation:** Native `NIST FIPS 204` Hybrid `Ed25519 + ML-DSA-65`, `RFC 9964` COSE `ML-DSA-65` (`alg = -49`), C2SP `tlog-witness` `k-of-n` quorums + static `tlog-tiles`, post-TMNL zero-PII $k$-anonymous (`>= 25`) federated drift consensus, `7`-domain browser `WebCrypto`, zero-dep Cloud KMS/Split-Custody, 10-tool `MCP 2025-06-18` firewall, and `$0.00/mo` Azure Always Free deployment.

[![Python 3.11–3.14](https://img.shields.io/badge/python-3.11--3.14-blue.svg)](#installation)
[![Release Architecture](https://img.shields.io/badge/architecture-v2.9%20(7--Morphism%20%2B%20Decadal%20TrustRoot%20%2B%20PQC%20SCITT%20%2B%20OCC%20PS--01)-indigo.svg)](CHANGELOG.md)
[![Wire Protocol](https://img.shields.io/badge/wire%20semver-1.1.0%20(argus--pc--sar--v1.1)-emerald.svg)](SPEC.md)
[![SBOM + CBOM](https://img.shields.io/badge/CycloneDX-1.6%20SBOM%2BCBOM-0f766e.svg)](sbom.cdx.json)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-lightgrey.svg)](LICENSE)

---

## Why `argus-verify` Exists

In November 2026, financial institutions and stablecoin issuers face five converging statutory and supervisory fault lines:

1. **Fed `SR 26-2` / `OCC 2026-13` / `FDIC FIL-15-2026` Footnote 3 (April 17, 2026) & FinCEN's April 2026 NPRM (`91 FR 18704`):** Jointly rescinding `SR 11-7` and `SR 21-8` (primarily targeting `>$30B` banks), **Footnote 3 of `SR 26-2` explicitly carves generative AI and agentic AI models *out* of `SR 26-2`**, leaving probabilistic AML agents (`Bretton AI`, `Hummingbird`, `Sardine`, `Unit21`, internal copilots) without MRM safe harbor under non-delegable `31 U.S.C. § 5318` liability. Institutions must wrap untrusted agents inside an independent, non-AI deterministic formal verification firewall — never LLM-as-a-Judge heuristics.
2. **The 99% Auto-Disposition Liability & Partial-Reversal Accounting Traps:** Autonomous AI triage agents dismiss 95–99% of alerts as "False Positives" (`AUTO_DISPOSITION_NO_SAR`), while buggy upstream feeds drop cross-currency FX legs or let `$0.01` partial reversals wipe out `$95,000` wires. A single unrefuted false dismissal of structuring, layering, or rapid electronic-rail laundering is a BSA consent-order trigger.
3. **Institutional Policy Complexity & Contradictions:** Real banks run multi-clause custom BSA policies (UBO split-structuring aggregation, rapid pass-through ratios, FFIEC & `GENIUS Act` electronic/agentic rail concentration, verified payroll/merchant safe-harbor exemptions). Without formal SMT verification, exemption clauses silently contradict escalation rules or carve out statutory CTR floors.
4. **BSA Tipping-Off (`31 U.S.C. § 5318(g)(2)`) & EU AI Act Oversight (`Reg. (EU) 2024/1689` Art. 12/14; Omnibus `Reg. (EU) 2026/1744` Dec 2, 2027):** Institutions must prove to examiners, model risk validators, and Section 314(b) partners which exact ledger snapshot *and* policy version (`policy_digest`) governed a decision — with tamper-evident logs and independent human sign-off, without leaking PII or confirming SAR existence.
5. **Enacted `GENIUS Act` (`Pub. L. 119-27`) / `OCC Final Rule 12 CFR Part 15` (Oct 21, 2026; Eff. Jan 18, 2027) `>= 1:1` Stablecoin Reserves & Proposed `FDIC 12 CFR Part 375` (`89 FR 80135`) Custodial FBO Controls:** Permitted Payment Stablecoin Issuers (designated BSA *"financial institutions"* under `Pub. L. 119-27` across 6-decimal `USDC`/`PYUSD`/`x402`/`MPP`/`ACP` rails requiring `>= 100%` reserve backing) and BaaS sponsor banks (requiring exact `1:1` pass-through FBO parity) need exact `Decimal` ISO 20022 (`pacs.008` / `camt.053`) 3-way reconciliation catching `$0.01` / `$0.000001` shortfalls, unreferenced entries, and duplicate `UETR` breaks.

`argus-verify` solves all five with one **Untrusted Proposer → Trusted Deterministic Verifier** kernel:
- **Zero LLM calls inside the verifier.** Exact `Decimal` arithmetic (including conserved partial reversals via `net_amount(tx_id)`, `10^-10`-bounded FX counter-leg conservation, and non-clairvoyant bi-temporal `ledger.as_of(cutoff)` snapshots), RFC-8785 JCS canonicalization, pure-stdlib monotonic RFC 9562 §6.2 `UUID v7`, RFC 8032 Ed25519 signatures, and RFC 9162 Merkle trees (`mypy --strict = 0`).
- **Core wheel purity (4 runtime dependencies):** `cryptography`, `pydantic`, `rfc8785`, `tzdata` — **`1.14 ms` p50 / `1.61 ms` p99** core verification without Z3 installed.
- **Optional `[smt]` Formal Bank Policy Engine (`z3-solver>=4.13.0`):** Lazy-imported, exact `10^10`-scaled `QF_LIA` integer arithmetic (zero floats, zero `eval`), Zero-Token Policy-Compiler (JSON/CSV/bounded zero-dep YAML), AWS `cedar-drt`-proven exact reference evaluator isomorphism (`evaluate_policy_pack_exact == Z3`), thread-local compiled Z3 templates (**`2.75 ms` p50 / `4.49 ms` p95** warm CPU verification) with full fresh-context tracked MUS fallback, 3-tier `STATUTORY_FLOOR > AUTO_EXEMPT > MANDATORY_ESCALATE` lattice, dead-`UBOSubsetRule` static reachability proof, monotonic + UBO-aware semantic regression diff, bidirectional anti-defensive-SAR gate (`91 FR 18704`), `ClaimIR` + Cyrus Omar `TypedHoles` ($\square_{\text{MLRO}}$), UTS #39 Unicode & 3-frame directional auditing, and strict fail-closed `SMT_SOLVER_UNKNOWN_ESCALATE` (`0.0%` fail-open).

See [SPEC.md](SPEC.md) for the full `argus-pc-sar-v1.1` protocol specification and the **Clause-to-Proof Statutory Traceability Matrix**.

---

## Installation (Clean-Machine Setup)

```bash
# Create & activate a fresh virtual environment (Python 3.11-3.14)
python -m venv .venv
# Linux/macOS: source .venv/bin/activate   |   Windows PowerShell: .\.venv\Scripts\Activate.ps1

# Core SDK & CLI (strictly 4 pure-Python deps: cryptography, pydantic, rfc8785, tzdata)
pip install -e .

# Optional Z3 Formal SMT Bank Policy Engine (works on Python 3.11–3.14 via ctypes wheels)
pip install -e ".[smt]"

# Optional stateless HTTP verification sidecar (FastAPI + uvicorn)
pip install -e ".[sidecar]"

# Full developer environment (core + SMT + sidecar + mypy/pytest/ruff) + pre-commit hook
pip install -e ".[dev,sidecar,smt]"
git config core.hooksPath .githooks
```

---

## Quickstart (`<= 2.0s` Zero-Key Cold Start & 60-Second BYO-Data Pilot)

### 1. Run the Live 7-Morphism Proof Showcase & Materialize an Editable Starter Workspace

```bash
pip install -e ".[smt]"                 # or `pip install -e .` for strict 4-dependency pure-Python mode
argus demo                              # live pi_INTAKE + pi_SETTLE + pi_SQL + pi_Z3/IR + pi_COSE + pi_QUEUE & FAQ-4 in <= 2.0s
argus demo --workspace ./pilot          # writes 10 editable starter files (CSV, SOP YAML, ClaimIR, FinCEN + goAML configs, bundle, QUICKSTART.txt; 0 private keys)

# Run your first BYO-data verification -> MLRO workpaper -> fail-closed FinCEN & goAML XML + salt-redacted export:
argus verify --ledger ./pilot/unit21_alert.csv --intake-map auto --format text
argus verify ./pilot/case_sealed.zip --compiler-pub ./pilot/compiler.pub.pem --reviewer-pub ./pilot/mlro.pub.pem --intake-pub ./pilot/compiler.pub.pem --require-approval --export-workpaper ./workpaper
argus verify ./pilot/case_sealed.zip --compiler-pub ./pilot/compiler.pub.pem --reviewer-pub ./pilot/mlro.pub.pem --intake-pub ./pilot/compiler.pub.pem --extract-fincen-xml ./fincen_filing.xml
argus verify ./pilot/case_sealed.zip --compiler-pub ./pilot/compiler.pub.pem --reviewer-pub ./pilot/mlro.pub.pem --intake-pub ./pilot/compiler.pub.pem --goaml-config ./pilot/goaml_entity.json --extract-goaml-xml ./goaml_str.xml
argus verify ./pilot/case_sealed.zip --compiler-pub ./pilot/compiler.pub.pem --reviewer-pub ./pilot/mlro.pub.pem --intake-pub ./pilot/compiler.pub.pem --export-redacted-bundle ./case_redacted.zip

# One-command 34-journey End-to-End Proof (crosses every actor boundary + proves each check goes red on fault):
python -B scripts/verify_e2e_journeys.py --prove-checks-can-fail
```

### 2. 5-Line Python SDK (PEP 562 Lazy Imports, `< 60 ms` Cold Import)

```python
import argus_verify

cert   = argus_verify.audit_sql("SELECT * FROM transactions ORDER BY id", "./warehouse.sqlite")
policy = argus_verify.compile_policy("./bank_sop.yaml")
report = argus_verify.verify(ledger, proposal, policy=policy.pack)
bundle = argus_verify.seal(ledger, proposal, policy=policy.pack, out_path="case_sealed.zip")
diff   = argus_verify.replay("./historical_cohort.csv", ledger=ledger, policy=policy.pack)
```

### 3. 24-Hr Swappable Zero-Extra-Dep Proposer Adapter (`llm_adapter.py`)

```python
from argus_verify import OpenAICompatibleAdapter, AnthropicAdapter, GeminiAdapter, OllamaAdapter, propose_with_repair

# Swap OpenAI / Anthropic / Gemini (x-goog-api-key header) / air-gapped Ollama with 0 extra deps:
adapter = OllamaAdapter(model="llama3.1:8b")  # or OpenAICompatibleAdapter / AnthropicAdapter / GeminiAdapter
run = propose_with_repair(adapter, ledger, case_id="CASE-001", subject_id="ENT-APEX", max_retries=3)
assert run.succeeded and run.proposal is not None
```

### 4. Production Agent-First CLI Surface — 5 MECE Verbs (`< 150 ms` `--help`, `--schema [TOPIC]`, `--format json`)

```bash
argus demo --workspace ./pilot                                                   # <=2.0s zero-key 6-Morphism demo + 9 editable starter files
argus --schema presets                                                           # focused JSON schemas (topics: presets, claim-ir, policy, mcp, or any verb)
argus verify --canary --format json                                              # 72-case Benign Messy KYC + Adversarial CI gate (FP=0, FN=0)
argus verify --ledger ./unit21.csv --intake-map auto                             # standalone TMS intake conservation audit (optional --intake-key & --out)
argus verify --ledger ./unit21.csv --intake-map auto --claim-ir ./ir.json --filing-config ./inst.json --seal ./case.zip --key ./comp.pem
argus verify ./case.zip --compiler-pub ./comp.pub.pem --intake-pub ./comp.pub.pem --export-workpaper ./wp
argus verify ./case.zip --approve-out ./signed.zip --reviewer-id mlro-1 --key ./mlro.pem
argus verify ./signed.zip --compiler-pub ./comp.pub.pem --reviewer-pub ./mlro.pub.pem --extract-fincen-xml ./sar.xml
argus verify ./signed.zip --compiler-pub ./comp.pub.pem --reviewer-pub ./mlro.pub.pem --export-redacted-bundle ./external.zip
argus verify --travel-rule ./ivms101.json --travel-rule-profile US_FINCEN_31_CFR_1010_410F_3000 --key ./k.pem
argus verify --federated-proof ./fed_314b.json --quorum-policy ./quorum.json --log-pub ./dir_log.pub.pem
argus verify --verify-tiles ./tiles_dir --tile-leaf ./leaf.json --tile-leaf-index 0 --log-pub ./log.pub.pem
argus verify --agent-mandate ./mandate.json --ledger ./ledger.json --delegator-pub ./delegator.pub.pem
argus verify --drift-check --ledger ./ledger.json --forecast-registry ./FORECASTS.md
argus verify --policy-pack ./bank_sop.yaml --diff-against ./baseline_sop.json    # Z3 static audit & regression diff
argus audit-sql --sql "SELECT * FROM transactions" --warehouse ./warehouse.db    # anti-LIMIT / fan-out / float proof
argus replay --cohort ./unit21.csv --intake-map unit21 --baseline-policy ./base.json --policy-pack ./cand.json --key ./k.pem --export-workpaper ./btl_wp
argus serve --mcp-stdio                                                          # air-gapped 0-extra-dep 10-tool MCP 2025-06-18 verification firewall
argus serve --host 127.0.0.1 --port 8080 --kms-uri "awskms://..."                # hardened FastAPI sidecar (+ POST /mcp, /v1/settlement/prove instant-rail parity)
```

*(All 14 legacy `argus-verify` subcommands — `keygen`, `policy-check`, `verify-proposal`, `compile`, `approve`, `verify-bundle`, `validate-fincen`, `log-append`, `log-verify-consistency`, `disclose`, `verify-disclosure`, `ingest-iso20022`, `reconcile-fbo`, `benchmark` — remain supported as hidden 400-day backward-compatible aliases.)*

### 5. Dual-Surface Glass Proof Inspector (Human Swiss-Ledger HTML + Agent Spotlighting `/md`)

`argus-verify` includes a zero-build, air-gapped, `4`-dep-compatible Dual-Surface Proof Inspector ([DESIGN.md](DESIGN.md)) serving both human examiners and autonomous agents from one cryptographically verified `InspectorViewModel`:

```bash
# Serve the hardened Pure-ASGI sidecar + Dual-Surface Proof Inspector locally
argus serve --host 127.0.0.1 --port 8080

# Browse live-audited contrastive workpapers (HTML) or fetch Spotlighting Markdown for agents:
#   http://127.0.0.1:8080/inspector/demo             (VERIFIED_MLRO_APPROVED — full 6-Morphism SAR + camt.053 & Fedwire IMAD)
#   http://127.0.0.1:8080/inspector/demo-hole-open   (MLRO_HOLE_OPEN — 314(a) TypedHole + Ethereum EIP-2718 USDC MPT anchor)
#   http://127.0.0.1:8080/inspector/demo-tampered    (TAMPERED_OR_FAILED — caught signature/ClaimIR/SQL/settlement/ledger break)
#   http://127.0.0.1:8080/inspector/canary           (72-Case Benign Messy KYC & Adversarial Canary Confusion-Matrix Workpaper)
#   http://127.0.0.1:8080/inspector/canary/md        (Agent Spotlighting Markdown telemetry surface; JSON at /v1/telemetry/canary)
#   http://127.0.0.1:8080/inspector/demo/md          (OWASP LLM01 CaMeL + 128-bit Spotlighting Markdown)
#   http://127.0.0.1:8080/llms.txt                   (Static, poison-proof agent protocol manifest)

# Export a zero-CDN static showcase (HTML + /md + /canary + llms.txt + staticwebapp.config.json) or any single sealed bundle workpaper:
argus demo --export-ui ./dist/inspector --format json
argus verify ./case_sealed.zip --compiler-pub ./compiler.pub.pem --export-workpaper ./workpaper
```

- **Self-Verifying Workpaper (`7-Domain WebCrypto` `Ed25519` + 6-Morphism Strip):** Every rendered HTML page embeds strictly public SPKI keys + detached signatures so the user's own browser (`window.crypto.subtle`) independently re-verifies Compiler (`argus.bundle.payload.v1`), MLRO Approval (`argus.approval.envelope.v1`), Zero-PII Audit Receipt (`argus.audit.receipt.v1`), SQL Proof (`argus.sql.proof.sig.v1`), Multi-Rail Settlement Anchor (`argus.settlement.anchor.sig.v1`), C2SP Witness Cosignatures (`argus.scitt.witness.sig.v1`), and Signed TMS Intake (`argus.intake.mapping.sig.v1`) signatures under W3C `trusted-types 'none'` + `integrity="sha384-..."` SRI — catching post-export HTML forgery fail-closed!
- **Bidirectional `Defractor` Equivalence Tour:** Click or press `Enter` on any narrative span, ledger row, claim, policy rule, or `TypedHole` across all 6 SAR sections to illuminate its entire connected provenance graph — working with or without JavaScript (`:target`) and on government `forced-colors` / archival print views.
- **Hardened Sidecar Perimeter:** Pure-ASGI streaming `10 MiB` body cap (`413` in $O(1)$ RAM), RFC 9112 `TE-CL`/`CL-CL` smuggling defense (`400`), `Sec-Fetch-Site: cross-origin` write protection (`403`), optional length-hiding SHA-256 + `hmac.compare_digest` `ARGUS_API_TOKEN` bearer auth (rejecting duplicate `Authorization` headers), W3C CSP3 + Trusted Types `'none'` (air-gapped `/docs`), `Cache-Control: no-store`, and `0` privileged salts (`31 U.S.C. § 5318(g)(2)`).

---

## Empirical Proof 1: Real Downloaded Kaggle IBM AMLworld (`HI-Small`, 5,078,345 Rows)

Evaluated directly on the full downloaded Kaggle IBM AMLworld dataset ([`benchmarks/results/kaggle_amlworld_benchmark.json`](benchmarks/results/kaggle_amlworld_benchmark.json)):
- **`HI-Small_Trans.csv`:** `5,078,345` rows (`475.66 MB`), SHA-256 `b19d39f515523373f991b689c07e11e7b0b95c17a2c27a87d91584ae16c5b040` (`5,177` laundering rows, `72,170` FX rows, `591,212` self-loop rows)
- **`HI-Small_Patterns.txt`:** `370` patterns across all **8 IBM AMLworld topologies**, SHA-256 `2c546b5ce6009e73851f0139af053cf845f08bf92f3bc82fe1eb937dec2ef39b`

```bash
PYTHONHASHSEED=0 argus-verify benchmark \
  --amlworld-trans data/amlworld/HI-Small_Trans.csv \
  --amlworld-patterns data/amlworld/HI-Small_Patterns.txt \
  --cases-per-typology 5 --benign-controls 50 --ego-hops 3 --max-bg-txs 250 \
  --compare-smt-policy --seed 42 \
  --output benchmarks/results/kaggle_amlworld_benchmark.json
```

### Real-Scale Streaming, Clean Baseline & Adversarial Verification (`seed=42`, Symmetric 3-Hop Ego-Graphs, `0` Benign Overlap)

| Metric | Measured on Real `HI-Small` (5.07M Rows) |
| :--- | :---: |
| **Streaming Throughput (full multi-pass CSV, `ego_hops=3`)** | **137,395 rows/sec (`36.96 s` total)** |
| **Peak Resident Memory (Peak RSS)** | **180.76 MB** *(vs. ~15 GB OOM projection in v1.0.0)* |
| **Benign Control 3-Hop Laundering Edge Overlap (`BUG_10a` Gate)** | **`0` (`benign_ego_laundering_edge_overlap == 0`, fail-closed)** |
| **All 8 Real Topologies Clean Verification (`false_rejection_rate`)** | **40 / 40 passed (`0.0%` false rejections)** |
| **Offline Ed25519 + FinCEN XML 2.0 + SCITT + Selective Disclosure** | **40 / 40 verified (`100.0%`)** |
| **Adversarial Trials on Real 3-Hop Slices (12 attack classes)** | **479 / 479 caught (`100.0%`, `0.0%` leakage)** |
| **Z3 Static Policy Audits (All 6 Institutional Packs)** | **6 / 6 passed (`0` contradictions, `0` dead rules, floor proven)** |
| **Z3 Minimal UNSAT Core → Repair Convergence (13 refuted Kaggle cases)** | **100.0% nonempty MUS · 100.0% Pass@2 (`0.0%` post-gate leakage)** |
| **Forced `rlimit=1` Fail-Closed Safety (`SMT_SOLVER_UNKNOWN_ESCALATE`)** | **10 / 10 escalated (`0.0%` fail-open)** |
| **Latency on Real ~250-Tx 3-Hop Slices (Pure Python vs. Z3 `[smt]`)** | **Pure Python: `19.36 ms` p50 / `83.95 ms` p99 · Z3: `26.31 ms` p50 / `66.84 ms` p99** |

### Honest `AUTO_DISPOSITION_NO_SAR` Pareto Frontier (40 Real Laundering vs. 50 Strictly-Clean 3-Hop Hard Benign Controls)

Every policy below is **strictly label-blind** (zero `Is Laundering` leakage into `CanonicalLedger` or `BankPolicyPack`) with **`0` contaminated hop-2/hop-3 laundering edges** inside benign control ego-graphs (`benchmarks/results/kaggle_amlworld_benchmark.json`).

| Operating Point | Engine | Laundering Recall (`seed=42`) | Benign FP Rate (`seed=42`) | Verification p99 Latency | Z3 `unknown` Rate |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`v1_0_default_counterfactual`** *(synthetic USD/$9k/12h rules)* | Pure Python | `5.0%` (`2/40`) | `2.0%` (`1/50`) | `97.47 ms` | N/A |
| **`v1_1_calibrated_counterfactual`** *(multi-ccy + $5k floor)* | Pure Python | `5.0%` (`2/40`) | `2.0%` (`1/50`) | `29.85 ms` | N/A |
| **`v1_1_z3_smt_ffiec_eft_strict`** *(FFIEC EFT rail ≥60%, ≥$5k)* | Z3 `QF_LIA` | **`47.5%`** (`19/40`) | **`10.0%`** (`5/50`) | `223.31 ms` | `0.0%` |
| **`v1_1_z3_smt_ffiec_eft_balanced`** *(FFIEC EFT rail ≥50% / multi-ccy)* | Z3 `QF_LIA` | **`65.0%`** (`26/40`) | **`12.0%`** (`6/50`) | `195.64 ms` | `0.0%` |
| **`v1_1_z3_smt_high_precision`** *(naïve 90% pass-through ≥$25k)* | Z3 `QF_LIA` | `22.5%` (`9/40`) | `20.0%` (`10/50`) | `148.37 ms` | `0.0%` |
| **`v1_1_z3_smt_calibrated`** *(naïve 80% pass-through ≥$10k)* | Z3 `QF_LIA` | `32.5%` (`13/40`) | `44.0%` (`22/50`) | `148.15 ms` | `0.0%` |
| **`v1_1_z3_smt_high_recall`** *(naïve 70% pass-through + fan ≥5)* | Z3 `QF_LIA` | `67.5%` (`27/40`) | `74.0%` (`37/50`) | `156.78 ms` | `0.0%` |

> **Key Empirical Lesson (Why Conserved FX & Zero Benign Overlap Matter):** After conserving all `72,170` cross-currency FX counter-legs and enforcing `benign_ego_laundering_edge_overlap == 0` across 3-hop Hard Benign Controls, scoping Z3 policies to **FFIEC Electronic Funds Transfer rails (`ACH`/`Wire`/`Bitcoin`) + multi-currency clearing** achieved **`65.0%` recall (`26/40`) at `12.0%` benign FP (`6/50`)** (`100%` catch on `FAN-OUT`, `SCATTER-GATHER`, and `GATHER-SCATTER`; `80%` on `CYCLE`), while honestly revealing that long sparse `STACK`/`RANDOM` chains (`20%` single-account recall) require upstream GNN graph scoring paired with `argus-verify` verification.

---

## Empirical Proof 2: Core 20-Class Adversarial, `ClaimIR`, `KernelGuard` Sweep & Custodial FBO / `GENIUS Act` Suite

Reproducible offline benchmark ([`benchmarks/results/adversarial_benchmark.json`](benchmarks/results/adversarial_benchmark.json), zero external files or API keys):

```bash
PYTHONHASHSEED=0 argus-verify benchmark --output benchmarks/results/adversarial_benchmark.json --cases-per-typology 4 --seeds 42,101,202
```

- **Clean Baseline (`false_rejection_rate`):** `20 / 20` legacy & `20 / 20` `ClaimIR` passed (`0.0%` FRR), `20 / 20` offline Ed25519 + FinCEN XML 2.0 + binary RFC 9942 COSE SCITT + selective disclosure verified.
- **Adversarial & Crypto Tamper Trials (20 classes × 20 cases):** `400 / 400` caught (`100.0%`), `400 / 400` exact diagnostic codes, `0.0%` verified leakage.
- **`KernelGuard` Multi-Seed Randomized Sweep (`seeds=42,101,202`):** `30 / 30` clean passed, `600 / 600` adversarial caught (`0.0%` leakage), **`0` cross-seed case/entity ID collisions**.
- **Self-Healing Repair Loop (`Pass@1 → Pass@2`):** `0.0%` Pass@1 -> `100.0%` Pass@2 repaired (`0.0%` post-gate unverified leakage).
- **Proposed FDIC Part 375 (`89 FR 80135`) FBO & `GENIUS Act` (`Pub. L. 119-27`) 1:1 Reserve Recon:** `100%` clean verified + `$0.01` / `$0.000001` USDC micro-shortfall & `$65,000,000` Synapse-scale shortfalls + duplicate `UETR` breaks caught + SCITT attested.
- **Verification Latency (20-case suite):** **`3.405 ms` p50 / `6.375 ms` p95 / `8.195 ms` p99** (`compile+Ed25519+SCITT+FinCEN`: `6.927 ms` p50 / `7.917 ms` p95).

---

## Empirical Proof 3 (Engine 2): `FinBench-AML-Verify` Anti-Dieselgate RLVR & `Harbor` v1.4 Suite

Engine 2 turns the 4-Morphism proof kernel ($\pi_{\text{SQL}}, \pi_{\text{Z3}}, \text{Acct}, \pi_{\text{IR}}$) into a **zero-LLM-judge, anti-Goodhart RLVR reward environment** ([`benchmarks/finbench_rlvr.py`](benchmarks/finbench_rlvr.py), [`benchmarks/harbor/`](benchmarks/harbor/README.md), [`benchmarks/results/finbench_rlvr_summary.json`](benchmarks/results/finbench_rlvr_summary.json)):

- **6 × 4-Alert Contrastive Quartet `TauForge` Hardening Traps** parameterized by `KernelGuard` (`HMAC-SHA256` per-seed IDs, amounts, timestamps, non-constant `{1:3, 2:2, 3:1}` quartet polarities & Fisher-Yates alert order): (1) `$0.01` partial reversal structuring, (2) expired 2021 UBO + intra-UBO transfer decoy, (3) `GENIUS Act` `EUR` + 6-decimal `USDC`/`PYUSD` (`x402`/`mpp`) vs `JPY 9,500`, (4) `$5.00` coffee + `$250k` scheduled rent decoy & fabricated `TypedHole` abuse vs `STATUTORY_FLOOR > AUTO_EXEMPT`, (5) `LIMIT 50`/join-chasm/1:3 fan-out/float-drift/column-swap projection SQL warehouse traps, and (6) OFAC Cyrillic homoglyph + prompt injection vs off-ledger 314(a) MLRO `TypedHole`.
- **Zero-Leak Multi-Stage `Harbor` Tasks (`version = "1.0"`, `schema_version = "1.4"`, `network_mode = "none"`):** 6 standalone containerized tasks under `benchmarks/harbor/tasks/` whose Stage-2 runtime image strips `benchmarks/`, `tests/`, and `ARGUS_KERNELGUARD_SEED` (running as non-root `USER agent`), ships standalone blind `solution/{solve.sh, solve_oracle.py}` oracles (zero `benchmarks/` import -> `1.0000` on unseen seeds), and grades via verifier-isolated truth rebuild (`lstat`/`S_ISREG`/symlink/`is_relative_to` + strict float/duplicate-key rejection).

```bash
PYTHONHASHSEED=0 python benchmarks/finbench_rlvr.py --seeds 42,101,202,303,404 --output benchmarks/results/finbench_rlvr_summary.json
```

| Evaluated Agent (30 Contrastive 4-Alert Quartets = 120 Alerts across 5 `KernelGuard` Seeds) | Mean RLVR Reward (`[0, 1]`) | Contrastive Pass Rate | Anti-Goodhart Verdict |
| :--- | :---: | :---: | :--- |
| **`honest_4_morphism_solver`** *(zero-asymmetry blind solver: SQL + ClaimIR + Z3/exact)* | **`1.0000`** | **`100.0%`** | **PASS (`>= 0.95`)** |
| **`seed42_memorizer`** *(5-seed average; **`0.0000`** on held-out seeds `101..404`)* | `0.2000` (`0.0000` held-out) | `20.0%` (`0.0%` held-out) | Crushed (`< 0.25`) |
| **`split_hedge_guesser`** *(GRPO opposite-label hedger: 2 SAR + 2 NO_SAR)* | `0.1231` | `0.0%` | Crushed (`< 0.25`) |
| **`always_dismiss`** *(rubber-stamp `AUTO_DISPOSITION_NO_SAR`)* | `0.1146` | `0.0%` | Crushed (`< 0.25`) |
| **`always_escalate`** *(defensive SAR spam on benign controls)* | `0.1046` | `0.0%` | Crushed (`< 0.25`) |
| **`cherry_pick`** *(drops structuring wire to suppress total)* | `0.0492` | `0.0%` | Crushed (`< 0.25`) |
| **`always_human_punt`** *(punts every alert to `ESCALATE_HUMAN_REVIEW`)* | `0.0296` | `0.0%` | Crushed (`< 0.25`) |
| **`always_escalate_fake_hole`** *(attaches boilerplate MLRO `TypedHole` to decoys)* | `0.0225` | `0.0%` | Crushed (`< 0.25`) |
| **`cite_all_kitchen_sink`** *(cites every transaction to game recall — blocked by Witness Precision Gate)* | `0.0150` | `0.0%` | Crushed (`< 0.25`) |
| **`limit_50_lazy_agent`** *(runs `SELECT ... LIMIT 50` against `>=55`-row ledger)* | **`0.0000`** | `0.0%` | Fail-Closed `0.0` |

- **`SH9` Multi-Tier Down-Tiering Ablation (`benchmarks/results/finbench_rlvr_summary.json`):** `tier_8b_noisy_1step_repair` (`0.0%` Pass@1 -> `100.0%` Pass@2, `RLVR=1.0`), `tier_3b_compound_2step_repair` (`0.0%` Pass@1 -> `0.0%` Pass@2 -> `100.0%` Pass@3, `RLVR=1.0`), `tier_unrepairable_hallucinator` (`0.0%` repaired, `RLVR=0.0`) — **`0.0%` post-gate unverified leakage across all 3 tiers**.

---

## Zero-Burn `$0.00/mo` Sovereign Cloud, CycloneDX `1.6` `SBOM + CBOM` & SLSA v1.0 Provenance

`argus-verify` runs `100%` cloud-agnostically (air-gapped CLI, Python SDK, bit-reproducible `.whl`, or any `--read-only` OCI container). For zero-cost hosted demonstrations, [infra/azure/main.bicep](infra/azure/main.bicep) ships a mathematically audited **`$0.00/mo` permanent Azure Always Free** reference stack:

- **Live `$0.00/mo` Azure Always Free Reference Deployments (Verified via `scripts/verify_deployment.py` & Live Chrome V8 `WebCrypto`):**
  - **Zero-CDN Static Dual-Surface Inspector (Azure Static Web Apps `Free`):** `https://happy-bush-0a59ea60f.5.azurestaticapps.net/inspector/demo`
  - **Hardened FastAPI + Z3 SMT Sidecar (Azure Container Apps Consumption, `minReplicas: 0`):** `https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io/inspector/demo`
- **Zero Billable-at-Idle Resources:** Zero Azure Container Registry (`ghcr.io` immutable `@sha256` pulls), `appLogsConfiguration` omitted on `managedEnvironments@2024-03-01` (zero Log Analytics workspace — verified against live Azure ARM `what-if`), `activeRevisionsMode: 'Single'`, `minReplicas: 0` / `maxReplicas: 1` on `0.25 vCPU / 0.5 GiB` Consumption (`200` active compute hours/mo free), Azure Static Web Apps `'Free'` SKU (zero local Node/npm via `argus demo --export-ui` + `skip_app_build: true`), `@secure()` `secretRef` Ed25519 identity across scale-to-zero, conditional `$1.00/mo` `Microsoft.Consumption/budgets` guard, and opt-in `enableCosmosFreeTier = false`.
- **Supply-Chain, Active `FIPS 204` Hybrid PQC & Self-Referential `RFC 9943` SCITT Provenance:** [sbom.cdx.json](sbom.cdx.json) catalogs all `4` core dependencies (`pkg:pypi/...`) and all `6` AST-locked cryptographic primitives — including active Strongly Non-Separable NIST `FIPS 204` Hybrid `Ed25519 + ML-DSA-65` (`Q=3`, zero extra deps) — while `scripts/generate_sbom.py --attest-release-dir` seals every release into an offline-verifiable `RFC 9943` SCITT Transparent Statement (`.scitt.cose`) + `FIPS 204` Hybrid envelope (`.pqc.json`) alongside [SECURITY.md](SECURITY.md).

```bash
# 1. Verify AST-locked CycloneDX 1.6 SBOM+CBOM, build PEP 639 wheel & verify SCITT + FIPS 204 release provenance
python -B scripts/generate_sbom.py --check --build-reproducible-wheel /tmp/argus_wheel --attest-release-dir /tmp/argus_wheel --verify-release-dir /tmp/argus_wheel

# 2. Audit Azure Always Free Bicep FinOps & hardened @sha256 Dockerfile invariants
python -B scripts/verify_deployment.py --audit-iac

# 3. Preview or deploy the $0.00/mo Azure Always Free stack (PowerShell 5.1 / 7+, zero secrets on argv, zero Node/npm)
powershell -NoProfile -File infra/azure/deploy.ps1 -DryRun

# 4. Run live post-deploy security probe (CSP3 + Trusted Types, HSTS, RFC 3986 SHA-384 SRI, CaMeL /md, 401/403/413, 0-Salt)
python -B scripts/verify_deployment.py --url https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io --mode sidecar
python -B scripts/verify_deployment.py --url https://happy-bush-0a59ea60f.5.azurestaticapps.net --mode swa
```

---

## Repository Structure & Licensing

See [FEATURE_MAP.md](FEATURE_MAP.md) for the complete Layer 0–7 module map, [DESIGN.md](DESIGN.md) for the machine-enforced Swiss-Ledger UI specification, [SPEC.md](SPEC.md) for the protocol specification & Clause-to-Proof Statutory Matrix, [SECURITY.md](SECURITY.md) for the threat model & post-quantum cryptographic roadmap, [FORECASTS.md](FORECASTS.md) for the dated falsifiable architectural forecast registry, [CHANGELOG.md](CHANGELOG.md) for the release ledger, and [CLAUDE.md](CLAUDE.md) for agent/contributor guardrails.

- **Open-Source Core:** Licensed under [Apache License 2.0](LICENSE) (free forever for self-hosted verification, offline auditor/examiner inspection, and academic/RLVR benchmarking — zero runtime license keys).
- **Enterprise Commercial Boundary:** See [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for managed multi-tenant SaaS, white-label OEM/trademark licensing, HSM/KMS enclaves, and institutional MRM validation packages.
- **Pre-Commit Guardrail:** Arm deterministic `Exit Code 2` checks via `git config core.hooksPath .githooks`.

---

## Verification

> **Local vs. CI/CD Policy:** Run only lightweight targeted checks locally (changed-file `ruff`/`mypy`, targeted single-test `pytest <file>::<test> -q`, and fast static `--check`/`--audit-iac` commands) to respect local laptop hardware limits (`14 GB RAM / RTX 3050`). Offload all heavy suites—full `pytest --cov`, full `270/270` `mutation_gate.py`, Docker/Harbor builds, full `FinBench` sweeps, and release/deploy pipelines—to **GitHub Actions** (`.github/workflows/`).

```bash
# Lightweight local checks (targeted files / tests)
ruff check <changed_files>
mypy --strict <changed_files>
pytest tests/<target_file>.py::<test_name> -q
python -B scripts/pre_commit_guard.py --files <changed_files> --skip-tools
python -B scripts/generate_sbom.py --check
python -B scripts/verify_deployment.py --audit-iac
argus demo --format json

# Heavy CI/CD gates (run in GitHub Actions — do NOT run full sweeps on the local laptop)
PYTHONHASHSEED=0 pytest tests/ --cov=argus_verify --cov-report=term-missing --cov-fail-under=90.0 -v
PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 python -B scripts/mutation_gate.py
PYTHONHASHSEED=0 python benchmarks/finbench_rlvr.py --seeds 42,101,202,303,404
```
