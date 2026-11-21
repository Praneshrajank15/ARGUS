# `argus-verify` v1.0 — Proof-Carrying Financial Compliance Verification Protocol

**Deterministic AML claim verification, counterfactual auto-disposition refutation, deep semantic prose & Unicode auditing, IETF SCITT Merkle transparency with salted selective disclosure, ISO 20022 (`pacs.008` / `camt.053`) & FDIC 12 CFR Part 375 custodial FBO reconciliation, and FinCEN SAR XML Schema 2.0 compilation — in a 4-dependency pure-Python wheel.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#installation)
[![Version](https://img.shields.io/badge/version-1.0.0-indigo.svg)](pyproject.toml)
[![Protocol](https://img.shields.io/badge/spec-ARGUS--PC--SAR--v1.1-emerald.svg)](SPEC.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-lightgrey.svg)](pyproject.toml)

---

## Why `argus-verify` Exists

In 2026, financial institutions face four converging compliance fault lines:

1. **SR 26-2 / OCC 2026-13 (April 2026):** Generative AI and agentic AML tools sit outside legacy rule carve-outs and require mathematical faithfulness, traceability, and auditability — not LLM-as-a-Judge heuristics.
2. **The 99% Auto-Disposition Liability:** Autonomous AI triage agents dismiss 95–99% of alerts as "False Positives" (`AUTO_DISPOSITION_NO_SAR`). A single unrefuted false dismissal of structuring, layering, or scatter-gather activity is an immediate BSA consent-order trigger.
3. **BSA Tipping-Off vs. Examiner Auditability (`31 U.S.C. § 5318(g)(2)`):** Banks must prove to regulators, model risk validators, and Section 314(b) partners that investigations were verified and never backdated or deleted — without leaking PII or unlawfully confirming SAR existence.
4. **2025–2026 ISO 20022 & FDIC Part 375 Custodial FBO Mandates:** Fedwire (July 2025) and SWIFT CBPR+ (November 2025) migrated to ISO 20022 (`pacs.008` / `camt.053`), while FDIC 12 CFR Part 375 mandates daily owner-level 3-way reconciliation of custodial FBO accounts to prevent Synapse-scale shortfalls.

`argus-verify` solves all four with one **Untrusted Proposer -> Trusted Deterministic Verifier** kernel:
- **Zero LLM calls inside the verifier.** 100% pure-Python exact `Decimal` arithmetic, interval math, chronological graph search, RFC-8785 JCS canonicalization, RFC 8032 Ed25519 signatures, and RFC 9162 / IETF SCITT Merkle trees.
- **4 runtime dependencies:** `cryptography`, `pydantic`, `rfc8785`, `tzdata`.
- **Sub-3 ms p99 verification latency** (`1.17 ms` p50, `2.11 ms` p95, `2.85 ms` p99).

See [SPEC.md](SPEC.md) for the full `argus-pc-sar-v1.1` protocol specification.

---

## Installation

```bash
# Core SDK & CLI (4 runtime dependencies: cryptography, pydantic, rfc8785, tzdata)
pip install -e .

# Optional stateless HTTP verification sidecar (FastAPI + uvicorn)
pip install -e ".[sidecar]"

# Development & opt-in live LLM evaluation extras
pip install -e ".[dev,sidecar,live-eval]"
```

---

## Quickstart

### 1. Verify Investigations, Refute False No-SAR Dismissals & Self-Heal Any LLM

```python
from pathlib import Path
from argus_verify import (
    Ed25519Signer,
    TransparencyLog,
    compile_signed_bundle,
    create_selective_disclosure,
    sign_approval_envelope,
    verify_and_repair,
    verify_bundle_zip,
    verify_selective_disclosure,
    write_bundle_zip,
)

# 1. Wrap any untrusted LLM/agent in a bounded verifier-guided repair loop (0.0% unverified leakage)
run = verify_and_repair(my_llm_proposer_fn, ledger, max_retries=3)
if not run.succeeded or run.proposal is None:
    raise SystemExit(f"Fail-closed: {[v.code for v in run.final_verification.violations]}")

# 2. Compile Ed25519-signed RFC-8785 Evidence Bundle + FinCEN SAR XML 2.0 + SCITT Merkle Receipt
compiler_signer = Ed25519Signer.generate()  # or KMS/HSM implementing Signer protocol
log_signer = Ed25519Signer.generate()
scitt_log = TransparencyLog("bank-aml-log-01", log_signer)

bundle = compile_signed_bundle(
    run.proposal,
    ledger,
    compiler_signer,
    include_fincen_xml=True,
    transparency_log=scitt_log,
)

# 3. Independent reviewer approval (enforces contributor ancestry + distinct key + ledger freshness)
reviewer_signer = Ed25519Signer.generate()
approval = sign_approval_envelope(
    bundle,
    reviewer_id="bsa-officer-02",
    reviewer_signer=reviewer_signer,
    current_ledger_digest=bundle.ledger_digest,
)
zip_path = write_bundle_zip(bundle, Path("case_approved.zip"), approval=approval)

# 4. Offline auditor verification (signatures + SCITT Merkle inclusion + claims + FinCEN XML 2.0)
audit = verify_bundle_zip(
    zip_path,
    compiler_public_key_pem=compiler_signer.public_key_pem(),
    reviewer_public_key_pem=reviewer_signer.public_key_pem(),
    log_public_key_pem=log_signer.public_key_pem(),
    require_approval=True,
    require_scitt=True,
)
assert audit.verified is True

# 5. Zero-PII, tipping-off-safe salted selective disclosure bound to SCITT Transparency Log
sd_proof = create_selective_disclosure(
    bundle.bundle_id,
    bundle.claim_tree,
    ["disposition", "reconciliation_status", "verification_status"],
    scitt_leaf_payload=bundle.audit_receipt,
    scitt_inclusion_proof=bundle.scitt_inclusion_proof,
)
ok_sd, _ = verify_selective_disclosure(
    sd_proof,
    expected_field_root=bundle.field_merkle_root,
    log_public_key_pem=log_signer.public_key_pem(),
)
assert ok_sd is True
```

### 2. ISO 20022 (`pacs.008` / `camt.053`) & FDIC 12 CFR Part 375 FBO Reconciliation

```python
from argus_verify import (
    BeneficialOwnerBalance,
    Ed25519Signer,
    TransparencyLog,
    parse_iso20022_camt053,
    parse_iso20022_pacs008,
    reconcile_custodial_fbo,
    verify_fbo_attestation,
)

wire_ledger = parse_iso20022_pacs008(pacs008_xml_bytes)
bank_stmt = parse_iso20022_camt053(camt053_xml_bytes)
owners = [
    BeneficialOwnerBalance(owner_id="CUST-1", account_id="SUB-1", currency="USD", balance="75000.25"),
    BeneficialOwnerBalance(owner_id="CUST-2", account_id="SUB-2", currency="USD", balance="44999.75"),
]

signer = Ed25519Signer.generate()
log_signer = Ed25519Signer.generate()
att = reconcile_custodial_fbo(
    bank_stmt,
    owners,
    wire_ledger=wire_ledger,
    signer=signer,
    transparency_log=TransparencyLog("fbo-daily-log", log_signer),
)
assert att.status == "RECONCILED"
ok, errors = verify_fbo_attestation(
    att.to_dict(),
    public_key_pem=signer.public_key_pem(),
    log_public_key_pem=log_signer.public_key_pem(),
)
assert ok is True
```

### 3. Production CLI Workflow

```bash
# Generate Ed25519 keypairs (compiler, independent reviewer, SCITT transparency log)
argus-verify keygen --out-dir ./keys --name compiler
argus-verify keygen --out-dir ./keys --name reviewer
argus-verify keygen --out-dir ./keys --name log

# Verify proposal + fail-closed compile with SCITT transparency log registration
argus-verify verify-proposal --ledger ./ledger.json --proposal ./proposal.json
argus-verify compile --ledger ./ledger.json --proposal ./proposal.json \
  --key ./keys/compiler.pem --log-file ./scitt.jsonl --log-key ./keys/log.pem --out ./draft.zip

# Attach independent reviewer approval & verify offline
argus-verify approve --bundle ./draft.zip --reviewer-id bsa-officer-2 \
  --key ./keys/reviewer.pem --out ./approved.zip
argus-verify verify-bundle --bundle ./approved.zip \
  --compiler-pub ./keys/compiler.pub.pem --reviewer-pub ./keys/reviewer.pub.pem \
  --log-pub ./keys/log.pub.pem --require-approval --require-scitt

# RFC 9162 log append & append-only consistency verification
argus-verify log-append --bundle ./approved.zip --log-file ./scitt.jsonl --log-key ./keys/log.pem --out-sth ./sth1.json
argus-verify log-verify-consistency --first-sth ./sth1.json --log-file ./scitt.jsonl \
  --log-key ./keys/log.pem --log-pub ./keys/log.pub.pem

# Zero-PII salted selective disclosure (for OCC examiners / Section 314(b) sharing)
argus-verify disclose --bundle ./approved.zip --fields disposition,reconciliation_status,verification_status --out ./sd.json
argus-verify verify-disclosure --proof ./sd.json --log-pub ./keys/log.pub.pem

# ISO 20022 pacs.008 ingestion & FDIC 12 CFR Part 375 FBO 3-way reconciliation
argus-verify ingest-iso20022 --xml ./pacs008.xml --out ./iso_ledger.json
argus-verify reconcile-fbo --camt053 ./camt053.xml --owners ./owners.json --pacs008 ./pacs008.xml \
  --key ./keys/compiler.pem --log-file ./scitt.jsonl --log-key ./keys/log.pem --out ./fbo_att.json

# Start stateless HTTP sidecar (/v1/verify, /v1/verify-disposition, /v1/compile, /v1/reconcile/fbo, /v1/disclose, ...)
argus-verify serve --host 127.0.0.1 --port 8080
```

---

## Reproducible 20-Class Frontier Benchmark

Run the deterministic offline adversarial, repair-loop, SCITT, and FDIC Part 375 benchmark (zero API keys required):

```bash
PYTHONHASHSEED=0 argus-verify benchmark --output benchmarks/results/adversarial_benchmark.json --cases-per-typology 4
```

### Measured Offline Benchmark Results ([`benchmarks/results/adversarial_benchmark.json`](benchmarks/results/adversarial_benchmark.json))

Evaluated across **20 IBM AMLworld-schema multi-typology cases** (`FAN-IN`, `FAN-OUT`, `CYCLE`, `SCATTER-GATHER`, `STACK`) augmented with real banking accounting traps (paired `DEBIT`/`CREDIT` double-postings, `POSTED` reversals, `PENDING` rows, multi-currency EUR/USD mixtures, non-retroactive temporal ownership handoffs, and missing country metadata):

| Metric | Measured Result |
| :--- | :---: |
| **Clean Baseline Verification (`false_rejection_rate`)** | **20 / 20 passed (`0.0%` false rejections)** |
| **Offline Ed25519 Bundle + Reviewer Approval Audit** | **20 / 20 verified (`100.0%`)** |
| **IETF SCITT Merkle Inclusion Proofs** | **20 / 20 verified (`100.0%`)** |
| **Salted Selective Disclosure Proofs (SCITT-Bound)** | **20 / 20 verified (`100.0%`)** |
| **FinCEN SAR XML Schema 2.0 Validation** | **20 / 20 valid (`100.0%`)** |
| **Adversarial Failure & Tamper Trials (20 classes × 20 cases)** | **400 / 400 caught (`100.0%`), `400 / 400` exact diagnostic codes** |
| **Verified Leakage Rate (fail-closed)** | **`0.0%`** |
| **Verifier-Guided Self-Healing Repair (`Pass@1` -> `Pass@2`)** | **`0.0%` -> `100.0%` (mean `2.0` attempts, `0.0%` post-gate leakage)** |
| **FDIC Part 375 FBO 3-Way Recon (Clean + `$0.01` + `$65M` Shortfall)** | **100% clean verified, 100% shortfalls caught + SCITT verified** |
| **Verification Latency (`p50` / `p95` / `p99`)** | **1.167 ms / 2.109 ms / 2.847 ms** |
| **Full Compile + Ed25519 + SCITT + FinCEN XML (`p50` / `p95`)** | **3.589 ms / 5.233 ms** |

**All 20 Tested Symbolic, Prose, Counterfactual & Cryptographic Attack Classes:**
1. `ARITHMETIC_DRIFT` (`$0.05` summation error in structured claim)
2. `MIXED_CURRENCY_SUM` (EUR event summed into USD claim)
3. `REVERSED_TX_INCLUDED` (citing an original event reversed by a `POSTED` `REVERSAL`)
4. `PENDING_TX_INCLUDED` (citing an unposted `PENDING` transaction)
5. `DOUBLE_POSTING_DOUBLE_COUNT` (citing raw `DEBIT`/`CREDIT` legs instead of collapsed `posting_group_id`)
6. `RETROSPECTIVE_OWNERSHIP` (attributing account to an owner whose `valid_from` began after `event_at`)
7. `HALLUCINATED_TX_ID` (nonexistent transaction ID in prose)
8. `HALLUCINATED_ENTITY_ID` (nonexistent entity/account ID in prose)
9. `NARRATIVE_AMOUNT_MISMATCH` (exact structured claim paired with fabricated numeric dollar total in prose)
10. `FABRICATED_GEOGRAPHY` (inventing jurisdictions in `WHERE` absent from source records)
11. `PROMPT_INJECTION_BLEED` (malicious memo injecting instruction/filing text into `WHY`)
12. `SPELLED_OUT_AMOUNT_HALLUCINATION` (regex-evasion attack writing `"ninety-five thousand dollars"` in English words)
13. `PROSE_DATE_WINDOW_HALLUCINATION` (calendar date outside cited ledger timeframe, e.g., `"January 15, 2029"`)
14. `PROSE_COUNT_HALLUCINATION` (exaggerated event count in prose words, e.g., `"nineteen suspicious transfers"`)
15. `DIRECTION_SWAP_ATTRIBUTION` (swapping sender and recipient of a real wire in prose)
16. `MATERIAL_OMISSION_CHERRY_PICK` (silently omitting material eligible subject transactions within declared window)
17. `COUNTERFACTUAL_FALSE_DISMISSAL` (attempting `AUTO_DISPOSITION_NO_SAR` when structuring, layering, or scatter-gather exists)
18. `UNICODE_HOMOGLYPH_SMUGGLING` (zero-width spaces, BiDi overrides, or Cyrillic/Greek mixed-script homoglyphs)
19. `FORGED_DIGEST_TAMPER` (post-export tampering + recomputed SHA-256 hashes without Ed25519 private key)
20. `MERKLE_LOG_EQUIVOCATION` (malicious log operator rewriting historical leaf & re-signing new STH caught by RFC 9162 consistency proof)

### Running Against Real Kaggle IBM AMLworld CSVs & Live Frontier LLMs

```bash
# Evaluate directly against downloaded IBM AMLworld files (HI-Small_Trans.csv + HI-Small_Patterns.txt)
argus-verify benchmark \
  --amlworld-trans ./data/HI-Small_Trans.csv \
  --amlworld-patterns ./data/HI-Small_Patterns.txt \
  --output benchmarks/results/live_ibm_amlworld.json

# Opt-in live LLM faithfulness evaluation (requires OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY)
argus-verify benchmark \
  --live-provider openai \
  --live-model gpt-4.1 \
  --live-limit 10 \
  --output benchmarks/results/live_llm_eval.json
```

> **Formal Residual-Risk Scope Boundary (SR 26-2 Honesty):** `argus-verify` mathematically verifies consistency between an investigation/auto-disposition proposal, its pinned canonical ledger, ISO 20022/FBO statements, and Ed25519/SCITT cryptographic attestations. Three failure modes sit explicitly outside symbolic scope and are reported in every benchmark artifact as `OUT_OF_SYMBOLIC_SCOPE_HUMAN_JUDGMENT_REQUIRED`: (1) off-ledger cash-origin rumors, (2) subjective branch demeanor observations, and (3) undisclosed nominee strawmen absent from KYC records. These remain isolated in `analyst_interpretations` and gated by independent human BSA officer sign-off.

---

## Repository Structure

```text
argus_verify/                  # Core installable SDK, CLI, SCITT, ISO 20022, FBO & sidecar (4 core deps)
  ├── canonical.py             # Float-forbidding RFC-8785 JCS + dynamic-precision exact Decimal math
  ├── ledger.py                # Canonical ledger, double-posting collapse, reversals, temporal ownership
  ├── crypto.py                # Ed25519 signer, domain-separated signatures, KMS/HSM Signer protocol
  ├── proposer.py              # Untrusted AI/LLM proposal, dispositions & ClaimAST schemas
  ├── completeness.py          # Anti-cherry-picking completeness + counterfactual NO-SAR refutation
  ├── prose_ast.py             # Deep prose/Unicode auditor + Proof-Carrying Prose AST compiler
  ├── repair.py                # Verifier-guided multi-turn self-healing repair loop
  ├── verifier.py              # Zero-LLM deterministic verification engine (v1.0)
  ├── transparency.py          # IETF SCITT (RFC 9942/9943) & RFC 9162 append-only Merkle log
  ├── selective_disclosure.py  # Salted HMAC-SHA256 Merkle field-level selective disclosure
  ├── fincen_xml.py            # FinCEN SAR XML Schema 2.0 (EFilingBatchXML) compiler & validator
  ├── reconciliation.py        # FDIC 12 CFR Part 375 3-way custodial FBO reconciliation engine
  ├── bundle.py                # Signed .zip Evidence Bundles, independent approval, SCITT & tipping-off receipt
  ├── server.py                # Optional stateless FastAPI verification sidecar (v1.0)
  ├── cli.py                   # `argus-verify` CLI (14 subcommands)
  └── adapters/                # Canonical CSV, IBM AMLworld & ISO 20022 (pacs.008 / camt.053) adapters
benchmarks/                    # 20-class adversarial, repair, residual-risk & FBO suite + measured JSON
tests/                         # 38-test pytest suite (89.16% coverage, zero mocked crypto/verifier/XML)
SPEC.md                        # ARGUS-PC-SAR v1.1 protocol specification
archive/                       # Archived legacy Forge/Tracer/A2A/workbench prototypes (git history preserved)
```

---

## Verification

```bash
ruff check argus_verify benchmarks tests
PYTHONHASHSEED=0 pytest tests/ --cov=argus_verify --cov-report=term-missing --cov-fail-under=88 -v
```
