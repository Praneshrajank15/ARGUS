# `argus-verify` v1.1 — Proof-Carrying Financial Compliance Verification Protocol

**Deterministic AML claim verification, exact/partial reversal & FX conservation, counterfactual auto-disposition refutation, optional Z3 SMT (`[smt]`) formal bank policy verification, deep semantic prose & Unicode auditing, RFC 9162 / SCITT Merkle transparency with salted selective disclosure, ISO 20022 (`pacs.008` / `camt.053`), Proposed FDIC 12 CFR Part 375 (`89 FR 80135`) custodial FBO & enacted `GENIUS Act` (`Pub. L. 119-27`) 1:1 stablecoin reserve reconciliation, FinCEN SAR XML Schema 2.0 compilation, and real 5.07M-row Kaggle IBM AMLworld empirical validation — in a 4-dependency pure-Python core wheel (`mypy --strict = 0`).**

[![Python 3.11–3.14](https://img.shields.io/badge/python-3.11--3.14-blue.svg)](#installation)
[![Version](https://img.shields.io/badge/version-1.1.0-indigo.svg)](pyproject.toml)
[![Protocol](https://img.shields.io/badge/spec-ARGUS--PC--SAR--v1.1-emerald.svg)](SPEC.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-lightgrey.svg)](pyproject.toml)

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

## Installation

```bash
# Core SDK & CLI (strictly 4 pure-Python deps: cryptography, pydantic, rfc8785, tzdata)
pip install -e .

# Optional Z3 Formal SMT Bank Policy Engine (works on Python 3.11–3.14 via ctypes wheels)
pip install -e ".[smt]"

# Optional stateless HTTP verification sidecar (FastAPI + uvicorn)
pip install -e ".[sidecar]"

# Full developer environment (core + SMT + sidecar + mypy/pytest/ruff)
pip install -e ".[dev,sidecar,smt]"
```

---

## Quickstart

### 1. Formally Audit a Custom Bank Policy Pack & Verify with Minimal UNSAT Core (`[smt]`)

```python
from argus_verify import (
    SMTConfig,
    VerificationPolicy,
    us_bsa_institutional_policy_pack,
    verify_and_repair,
    verify_policy_pack_smt,
)

# 1. Pre-deployment Z3 formal audit: proves 0 contradictions, 0 dead rules, statutory floor preserved
pack = us_bsa_institutional_policy_pack(verified_payroll_entities=["ENT-ACME-PAYROLL"])
audit = verify_policy_pack_smt(pack)
assert audit.passed and audit.floor_preserved_proof is True
print("Pinned RFC-8785 policy_digest:", audit.policy_digest)

# 2. Wrap any untrusted LLM/agent in verifier-guided self-healing repair with Z3 UNSAT cores
policy = VerificationPolicy(bank_policy_pack=pack, smt_config=SMTConfig(rlimit=2_000_000, timeout_ms=2_000))
run = verify_and_repair(my_llm_proposer_fn, ledger, max_retries=3, policy=policy)
if not run.succeeded or run.proposal is None:
    raise SystemExit(
        f"Fail-closed ({run.final_verification.smt_status}): "
        f"core={run.final_verification.smt_unsat_core}"
    )
```

### 2. Compile Policy-Pinned Ed25519 + SCITT Bundle & Selective Disclosure

```python
from pathlib import Path
from argus_verify import (
    Ed25519Signer,
    TransparencyLog,
    compile_signed_bundle,
    create_selective_disclosure,
    sign_approval_envelope,
    verify_bundle_zip,
    verify_selective_disclosure,
    write_bundle_zip,
)

compiler_signer = Ed25519Signer.generate()
reviewer_signer = Ed25519Signer.generate()
log_signer = Ed25519Signer.generate()
scitt_log = TransparencyLog("bank-aml-log-01", log_signer)

bundle = compile_signed_bundle(
    run.proposal,
    ledger,
    compiler_signer,
    policy=policy,               # pins policy_digest into manifest, receipt, SaltedClaimTree & SCITT
    include_fincen_xml=True,
    transparency_log=scitt_log,
)
approval = sign_approval_envelope(
    bundle, reviewer_id="bsa-officer-02", reviewer_signer=reviewer_signer, current_ledger_digest=bundle.ledger_digest
)
zip_path = write_bundle_zip(bundle, Path("case_approved.zip"), approval=approval)

audit = verify_bundle_zip(
    zip_path,
    compiler_public_key_pem=compiler_signer.public_key_pem(),
    reviewer_public_key_pem=reviewer_signer.public_key_pem(),
    log_public_key_pem=log_signer.public_key_pem(),
    policy_pack=pack,
    require_approval=True,
    require_scitt=True,
)
assert audit.verified and audit.policy_status == "VERIFIED"

# Zero-PII selective disclosure proving policy_digest & verification status against SCITT log
sd = create_selective_disclosure(
    bundle.bundle_id,
    bundle.claim_tree,
    ["policy_digest", "disposition", "verification_status"],
    scitt_leaf_payload=bundle.audit_receipt,
    scitt_inclusion_proof=bundle.scitt_inclusion_proof,
)
ok_sd, _ = verify_selective_disclosure(
    sd, expected_field_root=bundle.field_merkle_root, log_public_key_pem=log_signer.public_key_pem()
)
assert ok_sd
```

### 3. Production CLI Workflow (15 Subcommands)

```bash
# Static Z3 formal policy audit & baseline regression diff
argus-verify policy-check --policy-pack ./bank_policy.json
argus-verify policy-check --policy-pack ./bank_policy_v2.json --diff-against ./bank_policy_v1.json

# Generate Ed25519 keypairs (compiler, independent reviewer, SCITT transparency log)
argus-verify keygen --out-dir ./keys --name compiler
argus-verify keygen --out-dir ./keys --name reviewer
argus-verify keygen --out-dir ./keys --name log

# Verify proposal + fail-closed compile with pinned BankPolicyPack & SCITT registration
argus-verify verify-proposal --ledger ./ledger.json --proposal ./proposal.json --policy-pack ./bank_policy.json
argus-verify compile --ledger ./ledger.json --proposal ./proposal.json --policy-pack ./bank_policy.json \
  --key ./keys/compiler.pem --log-file ./scitt.jsonl --log-key ./keys/log.pem --out ./draft.zip

# Independent reviewer approval & offline cryptographic + policy_digest audit
argus-verify approve --bundle ./draft.zip --reviewer-id bsa-officer-2 --key ./keys/reviewer.pem --out ./approved.zip
argus-verify verify-bundle --bundle ./approved.zip --policy-pack ./bank_policy.json \
  --compiler-pub ./keys/compiler.pub.pem --reviewer-pub ./keys/reviewer.pub.pem \
  --log-pub ./keys/log.pub.pem --require-approval --require-scitt

# RFC 9162 log consistency, selective disclosure, ISO 20022 & FDIC Part 375 FBO reconciliation
argus-verify log-append --bundle ./approved.zip --log-file ./scitt.jsonl --log-key ./keys/log.pem --out-sth ./sth1.json
argus-verify log-verify-consistency --first-sth ./sth1.json --log-file ./scitt.jsonl --log-key ./keys/log.pem --log-pub ./keys/log.pub.pem
argus-verify disclose --bundle ./approved.zip --fields policy_digest,disposition,verification_status --out ./sd.json
argus-verify verify-disclosure --proof ./sd.json --log-pub ./keys/log.pub.pem
argus-verify ingest-iso20022 --xml ./pacs008.xml --out ./iso_ledger.json
argus-verify reconcile-fbo --camt053 ./camt053.xml --owners ./owners.json --pacs008 ./pacs008.xml --out ./fbo_att.json

# Stateless FastAPI sidecar (/v1/policy/check, /v1/verify, /v1/verify-disposition, /v1/compile, /v1/reconcile/fbo, ...)
argus-verify serve --host 127.0.0.1 --port 8080
```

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

### Real-Scale Streaming, Clean Baseline & Adversarial Verification (`seed=42`, Symmetric 3-Hop Ego-Graphs)

| Metric | Measured on Real `HI-Small` (5.07M Rows) |
| :--- | :---: |
| **Streaming Throughput (4 full CSV passes, `ego_hops=3`)** | **189,361 rows/sec (`26.82 s` total)** |
| **Peak Resident Memory (Peak RSS)** | **171.13 MB** *(vs. ~15 GB OOM projection in v1.0.0)* |
| **All 8 Real Topologies Clean Verification (`false_rejection_rate`)** | **40 / 40 passed (`0.0%` false rejections)** |
| **Offline Ed25519 + FinCEN XML 2.0 + SCITT + Selective Disclosure** | **40 / 40 verified (`100.0%`)** |
| **Adversarial Trials on Real 3-Hop Slices (12 attack classes)** | **478 / 478 caught (`100.0%`, `0.0%` leakage)** |
| **Z3 Static Policy Audits (All 6 Institutional Packs)** | **6 / 6 passed (`0` contradictions, `0` dead rules, floor proven)** |
| **Z3 Minimal UNSAT Core → Oracle Repair Loop Harness** | **100.0% nonempty MUS (`0.0%` post-gate leakage)** |
| **Forced `rlimit=1` Fail-Closed Safety (`SMT_SOLVER_UNKNOWN_ESCALATE`)** | **10 / 10 escalated (`0.0%` fail-open)** |
| **Latency on Real ~250-Tx 3-Hop Slices (Pure Python vs. Z3 `[smt]`)** | **Pure Python: `10.66 ms` p50 / `14.16 ms` p99 · Z3: `32.41 ms` p50 / `96.33 ms` p99** |

### Honest `AUTO_DISPOSITION_NO_SAR` Pareto Frontier (40 Real Laundering vs. 50 Symmetric 3-Hop Hard Benign Controls)

Every policy below is **strictly label-blind** (zero `Is Laundering` leakage into `CanonicalLedger` or `BankPolicyPack`). Out-of-sample generalization was verified on an unseen split (`seed=99`: 40 unseen laundering cases + 50 unseen benign controls).

| Operating Point | Engine | Laundering Recall (`seed=42`) | Benign FP Rate (`seed=42`) | Out-of-Sample Recall / Benign FP (`seed=99`) | Z3 `unknown` Rate |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`v1_0_default_counterfactual`** *(synthetic USD/$9k/12h rules)* | Pure Python | `0.0%` (`0/40`) | `0.0%` (`0/50`) | `5.0%` / `0.0%` | N/A |
| **`v1_1_calibrated_counterfactual`** *(multi-ccy + $5k floor)* | Pure Python | `0.0%` (`0/40`) | `0.0%` (`0/50`) | `2.5%` / `2.0%` | N/A |
| **`v1_1_z3_smt_ffiec_eft_strict`** *(FFIEC EFT rail ≥60%, ≥$5k)* | Z3 `QF_LIA` | **`45.0%`** (`18/40`) | **`4.0%`** (`2/50`) | **`50.0%` / `2.0%`** (`1/50`) | `0.0%` |
| **`v1_1_z3_smt_ffiec_eft_balanced`** *(FFIEC EFT rail ≥50% / multi-ccy)* | Z3 `QF_LIA` | **`55.0%`** (`22/40`) | **`4.0%`** (`2/50`) | **`62.5%` / `4.0%`** (`2/50`) | `0.0%` |
| **`v1_1_z3_smt_high_precision`** *(naïve 90% pass-through ≥$25k)* | Z3 `QF_LIA` | `0.0%` (`0/40`) | `30.0%` (`15/50`) | `15.0%` / `32.0%` | `0.0%` |
| **`v1_1_z3_smt_calibrated`** *(naïve 80% pass-through ≥$10k)* | Z3 `QF_LIA` | `10.0%` (`4/40`) | `52.0%` (`26/50`) | `17.5%` / `40.0%` | `0.0%` |
| **`v1_1_z3_smt_high_recall`** *(naïve 70% pass-through + fan ≥5)* | Z3 `QF_LIA` | `60.0%` (`24/40`) | `72.0%` (`36/50`) | `60.0%` / `66.0%` | `0.0%` |

> **Key Empirical Lesson (Why Real Data Matters):** Synthetic v1.0.0 counterfactual rules (`0.0%–5.0%` real recall) failed on real IBM AMLworld because real laundering switches currencies across hops and spans 34–191h, while naïve pass-through rules caused `30%–72%` benign FP because legitimate retail accounts pay bills rapidly via Cheque/Credit Card. Scoping Z3 policies to **FFIEC Electronic Funds Transfer rails (`ACH`/`Wire`/`Bitcoin`) + multi-currency clearing** achieved **`55.0%–62.5%` recall at `4.0%` benign FP** (`100%` catch on `FAN-OUT`, `SCATTER-GATHER`, and `GATHER-SCATTER`), while honestly revealing that long sparse `CYCLE`/`STACK`/`RANDOM` chains (`0%–20%` single-account recall) require upstream GNN graph scoring paired with `argus-verify` verification.

---

## Empirical Proof 2: Core 4-Dep 20-Class Adversarial, SCITT & Custodial FBO / `GENIUS Act` Suite

Reproducible offline benchmark (`benchmarks/results/adversarial_benchmark.json`, zero external files or API keys):

```bash
PYTHONHASHSEED=0 argus-verify benchmark --output benchmarks/results/adversarial_benchmark.json --cases-per-typology 4
```

- **Clean Baseline (`false_rejection_rate`):** `20 / 20` passed (`0.0%`), `20 / 20` offline Ed25519 + FinCEN XML 2.0 + SCITT + selective disclosure verified.
- **Adversarial & Crypto Tamper Trials (20 classes × 20 cases):** `400 / 400` caught (`100.0%`), `400 / 400` exact diagnostic codes, `0.0%` verified leakage.
- **Oracle Repair Loop Harness:** Verifies `RepairFeedback` directive emission with `0.0%` post-gate leakage.
- **Proposed FDIC Part 375 (`89 FR 80135`) FBO & `GENIUS Act` (`Pub. L. 119-27`) 1:1 Reserve Recon:** `100%` clean verified + `$0.01` / `$0.000001` and `$65,000,000` shortfalls + duplicate `UETR` breaks caught + SCITT attested.
- **Core Pure-Python Latency WITHOUT Z3 installed:** **`1.136 ms` p50 / `1.368 ms` p95 / `1.614 ms` p99** (`compile+Ed25519+SCITT+FinCEN`: `3.332 ms` p50 / `3.925 ms` p95).

---

## Repository Structure

```text
argus_verify/                  # Core SDK, CLI, SCITT, ISO 20022, FBO, Policy AST & optional [smt]/sidecar
  ├── canonical.py             # Float-forbidding RFC-8785 JCS + dynamic-precision exact Decimal math
  ├── ledger.py                # Canonical ledger, double-posting collapse, reversals, temporal ownership
  ├── crypto.py                # Ed25519 signer, domain-separated signatures, KMS/HSM Signer protocol
  ├── proposer.py              # Untrusted AI/LLM proposal, dispositions & ClaimAST schemas
  ├── completeness.py          # Anti-cherry-picking completeness + counterfactual NO-SAR refutation
  ├── policy.py                # Pure-Python declarative BankPolicyPack AST, safe expr parser & RFC-8785 digest
  ├── smt_policy.py            # Optional [smt] Z3 QF_LIA static auditor, MUS cores, 0-1 UBO subset solver
  ├── prose_ast.py             # Deep prose/Unicode auditor (amount-bound directions) + Grounded Prose AST
  ├── repair.py                # Verifier-guided multi-turn self-healing repair loop (+ Z3 MUS directives)
  ├── verifier.py              # Zero-LLM deterministic verification engine (v1.1)
  ├── transparency.py          # IETF SCITT (RFC 9942/9943) & RFC 9162 append-only Merkle log
  ├── selective_disclosure.py  # Salted HMAC-SHA256 Merkle field-level selective disclosure (commits policy_digest)
  ├── fincen_xml.py            # FinCEN SAR XML Schema 2.0 (EFilingBatchXML) compiler & validator
  ├── reconciliation.py        # FDIC 12 CFR Part 375 3-way custodial FBO reconciliation engine
  ├── bundle.py                # Signed .zip Evidence Bundles, policy_digest pinning, SCITT & tipping-off receipt
  ├── server.py                # Optional stateless FastAPI verification sidecar (v1.1 + /v1/policy/check)
  ├── cli.py                   # `argus-verify` CLI (15 subcommands including `policy-check`)
  └── adapters/                # Canonical CSV, bounded-RAM streaming IBM AMLworld & ISO 20022 adapters
benchmarks/                    # 20-class adversarial + real Kaggle 5.07M-row benchmark harness & JSON reports
tests/                         # 50-test zero-mock pytest suite (~89.8% coverage + core-without-Z3 purity test)
SPEC.md                        # ARGUS-PC-SAR v1.1 protocol specification
.github/workflows/test.yml     # Dual CI: verify-core-4deps (NO Z3) + verify-smt-z3 (WITH Z3) + SBOM
archive/                       # Archived legacy Forge/Tracer/A2A/workbench prototypes (git history preserved)
```

---

## Verification

```bash
mypy --strict argus_verify benchmarks tests scripts
ruff check argus_verify benchmarks tests scripts
PYTHONHASHSEED=0 pytest tests/ --cov=argus_verify --cov-report=term-missing --cov-fail-under=89 -v
PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 python -B scripts/mutation_gate.py
```
