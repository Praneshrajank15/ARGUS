# ARGUS-PC-SAR v1.1 — Proof-Carrying Financial Compliance Verification Protocol

**Status:** Stable Release v1.1.0 (`argus-pc-sar-v1.1`, verifier `argus-verify-engine-v1.1`)  
**Scope:** Deterministic claim verification, counterfactual auto-disposition refutation, optional Z3 SMT (`[smt]`) formal bank policy verification (`QF_LIA`, static contradiction/dead-rule/statutory-floor proofs, minimal UNSAT cores, bounded 0-1 UBO subset witness synthesis), deep prose/Unicode security auditing, IETF SCITT (RFC 9942/9943) append-only Merkle transparency, salted field-level selective disclosure, ISO 20022 (`pacs.008` / `camt.053`) ingestion, FDIC 12 CFR Part 375 custodial FBO reconciliation, FinCEN SAR XML Schema 2.0 compilation, and bounded-RAM streaming IBM AMLworld slicing.

---

## 1. Design Principle: Untrusted Proposer, Trusted Deterministic Verifier

Under **Federal Reserve SR 26-2 / OCC Bulletin 2026-13** (April 17, 2026) and **FinCEN's April 2026 AML/CFT Program NPRM**, probabilistic generative AI and agentic compliance tools sit outside legacy deterministic rule carve-outs and require verifiable faithfulness, completeness against false dismissals, formal policy soundness, and continuous audit traceability.

`argus-pc-sar-v1.1` enforces a strict cryptographic and mathematical boundary:

```text
  Untrusted Proposer (Any LLM / Agent / GNN / Case Tool / Auto-Triage Bot)
        │  ProposedInvestigation (Disposition + Narrative + Typed ClaimAST)
        ▼
  Trusted Deterministic Verifier (Zero LLM calls, Exact Decimal, RFC-8785)
        │  ├── Structured ClaimAST proofs (sums, counts, windows, ownership, flows)
        │  ├── Materiality & Completeness check (anti-cherry-picking)
        │  ├── Counterfactual Refutation on AUTO_DISPOSITION_NO_SAR
        │  ├── Optional [smt] Z3 QF_LIA BankPolicyPack verification
        │  │     ├── Static audit (contradictions, dead rules, statutory-floor proofs, diffs)
        │  │     ├── Runtime joint consistency + irreducible minimal UNSAT core (MUS)
        │  │     ├── Bounded 0-1 integer linear UBO split-structuring subset witness
        │  │     └── Strict fail-closed on z3.unknown -> SMT_SOLVER_UNKNOWN_ESCALATE
        │  ├── Deep Semantic Prose (exact amount-bound direction checks) + Unicode audit
        │  └── Structured RepairFeedback directives + UNSAT core (self-healing loop)
        ▼  Fail-Closed on ANY Violation (0.0% verified leakage)
  Ed25519-Signed Evidence Bundle (.zip) + IETF SCITT Merkle Transparency Log
        ├── narrative.txt        (Canonical UTF-8, explicit NOT FILED status)
        ├── manifest.json        (RFC-8785 JCS canonical manifest + policy_digest + cited records)
        ├── fincen_sar.xml       (Validated FinCEN SAR XML 2.0 draft; omitted on NO-SAR)
        ├── signatures.json      (Compiler Ed25519 signature + policy_digest + field_merkle_root)
        ├── approval.json        (Independent Reviewer Ed25519 signature + ancestry check)
        ├── salts.json           (Privileged 256-bit salts for selective disclosure — sealed only)
        ├── audit_receipt.json   (Zero-PII / Tipping-Off-Safe receipt committing policy_digest & field_merkle_root)
        └── scitt_receipt.json   (RFC 9162 / SCITT Merkle inclusion proof + SignedTreeHead)
```

---

## 2. Canonicalization & Exact Arithmetic Invariants

1. **No Binary Floats:** Authoritative monetary values MUST be serialized as plain non-scientific decimal strings (`^[0-9]+(?:\.[0-9]{1,10})?$`, max 30 significant digits). Raw JSON floats and raw Python `Decimal` objects are rejected by `canonical_json`.
2. **Dynamic Exact Summation:** Currency sums dynamically size local `Decimal` context precision from operand exponent spread and cardinality (`max(48, highest_digit - lowest_exp + len(str(n)) + 8)`).
3. **Exact Fixed-Point SMT Encoding (`10^10` Scale):** Every monetary/fractional metric in `smt_policy.py` maps bijectively to `z3.IntVal(int(d * 10**10))` (`QF_LIA`); ratios `num / den <op> p / q` compile via exact integer cross-multiplication with a strict positive denominator guard `(den > 0) ∧ (den >= min_denominator) ∧ (q * s_d * num <op> p * s_n * den)`. Binary `float`, `z3.FP`, nonlinear variable products, and quantifiers are strictly forbidden.
4. **RFC-8785 Byte Determinism:** All signed manifests, policy packs, approval envelopes, audit receipts, SCITT leaves, and FBO attestations conform strictly to RFC 8785 (JSON Canonicalization Scheme).
5. **Domain Separation:** Every SHA-256 digest and Ed25519 signature uses an explicit NUL-delimited ASCII domain prefix:
   - `argus.ledger.snapshot.v1` — pinned canonical ledger snapshot
   - `argus.policy.pack.v1` — declarative `BankPolicyPack` rules, thresholds, and bank-signed exemption registries (`policy_digest`)
   - `argus.bundle.payload.v1` — composite digest over `(narrative_sha256, manifest_sha256, [fincen_xml_sha256])`
   - `argus.approval.envelope.v1` — independent reviewer approval envelope
   - `argus.audit.receipt.v1` — zero-PII audit receipt
   - `argus.scitt.sth.v1` / `argus.scitt.sth.sig.v1` — RFC 9162 Signed Tree Head
   - `argus.sd.field.v1` — salted HMAC-SHA256 selective disclosure field leaf
   - `argus.fbo.reconciliation.v1` / `argus.fbo.reconciliation.sig.v1` — FDIC 12 CFR Part 375 custodial FBO attestation
   - `argus.ed25519.v1` — outer Ed25519 protocol tag

---

## 3. Declarative Bank Policy AST (`policy.py`) & Optional Z3 SMT Engine (`smt_policy.py`)

### 3.1 Core Purity & Zero-`eval` Policy AST (`argus-verify` Core — 4 Dependencies)
- `argus_verify/policy.py` has **zero Z3 import**. Institutions define custom BSA/AML policies as strictly validated Pydantic v2 `BankPolicyPack` JSON ASTs (`extra="forbid"`, `MAX_POLICY_RULES=64`, `MAX_AST_DEPTH=8`, `MAX_AST_NODES=256`, `MAX_PACK_TOTAL_AST_NODES=2048`) or via the bounded recursive-descent safe expression parser `parse_policy_expr(...)` (zero `eval()`, `exec()`, or `ast.parse()`).
- Supported rule effects:
  - `STATUTORY_FLOOR` — non-overridable BSA/FinCEN floor invariant (e.g., CTR structuring floor).
  - `MANDATORY_ESCALATE` — forbids `AUTO_DISPOSITION_NO_SAR` when satisfied.
  - `AUTO_EXEMPT` — explicit safe-harbor clause (verified payroll/merchant/corridor); attributes derive strictly from pinned ledger metadata and bank-signed registries inside `BankPolicyPack` (never from untrusted LLM prose).
- Supported metrics include exact per-currency inflows/outflows/volumes, structuring rolling windows, rapid pass-through outflows, FFIEC electronic funds transfer rails (`eft_rail_volume`, `eft_rail_count` across ACH/Wire/Bitcoin/SWIFT/Fedwire/SEPA), multi-currency counts (`distinct_currencies`), UBO cluster totals, layering hops, and scatter-gather branches.
- Every pack computes a deterministic RFC-8785 `policy_digest` pinned into `manifest.json`, `signatures.json`, zero-PII `audit_receipt.json`, `SaltedClaimTree`, and SCITT receipts.

### 3.2 Optional `[smt]` Formal Verification (`pip install 'argus-verify[smt]'`)
- `z3-solver>=4.13.0` is lazily imported; invoking SMT verification without it raises `SMTUnavailableError` (never silently bypassing).
- **Unified Symbolic Compiler:** One `_compile_expr` function drives static verification, policy regression diffing, and runtime verification to eliminate semantic drift.
- **Thread Safety & Determinism:** Every check allocates a fresh isolated `z3.Context()`, sets deterministic `random_seed` (`42`), CPU-independent `rlimit` (`2_000_000`), and wall-clock `timeout` (`2_000 ms`; HTTP sidecar caps caller overrides to `rlimit <= 10_000_000`, `timeout_ms <= 10_000`).
- **Four Formal Proof Capabilities:**
  1. **Static Policy Audit (`verify_policy_pack_smt` / `argus-verify policy-check`):** Proves absence of `MANDATORY_ESCALATE` vs. `AUTO_EXEMPT` contradictions (`SAT` → exact decoded `Decimal` counterexample profile), dead/unreachable rules (`UNSAT` → minimal UNSAT core), and `STATUTORY_FLOOR` bypasses (`UNSAT` → `floor_preserved_proof=True`).
  2. **Policy Regression Diff (`check_policy_regression_smt`):** Proves whether a candidate policy pack is `EQUIVALENT`, `STRICTER_ONLY`, or `REGRESSION_DETECTED` relative to a baseline pack, emitting the exact transaction profile dropped by a loosening change.
  3. **Runtime Consistency & Irreducible Minimal UNSAT Core (`verify_proposal_with_policy_smt`):** Asserts tracked ledger facts, proposal claims/disposition, and policy clauses (`assert_and_track`), running `core.minimize=True` plus a bounded 1-pass deletion proof (`len(core) <= 32`) to emit irreducible MUS diagnostics directly into `RepairFeedback` (`verify_and_repair`).
  4. **Bounded 0-1 UBO Subset Witness Synthesis (`UBOSubsetRule`):** Solves exact cross-account split-structuring feasibility (`b_i ∈ {0, 1}`, exact `10^10`-scaled sum, rolling window, distinct account count) with defense-in-depth exact Python `Decimal` post-checking and fail-closed escalation on candidate truncation.
- **Fail-Closed Guarantee:** Any `z3.unknown` (from `rlimit` or `timeout`), metric extraction failure, or subset truncation ALWAYS emits `SMT_SOLVER_UNKNOWN_ESCALATE` and blocks `AUTO_DISPOSITION_NO_SAR` (`0.0%` fail-open).

---

## 4. Accounting, Material Completeness & Counterfactual Refutation

1. **Double-Posting Collapse & Exclusions:** Paired `DEBIT` and `CREDIT` rows sharing `posting_group_id` collapse into a single canonical event (`posting_leg = "PAIRED"`). `PENDING`, `CANCELLED`, `FX_CONVERSION`, `UNSUPPORTED`, `REVERSAL`, and `REVERSED_ORIGINAL_EVENT` records are excluded from active totals (`DOUBLE_POSTING_RAW_LEG_CITED`, `INELIGIBLE_TRANSACTION_CITED`).
2. **Non-Retroactive Temporal Ownership:** Account ownership resolves strictly at `event_at` (`valid_from <= event_at < valid_to`).
3. **Material Completeness (Anti-Cherry-Picking):** For any investigation window (explicit `declared_window_start_utc`..`declared_window_end_utc` or cited event span), unexplained omitted eligible transactions touching the subject's accounts exceeding `max_omitted_volume_ratio` (default `5%`) or `max_omitted_absolute_amount` (default `5,000`) fail with `MATERIAL_OMISSION_CHERRY_PICK` unless explicitly documented in `excluded_event_explanations`.
4. **Counterfactual Auto-Disposition Refutation:**
   - Explicit negative claims (`NO_THRESHOLD_BREACH`, `REVERSAL_CLEARANCE`) are checked exhaustively against the full pinned ledger (`COUNTERFACTUAL_VOLUME_CAP_BREACH`, `COUNTERFACTUAL_UNREVERSED_ACTIVITY`).
   - Whenever `disposition == "AUTO_DISPOSITION_NO_SAR"`, deterministic exact-`Decimal` scanners (supporting multi-currency and configurable materiality floors `layering_min_amount` / `scatter_gather_min_amount`) and optional Z3 `BankPolicyPack` verification evaluate the full pinned ledger slice.

---

## 5. Deep Semantic Prose Auditor, Proof-Carrying Prose AST & Repair Loop

Every prose section (`WHO`, `WHAT`, `WHERE`, `WHEN`, `WHY`, `HOW`) is audited deterministically without calling any LLM:
- **Unicode Smuggling Defense:** Rejects zero-width characters (`U+200B..U+200F`, `U+2060`, `U+FEFF`), BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), and mixed-script Latin + Cyrillic/Greek homoglyph tokens (`UNICODE_SMUGGLING_DETECTED`).
- **Numeric & Spelled-Out Amounts (15+ Currencies):** Audits numeric figures across `USD`, `EUR`, `GBP`, `INR`, `CHF`, `JPY`, `CNY`, `CAD`, `AUD`, `BTC`, `RUB`, `MXN`, `BRL`, `SAR`, `ILS` and English spelled-out amounts (`ninety-five thousand dollars`) against verified totals, cited events, FinCEN ceilings, and statutory reference amounts.
- **Prose Counts, Dates & Amount-Bound Bidirectional Directions:** Audits digit and word counts (`NARRATIVE_COUNT_MISMATCH`), ISO and calendar dates (`NARRATIVE_DATE_OUT_OF_SCOPE`), and directional transfer attribution (`<SRC> wired <CUR> <AMT> to <DST>` -> `NARRATIVE_DIRECTION_SWAP`), verifying exact `(currency, amount)` attribution even on bidirectional banking accounts where both `A -> B` and `B -> A` exist with different amounts.
- **Proof-Carrying Prose Compiler (`compile_grounded_prose`):** Compiles templates containing typed slots (`{{sum:CLM-001}}`, `{{count:CLM-002}}`, `{{window:CLM-003}}`, `{{tx:<id>.amount}}`, `{{entity:<id>.name}}`, `{{reconciliation:status}}`) directly from the pinned ledger with exact character-offset `GroundedSpanProof` bindings.
- **Self-Healing Repair Loop (`verify_and_repair`):** Translates deterministic violations and Z3 minimal UNSAT cores (`smt_unsat_core`, `policy_digest`, `smt_witness_event_ids`) into structured `RepairFeedback` counterexample directives for bounded multi-turn retries, preserving `0.0%` unverified leakage on fail-closed exit.

---

## 6. IETF SCITT Merkle Transparency Log & Salted Selective Disclosure

1. **Append-Only Merkle Log (RFC 9162 / RFC 9942 / RFC 9943):**
   - Leaf hashes use `SHA-256(0x00 || canonical_leaf_bytes)`; interior nodes use `SHA-256(0x01 || left || right)`.
   - Every checkpoint is an Ed25519-signed `SignedTreeHead` (`log_id`, `tree_size`, `root_hash`, `timestamp_utc`, `key_id`, `signature_b64`).
   - Supports `O(log N)` `InclusionProof` verification and RFC 9162 Section 2.1.4.2 `ConsistencyProof` verification.
2. **BSA Tipping-Off Isolation (`31 U.S.C. § 5318(g)(2)`) & Salted Selective Disclosure:**
   - Every bundle builds a `SaltedClaimTree` committing each attribute (including `policy_digest`, `disposition`, `reconciliation_status`, `verification_status`) via `HMAC-SHA256(salt_256bit, "argus.sd.field.v1\x00" || canonical_json({field, value}))` into `field_merkle_root`.
   - `audit_receipt.json` (and the SCITT transparency log leaf) commits ONLY `field_merkle_root`, `payload_digest`, `ledger_digest`, `policy_digest`, and verification counts — **zero PII, zero amounts, zero SAR existence confirmation**.

---

## 7. ISO 20022 Financial Rails, FDIC 12 CFR Part 375 FBO & Streaming IBM AMLworld

- **ISO 20022 Adapters (XXE-hardened, namespace-version-agnostic):** `parse_iso20022_pacs008` and `parse_iso20022_camt053` feed directly into `reconcile_custodial_fbo` (FDIC 12 CFR Part 375 3-way reconciliation catching `$0.01` and `$65M` shortfalls, Ed25519 + SCITT attested).
- **Bounded-RAM Streaming IBM AMLworld Slicer (`stream_extract_amlworld_cases`):** Multi-pass pure-Python streaming ingestion (`O(1)` line buffer, zero `pandas`/`duckdb`) processing the full 5,078,345-row Kaggle `HI-Small_Trans.csv` (~476 MB) in ~27s and ~171 MB Peak RSS, extracting all 8 topologies (`FAN-IN`, `FAN-OUT`, `CYCLE`, `SCATTER-GATHER`, `GATHER-SCATTER`, `STACK`, `BIPARTITE`, `RANDOM`) plus symmetric `k`-hop temporal ego-graphs for strictly-clean high-volume Hard Benign Controls with zero `Is Laundering` label leakage.

---

## 8. FinCEN SAR XML Schema 2.0 & Residual Risk Boundaries

- `fincen_sar.xml` (`fc2:EFilingBatchXML`, `FormTypeCode = SARX`) enforces mandatory `ActivityPartyTypeCode` blocks (`35`, `37`, `30`, `34`, `33`), single-legal-name rule (`PartyNameTypeCode = L`), deduplicated subtypes, `<= 5 x 4,000`-character narrative chunks, and exact USD reconciliation (with graceful `$0` whole-dollar handling on pure non-USD international cases documented in `manifest.json`).
- **Formal Residual Risk Boundary:** Off-ledger facts (verbal cash-origin assertions, subjective customer demeanor, undisclosed nominee strawmen absent from KYC records) AND global multi-hop cross-currency graph anomalies spanning >3 hops / >48h without single-account rail concentration remain outside deterministic single-subject symbolic scope and require upstream GNN/proposer escalation plus independent Ed25519 human BSA reviewer sign-off.
