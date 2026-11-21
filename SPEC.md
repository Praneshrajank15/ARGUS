# ARGUS-PC-SAR v1.1 — Proof-Carrying Financial Compliance Verification Protocol

**Status:** Stable Release v1.0 (`argus-pc-sar-v1.1`)  
**Scope:** Deterministic claim verification, counterfactual auto-disposition refutation, deep prose/Unicode security auditing, IETF SCITT (RFC 9942/9943) append-only Merkle transparency, salted field-level selective disclosure, ISO 20022 (`pacs.008` / `camt.053`) ingestion, FDIC 12 CFR Part 375 custodial FBO reconciliation, and FinCEN SAR XML Schema 2.0 compilation.

---

## 1. Design Principle: Untrusted Proposer, Trusted Deterministic Verifier

Under **Federal Reserve SR 26-2 / OCC Bulletin 2026-13** (April 17, 2026) and **FinCEN's April 2026 AML/CFT Program NPRM**, probabilistic generative AI and agentic compliance tools sit outside legacy deterministic rule carve-outs and require verifiable faithfulness, completeness against false dismissals, and continuous audit traceability.

`argus-pc-sar-v1.1` enforces a strict cryptographic and mathematical boundary:

```text
  Untrusted Proposer (Any LLM / Agent / GNN / Case Tool / Auto-Triage Bot)
        │  ProposedInvestigation (Disposition + Narrative + Typed ClaimAST)
        ▼
  Trusted Deterministic Verifier (Zero LLM calls, Exact Decimal, RFC-8785)
        │  ├── Structured ClaimAST proofs (sums, counts, windows, ownership, flows)
        │  ├── Materiality & Completeness check (anti-cherry-picking)
        │  ├── Counterfactual Refutation on AUTO_DISPOSITION_NO_SAR
        │  ├── Deep Semantic Prose + Unicode Smuggling audit
        │  └── Structured RepairFeedback directives (multi-turn self-healing loop)
        ▼  Fail-Closed on ANY Violation (0.0% verified leakage)
  Ed25519-Signed Evidence Bundle (.zip) + IETF SCITT Merkle Transparency Log
        ├── narrative.txt        (Canonical UTF-8, explicit NOT FILED status)
        ├── manifest.json        (RFC-8785 JCS canonical manifest + cited records)
        ├── fincen_sar.xml       (Validated FinCEN SAR XML 2.0 draft; omitted on NO-SAR)
        ├── signatures.json      (Compiler Ed25519 signature + field_merkle_root)
        ├── approval.json        (Independent Reviewer Ed25519 signature + ancestry check)
        ├── salts.json           (Privileged 256-bit salts for selective disclosure — sealed only)
        ├── audit_receipt.json   (Zero-PII / Tipping-Off-Safe receipt committing field_merkle_root)
        └── scitt_receipt.json   (RFC 9162 / SCITT Merkle inclusion proof + SignedTreeHead)
```

---

## 2. Canonicalization & Exact Arithmetic Invariants

1. **No Binary Floats:** Authoritative monetary values MUST be serialized as plain non-scientific decimal strings (`^[0-9]+(?:\.[0-9]{1,10})?$`, max 30 significant digits). Raw JSON floats and raw Python `Decimal` objects are rejected by `canonical_json`.
2. **Dynamic Exact Summation:** Currency sums dynamically size local `Decimal` context precision from operand exponent spread and cardinality (`max(48, highest_digit - lowest_exp + len(str(n)) + 8)`).
3. **RFC-8785 Byte Determinism:** All signed manifests, approval envelopes, audit receipts, SCITT leaves, and FBO attestations conform strictly to RFC 8785 (JSON Canonicalization Scheme).
4. **Domain Separation:** Every SHA-256 digest and Ed25519 signature uses an explicit NUL-delimited ASCII domain prefix:
   - `argus.ledger.snapshot.v1` — pinned canonical ledger snapshot
   - `argus.bundle.payload.v1` — composite digest over `(narrative_sha256, manifest_sha256, [fincen_xml_sha256])`
   - `argus.approval.envelope.v1` — independent reviewer approval envelope
   - `argus.audit.receipt.v1` — zero-PII audit receipt
   - `argus.scitt.sth.v1` / `argus.scitt.sth.sig.v1` — RFC 9162 Signed Tree Head
   - `argus.sd.field.v1` — salted HMAC-SHA256 selective disclosure field leaf
   - `argus.fbo.reconciliation.v1` / `argus.fbo.reconciliation.sig.v1` — FDIC 12 CFR Part 375 custodial FBO attestation
   - `argus.ed25519.v1` — outer Ed25519 protocol tag

---

## 3. Accounting, Material Completeness & Counterfactual Refutation

1. **Double-Posting Collapse & Exclusions:** Paired `DEBIT` and `CREDIT` rows sharing `posting_group_id` collapse into a single canonical event (`posting_leg = "PAIRED"`). `PENDING`, `CANCELLED`, `FX_CONVERSION`, `UNSUPPORTED`, `REVERSAL`, and `REVERSED_ORIGINAL_EVENT` records are excluded from active totals (`DOUBLE_POSTING_RAW_LEG_CITED`, `INELIGIBLE_TRANSACTION_CITED`).
2. **Non-Retroactive Temporal Ownership:** Account ownership resolves strictly at `event_at` (`valid_from <= event_at < valid_to`).
3. **Material Completeness (Anti-Cherry-Picking):** For any investigation window (explicit `declared_window_start_utc`..`declared_window_end_utc` or cited event span), unexplained omitted eligible transactions touching the subject's accounts exceeding `max_omitted_volume_ratio` (default `5%`) or `max_omitted_absolute_amount` (default `5,000`) fail with `MATERIAL_OMISSION_CHERRY_PICK` unless explicitly documented in `excluded_event_explanations`.
4. **Counterfactual Auto-Disposition Refutation:**
   - Explicit negative claims (`NO_THRESHOLD_BREACH`, `REVERSAL_CLEARANCE`) are checked exhaustively against the full pinned ledger (`COUNTERFACTUAL_VOLUME_CAP_BREACH`, `COUNTERFACTUAL_UNREVERSED_ACTIVITY`).
   - Whenever `disposition == "AUTO_DISPOSITION_NO_SAR"`, deterministic exact-`Decimal` scanners exhaustively search the full pinned ledger for unaddressed:
     - Rolling sub-threshold structuring clusters (`FAN-IN` / `FAN-OUT`, default `>= 3` transfers in `USD 9,000..9,999.99` within 48h),
     - Chronological multi-hop decaying layering chains (`CYCLE` / `STACK`, default `>= 3` hops, `<= 12h` hop delay, `0%..15%` decay),
     - Converging multi-intermediary `SCATTER-GATHER` paths (`>= 2` parallel 2-hop decaying branches converging on a shared collector).
   - Any discovered counterexample fails closed with `COUNTERFACTUAL_FALSE_DISMISSAL` and emits the exact counterexample transaction IDs.

---

## 4. Deep Semantic Prose Auditor, Proof-Carrying Prose AST & Repair Loop

Every prose section (`WHO`, `WHAT`, `WHERE`, `WHEN`, `WHY`, `HOW`) is audited deterministically without calling any LLM:
- **Unicode Smuggling Defense:** Rejects zero-width characters (`U+200B..U+200F`, `U+2060`, `U+FEFF`), BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), and mixed-script Latin + Cyrillic/Greek homoglyph tokens (`UNICODE_SMUGGLING_DETECTED`).
- **Numeric & Spelled-Out Amounts:** Audits both numeric currency strings (`$5k`, `EUR 12,345.67`, `₹9,50,000`) and English spelled-out amounts (`ninety-five thousand dollars`) against verified totals, cited events, FinCEN ceilings, and configured statutory reference amounts (`NARRATIVE_UNVERIFIED_AMOUNT`, `NARRATIVE_UNVERIFIED_SPELLED_AMOUNT`).
- **Prose Counts, Dates & Directions:** Audits digit and word counts (`nineteen transfers` -> `NARRATIVE_COUNT_MISMATCH`), ISO and calendar dates (`January 15, 2029` -> `NARRATIVE_DATE_OUT_OF_SCOPE`), and directional transfer attribution (`<DST> wired ... to <SRC>` -> `NARRATIVE_DIRECTION_SWAP`).
- **Proof-Carrying Prose Compiler (`compile_grounded_prose`):** Compiles templates containing typed slots (`{{sum:CLM-001}}`, `{{count:CLM-002}}`, `{{window:CLM-003}}`, `{{tx:<id>.amount}}`, `{{entity:<id>.name}}`, `{{reconciliation:status}}`) directly from the pinned ledger with exact character-offset `GroundedSpanProof` bindings.
- **Self-Healing Repair Loop (`verify_and_repair`):** Translates deterministic violations into structured `RepairFeedback` counterexample directives for bounded multi-turn retries, preserving `0.0%` unverified leakage on fail-closed exit.

---

## 5. IETF SCITT Merkle Transparency Log & Salted Selective Disclosure

1. **Append-Only Merkle Log (RFC 9162 / RFC 9942 / RFC 9943):**
   - Leaf hashes use `SHA-256(0x00 || canonical_leaf_bytes)`; interior nodes use `SHA-256(0x01 || left || right)`.
   - Every checkpoint is an Ed25519-signed `SignedTreeHead` (`log_id`, `tree_size`, `root_hash`, `timestamp_utc`, `key_id`, `signature_b64`).
   - Supports `O(log N)` `InclusionProof` verification and RFC 9162 Section 2.1.4.2 `ConsistencyProof` verification to mathematically prove no historical compliance decision or `AUTO_DISPOSITION_NO_SAR` closure was silently deleted, modified, or backdated.
2. **BSA Tipping-Off Isolation (`31 U.S.C. § 5318(g)(2)`) & Salted Selective Disclosure:**
   - Every bundle builds a `SaltedClaimTree` committing each attribute via `HMAC-SHA256(salt_256bit, "argus.sd.field.v1\x00" || canonical_json({field, value}))` into `field_merkle_root`.
   - `audit_receipt.json` (and the SCITT transparency log leaf) commits ONLY `field_merkle_root`, `payload_digest`, `ledger_digest`, and verification counts — **zero PII, zero amounts, zero SAR existence confirmation**.
   - Privileged `salts.json` remains inside the sealed bundle, allowing authorized compliance officers to generate verifiable `SelectiveDisclosureProof` artifacts revealing only permitted attributes (e.g., `reconciliation_status`, `verification_status`, `disposition`) to examiners or Section 314(b) partners.

---

## 6. ISO 20022 Financial Rails & FDIC 12 CFR Part 375 Custodial FBO Reconciliation

- **ISO 20022 Adapters (XXE-hardened, namespace-version-agnostic):**
  - `parse_iso20022_pacs008`: ingests Fedwire / SWIFT CBPR+ `pacs.008.001.*` XML credit transfers (`<UETR>`, `<IntrBkSttlmAmt Ccy="...">`, `<PstlAdr><Ctry>`, `<BICFI>`) directly into a pinned `CanonicalLedger`.
  - `parse_iso20022_camt053`: ingests `camt.053.001.*` bank statements and enforces exact internal balance conservation (`OPBD + sum(BOOK CRDT) - sum(BOOK DBIT) == CLBD`).
- **FDIC 12 CFR Part 375 3-Way Custodial FBO Reconciliation (`reconcile_custodial_fbo`):**
  - Reconciles (1) `camt.053` internal balance conservation, (2) bank `CLBD` cash vs. exact sum of fintech beneficial owner sub-ledger balances (`CUSTODIAL_SHORTFALL` / `CUSTODIAL_SURPLUS` down to `USD 0.01`), and (3) `pacs.008` settled wire entries vs. booked `camt.053` entries.
  - Emits an Ed25519-signed, SCITT-logged `FboReconciliationAttestation` independently verifiable offline via `verify_fbo_attestation`.

---

## 7. FinCEN SAR XML Schema 2.0 & Residual Risk Boundaries

- `fincen_sar.xml` (`fc2:EFilingBatchXML`, `FormTypeCode = SARX`) enforces mandatory `ActivityPartyTypeCode` blocks (`35`, `37`, `30`, `34`, `33`), FinCEN's single-legal-name rule (`PartyNameTypeCode = L`), deduplicated classification subtypes, `<= 5 x 4,000`-character narrative chunks, and FinCEN whole-dollar ceiling rounding reconciled explicitly against exact `Decimal` ledger totals in `manifest.json`.
- **Formal Residual Risk Boundary:** Off-ledger facts (verbal cash-origin assertions, subjective customer demeanor, undisclosed nominee strawmen absent from KYC records) are explicitly outside symbolic verification scope, segregated into `analyst_interpretations`, and gated by independent Ed25519 human reviewer approval.
