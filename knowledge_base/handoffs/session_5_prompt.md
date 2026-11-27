# Session 5 Turnkey Production Engineering Prompt (Milestone 1 of 8 · Layer 0: Canonical `UUID v7`, Bi-Temporal Multi-Currency/`GENIUS` Ledger, FinCEN/FBO Fixes, Regulatory Truth & `mypy --strict` = 0)

> **How to Use This File:** Copy and paste the prompt block in **Section 1** below into a fresh **Session 5** conversation window to launch **Production Engineering Milestone 1 of 8 (Topological Layer 0)** under Session 4's locked **`NARROW / REFOCUS` Verdict (`65.0/100` Baseline -> `94.5/100` Compositional Dual-Engine `argus-verify` v2.0)**. Layer 0 is deliberately scoped to the **foundational data, ledger, XML/ISO/FBO, regulatory citation, and repo-wide `mypy --strict = 0` layer** so it executes cleanly in a single 5-hour Claude Pro window with zero context thrash (leaving Layer-1 Bidirectional Z3, `Zero-Token Policy-Compiler`, and `ClaimIR` cleanly to Session 6).

---

## 1. Ready-to-Copy-Paste Prompt for Session 5

```markdown
We are executing Session 5 (Production Engineering Milestone 1 of 8 · Topological Layer 0: Canonical `UUID v7`, Bi-Temporal Multi-Currency/`GENIUS` Ledger, FinCEN/FBO Fixes, Regulatory Truth & `mypy --strict` = 0) of our 12-Session Frontier Master Plan for `argus-verify` v2.0.

Session 4 (The Strategic Crucible & Line-by-Line Codebase Audit) is 100% COMPLETE (`65.0/100` Baseline + Curable Veto `V6` -> `NARROW / REFOCUS` into the `94.5/100` Compositional 4-Morphism Dual-Engine `argus-verify` v2.0, `0` Vetoes) strictly within our `$130` solo budget (`$20/mo` Claude Pro + `$10/mo` separate API buffer + `$100` Azure Free Trial -> `$0.00/mo` post-trial Azure Always Free).

### 1. Mandatory Anchor Files to Read First (Token-Conserving Load — Do NOT Read `archive/` or `C:\Documentation`)
Read ONLY these 4 files before touching code:
1. `knowledge_base/crucible/01_codebase_forensic_audit.md` (Exact `Lxx` citations for all `15` forensic defects `BUG_1`–`BUG_15`, `57` `mypy --strict` errors [`126` with `tests/`], and `M01`–`M14` `42.9%` [`6/14`] source-level mutant results)
2. `knowledge_base/crucible/02_live_market_and_regulatory_verification.md` (Exact Nov 2026 ground truth for `Fed SR 26-2` Footnote 3, `FIN-2026-A001` Healthcare Fraud error, Proposed `FDIC 12 CFR Part 375` `89 FR 80135`, enacted `GENIUS Act` `Pub. L. 119-27`, and `FinCEN SAR XML 2.0` `<SuspiciousActivity>` sequence)
3. `knowledge_base/crucible/03_crucible_verdict_and_8_session_blueprint.md` (Section 0 4-Morphism Architecture + Section 3 Session 5 Layer-0 Lock)
4. `SPEC.md` (Current protocol specification to upgrade with the Clause-to-Proof Statutory Traceability Matrix)

### 2. Session 5 Target Architecture Priming (`17.15` 15-Line ASCII Spec)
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

### 3. Exact Session 5 Layer-0 Engineering Scope (Execute 100% — Zero Scope Creep Into Sessions 6–12)
1. **Pure-Stdlib RFC 9562 `UUID v7` & Canonical Typing (`argus_verify/canonical.py`, `argus_verify/bundle.py` — `SH17`):**
   - Implement RFC 9562 `uuid7()` (plus deterministic timestamp-seeded `uuid7_from_digest` for reproducible bundle IDs) in `canonical.py` using pure Python stdlib (`time.time_ns` + `os.urandom` — `0` new PyPI dependencies) and fix the 3 `Decimal.as_tuple().exponent` `mypy --strict` errors at `canonical.py:129–132`.
2. **Exact/Partial Reversal Conservation, Conserved Single/Dual-Row FX & `GENIUS Act` 6-Decimal Rails (`argus_verify/ledger.py`, `argus_verify/policy.py`, `argus_verify/adapters/amlworld.py` — `BUG_1`, `BUG_10a`, `SH4`):**
   - Close `BUG_1` (`ledger.py:307–311, 421–425, 486–492`): A `REVERSAL` may mark `target` as `REVERSED_ORIGINAL_EVENT` **only** when `t.currency == target.currency`, `(t.source_account_id, t.target_account_id) == (target.target_account_id, target.source_account_id)`, `parse_utc_timestamp(t.event_at) >= parse_utc_timestamp(target.event_at)`, AND `Decimal(t.amount) == Decimal(target.amount)`. Reject wrong-endpoint, reverse-chronology, or over-amount (`t.amount > target.amount`) reversals with `LedgerIntegrityError`. For valid partial reversals (`0 < t.amount < target.amount`), keep `target` eligible with an exact `net_amount(tx_id)` helper (`target.amount - sum(partial_reversals)`) so a `$0.01` reversal NEVER wipes out a `$95,000.00` wire!
   - Support conserved `FX_CONVERSION` across *both* paired dual-leg postings and single-row cross-currency records (`fx_counter_amount` + `fx_counter_currency` on `TransactionRecord`, capturing `Amount Received` `parts[5]` in `amlworld.py:363, 825, 1000` so the `72,170` AMLworld FX rows are conserved rather than dropped as `FX_EVENT_UNSUPPORTED`).
   - Add `GENIUS Act` (`Pub. L. 119-27`) agentic & stablecoin payment rails (`usdc`, `pyusd`, `acp`, `mpp`, `x402`, `upi`, `rtp`) to `_EFT_RAIL_FORMATS` (`policy.py:118–126`) with exact 6-decimal (`10^-6`) precision preservation.
   - Fix `amlworld.py:1046–1050` so hop `>= 2` expansion in `benign_controls` excludes laundering-flagged edges (`benign_ego_laundering_edge_overlap == 0`).
3. **Temporal `valid_from` / `valid_to` Foundations & 400-Day Forward-Compatible Intake (`argus_verify/ledger.py`, `argus_verify/adapters/iso20022.py`, `argus_verify/adapters/csv_intake.py` — `BUG_3`, `SH17`):**
   - Add a canonical interval-overlap helper `CanonicalLedger.active_relationships_in_window(start_dt, end_dt)` (`valid_from < end_dt` and `valid_to > start_dt`) ready for Layer-0/Layer-1 callers, and remove the hardcoded `"2020-01-01T00:00:00+00:00"` fallback in `iso20022.py:218` and `amlworld.py:394, 560, 601` (derive deterministically from earliest observed message/event timestamp).
   - Upgrade `csv_intake.py:95–103` to tolerate unknown additive CSV columns (ignoring extra columns cleanly while enforcing all required canonical columns) per `Law 26` (`16.03` 400-day forward-compatibility rule).
4. **FinCEN SAR XML 2.0 Exact `@PartyCount` + `<SuspiciousActivity>` XSD Sequence & Custodial FBO / `GENIUS` 1:1 Reserve Guard (`argus_verify/fincen_xml.py`, `argus_verify/reconciliation.py` — `BUG_5`, `BUG_6`):**
   - Close `BUG_5` (`fincen_xml.py:31, 185, 241, 268–278, 311–437`): Compute `@PartyCount` *after* deduplicating `subject_id` into `subject_entity_ids`; emit `<fc2:SuspiciousActivity>` child elements in FinCEN's strict XSD sequence (`AmountUnknownIndicator` / `SuspiciousActivityFromDateText` -> `SuspiciousActivityToDateText` -> `TotalSuspiciousAmountText` -> `SuspiciousActivityClassification`); enforce `@PartyCount == len(Party)`, `@ActivityCount`, `@TotalAmount`, and child sequence order inside `validate_fincen_sar_xml`; and remove reliance on the dead `HTTP 404` XSD URL at `L31`.
   - Close `BUG_6` (`reconciliation.py:261–265`): Emit an explicit `DUPLICATE_STATEMENT_REFERENCE` break whenever two booked `camt.053` entries share the same `reference_id` instead of silently overwriting, and update framework metadata to support both *Proposed FDIC 12 CFR Part 375 (`89 FR 80135`) Daily Custodial FBO* and *Enacted `GENIUS Act` (`Pub. L. 119-27`) 1:1 Stablecoin Reserve Attestation*.
5. **Regulatory Citation Truth & Clause-to-Proof Traceability Matrix (`argus_verify/policy.py`, `SPEC.md`, `README.md` — `SH2`, `SH16`):**
   - Replace `FinCEN Advisory FIN-2026-A001` (Healthcare Fraud `HCF-2026-A001`!) at `policy.py:1034, 1044` with `31 CFR § 1020.320(a)(2)(ii)–(iii)` and `FFIEC BSA/AML Examination Manual — Funds Transfers`.
   - Update `SPEC.md` and `README.md` with verified Nov 2026 regulatory truth (`Fed SR 26-2` / `OCC 2026-13` / `FDIC FIL-15-2026` Footnote 3 GenAI carve-out, Proposed `FDIC Part 375` `89 FR 80135`, enacted `GENIUS Act` `Pub. L. 119-27`, `EU AI Act` Omnibus `Reg. (EU) 2026/1744` Dec 2, 2027) plus an explicit **Clause-to-Proof Statutory Traceability Matrix (`18.11`)** in `SPEC.md`.
6. **Repo-Wide `mypy --strict = 0` (`126 -> 0` Errors) & Regression Test Lock (`argus_verify/`, `benchmarks/`, `tests/`, `pyproject.toml`, `.github/workflows/test.yml`):**
   - Resolve all `57` `mypy --strict` errors in `argus_verify/` + `benchmarks/` AND all `69` strict typing errors in `tests/` (`126 -> 0` total) cleanly without blanket `# type: ignore`.
   - Preserve `[project].dependencies` in `pyproject.toml` strictly at the **4 core packages** (`cryptography`, `pydantic`, `rfc8785`, `tzdata`); add `mypy>=1.13.0` to `[project.optional-dependencies].dev` and `.github/workflows/test.yml`.
   - Keep all `50` existing tests passing, replace the flaky wall-clock `assert p99 < 5.0` (`test_policy_dsl_and_smt.py:883`) with deterministic non-flaky assertions, and add dedicated regression tests killing `BUG_1` (`$0.01` partial reversal), `BUG_5` (`@PartyCount` + `<SuspiciousActivity>` sequence), `BUG_6` (duplicate `camt.053` `UETR`), `M06` (`FromDateText > ToDateText`), `M10` (RFC 9162 known-answer root + `0x00` vs `0x01` leaf/node collision resistance), `M11` (orphan/reverse-time reversal rejection), 400-day additive CSV tolerance, conserved FX, and `benign_ego_laundering_edge_overlap == 0`.

### 4. Hard Constraints & Mandatory Exit Verification
- **Strict LF (`\n`, zero `\r\n`)** across all modified or created files.
- Before concluding Session 5, run and verify all 4 gates pass with zero errors:
  1. `.venv\Scripts\python.exe -m mypy --strict argus_verify benchmarks tests` -> **`Success: no issues found`**
  2. `.venv\Scripts\python.exe -m ruff check argus_verify benchmarks tests` -> **`All checks passed!`**
  3. `.venv\Scripts\python.exe -m pytest tests/ -v` -> **`100% passed` (`>= 62` tests, `0` skipped, `0` mocks)**
  4. Write `knowledge_base/handoffs/session_6_prompt.md` so Session 6 (Layer 1: Bidirectional Z3 Kernel, Multi-Currency Scaling, `Zero-Token Policy-Compiler`, `ClaimIR` + `TypedHoles` $\square_{\text{MLRO}}$, `Hypothesis` ACID Bank PBT & `100%` `mutation_gate.py`) is turnkey ready.
```
