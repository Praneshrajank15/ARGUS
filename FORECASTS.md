# `FORECASTS.md` — `argus-verify` Dated Forecast & Epistemic Bet Registry

> **Governance Contract:** Every forward-looking architectural bet acted on in `argus-verify` MUST carry an explicit epistemic label (`ALREADY_TRUE`, `TREND_WITH_EVIDENCE`, `REASONED_BET`, `PREFERENCE`, or `HYPE_REJECTED`), primary evidence, a concrete **failure condition**, and a **`review_by_utc`** date.
> This registry is machine-validated by `scripts/pre_commit_guard.py` and audited at runtime by `argus_verify.drift.audit_forecast_registry(...)` (`argus verify --drift-check`).

## Active & Rejected Forecasts

| ID | Label | Review By (UTC) | Status | Failure Condition | Justified Change in `v2.5` |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`FC-01`** | `TREND_WITH_EVIDENCE` | `2028-06-30` | `ACTIVE` | Zero US/EU supervisory exams, CNSA 2.0 profiles, or SCITT deployments require `RFC 9964` PQC COSE receipts on `>=5`-year compliance archives by `2028-06-30`. | Native `RFC 9964` `COSE_Sign1` `ML-DSA-65` (`alg=-49`, `ctx=b""`) + PQC anti-downgrade + `AnySigner` `TransparencyLog` STHs (`cose_scitt.py`, `transparency.py`). |
| **`FC-02`** | `TREND_WITH_EVIDENCE` | `2028-01-31` | `ACTIVE` | C2SP `tlog-witness` / `tlog-tiles` adoption stalls and single-operator `JsonlFileLogStore` receipts satisfy multi-bank/MRM audits through `2028-01-31`. | Bundle-sealed `scitt_quorum.json` `k-of-n` witness quorum + 6th-domain browser `WebCrypto` + zero-server C2SP `tlog-tiles` static export/verify (`federation.py`, `bundle.py`, `ui/`). |
| **`FC-03`** | `ALREADY_TRUE` | `2027-07-18` | `ACTIVE` | For CVC/Cyber XML adoption: PPSIs file zero FinCEN SARs requiring lossless `42`-char `0x...` wallets or IP/Cyber indicators within 6 months of `OCC 12 CFR Part 15` (`2027-01-18`). *(Fedwire FAIM retirement `2025-07-14` and `aid[:40]` truncation fix are already-true factual corrections.)* | Eliminated silent `aid[:40]` EVM wallet truncation via `<fc2:ElectronicAddress>` + `<fc2:ActivityIPAddress>`/`<fc2:CyberEventIndicators>` + post-`2025-07-14` `FEDWIRE_LEGACY` Travel Rule sunset (`fincen_xml.py`, `interbank.py`). |
| **`FC-04`** | `TREND_WITH_EVIDENCE` | `2027-12-31` | `ACTIVE` | Agentic payment protocols (`AP2`, `x402`, Visa/Mastercard agentic tokens) remain `<0.1%` of PPSI/fintech volume and face zero BSA/MRM mandate scrutiny through `2027-12-31`. | Enforced `AgentDelegation` expiry/scope/signature in `verifier.py` + cryptographic Know-Your-Agent (`KYA`) `AgentPaymentMandate` smurfing & cap prover (`interbank.py`). |
| **`FC-05`** | `REASONED_BET` | `2027-12-31` | `ACTIVE` | MRM validators under `SR 26-2` and `FinCEN 91 FR 18704` accept static policy packs with zero ongoing FX de-peg, PSI distribution, or MLRO override monitoring through `2027-12-31`. | Pure-stdlib deterministic drift sensor (`drift.py`: implied FX de-peg, `[80%, 100%)` near-miss clustering, PSI/JSD, MLRO override Wilson CI) + automated `SECURITY.md`/`FORECASTS.md` parity guards. |
| **`FC-06`** | `ALREADY_TRUE` | `2027-12-31` | `ACTIVE` | Zero FinCEN E-Filing rejections or MRM findings involve Continuing-SAR `CumulativeTotalViolationAmountText` / double-counting, cross-alert splitting, or DST business-day CTR cash aggregation through `2027-12-31`. | Fixed FinCEN SAR XML 2.0 Continuing/Amended schema (`EFilingPriorDocumentNumber`, alphabetical `ActivityAssociation`, `CumulativeTotalViolationAmountText`) + built `longitudinal.py` case-chain & `tzdata` DST-aware `31 CFR § 1010.311/313` CTR prover. |
| **`FC-07`** | `TREND_WITH_EVIDENCE` | `2027-09-30` | `ACTIVE` | FedNow / RTP instant-payment fraud recalls (`camt.056` / `camt.029`) and `pacs.002` status mismatches cause zero AML/ETL reconciliation defects or supervisory findings through `2027-09-30`. | Added XXE-safe `camt.056` / `camt.029` / `pacs.002` parsers in `iso20022.py` + `CAMT056_UNEXECUTED_RECALL_MISLABELED_AS_REVERSAL` & `PACS002_REJECTED_PAYMENT_BOOKED_AS_POSTED` gates in `settlement_anchor.py`. |
| **`FC-08`** | `REASONED_BET` | `2028-03-31` | `ACTIVE` | Multi-bank/PPSI consortiums neither adopt zero-PII aggregate drift sharing nor face supervisory questions distinguishing local policy drift from systemic smurfing/de-peg waves by `2028-03-31`. | Added $k$-anonymous (`k >= 25`), zero-SAR-count `PUBLISH_ZERO_PII_DRIFT_TELEMETRY` in `federation.py` + offline witness-quorum `evaluate_federated_drift_consensus` in `drift.py`. |
| **`FC-09`** | `TREND_WITH_EVIDENCE` | `2027-09-30` | `ACTIVE` | Bank MRM teams (`SR 11-7` / `SR 26-2`) and PPSI/BaaS engineering teams prefer stitching separate CLI outputs and custom YAML over single-command `MRMExaminationDossier` archives and built-in `chainalysis` / `stripe_treasury` presets through `2027-09-30`. | Built audience-redacted `MRMExaminationDossier` (`dossier.py`) with offline CLI auto-detect + `chainalysis` & `stripe_treasury` presets (`tms_intake.py`) + 72-case Canary gate. |
| **`FC-10`** | `ALREADY_TRUE` | `2027-09-30` | `ACTIVE` | Zero compliance engineering or BSA/MLRO pilot teams encounter silent `000000000` placeholder TIN E-Filing rejections, unsigned `pi_INTAKE` gaps, or privileged selective-disclosure salt archival leakage when adopting CLI/SDK compliance verifiers through `2027-09-30`. | Closed last-mile product seams in `v2.7`: auto-signed `pi_INTAKE` across CLI/SDK/MCP/Sidecar + 7th WebCrypto domain, `--filing-config` & fail-closed `--extract-fincen-xml`, `--export-redacted-bundle`, `--export-workpaper`, and `argus demo --workspace` 60s onboarding. |
| **`FC-11`** | `TREND_WITH_EVIDENCE` | `2028-01-31` | `ACTIVE` | Zero OCC/Fed/FinCEN MRM examinations question advisory-mode alert bypasses (unverified alerts closed outside the verification firewall) or require population-level zero-tipping-off SCITT completeness proofs through `2028-01-31`. | Built 7th Compositional Morphism `pi_QUEUE` (`queue_completeness.py`) proving `100%` TMS alert coverage under authorized `policy_digest` + `expected_ledger_digest` + 30-day BSA clock (`31 CFR § 1020.320(b)(3)`) with zero `31 U.S.C. § 5318(g)(2)` tipping-off disclosure, cross-bound into `MRMExaminationDossier`. |
| **`FC-12`** | `ALREADY_TRUE` | `2027-12-31` | `ACTIVE` | Frontier LLM compliance agents stop exhibiting mid-trace red-flag rationalization (`< 1%` false-dismissal rate on L1 AML benchmarks without deterministic guardrails) AND zero banks adopt FinCEN Oct 9, 2025 FAQ-4 zero-token deterministic clearances through `2027-12-31`. | Built monotonic hash-chained `pi_TRACE` anti-rationalization prover (`trajectory.py`, wired across `verifier.py`, `bundle.py`, stateful MCP sessions) + FinCEN Oct 9, 2025 FAQ-4 `< 3 ms`, `$0.00`-token `compile_faq4_no_sar_clearance` (`claim_ir.py`). |
| **`FC-13`** | `ALREADY_TRUE` | `2027-07-18` | `ACTIVE` | OCC rescinds or delays `12 CFR Part 15` weekly `Form PS-01` (`<= 93`-day T-bills, `>= 5%` daily liquidity floor, `<= 2` business-day par redemption SLA) beyond `2027-07-18`. | Built enacted `OCC Final Rule 12 CFR Part 15` weekly `Form PS-01` prudential reserve, liquidity, and `tzdata` US business-day par-redemption prover (`reconciliation.py`, cross-bound into `MRMExaminationDossier`, CLI, Sidecar & MCP). |
| **`FC-14`** | `TREND_WITH_EVIDENCE` | `2028-01-10` | `ACTIVE` | EU `AMLA` / `Regulation (EU) 2024/1624` (`AMLR` Art. 69, general application July 10, 2027) and FATF FIUs abandon UNODC `goAML` 5.0 XML schemas before `2028-01-10`. | Built pure-stdlib UNODC `goAML` 5.0 / EU `AMLR` Art. 69 STR XML compiler & XXE-safe validator (`goaml_xml.py`) + fail-closed on-demand `extract_verified_goaml_xml` (`bundle.py`) preserving the wire-locked 12-member `.zip` bundle schema. |
| **`FC-15`** | `TREND_WITH_EVIDENCE` | `2028-03-31` | `ACTIVE` | Zero regulated financial institutions or enterprise MCP gateways enforce cryptographic tool-manifest digest/signature pinning against `MCP03:2025` rug-pull mutations through `2028-03-31`. | Built RFC-8785 & FIPS-204 signed MCP tool-manifest pinning (`compute_mcp_tool_manifest_digest`, `build_signed_mcp_tool_manifest`, `verify_mcp_tool_manifest`) exposed across `initialize`, `argus://manifest/tools`, `argus --schema mcp`, and `verify_deployment.py` (`ADR-009`). |
| **`FC-16`** | `ALREADY_TRUE` | `2028-06-30` | `ACTIVE` | Zero regulated banks, PPSIs, or supervisory examinations require 5-to-10-year offline re-verification across annual HSM/KMS key rotations, role-capability separation, 1st/2nd-line SoD, or post-revocation SCITT anti-backdating through `2028-06-30`. | Built Stratum-`S0` sovereign offline `InstitutionalTrustRoot` (`trust_root.py`, `11` key roles, `SR 11-7`/`SR 26-2` SoD, Sigstore/SCITT anti-backdating over Ed25519 + Hybrid FIPS 204 ML-DSA-65) wired across `bundle.py`, `queue_completeness.py`, `dossier.py`, `kernel.py`, CLI, Sidecar, and MCP (`ADR-011`). |
| **`FC-HYPE-01`** | `HYPE_REJECTED` | `2028-06-30` | `RETIRED` | Re-evaluate ONLY if regulators mandate zero-knowledge SNARK/STARK circuits inside core AML verifiers AND prover latency drops `<50 ms` in pure Python without breaking 4-dep core purity. | Explicitly rejected ZK-SNARKs in core; retained `Q=2` `HMAC-SHA256` `SaltedClaimTree` + `DisclosureAudience` tipping-off firewall. |
| **`FC-HYPE-02`** | `HYPE_REJECTED` | `2028-06-30` | `RETIRED` | Re-evaluate ONLY if federated GNN gradient sharing or Homomorphic Encryption achieves `<50 ms` CPU verification within 4 core deps AND passes `SR 11-7` / `SR 26-2` explainability audits without gradient-inversion PII leaks by `2028-06-30`. | Explicitly rejected federated GNNs / FHE in core; adopted `<5 ms` $k$-anonymous witness-quorum bucket consensus (`FC-08`). |

## Machine-Readable Forecast Registry

<!-- ARGUS-FORECASTS-JSON-START -->
```json
[
  {
    "forecast_id": "FC-01",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "Sovereign MRM and financial examiners will reject Q=0-only classical COSE SCITT receipts across 5-to-10-year BSA and EU AI Act archive retention horizons spanning NIST IR 8547 (2030-2035).",
    "evidence": "IETF RFC 9964 standardized COSE ML-DSA-65 (alg=-49, empty context); Python cryptography>=50 exposes native FIPS 204 ML-DSA-65 with zero extra deps; v2.4 bundle.py silently dropped scitt_statement.cose for pure ML-DSA-65 KMS signers.",
    "failure_condition": "Zero US/EU supervisory exams, CNSA 2.0 profiles, or SCITT profiles require RFC 9964 PQC COSE receipts on >=5-year compliance archives by 2028-06-30.",
    "review_by_utc": "2028-06-30T00:00:00Z",
    "justified_change": "Native RFC 9964 COSE_Sign1 ML-DSA-65 (alg=-49) with PQC anti-downgrade in cose_scitt.py and AnySigner Hybrid/KMS SignedTreeHead support in transparency.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-02",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "Single-operator transparency logs without witness-cosigned checkpoints or static tlog-tiles will be rejected as self-attested logs, following Sigstore Rekor v2 / Tessera and post-TMNL zero-PII federation.",
    "evidence": "Sigstore Rekor v2 replaced Trillian RPC databases with c2sp.org/tlog-tiles and tlog-witness; TMNL shut down in July 2024 under GDPR and EU AMLR (effective July 2027); v2.4 bundle.py lacked bundle-embedded witness quorums.",
    "failure_condition": "C2SP tlog-witness and tlog-tiles adoption stalls and single-key local JSONL receipts satisfy multi-bank and MRM audits through 2028-01-31.",
    "review_by_utc": "2028-01-31T00:00:00Z",
    "justified_change": "Bundle-sealed scitt_quorum.json verification in bundle.py, 6th-domain browser WebCrypto witness checks, and static O(log N) C2SP tlog-tiles export/verify in federation.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-03",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Fedwire retired legacy FAIM on 2025-07-14 in favor of ISO 20022 pacs.008/pacs.009, and GENIUS Act stablecoin/cyber SARs require lossless 42-char EVM wallet addresses plus structured IP/Cyber XML 2.0 blocks.",
    "evidence": "Federal Reserve big-bang ISO 20022 cutover on 2025-07-14; direct code inspection of fincen_xml.py:317 showing aid[:40] chopping 2 hex chars off 42-char 0x... wallets; FinCEN SAR XML 2.0 schema rules.",
    "failure_condition": "PPSIs file zero FinCEN SARs requiring lossless 42-char CVC wallets or IP/Cyber indicators within 6 months of OCC 12 CFR Part 15 effective date (2027-07-18).",
    "review_by_utc": "2027-07-18T00:00:00Z",
    "justified_change": "Lossless ElectronicAddress CVC wallet routing and ActivityIPAddress/CyberEventIndicators in fincen_xml.py plus post-2025-07-14 FEDWIRE_LEGACY sunset enforcement in interbank.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-04",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "Autonomous AI commerce and treasury agents over AP2, x402, and card agentic tokens will create high-velocity sub-$1,000 micro-smurfing and mandate-breakout compliance risk requiring Know-Your-Agent (KYA) verification.",
    "evidence": "Google AP2, Coinbase x402, Visa Intelligent Commerce, Mastercard Agent Pay, and OCC 12 CFR Part 15 (effective 2027-01-18); v2.4 verifier.py did not enforce AgentDelegation expiry or cryptographic delegator signatures.",
    "failure_condition": "Agentic payment protocols remain <0.1% of PPSI/fintech payment volume and face zero BSA/MRM mandate scrutiny through 2027-12-31.",
    "review_by_utc": "2027-12-31T00:00:00Z",
    "justified_change": "Signed/expiring AgentDelegation enforcement in proposer.py/verifier.py and cryptographic AgentPaymentMandate KYA audit prover in interbank.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-05",
    "epistemic_label": "REASONED_BET",
    "statement": "Static policy packs and hardcoded FX rates without deterministic FX de-peg, threshold-clustering PSI, and MLRO override drift telemetry will suffer silent calibration decay under SR 26-2 and FinCEN 91 FR 18704.",
    "evidence": "FinCEN 91 FR 18704 outcomes-based effectiveness standard; historical USDC SVB de-peg; direct observation of SECURITY.md silently drifting from v2.1 (26 domains) while code reached v2.4 (41 domains).",
    "failure_condition": "MRM validators under SR 26-2 and FinCEN 91 FR 18704 accept static policy packs with zero ongoing FX, distribution, or override drift monitoring through 2027-12-31.",
    "review_by_utc": "2027-12-31T00:00:00Z",
    "justified_change": "Pure-stdlib deterministic drift sensor (argus_verify/drift.py), FORECASTS.md machine-checked horizon registry, and automated SECURITY.md parity gate in scripts/generate_sbom.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-06",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "FinCEN BSA E-Filing rejects Continuing SARs lacking EFilingPriorDocumentNumber and CumulativeTotalViolationAmountText, Oct 9 2025 FinCEN SAR FAQs require evidence-based longitudinal continuity over calendar loops, and 31 CFR 1010.311/1010.313 requires DST-aware local business-day cash CTR aggregation without cash-in/cash-out netting.",
    "evidence": "Direct live execution of v2.5 fincen_xml.py with is_continuing_activity=True emitted invalid InitialReportIndicator='N' and omitted EFilingPriorDocumentNumber and CumulativeTotalViolationAmountText; Oct 9 2025 FinCEN/Fed/OCC/FDIC Joint SAR FAQs; AWS Dogwood temporal action verification.",
    "failure_condition": "Zero FinCEN E-Filing rejections or MRM findings involve Continuing-SAR CumulativeTotalViolationAmountText or double-counting, cross-alert splitting, or DST business-day CTR cash aggregation through 2027-12-31.",
    "review_by_utc": "2027-12-31T00:00:00Z",
    "justified_change": "Fixed FinCEN SAR XML 2.0 Continuing/Amended XSD emission and validation in fincen_xml.py and built argus_verify/longitudinal.py (case-chain continuity, slow-drip evasion refutation, and tzdata DST-aware CTR cash aggregation).",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-07",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "24/7/365 FedNow and TCH RTP instant settlement finality creates ETL phantom-reversal bugs when administrative camt.056 recall requests or rejected camt.029 resolutions are misbooked as REVERSAL without a settled pacs.004 return, or when pacs.002 RJCT items are booked as POSTED.",
    "evidence": "FedNow / ISO 20022 camt.056 / camt.029 / pacs.002 / pacs.004 recall lifecycle specification confirming camt.056 moves zero funds; v2.5 iso20022.py and settlement_anchor.py only parsed pacs.008, camt.053, and pacs.004.",
    "failure_condition": "FedNow and RTP instant-payment fraud recalls (camt.056/camt.029) and pacs.002 status mismatches cause zero AML/ETL reconciliation defects or supervisory findings through 2027-09-30.",
    "review_by_utc": "2027-09-30T00:00:00Z",
    "justified_change": "Added XXE-safe parse_iso20022_camt056, parse_iso20022_camt029, and parse_iso20022_pacs002 in adapters/iso20022.py plus recall-finality and status-parity invariants in settlement_anchor.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-08",
    "epistemic_label": "REASONED_BET",
    "statement": "Post-TMNL privacy laws (GDPR, EU AMLR July 2027, 31 U.S.C. 5318(g)(2)) block centralized raw transaction pooling while cross-bank smurfing syndicates require zero-PII, k-anonymous quorum telemetry to separate local policy miscalibration from systemic waves.",
    "evidence": "TMNL shutdown in July 2024; BIS Innovation Hub Project Aurora findings on cross-bank blind spots; v2.5 drift.py operated strictly inside a single bank silo.",
    "failure_condition": "Multi-bank and PPSI consortiums neither adopt zero-PII aggregate drift sharing nor face supervisory questions distinguishing local policy drift from systemic smurfing or de-peg waves by 2028-03-31.",
    "review_by_utc": "2028-03-31T00:00:00Z",
    "justified_change": "Added k-anonymous (k>=25) zero-SAR-count PUBLISH_ZERO_PII_DRIFT_TELEMETRY leaves to federation.py and offline witness-quorum evaluate_federated_drift_consensus to drift.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-09",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "OCC and Federal Reserve SR 11-7 / SR 26-2 MRM examiners demand air-gapped, audience-redacted examination dossiers unifying policy packs, sealed bundles, BTL reports, drift telemetry, and canary gates, while PPSI and BaaS teams need zero-code Chainalysis and Stripe Treasury onboarding.",
    "evidence": "SR 11-7 / SR 26-2 MRM governance expectations; 31 U.S.C. 5318(g)(2) external-auditor salt redaction boundary; GENIUS Act Jan 18 2027 statutory activation.",
    "failure_condition": "Bank MRM teams and PPSI/BaaS engineering teams prefer stitching separate CLI outputs and custom mapping YAML over single-command MRMExaminationDossier archives and built-in chainalysis/stripe_treasury presets through 2027-09-30.",
    "review_by_utc": "2027-09-30T00:00:00Z",
    "justified_change": "Built argus_verify/dossier.py (audience-safe offline MRMExaminationDossier + Dual-Surface HTML/Markdown index), added chainalysis and stripe_treasury presets to tms_intake.py, and expanded canary.py to 72 cases.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-10",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Real-world BSA/MLRO adoption of proof-carrying AML verifiers fails at the last mile if CLI sealing defaults to 000000000 placeholder FinCEN TINs without a fail-closed extraction gate, leaves pi_INTAKE unsigned on CLI/SDK/MCP paths, omits single-bundle offline workpaper & salt-redacted archival exports, or lacks a zero-key editable starter workspace.",
    "evidence": "Direct live walkthrough of v2.6 CLI/SDK/Sidecar/MCP uncovered unsigned pi_INTAKE on --seal, 000000000 default FinCEN TINs with no --filing-config flag or extraction gate, missing --export-workpaper and --export-redacted-bundle commands, missing camt.056/029/pacs.002 on Sidecar /v1/settlement/prove, and 70-flag flat verify --help.",
    "failure_condition": "Zero compliance engineering or BSA/MLRO pilot teams encounter placeholder-TIN E-Filing rejections, unsigned pi_INTAKE gaps, or privileged selective-disclosure salt archival leakage when adopting CLI/SDK compliance verifiers through 2027-09-30.",
    "review_by_utc": "2027-09-30T00:00:00Z",
    "justified_change": "Closed all last-mile product seams in v2.7: auto-signed pi_INTAKE across CLI/SDK/MCP/Sidecar + 7th WebCrypto domain, --filing-config & fail-closed --extract-fincen-xml, --export-redacted-bundle, --export-workpaper, argus demo --workspace, grouped verify --help, and --schema topics.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-11",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "Case-level verification alone cannot prove an institution did not silently drop or bypass upstream TMS alerts outside the verification firewall; examiners will require population-level zero-tipping-off SCITT queue completeness proofs.",
    "evidence": "BSA examination procedures under 31 CFR 1020.320(b)(3) 30-day timeliness clock; 31 U.S.C. 5318(g)(2) tipping-off boundary forbidding SAR counts/dispositions in IT/MRM audit logs; advisory-mode bypass gap identified in v2.7.",
    "failure_condition": "Zero OCC/Fed/FinCEN MRM examinations question advisory-mode alert bypasses or require population-level zero-tipping-off SCITT completeness proofs through 2028-01-31.",
    "review_by_utc": "2028-01-31T00:00:00Z",
    "justified_change": "Built 7th Compositional Morphism pi_QUEUE (argus_verify/queue_completeness.py) proving 100% TMS alert verification under authorized policy_digest, expected_ledger_digest, and 30-day SLA with zero SAR-existence disclosure, cross-bound into MRMExaminationDossier.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-12",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Autonomous LLM compliance agents fail primarily by rationalizing away red flags observed mid-trajectory, while FinCEN Oct 9 2025 Joint SAR FAQ 4 eliminates the statutory mandate to spend LLM tokens drafting prose No-SAR memos on clear below-threshold alerts.",
    "evidence": "Bretton AI L1 AML Bench (2026: max 43% pass rate across 14 frontier models, ~50% rationalizing red flags mid-trace); FinCEN/Fed/FDIC/NCUA/OCC Joint SAR FAQs (Oct 9, 2025 FAQ 4); AWS Bedrock AgentCore trajectory verification.",
    "failure_condition": "Frontier LLM compliance agents achieve <1% red-flag rationalization false-dismissal rates without deterministic trajectory guardrails AND zero banks adopt FinCEN FAQ-4 zero-token deterministic clearances through 2027-12-31.",
    "review_by_utc": "2027-12-31T00:00:00Z",
    "justified_change": "Built hash-chained monotonic pi_TRACE anti-rationalization prover (argus_verify/trajectory.py) integrated into verifier, bundle, and stateful MCP sessions, plus zero-token compile_faq4_no_sar_clearance in claim_ir.py.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-13",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Enacted OCC Final Rule 12 CFR Part 15 (effective Jan 18, 2027; weekly Form PS-01 starting Jan 25, 2027) requires payment stablecoin issuers to prove >=100% unencumbered eligible HQLA reserves (<=93d T-bills), >=5% daily liquidity floor, and <=2 US business-day par redemption SLA.",
    "evidence": "OCC Final Rule 12 CFR Part 15 implementing GENIUS Act (Pub. L. 119-27), issued Oct 21, 2026 and effective Jan 18, 2027; v2.7 reconciliation.py checked only cash CLBD coverage without asset-class maturity, daily liquidity, or 2-BD redemption SLAs.",
    "failure_condition": "OCC rescinds or delays 12 CFR Part 15 weekly Form PS-01 reserve composition, 5% daily liquidity, and 2-business-day par redemption requirements beyond 2027-07-18.",
    "review_by_utc": "2027-07-18T00:00:00Z",
    "justified_change": "Added audit_occ_part15_ps01_reserves and verify_occ_ps01_attestation in argus_verify/reconciliation.py with tzdata US banking holiday business-day math, cross-bound into MRMExaminationDossier, CLI, Sidecar, and MCP.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-14",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "Transatlantic banks, payment institutions, and MiCA CASPs operating under EU AMLA / Regulation (EU) 2024/1624 (AMLR Art. 69, general application July 10, 2027) require UNODC goAML 5.0 STR XML alongside FinCEN SAR XML 2.0 without breaking existing sealed bundle wire formats.",
    "evidence": "Regulation (EU) 2024/1624 (AMLR) Art. 69 effective July 10, 2027; UNODC goAML 5.0 adoption across 70+ FIUs; wire-locked ALLOWED_BUNDLE_MEMBERS == 12 constraint in argus_verify/bundle.py.",
    "failure_condition": "EU AMLA and FATF FIUs abandon UNODC goAML 5.0 XML schemas before 2028-01-10.",
    "review_by_utc": "2028-01-10T00:00:00Z",
    "justified_change": "Built pure-stdlib argus_verify/goaml_xml.py (lossless IBAN & 42-char EVM wallets, XXE/DTD guard) and fail-closed on-demand extract_verified_goaml_xml in bundle.py keeping ALLOWED_BUNDLE_MEMBERS == 12.",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-15",
    "epistemic_label": "TREND_WITH_EVIDENCE",
    "statement": "Enterprise AI compliance orchestrators adopting Model Context Protocol (MCP) will require cryptographic tool-manifest pinning (OWASP MCP03:2025) to defeat tool-description prompt-injection and schema-loosening rug-pull attacks across VPC gateways.",
    "evidence": "OWASP MCP Top 10 (MCP03:2025 Tool Poisoning / Rug-Pull & MCP06:2025 Prompt Injection via Tool Outputs); enterprise zero-trust AI gateway adoption pinning immutable JSON-RPC tool definitions out-of-band.",
    "failure_condition": "Zero regulated financial institutions or enterprise MCP gateways enforce cryptographic tool-manifest digest/signature pinning against MCP03:2025 rug-pull mutations through 2028-03-31.",
    "review_by_utc": "2028-03-31T00:00:00Z",
    "justified_change": "Implemented RFC-8785 tool-manifest digest & Ed25519/FIPS-204 ML-DSA-65 signed attestation (compute_mcp_tool_manifest_digest, build_signed_mcp_tool_manifest, verify_mcp_tool_manifest) exposed on MCP initialize, argus://manifest/tools, argus --schema mcp, and live Sidecar POST /mcp deployment probes (ADR-009).",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-16",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Statutory 5-to-10-year offline compliance archive verification (31 CFR 1020.320(d), EU AMLR Art. 76, EU AI Act Art. 12, SR 11-7 / SR 26-2) breaks across annual HSM/KMS key rotations and emergency revocations unless signatures verify against a signed role-scoped, SoD-enforcing InstitutionalTrustRoot anchored to immutable SCITT timestamps.",
    "evidence": "31 CFR 1020.320(d) 5-year SAR retention, EU AMLR Art. 76 5-to-10-year archive mandate, EU AI Act Art. 12 record-keeping, Sigstore TrustedRoot + SCITT anti-backdating model, and direct audit showing raw per-role PEM parameters could not express key rotation windows, role-capability isolation, or post-revocation historical soundness.",
    "failure_condition": "Zero regulated banks, PPSIs, or supervisory examinations require 5-to-10-year offline re-verification across annual HSM/KMS key rotations, role-capability separation, 1st/2nd-line SoD, or post-revocation SCITT anti-backdating through 2028-06-30.",
    "review_by_utc": "2028-06-30T00:00:00Z",
    "justified_change": "Built Stratum-S0 argus_verify/trust_root.py (InstitutionalTrustRoot, 11 KeyRoles, SR 11-7/SR 26-2 SoD, Sigstore/SCITT anti-backdating over Ed25519 + Hybrid FIPS 204 ML-DSA-65) wired uniformly across bundle, pi_QUEUE, pi_DOSSIER, kernel, CLI (--trust-root), Sidecar, and MCP (ADR-011).",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-17",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Decadal PQC-hardened compliance deployments require continuous Hybrid FIPS 204 ML-DSA-65 SCITT log signing, single-build attested wheel-to-OCI promotion with exercised automated rollback, and zero-PII 3 a.m. operational telemetry so on-call operators can diagnose incidents without violating 31 U.S.C. 5318(g)(2) tipping-off confidentiality.",
    "evidence": "NIST IR 8547 / CNSA 2.0 post-quantum transition schedules, SLSA v1.0 single-build digest promotion standard, 31 U.S.C. 5318(g)(2) SAR non-disclosure law, and direct v2.9 audit uncovering silent Ed25519 SCITT downgrade, duplicate OCI rebuilds, and opaque HTTP errors.",
    "failure_condition": "Zero regulated institutions require post-quantum SCITT log durability, attested wheel-to-OCI digest continuity, automated rollback verification, or BSA-redacted sidecar runtime telemetry through 2028-12-31.",
    "review_by_utc": "2028-12-31T00:00:00Z",
    "justified_change": "Preserved full Hybrid ML-DSA-65 AnySigner on TransparencyLog across Sidecar/MCP/CLI/release provenance, added zero-PII GET /v1/telemetry/runtime + X-Request-ID + structured error_code, and enforced single-build wheel-to-OCI promotion with exercised rollback (ADR-017, ADR-018).",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-18",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Production AML verification sidecars and C2SP witnesses operating across scale-to-zero restarts, network retries, and multi-worker processes lose evidentiary integrity unless they enforce write-once salt protection, disk-backed idempotency keys, cross-process witness reload locks, STH-verified torn-tail recovery, and O(log N) Merkle appends.",
    "evidence": "Pillai et al. OSDI 2014 crash-consistency findings; 2024 Synapse Financial FBO multi-write sub-ledger drift; RFC 8259 duplicate-key parser differential exploits; and 6 live baseline reproduction probes on HEAD 72e671a demonstrating HTTP duplicate-key/float acceptance, retry salt clobbering, cold-restart 404 drift, forged pi_QUEUE acceptance, multi-process witness rollback (3 -> 2), and O(N^2) Merkle cliff (8.4s for 1,600 appends).",
    "failure_condition": "Zero institutional deployments of proof-carrying AML verifiers experience network retries, container restarts, multi-process witness concurrency, or >1,000-leaf SCITT logs through 2028-12-31.",
    "review_by_utc": "2028-12-31T00:00:00Z",
    "justified_change": "Implemented Stratum-S0 atomic_write_bytes/cross_process_file_lock, O(log N) cached dyadic Merkle tree + STH-verified recover_torn_tail, cross-process SCITTWitness reload, fail-closed pi_QUEUE COMPILER signature gate, HTTP strict-JSON & backpressure 503, write-once custodian salt guard, and disk-backed Idempotency-Key + cold-restart bundle persistence (ADR-019, M311-M318).",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-19",
    "epistemic_label": "ALREADY_TRUE",
    "statement": "Transatlantic AML archives subject simultaneously to 5-year BSA retention (31 CFR 1010.430), subpoena legal holds, and mandatory post-retention personal-data erasure (EU AMLR Reg (EU) 2024/1624 Art. 76-77) require deterministic crash-convergent WALs, offline verifiable SCITT supersession indices, and legal-hold-gated verifiable crypto-shredding so expired openings can be destroyed without breaking append-only Merkle trees.",
    "evidence": "31 CFR 1010.430 5-year retention, EU AMLR Reg (EU) 2024/1624 Art. 76-77 mandatory post-5-year erasure (effective July 2027), IETF SCITT RFC 9942/9943 statement supersession, Tessera 1.0 idempotent crash deduplication, and live empirical probes on HEAD 0af9e0f reproducing post-SCITT retry 409 deadlocks, multi-worker journal split-brain, and offline stale rev-1 presentation.",
    "failure_condition": "Zero transatlantic institutions face simultaneous 5-year AML retention/legal-hold locks and post-retention erasure mandates, or zero sidecar deployments experience mid-commit crashes or stale-revision presentation through 2028-12-31.",
    "review_by_utc": "2028-12-31T00:00:00Z",
    "justified_change": "Implemented crash-convergent enclave idempotency salt seed + PREPARED WAL + SCITT leaf dedup, O(delta) cross-process journal/store sync, zero-PII audit_receipt revision lineage + STH-bound C2SP VerifiableSupersessionIndex, TrustRoot rotated append, and CustodianVaultManager legal-hold-gated CryptoShreddingCertificate (ADR-020, M319-M326, J34).",
    "status": "ACTIVE"
  },
  {
    "forecast_id": "FC-HYPE-01",
    "epistemic_label": "HYPE_REJECTED",
    "statement": "Rejected embedding zero-knowledge SNARK/STARK circuits inside argus-verify core because they break 4-dep purity, blow up prover RAM/latency, and reduce examiner auditability compared to Q=2 HMAC-SHA256 SaltedClaimTree.",
    "evidence": "Core 4-dep wheel purity, <15 ms verification SLA, 14 GB laptop hardware envelope, and 31 U.S.C. 5318(g)(2) tipping-off isolation already achieved at Q=2 via SaltedClaimTree + DisclosureAudience.",
    "failure_condition": "Regulators mandate ZK-SNARK circuits inside core AML verifiers AND pure-Python/4-dep prover latency drops below 50 ms before 2028-06-30.",
    "review_by_utc": "2028-06-30T00:00:00Z",
    "justified_change": "Preserved 4-dep core purity and Q=2 HMAC-SHA256 SaltedClaimTree; explicitly documented rejection to prevent future hype drift.",
    "status": "RETIRED"
  },
  {
    "forecast_id": "FC-HYPE-02",
    "epistemic_label": "HYPE_REJECTED",
    "statement": "Rejected federated Graph Neural Network weight sharing and Homomorphic Encryption in argus-verify core because they violate 4-dep purity, suffer gradient-inversion privacy leaks, and fail SR 11-7 / SR 26-2 MRM explainability audits compared to k-anonymous deterministic bucket consensus.",
    "evidence": "4-dep core purity, 14 GB laptop envelope, deterministic <5 ms consensus verification SLA, and strict 31 U.S.C. 5318(g)(2) examiner legibility.",
    "failure_condition": "Federated GNN gradient sharing or Homomorphic Encryption achieves <50 ms CPU verification within 4 core deps AND passes SR 11-7/SR 26-2 explainability audits without gradient-inversion PII leaks before 2028-06-30.",
    "review_by_utc": "2028-06-30T00:00:00Z",
    "justified_change": "Preserved 4-dep zero-ML verification purity and built deterministic k-anonymous quorum drift consensus instead.",
    "status": "RETIRED"
  }
]
```
<!-- ARGUS-FORECASTS-JSON-END -->
