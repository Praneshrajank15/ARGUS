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
| **`FC-HYPE-01`** | `HYPE_REJECTED` | `2028-06-30` | `RETIRED` | Re-evaluate ONLY if regulators mandate zero-knowledge SNARK/STARK circuits inside core AML verifiers AND prover latency drops `<50 ms` in pure Python without breaking 4-dep core purity. | Explicitly rejected ZK-SNARKs in core; retained `Q=2` `HMAC-SHA256` `SaltedClaimTree` + `DisclosureAudience` tipping-off firewall. |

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
    "forecast_id": "FC-HYPE-01",
    "epistemic_label": "HYPE_REJECTED",
    "statement": "Rejected embedding zero-knowledge SNARK/STARK circuits inside argus-verify core because they break 4-dep purity, blow up prover RAM/latency, and reduce examiner auditability compared to Q=2 HMAC-SHA256 SaltedClaimTree.",
    "evidence": "Core 4-dep wheel purity, <15 ms verification SLA, 14 GB laptop hardware envelope, and 31 U.S.C. 5318(g)(2) tipping-off isolation already achieved at Q=2 via SaltedClaimTree + DisclosureAudience.",
    "failure_condition": "Regulators mandate ZK-SNARK circuits inside core AML verifiers AND pure-Python/4-dep prover latency drops below 50 ms before 2028-06-30.",
    "review_by_utc": "2028-06-30T00:00:00Z",
    "justified_change": "Preserved 4-dep core purity and Q=2 HMAC-SHA256 SaltedClaimTree; explicitly documented rejection to prevent future hype drift.",
    "status": "RETIRED"
  }
]
```
<!-- ARGUS-FORECASTS-JSON-END -->
