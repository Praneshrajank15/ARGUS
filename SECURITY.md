# Security Policy & Cryptographic Posture (`argus-verify` v2.8)

> **Wire Protocol / Package SemVer:** `1.1.0` (`argus-pc-sar-v1.1`) · **Architecture Release:** `v2.8` (7-Morphism Population Alert Queue Completeness `pi_QUEUE` + Anti-Rationalization Agent Trajectory `pi_TRACE` & FinCEN FAQ-4 Zero-Token `NO_SAR` + Enacted `OCC 12 CFR Part 15` `Form PS-01` + Transatlantic UNODC `goAML` 5.0 / EU `AMLR` Art. 69 STR XML + RFC 9964 PQC COSE + Federated C2SP Quorum/Tiles/Zero-PII Drift Consensus + MRM Examination Dossiers)
> **Machine-Readable SBOM + CBOM:** [sbom.cdx.json](sbom.cdx.json) (CycloneDX `1.6`, verified via `python -B scripts/generate_sbom.py --check`)
> **Dated Forecast Registry:** [FORECASTS.md](FORECASTS.md) (machine-checked via `scripts/pre_commit_guard.py` and `argus verify --drift-check`)

---

## 1. Architectural Threat Model (Untrusted Proposer $\to$ Trusted 7-Morphism Verifier + Federated Witness Quorum)

`argus-verify` assumes that **all upstream LLM / agentic proposers, autonomous commerce agents (`AP2`/`x402`), vendor TMS exports, settlement ETL feeds, warehouse SQL queries, single-operator transparency logs, HTTP headers, client browsers, and exported `.zip` bundles are potentially adversarial**:

| Trust Boundary | Untrusted Input | Fail-Closed Control |
| :--- | :--- | :--- |
| **$\pi_{\text{QUEUE}}$, $\pi_{\text{INTAKE}}$ & $\pi_{\text{SETTLE}}$ Upstream Boundary** | TMS alert queues (`AlertQueueManifest`), flat TMS exports (`unit21`, `sardine`, `hummingbird`, `actimize`, `ppsi_stablecoin`, `chainalysis`, `stripe_treasury`), `ISO 20022` (`camt.053`, `pacs.008`, `pacs.004`, `camt.056`, `camt.029`, `pacs.002`), Fedwire `IMAD`/`OMAD`, `EIP-2718` Ethereum receipts, `OCC 12 CFR Part 15` reserve holdings & par redemptions | 7th-morphism `pi_QUEUE` (`queue_completeness.py`) proves `100%` upstream alert verification under authorized `policy_digest` + `expected_ledger_digest` + `31 CFR § 1020.320(b)(3)` 30-day clock with zero `31 U.S.C. § 5318(g)(2)` tipping-off disclosure; signed `IntakeMappingCertificate` (`argus.intake.mapping.sig.v1`); 4-way settlement conservation; enacted `OCC 12 CFR Part 15` weekly `Form PS-01` (`>= 100%` unencumbered HQLA, `<= 93d` T-bill, `>= 5%` daily liquidity floor, `<= 2` US business-day par redemption via `tzdata`). |
| **$\pi_{\text{SQL}}$ Warehouse Boundary** | Agent-authored SQL queries & warehouse joins | 5-layer read-only SQLite sandbox (`?mode=ro`, `query_only`, `DEFENSIVE`, C-level authorizer, VDBE budget), 6 shadow counter-query provers (`LIMIT`, join chasm, fan-out, float drift, 3VL `NULL`, `DISTINCT`/`HAVING`), and signed `SQLCompletenessCertificate` verified on `CanonicalLedger` build/load and offline bundle audit. |
| **$\pi_{\text{TRACE}}$ / $\pi_{\text{Z3}}$ / $\pi_{\text{IR}}$ / `KYA` Policy, Prose & Mandate Boundary** | Multi-step autonomous agent traces, probabilistic LLM proposals, `AgentDelegation`, autonomous payment agents (`AP2`/`x402`), SAR/STR narratives, Unicode strings | Zero runtime LLM calls inside `argus_verify/`; hash-chained monotonic `pi_TRACE` (`trajectory.py`) blocking mid-session red-flag rationalization (`AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG`) & `TypedHole` dropping; FinCEN Oct 9, 2025 FAQ-4 deterministic zero-token `NO_SAR` compiler (`compile_faq4_no_sar_clearance`); exact `Decimal` arithmetic (`0` binary floats), `10^10`-scaled `QF_LIA` Z3 SMT, `ClaimIR` + `TypedHole` ($\square_{\text{MLRO}}$), `KYA` `AgentPaymentMandate`, lossless FinCEN SAR XML 2.0 + transatlantic UNODC `goAML` 5.0 / EU `AMLR` Art. 69 STR XML (`goaml_xml.py`, XXE/DTD forbidden), UTS #39 confusable/BiDi/Tag scanner, and anti-SSRF/zero-redirect/256-KiB `llm_adapter.py`. |
| **$\pi_{\text{COSE}}$ Archive, Custody & Federated Quorum Boundary** | `.zip` evidence bundles, SCITT receipts, C2SP static tiles, KMS/witness endpoints, selective disclosure & `314(b)` exchanges | PKWARE `[0..EOF]` byte-partition parser (`CVE-2025-8291`, `<= 50 MB`, `<= 20:1`, 12-member allowlist including `policy_pack.json` & `scitt_quorum.json`), pure-stdlib RFC 8949/9052/9942/9943/9964 `COSE_Sign1` (`EdDSA -8` + `ML-DSA-65 -49` PQC anti-downgrade), fail-closed `extract_verified_fincen_xml` (MLRO approval + `EFILING_SUBMISSION_READY` TIN gates), `export_salt_redacted_bundle_zip` (`31 U.S.C. § 5318(g)(2)` `salts.json` stripping), SPKI-disjoint `k-of-n` C2SP witness quorums & cryptographic `EquivocationProof`, static $O(\log N)$ `c2sp.org/tlog-tiles`, zero-RAM-key socket-pinned KMS/Split-Custody (`169.254.0.0/16` IMDS blocked), and audience-scoped `31 U.S.C. § 5318(g)(2)` zero-salt firewall (`DisclosureAudience`). |
| **$\pi_{\text{UI/MD}}$ Dual-Surface, Sidecar & MCP Perimeter** | Browser requests, static HTML hosts, offline workpapers, agent markdown & MCP JSON-RPC callers | Pure-ASGI streaming `10 MiB` `413` cap, RFC 9112 `TE-CL`/`CL-CL` `400`, `Origin`/`Host` DNS-rebinding & `Sec-Fetch-Site: cross-origin` `403`, length-hiding SHA-256 + `hmac.compare_digest` bearer auth (`401`), W3C CSP3 + `require-trusted-types-for 'script'; trusted-types 'none'`, `Strict-Transport-Security` (`max-age=63072000; includeSubDomains`), `--no-server-header`, `sha384` SRI, `Cache-Control: no-store`, browser **7-domain** `SubtleCrypto` `Ed25519` re-verification (including witness cosignatures & `pi_INTAKE`), `export_bundle_workpaper` zero-salt/zero-key marker guard, 128-bit CSPRNG `CaMeL` Spotlighting `/md`, and 10-tool zero-salt MCP `2025-06-18` firewall. |
| **Layer-7 Supply-Chain, Drift Sensing & Cloud Perimeter** | Wheels, container images, proxy headers, cloud deployments, FX/threshold drift | PEP 639 `SOURCE_DATE_EPOCH` bit-reproducible wheels (`4` core deps, `0` Harbor bloat, `0` build warnings), AST-locked 6-asset CycloneDX `1.6` `SBOM + CBOM`, self-referential `RFC 9943` SCITT (`.scitt.cose`) + NIST `FIPS 204` Hybrid `Ed25519 + ML-DSA-65` (`.pqc.json`) provenance + keyless Sigstore SLSA v1.0, deterministic FX de-peg / PSI / `FORECASTS.md` drift sensor (`drift.py`), `@sha256:`-pinned non-root RO-rootfs container, and `argv`-clean `$0.00/mo` Azure Bicep. |

---

## 2. Cryptographic Inventory (CBOM Summary) & Active NIST `FIPS 204` / `RFC 9964` Post-Quantum Posture

The complete machine-readable inventory lives in [sbom.cdx.json](sbom.cdx.json) (`type: "cryptographic-asset"`, AST-locked via `scripts/generate_sbom.py --check`):

| Primitive | Standard | Classical Level | NIST Quantum Level | Scope in `argus-verify` | Post-Quantum Posture (NIST IR 8547 / FIPS 204 / RFC 9964) |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`ML-DSA-65` (Hybrid `Ed25519 + ML-DSA-65` & `RFC 9964` COSE `-49`)** | NIST FIPS 204 (`2.16.840.1.101.3.4.3.18`) / IETF RFC 9964 | `192`-bit | **`3`** | Active SNS `HybridEd25519MLDSA65Signer`, `AWSKMSSigner(ML_DSA_65)`, `SplitCustodyHybridSigner`, `AnySigner` `TransparencyLog` STHs, `RFC 9964` COSE `alg=-49` (`ctx=b""`) receipts & Transparent Statements, witness quorums, KYA mandates, drift reports, and release provenance (`.pqc.json`) with `0` extra dependencies | Active post-quantum NIST Category 3 signing across both JSON envelopes and binary COSE SCITT receipts via native `cryptography>=50` / OpenSSL 3.5+/4.0+ (`is_mldsa65_available()`). |
| **`Ed25519`** | RFC 8032 | `128`-bit | **`0`** | Domain-separated (`argus.ed25519.v1`) compiler seals, MLRO approvals, SQL/intake/settlement certs, SCITT STHs, C2SP witness notes, FBO/314(b)/Travel Rule/KYA attestations, browser `SubtleCrypto` | Paired with `ML-DSA-65` in `HybridEd25519MLDSA65Signer` / `SplitCustodyHybridSigner`; fail-closed anti-downgrade blocks silent PQC stripping across JSON, STH, and COSE. |
| **`COSE_Sign1` (`EdDSA -8` & `RFC 9964 ML-DSA-65 -49`)** | RFC 8949 / 9052 / 9942 / 9943 / 9964 | `128`-bit (`EdDSA`) / `192`-bit (`ML-DSA-65`) | **`0`** *(classical baseline; **`3`** active under `alg=-49`)* | Binary SCITT inclusion/consistency receipts (`vds=1`) and `394` Transparent Statements (AML bundles and `.scitt.cose` release provenance) | Native `RFC 9964` `ML-DSA-65` (`alg=-49`, `ctx=b""`) active for Hybrid and KMS `ML_DSA_65` signers with fail-closed anti-downgrade, while preserving 400-day `alg=-8` compatibility. |
| **`SHA-256`** | FIPS 180-4 / RFC 9162 | `128`-bit collision (`256` preimage) | **`2`** | `70` AST-locked NUL-delimited `argus.*` content domains over RFC 8785 JCS + RFC 9162 `0x00`/`0x01` Merkle trees + C2SP static `tlog-tiles` + `CaMeL` verdict commitments | Quantum-safe at NIST Category 2; exact AST-to-CBOM and `SECURITY.md` parity enforced in CI (`M158`). |
| **`SHA-384`** | FIPS 180-4 / W3C SRI | `192`-bit collision | **`4`** | `integrity="sha384-..."` Subresource Integrity over `inspector.css` & `inspector.js` | Quantum-safe at NIST Category 4. |
| **`HMAC-SHA256`** | RFC 2104 / FIPS 198-1 | `256`-bit key | **`2`** | `SaltedClaimTree` (`argus.sd.field.v1`, 256-bit salts), post-quantum Section `314(b)` PSI tokens (`argus.interbank.314b.psi.v1`), constant-time bearer digest comparison, `KernelGuard` (`argus.kernelguard.v1`) | Quantum-safe at NIST Category 2 with 256-bit entropy keys. |

---

## 3. Scale-to-Zero (`minReplicas: 0`) Identity & State Boundary

When deployed on Azure Container Apps Consumption (`minReplicas: 0`, `maxReplicas: 1`, `activeRevisionsMode: 'Single'`, `appLogsConfiguration` omitted -> zero Log Analytics):
- **Cryptographic Identity Continuity:** Supplying `argusSigningKeyPem` (or `ARGUS_SIGNING_KMS_URI`) via `@secure()` Container App secrets preserves the exact `Ed25519` or Hybrid `Ed25519 + ML-DSA-65` public key and `key_id` across every cold start.
- **Stateless Self-Verifying Outputs vs. Static C2SP Tiles:** Detached `RFC 9942`/`9964` `.cose` receipts, `scitt_quorum.json`, exported `.zip` bundles, and static `c2sp.org/tlog-tiles` archives verify `100%` offline forever with zero live server or database required.

---

## 4. Supported Versions & Coordinated Disclosure

| Series | Status | Notes |
| :--- | :---: | :--- |
| **`v2.8` Architecture (`argus-verify 1.1.0` / `argus-pc-sar-v1.1`)** | **Supported** | Active frontier release (7-Morphism Population Alert Queue Completeness `pi_QUEUE` + `pi_TRACE` Anti-Rationalization & FinCEN FAQ-4 Zero-Token `NO_SAR` + Enacted `OCC 12 CFR Part 15` `Form PS-01` + Transatlantic UNODC `goAML` 5.0 / EU `AMLR` Art. 69 STR XML + RFC 9964 PQC COSE + Federated Quorum/Tiles/Zero-PII Consensus + MRM Dossiers, Python `3.11`–`3.14`). |
| Pre-`v2.8` snapshots | Unsupported | Upgrade to the latest attested `v2.8` release commit/tag. |

- **Reporting a Vulnerability:** Please report security or cryptographic findings privately via GitHub Security Advisories on `Praneshrajank15/ARGUS` rather than opening a public issue. Never include real customer PII, SAR narratives, live `salts.json`, or private PEM keys in bug reports.
- **Response Target:** Acknowledgment within 72 hours; reproducible proofs of concept are converted into permanent regression tests and `scripts/mutation_gate.py` compliance mutants before patch release.
