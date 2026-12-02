# Security Policy & Cryptographic Posture (`argus-verify` v2.1)

> **Wire Protocol / Package SemVer:** `1.1.0` (`argus-pc-sar-v1.1`) · **Architecture Release:** `v2.1` (5-Morphism + Canary)
> **Machine-Readable SBOM + CBOM:** [sbom.cdx.json](sbom.cdx.json) (CycloneDX `1.6`, verified via `python -B scripts/generate_sbom.py --check`)

---

## 1. Architectural Threat Model (Untrusted Proposer $\to$ Trusted 5-Morphism Verifier)

`argus-verify` assumes that **all upstream LLM / agentic proposers, settlement ETL feeds, warehouse SQL queries, HTTP headers, client browsers, and exported `.zip` bundles are potentially adversarial**:

| Trust Boundary | Untrusted Input | Fail-Closed Control |
| :--- | :--- | :--- |
| **$\pi_{\text{SETTLE}}$ Upstream Settlement Boundary** | External `ISO 20022` (`camt.053`, `pacs.008`, `pacs.004`), Fedwire `IMAD`/`OMAD`, and `EIP-2718` Ethereum receipts | 4-way settlement conservation (`OPBD+CRDT-DBIT==CLBD`, contiguous Fedwire `IMAD` windows, pure-Python Keccak-256 + `EIP-2718` MPT receipt inclusion), warehouse-to-ledger parity, and signed `SettlementAnchorCertificate` pinned into `CanonicalLedger.ledger_digest()`. |
| **$\pi_{\text{SQL}}$ Warehouse Boundary** | Agent-authored SQL queries & warehouse joins | 5-layer read-only SQLite sandbox (`?mode=ro`, `query_only`, `DEFENSIVE`, C-level authorizer, VDBE budget), 6 shadow counter-query provers (`LIMIT`, join chasm, fan-out, float drift, 3VL `NULL`, `DISTINCT`/`HAVING`), and signed `SQLCompletenessCertificate` verified on `CanonicalLedger` build/load and offline bundle audit. |
| **$\pi_{\text{Z3}}$ / $\pi_{\text{IR}}$ Policy & Prose Boundary** | Probabilistic LLM proposals, SAR narratives, Unicode strings | Zero runtime LLM calls inside `argus_verify/`; exact `Decimal` arithmetic (`0` binary floats), `10^10`-scaled `QF_LIA` Z3 SMT (`rlimit`/`timeout` fail-closed `SMT_SOLVER_UNKNOWN_ESCALATE`), `ClaimIR` + Cyrus Omar `TypedHole` ($\square_{\text{MLRO}}$) approval gating, UTS #39 confusable/BiDi/Tag scanner, and anti-SSRF/zero-redirect/256-KiB `llm_adapter.py`. |
| **$\pi_{\text{COSE}}$ Archive & Confidentiality Boundary** | `.zip` evidence bundles, SCITT receipts, selective disclosure requests | PKWARE `[0..EOF]` byte-partition parser (`CVE-2025-8291`, `<= 50 MB`, `<= 20:1`, 11-member allowlist including `policy_pack.json`), pure-stdlib RFC 8949/9052/9942/9943 `COSE_Sign1`, Hybrid `Ed25519 + ML-DSA-65` anti-downgrade PEM loading, and `31 U.S.C. § 5318(g)(2)` zero-salt-leak `/v1/compile` + `0o600` enclave `/v1/disclose`. |
| **$\pi_{\text{UI/MD}}$ Dual-Surface & Sidecar Perimeter** | Browser requests, static HTML hosts, agent markdown consumers | Pure-ASGI streaming `10 MiB` `413` cap, RFC 9112 `TE-CL`/`CL-CL` `400`, `Sec-Fetch-Site: cross-origin` `403`, length-hiding SHA-256 + `hmac.compare_digest` bearer auth (`401`), W3C CSP3 + `require-trusted-types-for 'script'; trusted-types 'none'`, `Strict-Transport-Security` (`max-age=63072000; includeSubDomains`), `--no-server-header`, `sha384` SRI, `Cache-Control: no-store`, browser 5-domain `SubtleCrypto` `Ed25519` re-verification, and 128-bit CSPRNG `CaMeL` Spotlighting `/md`. |
| **Layer-7 Supply-Chain & Cloud Perimeter** | Wheels, container images, proxy headers, cloud deployments | PEP 639 `SOURCE_DATE_EPOCH` bit-reproducible wheels (`4` core deps, `0` Harbor bloat, `0` build warnings), AST-locked 6-asset CycloneDX `1.6` `SBOM + CBOM`, self-referential `RFC 9943` SCITT (`.scitt.cose`) + NIST `FIPS 204` Hybrid `Ed25519 + ML-DSA-65` (`.pqc.json`) release provenance + keyless Sigstore SLSA v1.0 attestations, `@sha256:`-pinned multi-stage `Dockerfile` (`USER appuser` `1000:1000`, `HOME=/tmp`, `TMPDIR=/tmp`, `--forwarded-allow-ips="${ARGUS_FORWARDED_ALLOW_IPS:-127.0.0.1}"`), and `argv`-clean Azure Bicep (`@secure()` secrets, HTTPS-only `allowInsecure: false`). |

---

## 2. Cryptographic Inventory (CBOM Summary) & Active NIST `FIPS 204` Post-Quantum Hybrid Posture

The complete machine-readable inventory lives in [sbom.cdx.json](sbom.cdx.json) (`type: "cryptographic-asset"`, AST-locked via `scripts/generate_sbom.py --check`):

| Primitive | Standard | Classical Level | NIST Quantum Level | Scope in `argus-verify` | Post-Quantum Posture (NIST IR 8547 / FIPS 204) |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`ML-DSA-65` (Hybrid `Ed25519 + ML-DSA-65`)** | NIST FIPS 204 (`2.16.840.1.101.3.4.3.18`) | `192`-bit | **`3`** | Active Strongly Non-Separable (SNS) `HybridEd25519MLDSA65Signer` (`argus.hybrid.ed25519_mldsa65.v1`) across CLI (`keygen --hybrid`, `verify --seal`, `compile`, `approve`, `audit-sql`, `reconcile-fbo`, `serve`), Sidecar (`ARGUS_SIGNING_KEY_PEM`), SQL/Settlement/FBO/Override certs, and release provenance (`.pqc.json`) with `0` extra dependencies | Active post-quantum NIST Category 3 signing via native `cryptography>=50` / OpenSSL 3.5+/4.0+ (`is_mldsa65_available()`). |
| **`Ed25519`** | RFC 8032 | `128`-bit | **`0`** | Domain-separated (`argus.ed25519.v1`) compiler seals, MLRO approvals, SQL proofs, settlement anchors, SCITT STHs, FBO attestations, browser `SubtleCrypto` | Paired with `ML-DSA-65` in `HybridEd25519MLDSA65Signer` (`crypto.py`); single-block PEM anti-downgrade loader preserves 400-day v1.1 compatibility while blocking silent PQC stripping. |
| **`COSE_Sign1` (`EdDSA -8`)** | RFC 8949 / 9052 / 9942 / 9943 | `128`-bit | **`0`** | Binary SCITT inclusion/consistency receipts (`vds=1`) and `394` Transparent Statements (both AML bundles and self-referential `.scitt.cose` release provenance) | Protected header `alg` (`1`) + `crit` (`2`) dispatch cleanly supports IETF COSE `ML-DSA` algorithm IDs as standards finalize. |
| **`SHA-256`** | FIPS 180-4 / RFC 9162 | `128`-bit collision (`256` preimage) | **`2`** | `26` AST-locked NUL-delimited `argus.*` content domains over RFC 8785 JCS + RFC 9162 `0x00`/`0x01` Merkle trees + `CaMeL` verdict commitments | Quantum-safe at NIST Category 2; exact AST-to-CBOM bijection enforced in CI (`M158`). |
| **`SHA-384`** | FIPS 180-4 / W3C SRI | `192`-bit collision | **`4`** | `integrity="sha384-..."` Subresource Integrity over `inspector.css` & `inspector.js` | Quantum-safe at NIST Category 4. |
| **`HMAC-SHA256`** | RFC 2104 / FIPS 198-1 | `256`-bit key | **`2`** | `SaltedClaimTree` (`argus.sd.field.v1`, 256-bit salts), constant-time bearer digest comparison, `KernelGuard` (`argus.kernelguard.v1`) | Quantum-safe at NIST Category 2 with 256-bit entropy keys. |

---

## 3. Scale-to-Zero (`minReplicas: 0`) Identity & State Boundary

When deployed on Azure Container Apps Consumption (`minReplicas: 0`, `maxReplicas: 1`, `activeRevisionsMode: 'Single'`, `appLogsConfiguration` omitted -> zero Log Analytics):
- **Cryptographic Identity Continuity:** Supplying `argusSigningKeyPem` (and optionally `argusLogKeyPem`) via `@secure()` Container App secrets (`secretRef` -> `ARGUS_SIGNING_KEY_PEM`) preserves the exact `Ed25519` or Hybrid `Ed25519 + ML-DSA-65` public key and `key_id` across every cold start. Without `ARGUS_SIGNING_KEY_PEM`, cold starts generate an ephemeral `Ed25519` keypair suitable only for public demos.
- **Stateless Self-Verifying Outputs vs. Ephemeral Memory:** Detached `RFC 9942` `.cose` receipts, `audit_receipt.json`, `signatures.json`, and exported `.zip` bundles verify `100%` offline forever against `/v1/public-key`. In-memory `MemoryLogStore` (`scitt_tree_size`) and the `128`-entry `InspectorBundleStore` dynamic ring buffer reset on scale-to-zero eviction unless backed by mounted storage (`ARGUS_LOG_STORE_PATH`, `ARGUS_BUNDLE_STORE_DIR`) or an externalized persistence store.

---

## 4. Supported Versions & Coordinated Disclosure

| Series | Status | Notes |
| :--- | :---: | :--- |
| **`v2.1` Architecture (`argus-verify 1.1.0` / `argus-pc-sar-v1.1`)** | **Supported** | Active release lock (5-Morphism + Canary, Python `3.11`–`3.14`). |
| Pre-Layer-7 development snapshots | Unsupported | Upgrade to the latest attested `v2.1` release commit/tag. |

- **Reporting a Vulnerability:** Please report security or cryptographic findings privately via GitHub Security Advisories on `Praneshrajank15/ARGUS` rather than opening a public issue. Never include real customer PII, SAR narratives, live `salts.json`, or private PEM keys in bug reports.
- **Response Target:** Acknowledgment within 72 hours; reproducible proofs of concept are converted into permanent regression tests and `scripts/mutation_gate.py` compliance mutants before patch release.
