# Commercial License & Dual-License Boundary (`argus-verify`)

`argus-verify` adopts an **Open-Core Apache-2.0 + Enterprise Commercial Dual-License Boundary** (inspired by the `tldraw` open-protocol / enterprise-deployment separation) designed to maximize universal auditor/examiner interoperability ($K > 1$ offline verification) while establishing clear commercial terms for managed institutional deployments and OEM redistribution.

---

## 1. Open-Source Core — Apache License, Version 2.0 (`LICENSE`)

Every file in this public `argus-verify` repository — including the 4-Morphism verification kernel ($\pi_{\text{SQL}}$, $\pi_{\text{Z3}}$, $\pi_{\text{IR}}$, $\pi_{\text{COSE}}$), the `argus` / `argus-verify` 5-verb CLI, the Python SDK, the pure-stdlib RFC 9942/9943 COSE SCITT receipt encoder/verifier, FinCEN SAR XML 2.0 compiler/validator, ISO 20022 / Proposed FDIC Part 375 / `GENIUS Act` reconcilers, `ProposerAdapter` interfaces, and offline Evidence Bundle verification tools — is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

Under Apache-2.0, anyone may freely use, audit, modify, and self-host the open-source core at **zero cost and with zero runtime license keys or telemetry**, including:
- Banks, fintechs, and Permitted Payment Stablecoin Issuers (PPSIs) running self-hosted internal verification;
- Regulatory examiners (OCC, Federal Reserve, FDIC, FinCEN, state banking departments), external BSA/AML auditors, and Section 314(b) counterparties verifying `.zip` bundles and RFC 9942 COSE receipts offline;
- Academic researchers and frontier-AI labs evaluating RLVR compliance benchmarks.

---

## 2. Enterprise Commercial License & Trademark Boundary

Per Section 6 of the Apache License, Version 2.0, **no trademark, brand, or service-mark rights** to `ARGUS`, `argus-verify`, or `ARGUS-PC-SAR` are granted under the open-source license. A separate **ARGUS Commercial / Enterprise License** is required for:

1. **Managed Multi-Tenant SaaS & White-Label OEM Redistribution:** Offering a commercial hosted verification service, white-label compliance control plane, or embedded vendor product marketed under or certified with `ARGUS` / `argus-verify` marks or proprietary enterprise modules.
2. **Proprietary Enterprise Modules (Outside This Open-Source Repository):**
   - Multi-tenant HSM / Cloud KMS enclave signing orchestration (`FIPS 140-3 Level 3`) and automated key rotation;
   - Federated multi-institution SCITT transparency log witnessing and gossip-monitoring infrastructure;
   - Enterprise RBAC / SSO / SAML Glass Proof Inspector control plane and SIEM/case-management connectors (`Actimize`, `Unit21`, `Sardine`, `Hummingbird`, `Bretton AI`);
   - Institution-specific maintained statutory policy packs and continuous regulatory update feeds.
3. **Institutional MRM Validation, Indemnification & SLAs:**
   - Formal `SR 26-2` / `OCC 2026-13` / `GENIUS Act` `12 CFR Part 15` Model Risk Management validation documentation packages;
   - Contractual warranties, IP indemnification, dedicated response SLAs, and custom FinCEN / FATF / EU AMLA adapter engineering.

---

## 3. Contact

To inquire about an **ARGUS Enterprise Commercial License**, OEM agreement, or institutional validation package, contact the repository maintainer listed in `pyproject.toml`.
