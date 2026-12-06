# `DESIGN.md` — `argus-verify` Layer-6 Archival Swiss-Ledger & Anti-Automation-Bias Specification

> **Status:** Machine-Enforced Specification (`tests/test_dual_surface_inspector.py`)
> **Scope:** `argus_verify/ui/` (`HTML` 5-Panel Bento `MVQP`, `Defractor` Narrative Proof Tour, `inspector.css`, `inspector.js`, static `Azure Static Web Apps` showcase export, and `GET /inspector/{id}/md` agent surface).

---

## 1. Governing Visual Principle: Mathematical Workpaper, Never AI Dashboard

A regulated financial proof inspector is **not** a SaaS telemetry dashboard, not an AI chat console, and not a decorative chart deck. It is an **auditable mathematical workpaper** modeled on Josef Müller-Brockmann's Swiss typographic grid systems, Edward Tufte's dense forensic tables, and the Lean 4 `InfoView` proof-state inspector:

- Every English sentence in a draft Suspicious Activity Report (`WHO`, `WHAT`, `WHERE`, `WHEN`, `WHY`, `HOW`) resolves in one click or keystroke to its backing eligible `CanonicalLedger` event, exact conserved `Decimal` `net_amount`, statutory/policy clause (`BankPolicyPack`), bidirectional Z3 SMT verdict (or open MLRO `TypedHole` $\square_{\text{MLRO}}$), and Ed25519 + RFC 9942 `COSE_Sign1` signature.
- Any visual element that does not encode cryptographically verified proof state or legal provenance is strictly forbidden.

---

## 2. Zero-Build, Air-Gapped Sovereignty

- **Zero build pipelines:** Zero Node.js, npm, webpack, Vite, Tailwind, React, or runtime transpilers.
- **Zero external network requests:** Zero CDNs (`jsdelivr`, `unpkg`, `cdnjs`), zero Google Fonts, zero remote images, zero telemetry beacons, and zero inline `<script>` / `onclick` handlers.
- **Strict CSP3 + W3C Trusted Types + SHA-384 SRI parity:** Every served HTML document and static export must execute cleanly under:
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'`
  (with `frame-ancestors 'none'` delivered via HTTP header in both `argus_verify/server.py` and Azure Static Web Apps `staticwebapp.config.json`, and every `<link>` / `<script>` pinned with `integrity="sha384-..."`).

---

## 3. Typography Specification (`<= 3` Scale Steps, `400` / `500` Weights Only)

1. **System Font Stacks (Zero Webfont Downloads):**
   - Sans-serif prose & labels: `ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`
   - Monospace forensic tokens, amounts, timestamps & digests: `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace`
2. **Strict 3-Step Type Scale (`inspector.css`):**
   - `--font-sm: 0.75rem` (`12px`) — table cells, hex digests, timestamps, character offsets, metadata labels, state tokens.
   - `--font-base: 0.875rem` (`14px`) — SAR narrative workpaper prose, claim statements, rule descriptions, `TypedHole` summaries.
   - `--font-lg: 1.125rem` (`18px`) — document workpaper title and top-level cryptographic verdict header.
   - Every `font-size` rule in `inspector.css` MUST use exclusively these 3 steps (`<= 3` distinct font sizes).
3. **Font Weights:** Strictly `400` (regular) and `500` (medium) ONLY. Bold (`600`, `700`, `800`, `900`, `bold`) is forbidden; semantic headings (`h1`–`h3`), `th`, `dt`, and `strong` explicitly reset to `font-weight: 500`.
4. **Tabular Numerals Mandate:** `font-variant-numeric: tabular-nums` MUST be applied to all tables, monetary figures, UTC timestamps, character offsets `[start..end)`, row counts, and hexadecimal digests.

---

## 4. Archival Palette, WCAG 2.2 AAA Contrast & Explicit Slop Ban

### 4.1 Surface & Ink Tokens

| Token | Hex Value | Purpose | Verified Contrast |
| :--- | :---: | :--- | :---: |
| `--bg-paper` | `#FAFAF8` | Off-white archival ledger ground | Base surface |
| `--bg-surface` | `#FFFFFF` | Crisp panel workpaper card | Base card |
| `--ink-primary` | `#111315` | Primary carbon ink | `18.1:1` on `#FAFAF8` (`AAA`) |
| `--ink-secondary` | `#4A5058` | Secondary metadata ink | `8.1:1` on `#FFFFFF` (`AAA`) |
| `--border-hairline` | `#D6D8DC` | `1px solid` structural grid hairlines | Structural grid |

### 4.2 Zero-Gaslighting 4-State Verdict Lattice & Non-Color State Encoding

Color MUST NEVER be the sole carrier of verification state. Every verdict state combines (1) WCAG AAA high-contrast ink on archival tint, (2) a **unique border geometry**, and (3) an **explicit uppercase monospace state token**, guaranteeing identical legibility on monochrome laser printers and for color-vision-deficient examiners:

| Verdict State | Ink / Tint | Contrast | Unique Border Geometry | Mandatory Monospace Token |
| :--- | :---: | :---: | :--- | :--- |
| `TAMPERED_OR_FAILED` | `#8A1C1C` / `#FDF2F2` | `8.3:1` (`AAA`) | `4px double #8A1C1C` | `[CRITICAL BREAK // TAMPERED_OR_FAILED]` |
| `MLRO_HOLE_OPEN` | `#6B4400` / `#FEF9EC` | `7.9:1` (`AAA`) | `2px dashed #8A5A00` | `[ACTION REQUIRED // MLRO_HOLE_OPEN]` |
| `VERIFIED_PENDING_REVIEW` | `#1E3A5F` / `#F2F6FA` | `10.2:1` (`AAA`) | `2px dotted #1E3A5F` | `[UNAPPROVED DRAFT // VERIFIED_PENDING_REVIEW]` |
| `VERIFIED_MLRO_APPROVED` | `#14532D` / `#F2F8F4` | `8.6:1` (`AAA`) | `1px solid #14532D` + `4px` left rail | `[SEALED & SIGNED // VERIFIED_MLRO_APPROVED]` |

### 4.3 Hard Ban on Generic AI-SaaS Slop (Machine-Checked)

The following CSS and markup constructs are **prohibited** across `inspector.css`, `inspector.js`, and all rendered HTML/`/md` surfaces:
- `linear-gradient`, `radial-gradient`, `conic-gradient`, neon glows, or dark-mode cyber themes;
- `backdrop-filter`, `blur(`, or glassmorphic translucency;
- decorative `box-shadow` elevation halos or rounded pill soup (`border-radius > 2px`);
- animated spinners (`@keyframes`), pulsing indicators, or transition-all gimmicks;
- emoji status icons (all state badges use deterministic ASCII/monospace protocol tokens);
- fake client-side "Approve" buttons without cryptographic private-key signing (MLRO sign-off instructions always emit the exact offline CLI Ed25519 approval command and anti-self-approval `material_contributors` exclusion list).

---

## 5. Progressive Enhancement, No-JS Readability & Keyboard Proof Tour

1. **100% No-JS Semantic Completeness:** With JavaScript completely disabled, server-rendered HTML displays the **6-Morphism compositional chain strip** (`pi_INTAKE -> pi_SETTLE -> pi_SQL -> pi_Z3 -> pi_IR -> pi_COSE`) and all 5 Bento panels (`pi_INTAKE`/`pi_SETTLE` multi-rail conservation waterfall + `pi_SQL` lineage & ledger table, statutory policy matrix, Z3 MUS & `TypedHole` governance card, all 6 narrative sections with `ClaimIR` structural provenance bar & bound `<a href="#...">` proof spans, and RFC 9942/9964 COSE SCITT + `5318(g)(2)` status). Clicking any proof span in No-JS mode navigates via HTML fragment anchor `#tx-...` / `#claim-...` / `#hole-...` and highlights the target via CSS `:target`.
2. **Bidirectional `Defractor` Keyboard Tour, Zero-Eval Filters & 7-Domain Zero-Trust `WebCrypto` (`inspector.js`):** When JS is enabled, `inspector.js` runs under `require-trusted-types-for 'script'; trusted-types 'none'` with `sha384` SRI, tracing bidirectional equivalence classes (`Span <-> Ledger Row <-> Claim <-> Policy Rule <-> TypedHole`) via `el.dataset` `Map` lookups (`Enter`/`Space`/`ArrowLeft`/`ArrowRight`/`Escape`), powering declarative zero-eval `classList`/`dataset` filters, and independently re-verifying **7 cryptographic domains** via native browser `crypto.subtle`: Compiler (`argus.bundle.payload.v1`), MLRO Approval (`argus.approval.envelope.v1`), Zero-PII Audit Receipt (`argus.audit.receipt.v1`), SQL Completeness Proof (`argus.sql.proof.sig.v1`), Multi-Rail Settlement Anchor (`argus.settlement.anchor.sig.v1`), C2SP Witness Cosignatures (`argus.scitt.witness.sig.v1`), and Signed TMS Intake (`argus.intake.mapping.sig.v1`), catching post-export HTML badge forgery fail-closed while never upgrading a server-failed verdict. Any sealed `.zip` bundle can also be exported to an offline zero-CDN workpaper via `argus verify <bundle.zip> --export-workpaper <dir>`.
3. **Dual-Surface Canary & Confusion-Matrix Workpaper (`/inspector/canary` & `/inspector/canary/md`):** Displays the live 72-case, 12-slice operational precision counterweight (Benign Messy KYC, US postal homonyms, FinCEN Form 111 citations, `ClaimIR` compilations, paired adversaries, `pi_SETTLE` instant-rail & longitudinal/CTR/federated-drift attacks) using the same 2x2 Swiss-Ledger hairline grid (`TN`/`TP`/`FP`/`FN`), closed-form 95% & 99% Wilson Score Confidence Intervals, ingestion-contract stratification (`STRUCTURAL_CLAIM_IR_V1` vs `LEGACY_UNTRUSTED_PROSE_V1`), and zero-eval case filter under the identical `CSP3 + Trusted Types + SHA-384 SRI` envelope.
4. **Government Workstation High-Contrast & Print Fidelity:** Explicit `@media (forced-colors: active)`, `@media (prefers-contrast: more)`, and non-clipping `@media print` (`.table-scroll { overflow: visible }`) ensure OCC/FinCEN examiners on Windows High Contrast workstations or printed archival PDFs read identical geometric and cryptographic state.
5. **BiDi & Control-Character Spoofing Defense:** Even inside tampered bundles (`TAMPERED_OR_FAILED`), Unicode `Cf` format/BiDi/Tag characters and disallowed `Cc`/`Cs`/`Co` controls are rendered as explicit visible `[U+XXXX]` audit markers so visual direction flipping cannot deceive a human reviewer.

---

## 6. Dual-Surface Parity (`HTML` <-> `/md`), `CaMeL` Provenance & `31 U.S.C. § 5318(g)(2)` Confidentiality

1. **Single-Source `InspectorViewModel`:** Both `HTML` (`GET /inspector/{id}`) and `/md` (`GET /inspector/{id}/md` or `Accept: text/markdown`) render exclusively from the identical immutable `InspectorViewModel` produced after live `OfflineAuditReport` verification — never trusting raw `manifest.json` self-reported status strings.
2. **CSPRNG 128-Bit Spotlighting + `CaMeL` Commitment on `/md` & Poison-Proof `/llms.txt`:** `/inspector/{id}/md` emits an RFC-8785 `trusted_verdict_commitment_sha256` separating the machine-verified control plane (`DETERMINISTIC_ROUTING_ALLOWED`) from per-render CSPRNG 128-bit hex Spotlighting data flows (`PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS`), neutralizing Markdown image/link exfiltration (`![...]`, `hxxps://`, `[SLASH2]`, `javascript-blocked:`), CommonMark backslash escape-of-escape (`\` -> `\\`), HTML entities (`&amp;`), math/fence markers (`\$`, `\~`), and backtick breakouts. `GET /llms.txt` (and static `llms.txt`) renders strictly static trusted protocol metadata with zero untrusted inputs.
3. **Zero-Salt & Zero-Disk-Cache Boundary:** `salts_bytes`, `SaltedClaimTree` secrets, and `PRIVATE KEY` PEMs are excluded by type construction and recursive runtime guard from `SealedInspectorArtifact`, `InspectorViewModel`, HTML, `/md`, and static exports. Every HTTP response emits `Cache-Control: no-store`, and `Sec-Fetch-Site: cross-origin` write requests are rejected with HTTP `403`.
