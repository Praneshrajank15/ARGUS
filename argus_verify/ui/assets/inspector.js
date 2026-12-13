/* argus-verify Layer-6 Progressive-Enhancement Defractor Proof Tour & Zero-Trust WebCrypto Audit (`inspector.js`)
 * Strict browser security invariants:
 *   - DOM updates use textContent, classList, dataset, and setAttribute exclusively
 *   - 100% compatible with W3C CSP `require-trusted-types-for 'script'; trusted-types 'none'`
 *   - Zero dynamic CSS selector interpolation from untrusted IDs (Map lookup via el.dataset only)
 *   - Bidirectional equivalence-class lineage (`Span <-> Ledger Row <-> Claim <-> Rule <-> TypedHole`)
 *   - Zero-dep native W3C SubtleCrypto (`SHA-256` + `Ed25519` SPKI) live re-verification
 */
(function () {
  "use strict";

  function ready(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn, { once: true });
    } else {
      fn();
    }
  }

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  var CLASSICAL_PROTOCOL_PREFIX = "argus.ed25519.v1";
  var HYBRID_PROTOCOL_PREFIX = "argus.hybrid.ed25519_mldsa65.v1";
  var ED25519_SPKI_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
  var MLDSA65_SPKI_PREFIX = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
  ];
  var HEX64_RE = /^[0-9a-f]{64}$/;

  function bytesHasPrefix(bytes, prefix) {
    if (!bytes || bytes.length < prefix.length) {
      return false;
    }
    for (var i = 0; i < prefix.length; i++) {
      if (bytes[i] !== prefix[i]) {
        return false;
      }
    }
    return true;
  }

  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) {
      return false;
    }
    for (var i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  function parsePemBlocksToDerBytes(pemText) {
    if (typeof pemText !== "string") {
      return null;
    }
    var re = /-----BEGIN PUBLIC KEY-----\s*([\s\S]*?)\s*-----END PUBLIC KEY-----/g;
    var blocks = [];
    var match;
    var lastIdx = 0;
    while ((match = re.exec(pemText)) !== null) {
      if (pemText.slice(lastIdx, match.index).trim() !== "") {
        return null;
      }
      lastIdx = re.lastIndex;
      var cleaned = match[1].replace(/\s+/g, "");
      if (!cleaned) {
        return null;
      }
      var bin = window.atob(cleaned);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
      }
      blocks.push(out);
    }
    if (pemText.slice(lastIdx).trim() !== "") {
      return null;
    }
    return blocks;
  }

  function splitSpkiBundle(pemText) {
    var blocks = parsePemBlocksToDerBytes(pemText);
    if (!blocks || !blocks.length || blocks.length > 2) {
      return null;
    }
    var edSpki = null;
    var mlSpki = null;
    for (var b = 0; b < blocks.length; b++) {
      if (blocks[b].length === 44 && bytesHasPrefix(blocks[b], ED25519_SPKI_PREFIX)) {
        if (edSpki !== null) {
          return null;
        }
        edSpki = blocks[b];
      } else if (blocks[b].length === 1974 && bytesHasPrefix(blocks[b], MLDSA65_SPKI_PREFIX)) {
        if (mlSpki !== null) {
          return null;
        }
        mlSpki = blocks[b];
      } else {
        return null;
      }
    }
    if (!edSpki && !mlSpki) {
      return null;
    }
    return { edSpki: edSpki, mlSpki: mlSpki };
  }

  function base64UrlToBytes(b64u) {
    if (typeof b64u !== "string" || !b64u) {
      return null;
    }
    var std = b64u.replace(/-/g, "+").replace(/_/g, "/");
    while (std.length % 4 !== 0) {
      std += "=";
    }
    var bin = window.atob(std);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function concatWithNul(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i++) {
      total += parts[i].length;
      if (i > 0) {
        total += 1;
      }
    }
    var buf = new Uint8Array(total);
    var offset = 0;
    for (var j = 0; j < parts.length; j++) {
      if (j > 0) {
        buf[offset++] = 0;
      }
      buf.set(parts[j], offset);
      offset += parts[j].length;
    }
    return buf;
  }

  function isSigStateVerified(st) {
    return (
      st === "VERIFIED" ||
      st === "HYBRID_ED25519_VERIFIED_MLDSA65_SERVER_AUDITED" ||
      st === "MLDSA65_PQC_SERVER_AUDITED"
    );
  }

  async function verifyArgusEd25519Signature(pemText, sigObj, expectedDomain) {
    var enc = new TextEncoder();
    var parsed = splitSpkiBundle(pemText);
    if (!parsed) {
      return { ok: false, reason: "INVALID_SPKI_LENGTH" };
    }
    var edSpki = parsed.edSpki;
    var mlSpki = parsed.mlSpki;
    if (typeof sigObj.signed_digest !== "string" || !HEX64_RE.test(sigObj.signed_digest)) {
      return { ok: false, reason: "INVALID_SIGNED_DIGEST" };
    }
    if (typeof sigObj.domain !== "string" || sigObj.domain !== expectedDomain) {
      return { ok: false, reason: "DOMAIN_MISMATCH" };
    }

    // Pure FIPS 204 ML-DSA-65 SPKI (WebCrypto lacks native ML-DSA-65 verify; validate SPKI, key_id & 3309-byte FIPS 204 structure)
    if (!edSpki && mlSpki) {
      if (sigObj.algorithm !== "ML-DSA-65") {
        return { ok: false, reason: "MLDSA65_DOWNGRADE_REJECTED" };
      }
      var mlKidBuf = await window.crypto.subtle.digest("SHA-256", mlSpki);
      var expectedMlKeyId = "mldsa65:" + bytesToHex(new Uint8Array(mlKidBuf)).slice(0, 16);
      if (sigObj.key_id !== expectedMlKeyId) {
        return { ok: false, reason: "KEY_ID_MISMATCH" };
      }
      var pureMlSigBytes = base64UrlToBytes(sigObj.signature_b64);
      if (!pureMlSigBytes || pureMlSigBytes.length !== 3309) {
        return { ok: false, reason: "INVALID_MLDSA65_SIGNATURE_LENGTH" };
      }
      return { ok: true, reason: "MLDSA65_PQC_SERVER_AUDITED" };
    }

    // Strict anti-downgrade guard: hybrid PEM bundle cannot accept classical-only signature
    if (mlSpki && sigObj.algorithm !== "Hybrid-Ed25519-ML-DSA-65") {
      return { ok: false, reason: "HYBRID_DOWNGRADE_REJECTED" };
    }

    var rawPub = edSpki.slice(12);
    var keyHashBuf = await window.crypto.subtle.digest("SHA-256", rawPub);
    var expectedEdKeyId = "ed25519:" + bytesToHex(new Uint8Array(keyHashBuf)).slice(0, 16);

    var pubKey = await window.crypto.subtle.importKey(
      "spki",
      edSpki,
      { name: "Ed25519" },
      false,
      ["verify"]
    );

    if (sigObj.algorithm === "Hybrid-Ed25519-ML-DSA-65") {
      if (!mlSpki) {
        return { ok: false, reason: "MISSING_MLDSA65_PUBLIC_KEY" };
      }
      if (sigObj.ed25519_key_id !== expectedEdKeyId) {
        return { ok: false, reason: "KEY_ID_MISMATCH" };
      }
      var hKidInput = concatWithNul([enc.encode(HYBRID_PROTOCOL_PREFIX), edSpki, mlSpki]);
      var hKidBuf = await window.crypto.subtle.digest("SHA-256", hKidInput);
      var expectedHybridKid = "hybrid-ed25519-mldsa65:" + bytesToHex(new Uint8Array(hKidBuf)).slice(0, 16);
      if (sigObj.key_id !== expectedHybridKid) {
        return { ok: false, reason: "HYBRID_KEY_ID_MISMATCH" };
      }
      var edSigBytes = base64UrlToBytes(sigObj.ed25519_signature_b64);
      var mlSigBytes = base64UrlToBytes(sigObj.mldsa65_signature_b64);
      if (!edSigBytes || edSigBytes.length !== 64) {
        return { ok: false, reason: "INVALID_SIGNATURE_LENGTH" };
      }
      if (!mlSigBytes || mlSigBytes.length !== 3309) {
        return { ok: false, reason: "INVALID_MLDSA65_SIGNATURE_LENGTH" };
      }
      var snsInput = concatWithNul([
        enc.encode(HYBRID_PROTOCOL_PREFIX),
        enc.encode(expectedDomain),
        edSpki,
        mlSpki,
        enc.encode(sigObj.signed_digest),
      ]);
      var snsDigestBuf = await window.crypto.subtle.digest("SHA-256", snsInput);
      var snsTranscriptBytes = enc.encode(bytesToHex(new Uint8Array(snsDigestBuf)));
      var hybridEdOk = await window.crypto.subtle.verify(
        { name: "Ed25519" },
        pubKey,
        edSigBytes,
        snsTranscriptBytes
      );
      return hybridEdOk
        ? { ok: true, reason: "HYBRID_ED25519_VERIFIED_MLDSA65_SERVER_AUDITED" }
        : { ok: false, reason: "INVALID_HYBRID_ED25519_SIG" };
    }

    if (sigObj.algorithm !== "Ed25519") {
      return { ok: false, reason: "UNSUPPORTED_ALGORITHM" };
    }
    if (sigObj.key_id !== expectedEdKeyId) {
      return { ok: false, reason: "KEY_ID_MISMATCH" };
    }
    var sigBytes = base64UrlToBytes(sigObj.signature_b64);
    if (!sigBytes || sigBytes.length !== 64) {
      return { ok: false, reason: "INVALID_SIGNATURE_LENGTH" };
    }

    // Exact match to argus_verify.crypto._signing_input:
    // domain_sha256("argus.ed25519.v1", domain, digest_hex).encode("ascii")
    var domainInput = concatWithNul([
      enc.encode(CLASSICAL_PROTOCOL_PREFIX),
      enc.encode(expectedDomain),
      enc.encode(sigObj.signed_digest),
    ]);
    var domainDigestBuf = await window.crypto.subtle.digest("SHA-256", domainInput);
    var signingInputBytes = enc.encode(bytesToHex(new Uint8Array(domainDigestBuf)));

    var verified = await window.crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      sigBytes,
      signingInputBytes
    );
    return verified ? { ok: true, reason: "VERIFIED" } : { ok: false, reason: "INVALID_ED25519_SIG" };
  }

  async function runZeroTrustWebCryptoAudit(model) {
    var badgeEl = document.getElementById("webcrypto-audit-status");
    if (!badgeEl) {
      return;
    }
    var wc = model && model.webcrypto_audit ? model.webcrypto_audit : null;
    if (!wc) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.textContent = "WEBCRYPTO: NO_ENVELOPE";
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.textContent = "WEBCRYPTO: UNAVAILABLE_NON_SECURE_CONTEXT";
      return;
    }

    var failures = [];
    var compilerState = "MISSING";
    var mlroState = "NOT_ATTACHED";
    var receiptState = "NOT_ATTACHED";
    var sqlState = "NOT_ATTACHED";
    var settleState = "NOT_ATTACHED";
    var intakeState = "NOT_ATTACHED";
    var traceState = "NOT_ATTACHED";
    var witnessState = "NOT_ATTACHED";

    try {
      if (wc.archive_security_error) {
        failures.push("ARCHIVE_SECURITY_ERROR");
      }
      if (!wc.expected_payload_digest || !HEX64_RE.test(wc.expected_payload_digest)) {
        failures.push("MISSING_PAYLOAD_DIGEST");
      }

      // 1. Compiler signature (Ed25519 or Hybrid Ed25519 + ML-DSA-65) + live payload digest check
      if (!wc.compiler_public_key_pem || !wc.compiler_signature) {
        compilerState = "MISSING_KEY_OR_SIG";
        failures.push("COMPILER_KEY_OR_SIG_MISSING");
      } else if (wc.expected_payload_digest !== wc.compiler_signature.signed_digest) {
        compilerState = "PAYLOAD_DIGEST_MISMATCH";
        failures.push("PAYLOAD_DIGEST_MISMATCH");
      } else {
        var compRes = await verifyArgusEd25519Signature(
          wc.compiler_public_key_pem,
          wc.compiler_signature,
          "argus.bundle.payload.v1"
        );
        compilerState = compRes.reason;
        if (!compRes.ok) {
          failures.push("COMPILER_" + compRes.reason);
        }
      }

      // 2. Independent MLRO Approval signature (if present)
      if (wc.approval_signature) {
        if (!wc.reviewer_public_key_pem) {
          mlroState = "REVIEWER_KEY_MISSING";
          failures.push("MLRO_KEY_MISSING");
        } else if (wc.approval_payload_digest !== wc.expected_payload_digest) {
          mlroState = "APPROVAL_PAYLOAD_MISMATCH";
          failures.push("APPROVAL_PAYLOAD_MISMATCH");
        } else if (wc.approval_envelope_digest !== wc.approval_signature.signed_digest) {
          mlroState = "APPROVAL_ENVELOPE_MISMATCH";
          failures.push("APPROVAL_ENVELOPE_MISMATCH");
        } else {
          var revRes = await verifyArgusEd25519Signature(
            wc.reviewer_public_key_pem,
            wc.approval_signature,
            "argus.approval.envelope.v1"
          );
          mlroState = revRes.reason;
          if (!revRes.ok) {
            failures.push("MLRO_" + revRes.reason);
          }
          var compKeys = splitSpkiBundle(wc.compiler_public_key_pem);
          var revKeys = splitSpkiBundle(wc.reviewer_public_key_pem);
          var spkiOverlap = Boolean(
            compKeys &&
              revKeys &&
              (bytesEqual(compKeys.edSpki, revKeys.edSpki) ||
                (compKeys.mlSpki && revKeys.mlSpki && bytesEqual(compKeys.mlSpki, revKeys.mlSpki)))
          );
          if (
            spkiOverlap ||
            (wc.compiler_signature &&
              (wc.approval_signature.key_id === wc.compiler_signature.key_id ||
                (wc.approval_signature.ed25519_key_id &&
                  (wc.approval_signature.ed25519_key_id === wc.compiler_signature.ed25519_key_id ||
                    wc.approval_signature.ed25519_key_id === wc.compiler_signature.key_id)) ||
                (wc.compiler_signature.ed25519_key_id &&
                  wc.approval_signature.key_id === wc.compiler_signature.ed25519_key_id)))
          ) {
            failures.push("SELF_APPROVAL_SAME_KEY_FORBIDDEN");
          }
        }
      }

      // 3. Zero-PII Audit Receipt signature (if present)
      if (wc.audit_receipt_signature && wc.compiler_public_key_pem) {
        if (wc.audit_receipt_payload_digest !== wc.expected_payload_digest) {
          receiptState = "RECEIPT_PAYLOAD_MISMATCH";
          failures.push("RECEIPT_PAYLOAD_MISMATCH");
        } else if (wc.audit_receipt_digest !== wc.audit_receipt_signature.signed_digest) {
          receiptState = "RECEIPT_DIGEST_MISMATCH";
          failures.push("RECEIPT_DIGEST_MISMATCH");
        } else {
          var recRes = await verifyArgusEd25519Signature(
            wc.compiler_public_key_pem,
            wc.audit_receipt_signature,
            "argus.audit.receipt.v1"
          );
          receiptState = recRes.reason;
          if (!recRes.ok) {
            failures.push("RECEIPT_" + recRes.reason);
          }
        }
      }

      // 3b. SQL Completeness Proof signature (Domain 4: argus.sql.proof.sig.v1)
      if (wc.sql_proof_signature) {
        if (!wc.sql_public_key_pem) {
          sqlState = "KEY_NOT_SUPPLIED";
        } else if (!wc.sql_proof_digest || wc.sql_proof_digest !== wc.sql_proof_signature.signed_digest) {
          sqlState = "SQL_DIGEST_MISMATCH";
          failures.push("SQL_DIGEST_MISMATCH");
        } else {
          var sqlRes = await verifyArgusEd25519Signature(
            wc.sql_public_key_pem,
            wc.sql_proof_signature,
            "argus.sql.proof.sig.v1"
          );
          sqlState = sqlRes.reason;
          if (!sqlRes.ok) {
            failures.push("SQL_" + sqlRes.reason);
          }
        }
      }

      // 3c. External Multi-Rail Settlement Anchor signature (Domain 5: argus.settlement.anchor.sig.v1)
      if (wc.settlement_anchor_signature) {
        if (!wc.settlement_public_key_pem) {
          settleState = "KEY_NOT_SUPPLIED";
        } else if (
          !wc.settlement_anchor_digest ||
          wc.settlement_anchor_digest !== wc.settlement_anchor_signature.signed_digest
        ) {
          settleState = "SETTLE_DIGEST_MISMATCH";
          failures.push("SETTLE_DIGEST_MISMATCH");
        } else {
          var stRes = await verifyArgusEd25519Signature(
            wc.settlement_public_key_pem,
            wc.settlement_anchor_signature,
            "argus.settlement.anchor.sig.v1"
          );
          settleState = stRes.reason;
          if (!stRes.ok) {
            failures.push("SETTLE_" + stRes.reason);
          }
        }
      }

      // 3d. External TMS Intake Mapping signature (Domain 7: argus.intake.mapping.sig.v1)
      if (wc.intake_mapping_signature) {
        if (!wc.intake_public_key_pem) {
          intakeState = "KEY_NOT_SUPPLIED";
        } else if (
          !wc.intake_mapping_digest ||
          wc.intake_mapping_digest !== wc.intake_mapping_signature.signed_digest
        ) {
          intakeState = "INTAKE_DIGEST_MISMATCH";
          failures.push("INTAKE_DIGEST_MISMATCH");
        } else {
          var imRes = await verifyArgusEd25519Signature(
            wc.intake_public_key_pem,
            wc.intake_mapping_signature,
            "argus.intake.mapping.sig.v1"
          );
          intakeState = imRes.reason;
          if (!imRes.ok) {
            failures.push("INTAKE_" + imRes.reason);
          }
        }
      }

      // 3d-ii. Anti-Rationalization Agent Session Trajectory signature (Domain 8: argus.agent.trace.sig.v1)
      if (wc.agent_trace_signature) {
        if (!wc.agent_trace_public_key_pem) {
          traceState = "KEY_NOT_SUPPLIED";
        } else if (
          !wc.agent_trace_digest ||
          wc.agent_trace_digest !== wc.agent_trace_signature.signed_digest
        ) {
          traceState = "TRACE_DIGEST_MISMATCH";
          failures.push("TRACE_DIGEST_MISMATCH");
        } else {
          var trRes = await verifyArgusEd25519Signature(
            wc.agent_trace_public_key_pem,
            wc.agent_trace_signature,
            "argus.agent.trace.sig.v1"
          );
          traceState = trRes.reason;
          if (!trRes.ok) {
            failures.push("TRACE_" + trRes.reason);
          }
        }
      }

      // 3e. Federated C2SP Witness Quorum cosignatures (Domain 6: argus.scitt.witness.sig.v1)
      if (Array.isArray(wc.witness_cosignatures) && wc.witness_cosignatures.length > 0) {
        var verifiedWitnesses = 0;
        var unkeyedWitnesses = 0;
        for (var wi = 0; wi < wc.witness_cosignatures.length; wi++) {
          var wEntry = wc.witness_cosignatures[wi];
          if (!wEntry || !wEntry.signature) {
            failures.push("WITNESS_SIG_MISSING");
            continue;
          }
          if (!wEntry.witness_public_key_pem) {
            unkeyedWitnesses += 1;
            continue;
          }
          if (!wEntry.cosig_digest || wEntry.cosig_digest !== wEntry.signature.signed_digest) {
            failures.push("WITNESS_DIGEST_MISMATCH");
            continue;
          }
          var wRes = await verifyArgusEd25519Signature(
            wEntry.witness_public_key_pem,
            wEntry.signature,
            "argus.scitt.witness.sig.v1"
          );
          if (!wRes.ok) {
            failures.push("WITNESS_" + wRes.reason);
          } else {
            verifiedWitnesses += 1;
          }
        }
        if (verifiedWitnesses > 0) {
          witnessState = String(verifiedWitnesses) + "/" + String(wc.witness_cosignatures.length) + "_VERIFIED";
        } else if (unkeyedWitnesses > 0) {
          witnessState = "KEY_NOT_SUPPLIED";
        } else {
          witnessState = "FAILED";
        }
      }

      // 4. Anti-forgery DOM banner consistency check (EU AI Act Art. 14):
      // A DOM banner claiming VERIFIED_MLRO_APPROVED MUST have verified compiler + verified MLRO
      // signatures, 0 unresolved TypedHoles, and OfflineAuditReport.verified === true.
      var domBannerEl = document.getElementById("verdict-banner");
      if (domBannerEl && domBannerEl.classList.contains("verdict-approved")) {
        var holesCount =
          typeof model.unresolved_typed_hole_count === "number" ? model.unresolved_typed_hole_count : 1;
        var auditOk = Boolean(model.audit_report && model.audit_report.verified === true);
        if (!isSigStateVerified(compilerState) || !isSigStateVerified(mlroState) || holesCount !== 0 || !auditOk) {
          failures.push("FORGED_MLRO_APPROVAL_BANNER");
        }
      }
    } catch (err) {
      var errName = err && err.name ? String(err.name) : "CRYPTO_ERROR";
      if (errName === "NotSupportedError") {
        badgeEl.dataset.webcryptoState = "UNAVAILABLE";
        badgeEl.textContent = "WEBCRYPTO: ED25519_UNSUPPORTED_IN_BROWSER";
        return;
      }
      failures.push("WEBCRYPTO_" + errName);
    }

    if (failures.length > 0) {
      badgeEl.dataset.webcryptoState = "TAMPER_CAUGHT";
      badgeEl.className = "state-token state-fail";
      badgeEl.textContent = "WEBCRYPTO_CLIENT_AUDIT: TAMPER_CAUGHT (" + failures.join(", ") + ")";

      // Fail-closed anti-forgery override: if static HTML text forged a non-tampered verdict,
      // immediately downgrade the top banner to CRITICAL BREAK inside the user's own browser.
      var bannerEl = document.getElementById("verdict-banner");
      var tokenEl = document.getElementById("verdict-token");
      if (bannerEl && !bannerEl.classList.contains("verdict-tampered")) {
        bannerEl.className = "verdict-banner verdict-tampered";
        bannerEl.setAttribute("role", "alert");
        if (tokenEl) {
          tokenEl.textContent = "[CRITICAL BREAK // CLIENT_WEBCRYPTO_TAMPER_CAUGHT]";
        }
      }
      return;
    }

    badgeEl.dataset.webcryptoState = "VERIFIED";
    badgeEl.className =
      model.verdict === "TAMPERED_OR_FAILED"
        ? "state-token state-fail"
        : model.verdict === "MLRO_HOLE_OPEN"
          ? "state-token state-warn"
          : "state-token state-ok";
    badgeEl.textContent =
      "WEBCRYPTO_CLIENT_AUDIT: COMPILER_ED25519=" +
      compilerState +
      " | MLRO_ED25519=" +
      mlroState +
      " | RECEIPT_ED25519=" +
      receiptState +
      " | SQL_ED25519=" +
      sqlState +
      " | SETTLE_ED25519=" +
      settleState +
      " | WITNESS_QUORUM=" +
      witnessState +
      (intakeState !== "NOT_ATTACHED" ? " | INTAKE_ED25519=" + intakeState : "") +
      (traceState !== "NOT_ATTACHED" ? " | TRACE_ED25519=" + traceState : "");
  }

  function initDeclarativeFilters() {
    var filterButtons = Array.prototype.slice.call(document.querySelectorAll(".filter-btn[data-filter-group]"));
    if (!filterButtons.length) {
      return;
    }

    function applyFilter(group, val) {
      for (var i = 0; i < filterButtons.length; i++) {
        var b = filterButtons[i];
        if (b.dataset.filterGroup === group) {
          b.setAttribute("aria-pressed", b.dataset.filterValue === val ? "true" : "false");
        }
      }

      if (group === "spans") {
        var spans = document.querySelectorAll(".proof-span[data-span-class]");
        var matched = 0;
        for (var s = 0; s < spans.length; s++) {
          var ok = val === "ALL" || spans[s].dataset.spanClass === val;
          spans[s].classList.toggle("span-dimmed", !ok);
          if (ok) {
            matched += 1;
          }
        }
        var spCount = document.getElementById("span-filter-count");
        if (spCount) {
          spCount.textContent = String(matched) + "/" + String(spans.length) + " shown";
        }
      } else if (group === "ledger") {
        var txRows = document.querySelectorAll("tr[data-tx-id]");
        var txShown = 0;
        for (var t = 0; t < txRows.length; t++) {
          var row = txRows[t];
          var show =
            val === "ALL" ||
            (val === "CITED" && row.dataset.txScope === "CITED") ||
            (val === "INELIGIBLE" && row.dataset.txElig === "INELIGIBLE");
          row.classList.toggle("row-hidden", !show);
          if (show) {
            txShown += 1;
          }
        }
        var txCount = document.getElementById("ledger-filter-count");
        if (txCount) {
          txCount.textContent = String(txShown) + "/" + String(txRows.length) + " rows";
        }
      } else if (group === "canary") {
        var cRows = document.querySelectorAll("tr[data-canary-class]");
        var cShown = 0;
        for (var c = 0; c < cRows.length; c++) {
          var cr = cRows[c];
          var cShow =
            val === "ALL" ||
            (val === "FAILURES" && (cr.dataset.canaryClass === "FP" || cr.dataset.canaryClass === "FN")) ||
            cr.dataset.canaryClass === val ||
            cr.dataset.canaryContract === val;
          cr.classList.toggle("row-hidden", !cShow);
          if (cShow) {
            cShown += 1;
          }
        }
        var cCount = document.getElementById("canary-filter-count");
        if (cCount) {
          cCount.textContent = String(cShown) + "/" + String(cRows.length) + " cases";
        }
      } else if (group === "btl") {
        var bRows = document.querySelectorAll("tr[data-btl-transition]");
        var bShown = 0;
        for (var b = 0; b < bRows.length; b++) {
          var br = bRows[b];
          var bShow =
            val === "ALL" ||
            (val === "CRITICAL" && br.dataset.btlRisk === "HISTORICAL_SAR_SUPPRESSED_CRITICAL") ||
            br.dataset.btlTransition === val;
          br.classList.toggle("row-hidden", !bShow);
          if (bShow) {
            bShown += 1;
          }
        }
        var bCount = document.getElementById("btl-filter-count");
        if (bCount) {
          bCount.textContent = String(bShown) + "/" + String(bRows.length) + " cases";
        }
      }
    }

    for (var j = 0; j < filterButtons.length; j++) {
      (function bindBtn(btn) {
        btn.addEventListener("click", function () {
          applyFilter(btn.dataset.filterGroup || "", btn.dataset.filterValue || "ALL");
        });
      })(filterButtons[j]);
    }
  }

  async function runBtlWorkpaperWebCryptoAudit(btlModel) {
    var badgeEl = document.getElementById("btl-webcrypto-status");
    if (!badgeEl) {
      return;
    }
    if (!btlModel || !btlModel.signature || !btlModel.signer_public_key_pem) {
      badgeEl.dataset.webcryptoState = "UNSIGNED";
      badgeEl.textContent = "WEBCRYPTO BTL: UNSIGNED_REPORT";
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.textContent = "WEBCRYPTO BTL: UNAVAILABLE";
      return;
    }
    var failures = [];
    try {
      if (
        typeof btlModel.report_digest !== "string" ||
        !HEX64_RE.test(btlModel.report_digest) ||
        btlModel.signature.signed_digest !== btlModel.report_digest
      ) {
        failures.push("BTL_DIGEST_MISMATCH");
      } else {
        var btlRes = await verifyArgusEd25519Signature(
          btlModel.signer_public_key_pem,
          btlModel.signature,
          "argus.replay.btl.sig.v1"
        );
        if (!btlRes.ok) {
          failures.push("BTL_" + btlRes.reason);
        }
      }
    } catch (_err) {
      failures.push("BTL_WEBCRYPTO_EXCEPTION");
    }

    if (failures.length === 0) {
      badgeEl.dataset.webcryptoState = "VERIFIED";
      badgeEl.textContent = "WEBCRYPTO BTL: VERIFIED (argus.replay.btl.sig.v1)";
    } else {
      badgeEl.dataset.webcryptoState = "TAMPER_CAUGHT";
      badgeEl.textContent = "WEBCRYPTO BTL: CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT (" + failures.join(",") + ")";
      var banner = document.getElementById("verdict-banner");
      var tokenEl = document.getElementById("verdict-token");
      if (banner) {
        banner.classList.remove("verdict-approved", "verdict-pending", "verdict-hole");
        banner.classList.add("verdict-tampered");
      }
      if (tokenEl) {
        tokenEl.textContent = "[CRITICAL BREAK // CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT]";
      }
    }
  }

  ready(function initInspector() {
    initDeclarativeFilters();

    var btlDataEl = document.getElementById("argus-btl-data");
    if (btlDataEl && btlDataEl.textContent) {
      try {
        var btlModel = JSON.parse(btlDataEl.textContent);
        runBtlWorkpaperWebCryptoAudit(btlModel);
      } catch (_btlErr) {
        var btlBadge = document.getElementById("btl-webcrypto-status");
        if (btlBadge) {
          btlBadge.dataset.webcryptoState = "TAMPER_CAUGHT";
          btlBadge.textContent = "WEBCRYPTO BTL: CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT (JSON_PARSE_ERROR)";
        }
      }
    }

    var dataEl = document.getElementById("argus-inspector-data");
    if (!dataEl || !dataEl.textContent) {
      return;
    }

    var model = null;
    try {
      model = JSON.parse(dataEl.textContent);
    } catch (_err) {
      return;
    }
    if (!model || !Array.isArray(model.spans)) {
      return;
    }

    // Launch client-side zero-trust SubtleCrypto Ed25519 re-verification immediately
    runZeroTrustWebCryptoAudit(model);

    var spanById = new Map();
    var spansByTx = new Map();
    var spansByClaim = new Map();
    var spansByRule = new Map();
    var spansByHole = new Map();

    function pushMulti(map, key, val) {
      if (!key) {
        return;
      }
      var list = map.get(key);
      if (!list) {
        list = [];
        map.set(key, list);
      }
      list.push(val);
    }

    for (var i = 0; i < model.spans.length; i++) {
      var sp = model.spans[i];
      if (!sp || typeof sp.span_id !== "string") {
        continue;
      }
      spanById.set(sp.span_id, sp);
      if (Array.isArray(sp.tx_ids)) {
        for (var ti = 0; ti < sp.tx_ids.length; ti++) {
          pushMulti(spansByTx, sp.tx_ids[ti], sp.span_id);
        }
      }
      if (sp.claim_id) {
        pushMulti(spansByClaim, sp.claim_id, sp.span_id);
      }
      if (Array.isArray(sp.rule_ids)) {
        for (var ri = 0; ri < sp.rule_ids.length; ri++) {
          pushMulti(spansByRule, sp.rule_ids[ri], sp.span_id);
        }
      }
      if (sp.hole_id) {
        pushMulti(spansByHole, sp.hole_id, sp.span_id);
      }
    }

    var txRowMap = new Map();
    var txEls = document.querySelectorAll("[data-tx-id]");
    for (var t = 0; t < txEls.length; t++) {
      var tid = txEls[t].dataset.txId;
      if (tid) {
        txRowMap.set(tid, txEls[t]);
      }
    }

    var claimRowMap = new Map();
    var claimEls = document.querySelectorAll("[data-claim-id]");
    for (var c = 0; c < claimEls.length; c++) {
      var cid = claimEls[c].dataset.claimId;
      if (cid) {
        claimRowMap.set(cid, claimEls[c]);
      }
    }

    var ruleRowMap = new Map();
    var ruleEls = document.querySelectorAll("[data-rule-id]");
    for (var r = 0; r < ruleEls.length; r++) {
      var rid = ruleEls[r].dataset.ruleId;
      if (rid) {
        ruleRowMap.set(rid, ruleEls[r]);
      }
    }

    var holeCardMap = new Map();
    var holeEls = document.querySelectorAll("[data-hole-id]");
    for (var h = 0; h < holeEls.length; h++) {
      var hid = holeEls[h].dataset.holeId;
      if (hid) {
        holeCardMap.set(hid, holeEls[h]);
      }
    }

    var spanNodes = Array.prototype.slice.call(document.querySelectorAll(".proof-span[data-span-id]"));
    var spanNodeMap = new Map();
    for (var sn = 0; sn < spanNodes.length; sn++) {
      var snId = spanNodes[sn].dataset.spanId;
      if (snId) {
        spanNodeMap.set(snId, spanNodes[sn]);
      }
    }

    var drawerEl = document.getElementById("defractor-drawer");
    var prevBtn = document.getElementById("defractor-prev");
    var nextBtn = document.getElementById("defractor-next");
    var clearBtn = document.getElementById("defractor-clear");

    var activeIndex = -1;
    var highlightedNodes = [];

    function clearHighlights(resetDrawer) {
      for (var k = 0; k < highlightedNodes.length; k++) {
        highlightedNodes[k].classList.remove("is-highlighted");
      }
      highlightedNodes = [];
      for (var s = 0; s < spanNodes.length; s++) {
        spanNodes[s].classList.remove("is-active");
        spanNodes[s].setAttribute("aria-pressed", "false");
        spanNodes[s].removeAttribute("aria-current");
      }
      activeIndex = -1;
      if (resetDrawer && drawerEl) {
        drawerEl.textContent =
          "Bidirectional Defractor ready (" +
          String(spanNodes.length) +
          " bound span(s)). Click or press Enter on any narrative span, ledger row, claim, policy rule, or TypedHole to trace full provenance. Press Escape to clear.";
      }
    }

    function highlightNode(node) {
      if (node) {
        node.classList.add("is-highlighted");
        highlightedNodes.push(node);
      }
    }

    function activateSpanByIndex(index, shouldScroll) {
      if (index < 0 || index >= spanNodes.length) {
        return;
      }
      clearHighlights(false);
      var node = spanNodes[index];
      var sid = node.dataset.spanId || "";
      var span = spanById.get(sid);
      if (!span) {
        return;
      }

      activeIndex = index;
      node.classList.add("is-active");
      node.setAttribute("aria-pressed", "true");
      node.setAttribute("aria-current", "true");

      var firstTarget = null;
      if (Array.isArray(span.tx_ids)) {
        for (var j = 0; j < span.tx_ids.length; j++) {
          var txNode = txRowMap.get(span.tx_ids[j]);
          if (txNode) {
            highlightNode(txNode);
            if (!firstTarget) {
              firstTarget = txNode;
            }
          }
        }
      }
      if (span.claim_id) {
        var claimNode = claimRowMap.get(span.claim_id);
        if (claimNode) {
          highlightNode(claimNode);
          if (!firstTarget) {
            firstTarget = claimNode;
          }
        }
      }
      if (Array.isArray(span.rule_ids)) {
        for (var m = 0; m < span.rule_ids.length; m++) {
          var ruleNode = ruleRowMap.get(span.rule_ids[m]);
          if (ruleNode) {
            highlightNode(ruleNode);
            if (!firstTarget) {
              firstTarget = ruleNode;
            }
          }
        }
      }
      if (span.hole_id) {
        var holeNode = holeCardMap.get(span.hole_id);
        if (holeNode) {
          highlightNode(holeNode);
          if (!firstTarget) {
            firstTarget = holeNode;
          }
        }
      }

      if (drawerEl) {
        var spanBounds = Array.isArray(span.span) && span.span.length === 2
          ? "[" + String(span.span[0]) + ".." + String(span.span[1]) + ")"
          : "[?]";
        var bindingTag = span.verified_binding ? "VERIFIED_BINDING" : "UNTRUSTED_FAILED_BUNDLE";
        var parts = [
          "[" + bindingTag + "] " + String(span.section || "") + " " + spanBounds,
          "text=" + JSON.stringify(String(span.rendered_text || "")),
          "source=" + String(span.source_kind || "") + ":" + String(span.source_id || ""),
          "digest=" + String(span.source_digest || "").slice(0, 16) + "...",
        ];
        if (Array.isArray(span.tx_ids) && span.tx_ids.length > 0) {
          parts.push("tx=" + span.tx_ids.join(", "));
        }
        if (span.claim_id) {
          parts.push("claim=" + String(span.claim_id));
        }
        if (Array.isArray(span.rule_ids) && span.rule_ids.length > 0) {
          parts.push("rules=" + span.rule_ids.join(", "));
        }
        if (span.hole_id) {
          parts.push("hole=" + String(span.hole_id));
        }
        drawerEl.textContent = parts.join(" | ");
      }

      if (shouldScroll && firstTarget && typeof firstTarget.scrollIntoView === "function") {
        firstTarget.scrollIntoView({ block: "nearest", behavior: "auto" });
      }
    }

    function activateReverseEntity(kind, id, sourceNode, linkedSpanIds) {
      clearHighlights(false);
      highlightNode(sourceNode);
      var firstSpanNode = null;
      var summaries = [];
      if (Array.isArray(linkedSpanIds)) {
        for (var i = 0; i < linkedSpanIds.length; i++) {
          var sid = linkedSpanIds[i];
          var sp = spanById.get(sid);
          var spEl = spanNodeMap.get(sid);
          if (spEl) {
            spEl.classList.add("is-active");
            spEl.setAttribute("aria-pressed", "true");
            if (!firstSpanNode) {
              firstSpanNode = spEl;
            }
          }
          if (sp) {
            var bnd = Array.isArray(sp.span) && sp.span.length === 2
              ? "[" + String(sp.span[0]) + ".." + String(sp.span[1]) + ")"
              : "";
            summaries.push(String(sp.section || "") + bnd);
            if (Array.isArray(sp.tx_ids)) {
              for (var txk = 0; txk < sp.tx_ids.length; txk++) {
                highlightNode(txRowMap.get(sp.tx_ids[txk]));
              }
            }
            if (sp.claim_id) {
              highlightNode(claimRowMap.get(sp.claim_id));
            }
            if (sp.hole_id) {
              highlightNode(holeCardMap.get(sp.hole_id));
            }
          }
        }
      }
      if (drawerEl) {
        drawerEl.textContent =
          "[REVERSE_LINEAGE] " +
          kind +
          "=" +
          id +
          " | cited_in_narrative_spans=" +
          (summaries.length > 0 ? summaries.join(", ") : "NONE (context/uncited record)");
      }
      if (firstSpanNode && typeof firstSpanNode.scrollIntoView === "function") {
        firstSpanNode.scrollIntoView({ block: "nearest", behavior: "auto" });
      }
    }

    function bindReverseTargets(nodeMap, kind, spanIndexMap) {
      nodeMap.forEach(function (el, id) {
        el.addEventListener("click", function () {
          activateReverseEntity(kind, id, el, spanIndexMap.get(id) || []);
        });
        el.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activateReverseEntity(kind, id, el, spanIndexMap.get(id) || []);
          }
        });
      });
    }

    bindReverseTargets(txRowMap, "TX", spansByTx);
    bindReverseTargets(claimRowMap, "CLAIM", spansByClaim);
    bindReverseTargets(ruleRowMap, "RULE", spansByRule);
    bindReverseTargets(holeCardMap, "TYPED_HOLE", spansByHole);

    for (var n = 0; n < spanNodes.length; n++) {
      (function bindSpan(idx) {
        var el = spanNodes[idx];
        el.addEventListener("click", function (ev) {
          ev.preventDefault();
          activateSpanByIndex(idx, true);
        });
        el.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activateSpanByIndex(idx, true);
          } else if (ev.key === "ArrowRight") {
            ev.preventDefault();
            var nextIdx = (idx + 1) % spanNodes.length;
            spanNodes[nextIdx].focus();
            activateSpanByIndex(nextIdx, false);
          } else if (ev.key === "ArrowLeft") {
            ev.preventDefault();
            var prevIdx = (idx - 1 + spanNodes.length) % spanNodes.length;
            spanNodes[prevIdx].focus();
            activateSpanByIndex(prevIdx, false);
          }
        });
      })(n);
    }

    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        if (spanNodes.length === 0) {
          return;
        }
        var idx = activeIndex <= 0 ? spanNodes.length - 1 : activeIndex - 1;
        spanNodes[idx].focus();
        activateSpanByIndex(idx, true);
      });
    }
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        if (spanNodes.length === 0) {
          return;
        }
        var idx = activeIndex < 0 ? 0 : (activeIndex + 1) % spanNodes.length;
        spanNodes[idx].focus();
        activateSpanByIndex(idx, true);
      });
    }
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        clearHighlights(true);
      });
    }

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        clearHighlights(true);
      }
    });
  });
})();
