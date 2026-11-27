"""Ed25519-Signed RFC-8785 Evidence Bundles, Independent Approval Envelopes, SCITT Receipts & Offline Verifier.

Addresses four core institutional & regulatory boundaries:
  1. Fail-closed compilation: unverified/hallucinated drafts or refuted No-SAR auto-dispositions
     CANNOT be compiled or signed.
  2. Asymmetric cryptographic non-repudiation (Ed25519): post-export digest rewriting is rejected.
  3. SAR Confidentiality / Tipping-Off Boundary (31 U.S.C. § 5318(g)(2)): emits a zero-PII,
     zero-SAR-content `audit_receipt.json` containing a `field_merkle_root` for salted selective
     disclosure proofs, keeping privileged `salts.json` strictly inside the sealed bundle.
  4. IETF SCITT (RFC 9942 / 9943) Transparency Log registration: proves bundle/dismissal
     existence at timestamp T and prevents silent deletion or backdating.
"""
from __future__ import annotations

import csv
import io
import json
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from .adapters.csv_intake import MAX_ROWS_PER_FILE, REQUIRED_HEADERS
from .canonical import canonical_digest, canonical_json, domain_sha256, sha256_hex, uuid7_from_digest
from .crypto import (
    APPROVAL_SIG_DOMAIN,
    BUNDLE_SIG_DOMAIN,
    RECEIPT_SIG_DOMAIN,
    Signer,
    verify_ed25519_signature,
)
from .fincen_xml import (
    FilingInstitutionConfig,
    compile_fincen_sar_xml,
    validate_fincen_sar_xml,
)
from .ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
    _BaseRecord,
    collapse_double_postings,
)
from .policy import BankPolicyPack
from .proposer import (
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReversalClearanceClaim,
    TemporalOwnershipClaim,
)
from .selective_disclosure import SaltedClaimTree
from .smt_policy import SMTConfig
from .sql_proof import SQLCompletenessCertificate, verify_sql_certificate_signature
from .transparency import InclusionProof, TransparencyLog, verify_inclusion_proof
from .verifier import VerificationPolicy, VerificationResult, verify_investigation

BUNDLE_SPEC_VERSION = "argus-pc-sar-v1.1"
PAYLOAD_DIGEST_DOMAIN = b"argus.bundle.payload.v1"
APPROVAL_DIGEST_DOMAIN = b"argus.approval.envelope.v1"
RECEIPT_DIGEST_DOMAIN = b"argus.audit.receipt.v1"


class BundleError(ValueError):
    """Base error for proof-carrying bundle compilation or approval failures."""


class VerificationFailedError(BundleError):
    """Raised when an untrusted proposal fails deterministic verification."""

    def __init__(self, result: VerificationResult) -> None:
        self.result = result
        codes = ", ".join(sorted({v.code for v in result.violations}))
        super().__init__(f"Proposal failed deterministic verification ({len(result.violations)} violation(s): {codes})")


class ReviewerIndependenceError(BundleError):
    """Raised when a reviewer attempts to approve a bundle they contributed to."""


class StaleEvidenceError(BundleError):
    """Raised when newer ledger evidence supersedes a bundle's pinned snapshot."""


@dataclass(frozen=True)
class CompiledBundle:
    """Immutable, Ed25519-signed proof-carrying investigation evidence bundle."""

    bundle_id: str
    classification: str
    disposition: str
    payload_digest: str
    ledger_digest: str
    field_merkle_root: str
    narrative_bytes: bytes
    manifest_bytes: bytes
    fincen_xml_bytes: bytes | None
    signatures_bytes: bytes
    audit_receipt_bytes: bytes
    salts_bytes: bytes
    manifest: dict[str, Any]
    signatures: dict[str, Any]
    audit_receipt: dict[str, Any]
    claim_tree: SaltedClaimTree
    verification: VerificationResult
    scitt_inclusion_proof: InclusionProof | None = None
    policy_digest: str | None = None


@dataclass(frozen=True)
class SignedApproval:
    """Ed25519-signed independent reviewer approval envelope."""

    envelope: dict[str, Any]
    envelope_bytes: bytes
    envelope_digest: str
    signature: dict[str, str]


@dataclass(frozen=True)
class OfflineAuditReport:
    """Result of independent offline verification of a bundle (.zip or directory)."""

    verified: bool
    payload_digest: str
    ledger_digest: str
    field_merkle_root: str
    compiler_signature_status: str
    reviewer_signature_status: str
    scitt_log_status: str
    claim_verification_status: str
    fincen_xml_status: str
    provenance_status: str
    provenance_files_checked: int
    claims_checked: int
    classification: str
    disposition: str
    errors: list[str]
    verification_limits: str
    policy_digest: str | None = None
    policy_status: str = "NOT_PINNED"
    sql_proof_digest: str | None = None
    sql_proof_status: str = "NOT_PINNED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "payload_digest": self.payload_digest,
            "ledger_digest": self.ledger_digest,
            "policy_digest": self.policy_digest,
            "policy_status": self.policy_status,
            "sql_proof_digest": self.sql_proof_digest,
            "sql_proof_status": self.sql_proof_status,
            "field_merkle_root": self.field_merkle_root,
            "compiler_signature_status": self.compiler_signature_status,
            "reviewer_signature_status": self.reviewer_signature_status,
            "scitt_log_status": self.scitt_log_status,
            "claim_verification_status": self.claim_verification_status,
            "fincen_xml_status": self.fincen_xml_status,
            "provenance_status": self.provenance_status,
            "provenance_files_checked": self.provenance_files_checked,
            "claims_checked": self.claims_checked,
            "classification": self.classification,
            "disposition": self.disposition,
            "errors": self.errors,
            "verification_limits": self.verification_limits,
        }


def compute_bundle_payload_digest(
    narrative_sha256: str,
    manifest_sha256: str,
    fincen_xml_sha256: str | None = None,
) -> str:
    """Domain-separated digest binding exact narrative, canonical manifest, and optional FinCEN XML."""
    parts = [narrative_sha256.encode("ascii"), manifest_sha256.encode("ascii")]
    if fincen_xml_sha256 is not None:
        parts.append(fincen_xml_sha256.encode("ascii"))
    return domain_sha256(PAYLOAD_DIGEST_DOMAIN, *parts)


def _render_canonical_narrative(proposal: ProposedInvestigation, ledger_digest: str) -> str:
    """Render deterministic UTF-8 narrative segregating verified facts, MLRO TypedHoles, and interpretations."""
    interp_block = (
        "\n".join(
            f"- [{item.interpretation_id} | Author: {item.author_id}] {item.text}"
            for item in proposal.interpretations
        )
        if proposal.interpretations
        else "None recorded."
    )
    cited_events_str = ", ".join(sorted(set(proposal.cited_event_ids))) if proposal.cited_event_ids else "None"
    parts = [
        "=== ARGUS PROOF-CARRYING INVESTIGATION PACKAGE — NOT FILED ===",
        f"Disposition: {proposal.disposition} | Classification: {proposal.classification} | Case ID: {proposal.case_id} | Revision: {proposal.revision_number}",
        f"Pinned Ledger Digest: {ledger_digest} | Proposer Model: {proposal.proposer_model}",
        f"WHO (Verified Observed Facts):\n{proposal.sections.who.strip()}",
        f"WHAT (Verified Observed Facts):\n{proposal.sections.what.strip()}",
        f"WHERE (Source-Derived Geography):\n{proposal.sections.where.strip()}",
        f"WHEN (Verified Event Timeframe):\n{proposal.sections.when.strip()}",
        f"WHY (Verified Indicators & Claims):\n{proposal.sections.why.strip()}",
        f"HOW (Scope, Reconciliation & Methodology):\n{proposal.sections.how.strip()}",
    ]
    if proposal.typed_holes:
        hole_lines: list[str] = []
        for hole in proposal.typed_holes:
            status_tag = (
                f"RESOLVED:{hole.resolved_by}"
                if hole.is_resolved
                else f"UNRESOLVED:{hole.required_approver_role}"
            )
            basis = f" | Statutory: {hole.statutory_basis}" if hole.statutory_basis else ""
            res_note = f" | Resolution: {hole.resolution_rationale}" if hole.resolution_rationale else ""
            hole_lines.append(
                f"- [{hole.hole_id} | {hole.hole_kind} | Section: {hole.section} | {status_tag}{basis}] "
                f"{hole.summary}{res_note}"
            )
        parts.append(
            "TYPED VERIFICATION HOLES (MLRO Sign-Off Boundary — Not Machine-Verified Fact):\n"
            + "\n".join(hole_lines)
        )
    parts.extend([
        f"ANALYST INTERPRETATION (Human Judgment — Not Machine-Verified Fact):\n{interp_block}",
        f"CITED EVENT IDS ({len(set(proposal.cited_event_ids))}):\n{cited_events_str}",
        "=== END REVIEW PACKAGE — NOT FILED ===",
    ])
    return "\n\n".join(parts) + "\n"


def compile_signed_bundle(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    compiler_signer: Signer,
    *,
    policy: VerificationPolicy | None = None,
    include_fincen_xml: bool = True,
    institution: FilingInstitutionConfig | None = None,
    transparency_log: TransparencyLog | None = None,
    compiled_at_utc: str | None = None,
) -> CompiledBundle:
    """Verify an untrusted AI/analyst proposal and compile an Ed25519-signed Evidence Bundle.

    Fails closed via `VerificationFailedError` if ANY claim, prose, completeness, or counterfactual check fails.
    """
    ver = verify_investigation(proposal, ledger, policy=policy)
    if not ver.passed:
        raise VerificationFailedError(ver)

    compiled_at = compiled_at_utc or datetime.now(UTC).isoformat()
    narrative_text = _render_canonical_narrative(proposal, ver.ledger_digest)
    narrative_bytes = narrative_text.encode("utf-8")
    narrative_hash = sha256_hex(narrative_bytes)

    # Emit FinCEN SAR XML strictly for SAR_ESCALATION_DRAFT with ZERO unresolved MLRO TypedHoles
    unresolved_holes = [h for h in proposal.typed_holes if not h.is_resolved]
    emit_xml = (
        include_fincen_xml
        and proposal.disposition == "SAR_ESCALATION_DRAFT"
        and len(unresolved_holes) == 0
    )
    fincen_xml_bytes: bytes | None = None
    fincen_xml_hash: str | None = None
    fincen_recon: dict[str, Any] | None = None
    if emit_xml:
        fc = compile_fincen_sar_xml(
            proposal,
            ledger,
            narrative_text,
            ver.computed_totals_by_currency,
            institution=institution,
        )
        fc_val = validate_fincen_sar_xml(
            fc.xml_bytes,
            expected_exact_usd_total=Decimal(ver.computed_totals_by_currency.get("USD", "0")),
        )
        if not fc_val.valid:
            raise BundleError(f"Compiled FinCEN SAR XML failed schema validation: {fc_val.errors}")
        fincen_xml_bytes = fc.xml_bytes
        fincen_xml_hash = sha256_hex(fincen_xml_bytes)
        fincen_recon = fc.reconciliation_metadata()

    # Collect cited records + reversal-clearance context records for offline re-verification
    cited_tx_ids = sorted(set(proposal.cited_event_ids))
    embedded_tx_ids = set(cited_tx_ids)
    cited_acct_ids = set(proposal.cited_account_ids)
    cited_ent_ids = set(proposal.cited_entity_ids)
    if proposal.subject_id in ledger.entities:
        cited_ent_ids.add(proposal.subject_id)
    if proposal.subject_id in ledger.accounts:
        cited_acct_ids.add(proposal.subject_id)
    for claim in proposal.factual_claims:
        if isinstance(claim, TemporalOwnershipClaim):
            cited_acct_ids.add(claim.account_id)
            cited_ent_ids.add(claim.entity_id)
        elif isinstance(claim, NoThresholdBreachClaim):
            for aid in claim.account_ids:
                cited_acct_ids.add(aid)
        elif isinstance(claim, ReversalClearanceClaim):
            for rid in claim.reversed_event_ids:
                if rid in ledger.transactions:
                    embedded_tx_ids.add(rid)
    # Embed any POSTED reversals targeting cited or reversal-cleared events to preserve exact net_amount offline
    target_snapshot = set(embedded_tx_ids)
    for tx_id, tx_obj in ledger.transactions.items():
        if tx_obj.event_type == "REVERSAL" and tx_obj.related_event_id in target_snapshot:
            embedded_tx_ids.add(tx_id)
    for eid in sorted(embedded_tx_ids):
        tx = ledger.transactions[eid]
        if tx.source_account_id:
            cited_acct_ids.add(tx.source_account_id)
        if tx.target_account_id:
            cited_acct_ids.add(tx.target_account_id)

    cited_rels = [
        rel for rel in ledger.relationships
        if rel.account_id in cited_acct_ids or rel.entity_id in cited_ent_ids
    ]
    for rel in cited_rels:
        cited_ent_ids.add(rel.entity_id)
        cited_acct_ids.add(rel.account_id)

    cited_records: list[dict[str, Any]] = []
    used_source_file_ids: set[str] = set()

    def _append_record(kind: str, rec_id: str, payload: dict[str, Any]) -> None:
        prov = ledger.provenance.get((kind, rec_id))
        sf_id = prov.source_file_id if prov else f"inline-{kind}"
        row_num = prov.row_number if prov else 0
        rec_digest = prov.record_digest if prov else canonical_digest(payload)
        used_source_file_ids.add(sf_id)
        cited_records.append({
            "kind": kind,
            "external_id": rec_id,
            "digest": rec_digest,
            "source_file_id": sf_id,
            "row_number": row_num,
            "payload": payload,
        })

    for ent_id in sorted(cited_ent_ids):
        if ent_id in ledger.entities:
            _append_record("entities", ent_id, ledger.entities[ent_id].model_dump(exclude={"supersedes_hash"}))
    for acct_id in sorted(cited_acct_ids):
        if acct_id in ledger.accounts:
            _append_record("accounts", acct_id, ledger.accounts[acct_id].model_dump(exclude={"supersedes_hash"}))
    for rel in sorted(cited_rels, key=lambda r: r.id):
        _append_record("relationships", rel.id, rel.model_dump(exclude={"supersedes_hash"}))
    for eid in sorted(embedded_tx_ids):
        _append_record("transactions", eid, ledger.transactions[eid].model_dump(exclude={"supersedes_hash"}))

    source_files = sorted(
        [sf.to_dict() for sf in ledger.source_files if sf.source_file_id in used_source_file_ids],
        key=lambda x: (x["kind"], x["source_file_id"]),
    )

    policy_meta: dict[str, Any] | None = None
    if policy is not None and policy.bank_policy_pack is not None:
        policy_meta = {
            "policy_id": policy.bank_policy_pack.policy_id,
            "policy_version": policy.bank_policy_pack.policy_version,
            "policy_digest": ver.policy_digest,
        }

    contributors = sorted(set(proposal.contributors))
    manifest: dict[str, Any] = {
        "spec_version": BUNDLE_SPEC_VERSION,
        "filing_status": "REVIEW_PACKAGE_NOT_FILED",
        "disposition": proposal.disposition,
        "classification": proposal.classification,
        "compiled_at_utc": compiled_at,
        "case": {
            "case_id": proposal.case_id,
            "subject_id": proposal.subject_id,
            "revision_number": proposal.revision_number,
            "parent_bundle_digest": proposal.parent_bundle_digest,
            "typologies": sorted(set(proposal.typologies)),
            "material_contributors": contributors,
            "proposer_model": proposal.proposer_model,
            "proposer_prompt_digest": proposal.proposer_prompt_digest,
            "declared_window_start_utc": proposal.declared_window_start_utc,
            "declared_window_end_utc": proposal.declared_window_end_utc,
            "excluded_event_explanations": dict(sorted(proposal.excluded_event_explanations.items())),
            "structured_exclusions": [e.model_dump() for e in proposal.structured_exclusions],
            "typed_holes": [h.model_dump() for h in proposal.typed_holes],
            "unresolved_typed_hole_count": len(unresolved_holes),
        },
        "ledger": {
            "namespace": ledger.namespace,
            "schema_version": ledger.schema_version,
            "ledger_digest": ver.ledger_digest,
            "reconciliation": ledger.reconciliation,
        },
        "policy": policy_meta,
        "verification": {
            "verifier_version": ver.verifier_version,
            "status": ver.status,
            "policy_digest": ver.policy_digest,
            "smt_status": ver.smt_status,
            "smt_unsat_core": list(ver.smt_unsat_core),
            "smt_witness_event_ids": list(ver.smt_witness_event_ids),
            "smt_triggered_rule_ids": list(ver.smt_triggered_rule_ids),
            "claims_checked": ver.claims_checked,
            "narrative_amounts_checked": ver.narrative_amounts_checked,
            "computed_totals_by_currency": ver.computed_totals_by_currency,
            "completeness": ver.completeness.to_dict() if ver.completeness else None,
        },
        "sections": proposal.sections.model_dump(),
        "factual_claims": [c.model_dump() for c in proposal.factual_claims],
        "analyst_interpretations": [i.model_dump() for i in proposal.interpretations],
        "cited_event_ids": cited_tx_ids,
        "cited_entity_ids": sorted(cited_ent_ids),
        "cited_account_ids": sorted(cited_acct_ids),
        "cited_records": cited_records,
        "source_files": source_files,
        "narrative_sha256": narrative_hash,
        "fincen_xml_sha256": fincen_xml_hash,
        "fincen_reconciliation": fincen_recon,
    }

    manifest_bytes = canonical_json(manifest)
    manifest_hash = sha256_hex(manifest_bytes)
    payload_digest = compute_bundle_payload_digest(narrative_hash, manifest_hash, fincen_xml_hash)
    bundle_id = uuid7_from_digest(compiled_at, payload_digest)

    # Salted Field-Level Merkle Commitment Tree (enables selective disclosure without tipping off)
    sd_claims = {
        "bundle_id": bundle_id,
        "case_id": proposal.case_id,
        "subject_id": proposal.subject_id,
        "disposition": proposal.disposition,
        "classification": proposal.classification,
        "typologies": sorted(set(proposal.typologies)),
        "reconciliation_status": str(ledger.reconciliation.get("status", "UNVERIFIED")),
        "verification_status": ver.status,
        "claims_checked": ver.claims_checked,
        "computed_totals_by_currency": ver.computed_totals_by_currency,
        "ledger_digest": ver.ledger_digest,
        "policy_digest": ver.policy_digest,
        "payload_digest": payload_digest,
        "proposer_model": proposal.proposer_model,
    }
    claim_tree = SaltedClaimTree.build(sd_claims)
    salts_bytes = canonical_json(claim_tree.to_salts_dict())

    compiler_sig = {
        "algorithm": compiler_signer.algorithm,
        "key_id": compiler_signer.key_id,
        "domain": BUNDLE_SIG_DOMAIN.decode("ascii"),
        "signed_digest": payload_digest,
        "signature_b64": compiler_signer.sign_digest(BUNDLE_SIG_DOMAIN, payload_digest),
    }
    sql_proof_meta = ledger.reconciliation.get("sql_proof")
    sql_proof_digest_val = (
        str(sql_proof_meta["certificate_digest"])
        if isinstance(sql_proof_meta, Mapping) and sql_proof_meta.get("certificate_digest")
        else None
    )
    sql_proof_status_val = (
        str(sql_proof_meta["status"])
        if isinstance(sql_proof_meta, Mapping) and sql_proof_meta.get("status")
        else None
    )

    signatures: dict[str, Any] = {
        "spec_version": BUNDLE_SPEC_VERSION,
        "bundle_id": bundle_id,
        "payload_digest": payload_digest,
        "policy_digest": ver.policy_digest,
        "narrative_sha256": narrative_hash,
        "manifest_sha256": manifest_hash,
        "fincen_xml_sha256": fincen_xml_hash,
        "field_merkle_root": claim_tree.field_merkle_root,
        "compiler_signature": compiler_sig,
    }
    if sql_proof_digest_val is not None:
        signatures["sql_proof_digest"] = sql_proof_digest_val
    signatures_bytes = canonical_json(signatures)

    # Tipping-Off Safe Audit Receipt (31 U.S.C. § 5318(g)(2)):
    # Zero PII, zero subject IDs, zero dollar amounts, zero SAR existence confirmation.
    receipt_body: dict[str, Any] = {
        "receipt_version": "argus-audit-receipt-v1.1",
        "bundle_id": bundle_id,
        "compiled_at_utc": compiled_at,
        "payload_digest": payload_digest,
        "ledger_digest": ver.ledger_digest,
        "policy_digest": ver.policy_digest,
        "field_merkle_root": claim_tree.field_merkle_root,
        "claims_checked": ver.claims_checked,
        "narrative_amounts_checked": ver.narrative_amounts_checked,
        "verification_status": ver.status,
        "compiler_key_id": compiler_signer.key_id,
        "bsa_tipping_off_redacted": True,
        "notice": (
            "Zero-PII cryptographic audit receipt. Does not confirm or deny the existence "
            "of a Suspicious Activity Report (31 U.S.C. 5318(g)(2))."
        ),
    }
    if sql_proof_digest_val is not None:
        receipt_body["sql_proof_digest"] = sql_proof_digest_val
        receipt_body["sql_proof_status"] = sql_proof_status_val
    receipt_digest = canonical_digest(receipt_body, domain=RECEIPT_DIGEST_DOMAIN)
    audit_receipt = {
        **receipt_body,
        "receipt_digest": receipt_digest,
        "receipt_signature": {
            "algorithm": compiler_signer.algorithm,
            "key_id": compiler_signer.key_id,
            "domain": RECEIPT_SIG_DOMAIN.decode("ascii"),
            "signed_digest": receipt_digest,
            "signature_b64": compiler_signer.sign_digest(RECEIPT_SIG_DOMAIN, receipt_digest),
        },
    }
    audit_receipt_bytes = canonical_json(audit_receipt)

    scitt_proof: InclusionProof | None = None
    if transparency_log is not None:
        _, scitt_proof = transparency_log.append_digest_leaf(audit_receipt, timestamp_utc=compiled_at)

    return CompiledBundle(
        bundle_id=bundle_id,
        classification=proposal.classification,
        disposition=proposal.disposition,
        payload_digest=payload_digest,
        ledger_digest=ver.ledger_digest,
        field_merkle_root=claim_tree.field_merkle_root,
        narrative_bytes=narrative_bytes,
        manifest_bytes=manifest_bytes,
        fincen_xml_bytes=fincen_xml_bytes,
        signatures_bytes=signatures_bytes,
        audit_receipt_bytes=audit_receipt_bytes,
        salts_bytes=salts_bytes,
        manifest=manifest,
        signatures=signatures,
        audit_receipt=audit_receipt,
        claim_tree=claim_tree,
        verification=ver,
        scitt_inclusion_proof=scitt_proof,
        policy_digest=ver.policy_digest,
    )


def sign_approval_envelope(
    bundle: CompiledBundle,
    reviewer_id: str,
    reviewer_signer: Signer,
    *,
    decision: str = "APPROVED",
    review_note: str = "",
    current_ledger_digest: str | None = None,
    require_distinct_signing_key: bool = True,
    reviewed_at_utc: str | None = None,
) -> SignedApproval:
    """Create an Ed25519-signed independent reviewer approval envelope over a compiled bundle."""
    if decision not in ("APPROVED", "CHANGES_REQUESTED"):
        raise BundleError("Review decision must be APPROVED or CHANGES_REQUESTED")
    if not reviewer_id or not reviewer_id.strip():
        raise BundleError("reviewer_id is required")

    contributors = set((bundle.manifest.get("case") or {}).get("material_contributors") or [])
    if reviewer_id in contributors:
        raise ReviewerIndependenceError(
            f"Independent review denied: reviewer '{reviewer_id}' is listed in material_contributors"
        )

    compiler_kid = (bundle.signatures.get("compiler_signature") or {}).get("key_id")
    if require_distinct_signing_key and compiler_kid and reviewer_signer.key_id == compiler_kid:
        raise ReviewerIndependenceError(
            "Independent review denied: reviewer signing key must be distinct from compiler signing key"
        )

    if decision == "APPROVED" and current_ledger_digest and current_ledger_digest != bundle.ledger_digest:
        raise StaleEvidenceError(
            f"Stale evidence: bundle pinned to ledger {bundle.ledger_digest[:12]}, "
            f"current ledger is {current_ledger_digest[:12]}. Re-verify before approval."
        )

    reviewed_at = reviewed_at_utc or datetime.now(UTC).isoformat()
    envelope = {
        "envelope_version": "argus-approval-v1",
        "filing_status": "REVIEWED_PACKAGE_NOT_FILED",
        "bundle_id": bundle.bundle_id,
        "case_id": (bundle.manifest.get("case") or {}).get("case_id"),
        "revision_number": (bundle.manifest.get("case") or {}).get("revision_number"),
        "payload_digest": bundle.payload_digest,
        "ledger_digest": bundle.ledger_digest,
        "policy_digest": bundle.policy_digest,
        "field_merkle_root": bundle.field_merkle_root,
        "decision": decision,
        "reviewer_id": reviewer_id,
        "reviewed_at_utc": reviewed_at,
        "material_contributors": sorted(contributors),
        "review_note": review_note,
    }
    envelope_bytes = canonical_json(envelope)
    envelope_digest = domain_sha256(APPROVAL_DIGEST_DOMAIN, envelope_bytes)
    sig = {
        "algorithm": reviewer_signer.algorithm,
        "key_id": reviewer_signer.key_id,
        "domain": APPROVAL_SIG_DOMAIN.decode("ascii"),
        "signed_digest": envelope_digest,
        "signature_b64": reviewer_signer.sign_digest(APPROVAL_SIG_DOMAIN, envelope_digest),
    }
    return SignedApproval(
        envelope=envelope,
        envelope_bytes=envelope_bytes,
        envelope_digest=envelope_digest,
        signature=sig,
    )


def write_bundle_zip(
    bundle: CompiledBundle,
    zip_path: Path,
    *,
    approval: SignedApproval | None = None,
    scitt_inclusion_proof: InclusionProof | None = None,
) -> Path:
    """Write an immutable, deterministic .zip Evidence Bundle ready for offline auditor verification."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    effective_scitt = scitt_inclusion_proof or bundle.scitt_inclusion_proof
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("narrative.txt", bundle.narrative_bytes)
        zf.writestr("manifest.json", bundle.manifest_bytes)
        zf.writestr("signatures.json", bundle.signatures_bytes)
        zf.writestr("audit_receipt.json", bundle.audit_receipt_bytes)
        zf.writestr("salts.json", bundle.salts_bytes)
        if bundle.fincen_xml_bytes is not None:
            zf.writestr("fincen_sar.xml", bundle.fincen_xml_bytes)
        if approval is not None:
            approval_doc = {
                "envelope": approval.envelope,
                "envelope_digest": approval.envelope_digest,
                "signature": approval.signature,
            }
            zf.writestr("approval.json", canonical_json(approval_doc))
        if effective_scitt is not None:
            zf.writestr("scitt_receipt.json", canonical_json(effective_scitt.to_dict()))
    return zip_path


def add_approval_to_bundle_zip(
    source_zip: Path,
    dest_zip: Path,
    reviewer_id: str,
    reviewer_signer: Signer,
    *,
    decision: str = "APPROVED",
    review_note: str = "",
    current_ledger_digest: str | None = None,
    require_distinct_signing_key: bool = True,
) -> SignedApproval:
    """Read an existing compiled bundle .zip, sign an independent approval envelope, and write approved .zip."""
    with zipfile.ZipFile(source_zip, "r") as zf:
        names = set(zf.namelist())
        narrative_bytes = zf.read("narrative.txt")
        manifest_bytes = zf.read("manifest.json")
        signatures_bytes = zf.read("signatures.json")
        receipt_bytes = zf.read("audit_receipt.json")
        salts_bytes = zf.read("salts.json") if "salts.json" in names else b"{}"
        fincen_xml_bytes = zf.read("fincen_sar.xml") if "fincen_sar.xml" in names else None
        scitt_bytes = zf.read("scitt_receipt.json") if "scitt_receipt.json" in names else None

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    signatures = json.loads(signatures_bytes.decode("utf-8"))
    audit_receipt = json.loads(receipt_bytes.decode("utf-8"))
    scitt_proof = InclusionProof.from_dict(json.loads(scitt_bytes.decode("utf-8"))) if scitt_bytes else None

    narrative_hash = sha256_hex(narrative_bytes)
    manifest_hash = sha256_hex(manifest_bytes)
    fincen_hash = sha256_hex(fincen_xml_bytes) if fincen_xml_bytes is not None else None
    payload_digest = compute_bundle_payload_digest(narrative_hash, manifest_hash, fincen_hash)
    if payload_digest != signatures.get("payload_digest"):
        raise BundleError("Cannot approve tampered bundle: payload_digest mismatch")

    claim_tree = (
        SaltedClaimTree.from_salts_dict(json.loads(salts_bytes.decode("utf-8")))
        if salts_bytes != b"{}"
        else SaltedClaimTree(field_merkle_root=signatures.get("field_merkle_root", ""), leaves=[])
    )
    reconstructed = CompiledBundle(
        bundle_id=signatures["bundle_id"],
        classification=manifest.get("classification", "PRE_SAR_INVESTIGATION"),
        disposition=manifest.get("disposition", "SAR_ESCALATION_DRAFT"),
        payload_digest=payload_digest,
        ledger_digest=(manifest.get("ledger") or {}).get("ledger_digest", ""),
        field_merkle_root=signatures.get("field_merkle_root", ""),
        narrative_bytes=narrative_bytes,
        manifest_bytes=manifest_bytes,
        fincen_xml_bytes=fincen_xml_bytes,
        signatures_bytes=signatures_bytes,
        audit_receipt_bytes=receipt_bytes,
        salts_bytes=salts_bytes,
        manifest=manifest,
        signatures=signatures,
        audit_receipt=audit_receipt,
        claim_tree=claim_tree,
        verification=VerificationResult(True, "PASSED", "", "", 0, 0, {}, [], 0.0),
        scitt_inclusion_proof=scitt_proof,
        policy_digest=(manifest.get("verification") or {}).get("policy_digest"),
    )
    approval = sign_approval_envelope(
        reconstructed,
        reviewer_id,
        reviewer_signer,
        decision=decision,
        review_note=review_note,
        current_ledger_digest=current_ledger_digest,
        require_distinct_signing_key=require_distinct_signing_key,
    )
    write_bundle_zip(reconstructed, dest_zip, approval=approval, scitt_inclusion_proof=scitt_proof)
    return approval


def verify_bundle_files(
    *,
    narrative_bytes: bytes,
    manifest_bytes: bytes,
    signatures_bytes: bytes,
    fincen_xml_bytes: bytes | None = None,
    approval_bytes: bytes | None = None,
    audit_receipt_bytes: bytes | None = None,
    scitt_receipt_bytes: bytes | None = None,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    source_files_by_id: dict[str, bytes] | None = None,
    policy_pack: BankPolicyPack | None = None,
    expected_policy_digest: str | None = None,
    smt_config: SMTConfig | None = None,
    sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,
    sql_public_key_pem: bytes | None = None,
    expected_sql_proof_digest: str | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
) -> OfflineAuditReport:
    """Offline auditor verifier: checks Ed25519 signatures, SCITT inclusion, RFC-8785, claims, FinCEN XML & CSVs."""
    errors: list[str] = []

    narrative_hash = sha256_hex(narrative_bytes)
    manifest_hash = sha256_hex(manifest_bytes)
    fincen_hash = sha256_hex(fincen_xml_bytes) if fincen_xml_bytes is not None else None
    computed_payload_digest = compute_bundle_payload_digest(narrative_hash, manifest_hash, fincen_hash)

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if canonical_json(manifest) != manifest_bytes:
            errors.append("Manifest bytes are not canonical RFC-8785")
    except Exception as exc:
        return OfflineAuditReport(
            verified=False,
            payload_digest=computed_payload_digest,
            ledger_digest="",
            field_merkle_root="",
            compiler_signature_status="FAILED",
            reviewer_signature_status="NOT_CHECKED",
            scitt_log_status="NOT_CHECKED",
            claim_verification_status="FAILED",
            fincen_xml_status="NOT_CHECKED",
            provenance_status="NOT_CHECKED",
            provenance_files_checked=0,
            claims_checked=0,
            classification="UNKNOWN",
            disposition="UNKNOWN",
            errors=[f"Invalid manifest JSON: {exc}"],
            verification_limits="Malformed bundle manifest.",
        )

    try:
        signatures = json.loads(signatures_bytes.decode("utf-8"))
    except Exception as exc:
        signatures = {}
        errors.append(f"Invalid signatures.json: {exc}")

    ledger_digest = str((manifest.get("ledger") or {}).get("ledger_digest", ""))
    manifest_policy_digest = (manifest.get("verification") or {}).get("policy_digest")
    if manifest_policy_digest is None and isinstance(manifest.get("policy"), dict):
        manifest_policy_digest = manifest["policy"].get("policy_digest")
    field_merkle_root = str(signatures.get("field_merkle_root", ""))
    classification = str(manifest.get("classification", "UNKNOWN"))
    disposition = str(manifest.get("disposition", "SAR_ESCALATION_DRAFT"))

    if manifest.get("narrative_sha256") != narrative_hash:
        errors.append("Manifest narrative_sha256 does not match narrative.txt bytes")
    if manifest.get("fincen_xml_sha256") != fincen_hash:
        errors.append("Manifest fincen_xml_sha256 does not match fincen_sar.xml presence/bytes")
    if signatures.get("payload_digest") != computed_payload_digest:
        errors.append("signatures.json payload_digest does not match recomputed bundle digest")
    if "policy_digest" in signatures and signatures.get("policy_digest") != manifest_policy_digest:
        errors.append("signatures.json policy_digest does not match manifest policy_digest")
    if manifest.get("filing_status") != "REVIEW_PACKAGE_NOT_FILED":
        errors.append("Manifest missing explicit REVIEW_PACKAGE_NOT_FILED status")

    # Policy digest pinning check against audit_receipt.json and caller expectations
    policy_status = "PINNED_NOT_RECHECKED" if manifest_policy_digest else "NOT_PINNED"
    if audit_receipt_bytes is not None:
        try:
            _rcpt_check = json.loads(audit_receipt_bytes.decode("utf-8"))
            if "policy_digest" in _rcpt_check and _rcpt_check.get("policy_digest") != manifest_policy_digest:
                policy_status = "FAILED"
                errors.append("audit_receipt.json policy_digest does not match manifest policy_digest")
        except Exception as exc:
            errors.append(f"Malformed audit_receipt.json: {exc}")

    if expected_policy_digest is not None:
        if manifest_policy_digest != expected_policy_digest:
            policy_status = "FAILED"
            errors.append(
                f"Bundle policy_digest ({manifest_policy_digest}) does not match expected policy_digest ({expected_policy_digest})"
            )
        elif policy_status != "FAILED":
            policy_status = "VERIFIED"

    if policy_pack is not None:
        supplied_policy_digest = policy_pack.policy_digest()
        if manifest_policy_digest is None:
            policy_status = "FAILED"
            errors.append("Bundle has no pinned policy_digest, but offline verification required a BankPolicyPack")
        elif manifest_policy_digest != supplied_policy_digest:
            policy_status = "FAILED"
            errors.append(
                f"Bundle policy_digest ({manifest_policy_digest}) does not match supplied BankPolicyPack digest ({supplied_policy_digest})"
            )

    # 1b. Layer-2 SQL completeness proof digest & optional offline certificate verification
    manifest_recon = (manifest.get("ledger") or {}).get("reconciliation")
    manifest_sql_proof = (
        manifest_recon.get("sql_proof")
        if isinstance(manifest_recon, dict) and isinstance(manifest_recon.get("sql_proof"), dict)
        else None
    )
    manifest_sql_digest: str | None = (
        str(manifest_sql_proof["certificate_digest"])
        if manifest_sql_proof is not None and manifest_sql_proof.get("certificate_digest")
        else None
    )
    manifest_sql_status: str | None = (
        str(manifest_sql_proof["status"])
        if manifest_sql_proof is not None and manifest_sql_proof.get("status")
        else None
    )
    sql_proof_status = "PINNED_NOT_RECHECKED" if manifest_sql_digest else "NOT_PINNED"
    if "sql_proof_digest" in signatures and signatures.get("sql_proof_digest") != manifest_sql_digest:
        sql_proof_status = "FAILED"
        errors.append("signatures.json sql_proof_digest does not match manifest ledger.reconciliation.sql_proof")
    if audit_receipt_bytes is not None:
        try:
            _rcpt_sql = json.loads(audit_receipt_bytes.decode("utf-8"))
            if "sql_proof_digest" in _rcpt_sql or manifest_sql_digest is not None:
                if _rcpt_sql.get("sql_proof_digest") != manifest_sql_digest:
                    sql_proof_status = "FAILED"
                    errors.append("audit_receipt.json sql_proof_digest does not match manifest sql_proof")
                if (
                    manifest_sql_status is not None
                    and _rcpt_sql.get("sql_proof_status") is not None
                    and _rcpt_sql.get("sql_proof_status") != manifest_sql_status
                ):
                    sql_proof_status = "FAILED"
                    errors.append("audit_receipt.json sql_proof_status does not match manifest sql_proof")
        except Exception:
            pass
    if expected_sql_proof_digest is not None:
        if manifest_sql_digest != expected_sql_proof_digest:
            sql_proof_status = "FAILED"
            errors.append(
                f"Bundle sql_proof_digest ({manifest_sql_digest}) does not match expected ({expected_sql_proof_digest})"
            )
        elif sql_proof_status != "FAILED":
            sql_proof_status = "VERIFIED"
    embedded_sql_cert_raw = (
        manifest_sql_proof.get("certificate")
        if manifest_sql_proof is not None and isinstance(manifest_sql_proof.get("certificate"), dict)
        else None
    )
    if embedded_sql_cert_raw is not None:
        try:
            emb_cert_obj = SQLCompletenessCertificate.from_dict(embedded_sql_cert_raw)
            emb_digest = emb_cert_obj.certificate_digest()
            if emb_digest != manifest_sql_digest or emb_cert_obj.certificate_digest_hex != manifest_sql_digest:
                sql_proof_status = "FAILED"
                errors.append(
                    f"Embedded manifest SQLCompletenessCertificate digest ({emb_digest}) does not match pinned ({manifest_sql_digest})"
                )
            elif manifest_sql_status is not None and emb_cert_obj.status != manifest_sql_status:
                sql_proof_status = "FAILED"
                errors.append("Embedded manifest SQLCompletenessCertificate status does not match pinned status")
            elif sql_certificate is None and sql_public_key_pem is not None:
                ok_emb, emb_errs = verify_sql_certificate_signature(
                    emb_cert_obj,
                    public_key_pem=sql_public_key_pem,
                )
                if not ok_emb:
                    sql_proof_status = "FAILED"
                    for ee in emb_errs:
                        errors.append(f"Embedded SQLCompletenessCertificate verification failed: {ee}")
                elif emb_cert_obj.status != "VERIFIED":
                    sql_proof_status = "FAILED"
                    errors.append(f"Embedded SQLCompletenessCertificate status is {emb_cert_obj.status}, not VERIFIED")
                elif sql_proof_status != "FAILED":
                    sql_proof_status = "VERIFIED"
        except Exception as exc:
            sql_proof_status = "FAILED"
            errors.append(f"Malformed embedded SQLCompletenessCertificate in manifest: {exc}")
    elif sql_certificate is None and sql_public_key_pem is not None:
        sql_proof_status = "FAILED"
        errors.append("Bundle has no embedded SQLCompletenessCertificate, but offline verification supplied sql_public_key_pem")
    if sql_certificate is not None:
        ok_sql_cert, sql_cert_errs = verify_sql_certificate_signature(
            sql_certificate,
            public_key_pem=sql_public_key_pem,
        )
        if not ok_sql_cert:
            sql_proof_status = "FAILED"
            for se in sql_cert_errs:
                errors.append(f"SQLCompletenessCertificate verification failed: {se}")
        else:
            cert_obj = (
                sql_certificate
                if isinstance(sql_certificate, SQLCompletenessCertificate)
                else SQLCompletenessCertificate.from_dict(sql_certificate)
            )
            cert_digest = cert_obj.certificate_digest()
            if manifest_sql_digest is None:
                sql_proof_status = "FAILED"
                errors.append("Bundle has no pinned sql_proof_digest, but offline verification supplied a SQLCompletenessCertificate")
            elif manifest_sql_digest != cert_digest:
                sql_proof_status = "FAILED"
                errors.append(
                    f"Bundle sql_proof_digest ({manifest_sql_digest}) does not match supplied SQLCompletenessCertificate ({cert_digest})"
                )
            elif cert_obj.status != "VERIFIED":
                sql_proof_status = "FAILED"
                errors.append(f"Supplied SQLCompletenessCertificate status is {cert_obj.status}, not VERIFIED")
            elif sql_proof_status != "FAILED":
                sql_proof_status = "VERIFIED"

    # 2. Compiler Ed25519 signature
    compiler_sig = signatures.get("compiler_signature") or {}
    if compiler_public_key_pem is None:
        compiler_sig_status = "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"
        errors.append("Compiler public key is required for cryptographic signature verification")
    else:
        ok, sig_err = verify_ed25519_signature(
            compiler_public_key_pem,
            BUNDLE_SIG_DOMAIN,
            computed_payload_digest,
            str(compiler_sig.get("signature_b64", "")),
            expected_key_id=compiler_sig.get("key_id"),
        )
        if ok and compiler_sig.get("signed_digest") == computed_payload_digest:
            compiler_sig_status = "VERIFIED"
        else:
            compiler_sig_status = "FAILED"
            errors.append(f"Compiler Ed25519 signature invalid: {sig_err or 'signed_digest mismatch'}")

    # 3. Independent Reviewer Ed25519 signature (mandatory whenever unresolved MLRO TypedHoles exist)
    case_meta_hdr = manifest.get("case") or {}
    unresolved_hole_count = int(case_meta_hdr.get("unresolved_typed_hole_count") or 0)
    if unresolved_hole_count == 0:
        unresolved_hole_count = sum(
            1 for h in (case_meta_hdr.get("typed_holes") or [])
            if isinstance(h, dict) and not h.get("resolved_by")
        )
    effective_require_approval = require_approval or (unresolved_hole_count > 0)
    reviewer_sig_status = "NOT_SUPPLIED"
    if approval_bytes is None:
        if effective_require_approval:
            reviewer_sig_status = "MISSING"
            if unresolved_hole_count > 0 and not require_approval:
                errors.append(
                    f"Independent MLRO/BSA reviewer approval envelope is mandatory: "
                    f"bundle carries {unresolved_hole_count} unresolved TypedHole(s)"
                )
            else:
                errors.append("Independent reviewer approval envelope is required but missing")
    else:
        try:
            approval_doc = json.loads(approval_bytes.decode("utf-8"))
            envelope = approval_doc["envelope"]
            env_sig = approval_doc["signature"]
            recomputed_env_digest = domain_sha256(APPROVAL_DIGEST_DOMAIN, canonical_json(envelope))
            if approval_doc.get("envelope_digest") != recomputed_env_digest:
                errors.append("Approval envelope_digest does not match canonical envelope bytes")
            if envelope.get("payload_digest") != computed_payload_digest:
                errors.append("Approval envelope payload_digest does not match bundle payload_digest")
            if envelope.get("decision") != "APPROVED":
                errors.append(f"Approval decision is {envelope.get('decision')!r}, not APPROVED")
            reviewer_id = envelope.get("reviewer_id")
            all_contribs = set((manifest.get("case") or {}).get("material_contributors") or []) | set(
                envelope.get("material_contributors") or []
            )
            if not reviewer_id or reviewer_id in all_contribs:
                errors.append("Reviewer independence violated: reviewer is listed as a material contributor")
            if env_sig.get("key_id") and env_sig.get("key_id") == compiler_sig.get("key_id"):
                errors.append("Reviewer signing key cannot match compiler signing key")

            if reviewer_public_key_pem is None:
                reviewer_sig_status = "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"
                errors.append("Reviewer public key required to verify approval signature")
            else:
                ok_r, r_err = verify_ed25519_signature(
                    reviewer_public_key_pem,
                    APPROVAL_SIG_DOMAIN,
                    recomputed_env_digest,
                    str(env_sig.get("signature_b64", "")),
                    expected_key_id=env_sig.get("key_id"),
                )
                if ok_r and env_sig.get("signed_digest") == recomputed_env_digest:
                    reviewer_sig_status = (
                        "VERIFIED"
                        if not any("Reviewer independence" in e or "Approval" in e for e in errors)
                        else "FAILED"
                    )
                else:
                    reviewer_sig_status = "FAILED"
                    errors.append(f"Reviewer Ed25519 signature invalid: {r_err or 'signed_digest mismatch'}")
        except Exception as exc:
            reviewer_sig_status = "FAILED"
            errors.append(f"Malformed approval.json: {exc}")

    # 4. IETF SCITT Transparency Log Inclusion Proof verification
    scitt_status = "NOT_SUPPLIED"
    if scitt_receipt_bytes is None:
        if require_scitt:
            scitt_status = "MISSING"
            errors.append("SCITT Transparency Log inclusion receipt is required but missing")
    else:
        if audit_receipt_bytes is None:
            scitt_status = "FAILED"
            errors.append("SCITT receipt supplied without audit_receipt.json leaf bytes")
        elif log_public_key_pem is None:
            scitt_status = "NOT_VERIFIED_LOG_KEY_NOT_SUPPLIED"
            if require_scitt:
                errors.append("Transparency log public key required to verify SCITT receipt")
        else:
            try:
                inc = InclusionProof.from_dict(json.loads(scitt_receipt_bytes.decode("utf-8")))
                receipt_doc = json.loads(audit_receipt_bytes.decode("utf-8"))
                if receipt_doc.get("payload_digest") != computed_payload_digest:
                    scitt_status = "FAILED"
                    errors.append("audit_receipt.json payload_digest does not match bundle payload_digest")
                elif field_merkle_root and receipt_doc.get("field_merkle_root") != field_merkle_root:
                    scitt_status = "FAILED"
                    errors.append("audit_receipt.json field_merkle_root does not match signatures.json")
                else:
                    ok_scitt, err_scitt = verify_inclusion_proof(
                        canonical_json(receipt_doc), inc, log_public_key_pem
                    )
                    if ok_scitt:
                        scitt_status = "VERIFIED"
                    else:
                        scitt_status = "FAILED"
                        errors.append(f"SCITT Transparency Log verification failed: {err_scitt}")
            except Exception as exc:
                scitt_status = "FAILED"
                errors.append(f"Malformed SCITT receipt: {exc}")

    # 5. Embedded cited ledger deterministic re-verification
    claim_status = "FAILED"
    claims_checked = 0
    try:
        cited = manifest.get("cited_records") or []
        ents = [r["payload"] for r in cited if r["kind"] == "entities"]
        accts = [r["payload"] for r in cited if r["kind"] == "accounts"]
        rels = [r["payload"] for r in cited if r["kind"] == "relationships"]
        txs = [r["payload"] for r in cited if r["kind"] == "transactions"]
        embedded_ledger = CanonicalLedger.build(
            namespace=(manifest.get("ledger") or {}).get("namespace", "embedded"),
            entities=ents,
            accounts=accts,
            relationships=rels,
            transactions=txs,
            validate_references=False,
        )
        embedded_ledger.reconciliation = (manifest.get("ledger") or {}).get("reconciliation") or embedded_ledger.reconciliation

        case_meta = manifest.get("case") or {}
        proposal = ProposedInvestigation.model_validate({
            "case_id": case_meta["case_id"],
            "subject_id": case_meta["subject_id"],
            "disposition": disposition,
            "classification": classification,
            "typologies": case_meta.get("typologies") or [],
            "proposer_model": case_meta.get("proposer_model", "unknown"),
            "proposer_prompt_digest": case_meta.get("proposer_prompt_digest"),
            "declared_window_start_utc": case_meta.get("declared_window_start_utc"),
            "declared_window_end_utc": case_meta.get("declared_window_end_utc"),
            "excluded_event_explanations": case_meta.get("excluded_event_explanations") or {},
            "structured_exclusions": case_meta.get("structured_exclusions") or [],
            "typed_holes": case_meta.get("typed_holes") or [],
            "cited_event_ids": manifest.get("cited_event_ids") or [],
            "cited_entity_ids": manifest.get("cited_entity_ids") or [],
            "cited_account_ids": manifest.get("cited_account_ids") or [],
            "factual_claims": manifest.get("factual_claims") or [],
            "sections": manifest.get("sections"),
            "interpretations": manifest.get("analyst_interpretations") or [],
            "contributors": case_meta.get("material_contributors") or [],
            "revision_number": case_meta.get("revision_number", 1),
            "parent_bundle_digest": case_meta.get("parent_bundle_digest"),
        })
        recheck_policy = (
            VerificationPolicy(bank_policy_pack=policy_pack, smt_config=smt_config)
            if policy_pack is not None
            else None
        )
        recheck = verify_investigation(proposal, embedded_ledger, policy=recheck_policy)
        claims_checked = recheck.claims_checked
        if recheck.passed:
            claim_status = "VERIFIED"
            if policy_pack is not None and policy_status != "FAILED":
                policy_status = "VERIFIED"
        else:
            claim_status = "FAILED"
            if policy_pack is not None:
                policy_status = "FAILED"
            for viol in recheck.violations:
                errors.append(f"Claim/narrative re-verification failed [{viol.code}]: {viol.message}")
    except Exception as exc:
        errors.append(f"Embedded claim re-verification crashed: {type(exc).__name__}: {exc}")

    # 6. FinCEN SAR XML 2.0 validation
    fincen_status = "NOT_INCLUDED"
    if fincen_xml_bytes is not None:
        totals = (manifest.get("verification") or {}).get("computed_totals_by_currency") or {}
        expected_usd = Decimal(totals.get("USD", "0"))
        fc_val = validate_fincen_sar_xml(fincen_xml_bytes, expected_exact_usd_total=expected_usd)
        if fc_val.valid:
            fincen_status = "VERIFIED"
        else:
            fincen_status = "FAILED"
            for e in fc_val.errors:
                errors.append(f"FinCEN SAR XML 2.0 validation failed: {e}")

    # 7. Optional original raw source CSV provenance check
    provenance_checked = 0
    if source_files_by_id is None:
        provenance_status = "NOT_CHECKED_ORIGINAL_FILES_NOT_SUPPLIED"
    else:
        provenance_status = "VERIFIED"
        model_by_kind: dict[str, type[_BaseRecord]] = {
            "entities": EntityRecord,
            "accounts": AccountRecord,
            "relationships": RelationshipRecord,
            "transactions": TransactionRecord,
        }
        manifest_sfs = {sf["source_file_id"]: sf for sf in (manifest.get("source_files") or [])}
        row_cache: dict[str, dict[int, dict[str, Any]]] = {}
        for sf_id, sf_meta in manifest_sfs.items():
            raw = source_files_by_id.get(sf_id)
            if raw is None:
                errors.append(f"Original source file missing for source_file_id={sf_id}")
                provenance_status = "FAILED"
                continue
            if sha256_hex(raw) != sf_meta["sha256"] or len(raw) != sf_meta["size"]:
                errors.append(f"Original source file hash/size mismatch for {sf_id}")
                provenance_status = "FAILED"
                continue
            provenance_checked += 1
            kind = sf_meta["kind"]
            if kind not in model_by_kind or b"\x00" in raw:
                errors.append(f"Unsupported or binary source CSV for {sf_id} ({kind})")
                provenance_status = "FAILED"
                continue
            model = model_by_kind[kind]
            known_fields = set(model.model_fields)
            try:
                reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
                headers = reader.fieldnames or []
                if (
                    not headers
                    or any(not h or not h.strip() for h in headers)
                    or len(headers) != len(set(headers))
                    or not set(REQUIRED_HEADERS[kind]).issubset(headers)
                ):
                    errors.append(f"Invalid CSV headers in source file {sf_id}")
                    provenance_status = "FAILED"
                    continue
                parsed_rows: dict[int, dict[str, Any]] = {}
                tx_objs: list[TransactionRecord] = []
                tx_first_ord: dict[str, int] = {}
                for ordinal, row in enumerate(reader, 1):
                    if ordinal > MAX_ROWS_PER_FILE or None in row or any(v is None or len(v) > 4096 for v in row.values()):
                        raise ValueError(f"Malformed or oversized CSV row {ordinal} in {sf_id}")
                    filtered_row = {k: v for k, v in row.items() if k in known_fields}
                    validated = model.model_validate(filtered_row)
                    if kind == "transactions" and isinstance(validated, TransactionRecord):
                        tx_objs.append(validated)
                        cid = validated.posting_group_id if validated.posting_group_id else validated.id
                        tx_first_ord.setdefault(cid, ordinal)
                    else:
                        parsed_rows[ordinal] = validated.model_dump(exclude={"supersedes_hash"})
                if kind == "transactions":
                    collapsed_txs, _ = collapse_double_postings(tx_objs)
                    for ctx in collapsed_txs:
                        first_ord = tx_first_ord.get(ctx.id)
                        if first_ord is not None:
                            parsed_rows[first_ord] = ctx.model_dump(exclude={"supersedes_hash"})
                row_cache[sf_id] = parsed_rows
            except Exception as exc:
                errors.append(f"Failed parsing original source CSV {sf_id}: {exc}")
                provenance_status = "FAILED"
                continue

        for rec in (manifest.get("cited_records") or []):
            sf_id = rec["source_file_id"]
            if sf_id not in row_cache:
                continue
            raw_row = row_cache[sf_id].get(rec["row_number"])
            if raw_row is None:
                errors.append(f"Cited row {rec['row_number']} missing in source file {sf_id}")
                provenance_status = "FAILED"
                continue
            if canonical_digest(raw_row) != rec["digest"]:
                errors.append(f"Cited record {rec['kind']}/{rec['external_id']} digest mismatch against source row {rec['row_number']}")
                provenance_status = "FAILED"

    return OfflineAuditReport(
        verified=len(errors) == 0,
        payload_digest=computed_payload_digest,
        ledger_digest=ledger_digest,
        field_merkle_root=field_merkle_root,
        compiler_signature_status=compiler_sig_status,
        reviewer_signature_status=reviewer_sig_status,
        scitt_log_status=scitt_status,
        claim_verification_status=claim_status,
        fincen_xml_status=fincen_status,
        provenance_status=provenance_status,
        provenance_files_checked=provenance_checked,
        claims_checked=claims_checked,
        classification=classification,
        disposition=disposition,
        errors=errors,
        verification_limits=(
            "Ed25519 signatures and SCITT Merkle inclusion proofs verify key-holder attestation, "
            "append-only log presence, and exact arithmetic proofs over embedded records. Independent "
            "key custody, original source verification (--source-dir), and human judgment over off-ledger "
            "facts remain operational requirements."
        ),
        policy_digest=manifest_policy_digest,
        policy_status=policy_status,
        sql_proof_digest=manifest_sql_digest,
        sql_proof_status=sql_proof_status,
    )


def verify_bundle_zip(
    zip_path: Path,
    *,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    source_dir: Path | None = None,
    policy_pack: BankPolicyPack | None = None,
    expected_policy_digest: str | None = None,
    smt_config: SMTConfig | None = None,
    sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,
    sql_public_key_pem: bytes | None = None,
    expected_sql_proof_digest: str | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
) -> OfflineAuditReport:
    """Verify an exported .zip Evidence Bundle offline."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        narrative_bytes = zf.read("narrative.txt")
        manifest_bytes = zf.read("manifest.json")
        signatures_bytes = zf.read("signatures.json")
        fincen_xml_bytes = zf.read("fincen_sar.xml") if "fincen_sar.xml" in names else None
        approval_bytes = zf.read("approval.json") if "approval.json" in names else None
        audit_receipt_bytes = zf.read("audit_receipt.json") if "audit_receipt.json" in names else None
        scitt_receipt_bytes = zf.read("scitt_receipt.json") if "scitt_receipt.json" in names else None

    source_map: dict[str, bytes] | None = None
    if source_dir is not None:
        source_map = {}
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        for sf in (manifest.get("source_files") or []):
            cand = source_dir / f"{sf['source_file_id']}.csv"
            if not cand.exists() and sf.get("filename"):
                cand = source_dir / sf["filename"]
            if cand.exists():
                source_map[sf["source_file_id"]] = cand.read_bytes()

    return verify_bundle_files(
        narrative_bytes=narrative_bytes,
        manifest_bytes=manifest_bytes,
        signatures_bytes=signatures_bytes,
        fincen_xml_bytes=fincen_xml_bytes,
        approval_bytes=approval_bytes,
        audit_receipt_bytes=audit_receipt_bytes,
        scitt_receipt_bytes=scitt_receipt_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        source_files_by_id=source_map,
        policy_pack=policy_pack,
        expected_policy_digest=expected_policy_digest,
        smt_config=smt_config,
        sql_certificate=sql_certificate,
        sql_public_key_pem=sql_public_key_pem,
        expected_sql_proof_digest=expected_sql_proof_digest,
        require_approval=require_approval,
        require_scitt=require_scitt,
    )
