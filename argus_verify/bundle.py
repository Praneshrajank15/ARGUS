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
import struct
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ._version import BUNDLE_SPEC_VERSION as BUNDLE_SPEC_VERSION
from .adapters.csv_intake import MAX_ROWS_PER_FILE, REQUIRED_HEADERS
from .canonical import (
    atomic_write_bytes,
    canonical_digest,
    canonical_json,
    domain_sha256,
    loads_strict_json,
    parse_utc_timestamp,
    sha256_hex,
    uuid7_from_digest,
)
from .claim_ir import (
    ClaimIR,
    TypedHole,
    compile_claim_ir_to_proposal,
    compute_claim_ir_compilation_proof,
)
from .cose_scitt import (
    compute_cose_inclusion_root_hex,
    encode_scitt_transparent_statement,
    extract_cose_scitt_receipt_metadata,
    inspect_cose_inclusion_metadata,
    verify_cose_inclusion_receipt,
    verify_scitt_transparent_statement,
)
from .crypto import (
    APPROVAL_SIG_DOMAIN,
    BUNDLE_SIG_DOMAIN,
    RECEIPT_SIG_DOMAIN,
    AnySigner,
    CryptoError,
    HybridEd25519MLDSA65Signer,
    parse_public_key_pem_bundle,
    resolve_cose_signer_alg_and_kid,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .federation import (
    VerifiableSupersessionIndex,
    WitnessCosignature,
    WitnessQuorumPolicy,
    verify_verifiable_supersession_index,
    verify_witness_quorum,
)
from .fincen_xml import (
    FilingInstitutionConfig,
    compile_fincen_sar_xml,
    compute_fincen_usd_total,
    validate_fincen_sar_xml,
)
from .ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    LedgerIntegrityError,
    RecordProvenance,
    RelationshipRecord,
    SourceFileMeta,
    TransactionRecord,
    _BaseRecord,
    collapse_double_postings,
    verify_sql_certificate_ledger_parity,
)
from .policy import (
    BankPolicyPack,
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
)
from .proof_envelopes import (
    INTAKE_MAPPING_SIG_DOMAIN,
    SETTLEMENT_ANCHOR_SIG_DOMAIN,
    SQL_PROOF_SIG_DOMAIN,
    IntakeMappingCertificate,
    SettlementAnchorCertificate,
    SQLCompletenessCertificate,
    verify_intake_mapping_certificate,
    verify_settlement_anchor_signature,
    verify_sql_certificate_signature,
)
from .proposer import (
    AgentDelegation,
    NoThresholdBreachClaim,
    ProposedInvestigation,
    ReversalClearanceClaim,
    TemporalOwnershipClaim,
)
from .selective_disclosure import SaltedClaimTree, verify_salted_claim_tree
from .smt_policy import SMTConfig, is_smt_available
from .trajectory import (
    AGENT_TRACE_SIG_DOMAIN,
    TRAJECTORY_VIOLATION_CODES,
    AgentInvestigationTrace,
    verify_agent_trace_integrity,
)
from .transparency import InclusionProof, SignedTreeHead, TransparencyLog, verify_inclusion_proof
from .trust_root import InstitutionalTrustRoot, verify_institutional_trust_root
from .verifier import VerificationPolicy, VerificationResult, verify_investigation

PAYLOAD_DIGEST_DOMAIN = b"argus.bundle.payload.v1"
APPROVAL_DIGEST_DOMAIN = b"argus.approval.envelope.v1"
RECEIPT_DIGEST_DOMAIN = b"argus.audit.receipt.v1"
BUNDLE_QUORUM_DOMAIN = b"argus.scitt.quorum.bundle.v1"

FIXED_ZIP_DATE_TIME: tuple[int, int, int, int, int, int] = (1980, 1, 1, 0, 0, 0)
MAX_BUNDLE_UNCOMPRESSED_BYTES: int = 50 * 1024 * 1024  # 50 MB hard cap
MAX_BUNDLE_COMPRESSION_RATIO: float = 20.0
MAX_BUNDLE_ZIP_ENTRIES: int = 16
ALLOWED_BUNDLE_MEMBERS: frozenset[str] = frozenset({
    "narrative.txt",
    "manifest.json",
    "signatures.json",
    "audit_receipt.json",
    "salts.json",
    "fincen_sar.xml",
    "approval.json",
    "scitt_receipt.json",
    "scitt_receipt.cose",
    "scitt_statement.cose",
    "scitt_quorum.json",
    "policy_pack.json",
})


class BundleError(ValueError):
    """Base error for proof-carrying bundle compilation or approval failures."""


class BundleSecurityError(BundleError):
    """Raised on ZIP-bomb, path-traversal, duplicate-entry, or unsigned-member archive attacks."""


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
    policy_pack_bytes: bytes | None = None
    scitt_cose_bytes: bytes | None = None
    scitt_statement_bytes: bytes | None = None
    scitt_quorum_bytes: bytes | None = None
    _compiler_spki_components: frozenset[bytes] = field(default_factory=frozenset, repr=False)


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
    settlement_anchor_digest: str | None = None
    settlement_anchor_status: str = "NOT_PINNED"
    intake_mapping_digest: str | None = None
    intake_mapping_status: str = "NOT_PINNED"
    ingestion_contract: str = "LEGACY_UNTRUSTED_PROSE_V1"
    claim_ir_digest: str | None = None
    claim_ir_status: str = "NOT_PINNED"
    agent_trace_digest: str | None = None
    agent_trace_status: str = "NOT_PINNED"
    witness_quorum_status: str = "NOT_PINNED"
    witness_cosignature_count: int = 0
    supersession_status: str = "NOT_CHECKED"
    superseded_by_bundle_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "payload_digest": self.payload_digest,
            "ledger_digest": self.ledger_digest,
            "policy_digest": self.policy_digest,
            "policy_status": self.policy_status,
            "sql_proof_digest": self.sql_proof_digest,
            "sql_proof_status": self.sql_proof_status,
            "settlement_anchor_digest": self.settlement_anchor_digest,
            "settlement_anchor_status": self.settlement_anchor_status,
            "intake_mapping_digest": self.intake_mapping_digest,
            "intake_mapping_status": self.intake_mapping_status,
            "ingestion_contract": self.ingestion_contract,
            "claim_ir_digest": self.claim_ir_digest,
            "claim_ir_status": self.claim_ir_status,
            "agent_trace_digest": self.agent_trace_digest,
            "agent_trace_status": self.agent_trace_status,
            "witness_quorum_status": self.witness_quorum_status,
            "witness_cosignature_count": self.witness_cosignature_count,
            "supersession_status": self.supersession_status,
            "superseded_by_bundle_id": self.superseded_by_bundle_id,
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


def build_bundle_quorum_bytes(
    bundle_id: str,
    payload_digest: str,
    sth: SignedTreeHead,
    witness_cosignatures: Sequence[WitnessCosignature | Mapping[str, Any]],
) -> bytes:
    """Seal canonical RFC-8785 `scitt_quorum.json` binding witness cosignatures to `(bundle_id, payload_digest, sth)`."""
    cosigs = [
        c if isinstance(c, WitnessCosignature) else WitnessCosignature.from_dict(c)
        for c in witness_cosignatures
    ]
    if not cosigs:
        raise BundleError("build_bundle_quorum_bytes requires at least one WitnessCosignature")
    for c in cosigs:
        if c.log_id != sth.log_id or c.tree_size != sth.tree_size or c.root_hash != sth.root_hash:
            raise BundleError(
                f"WitnessCosignature from '{c.witness_id}' does not match bundle SignedTreeHead ({sth.tree_size})"
            )
    body: dict[str, Any] = {
        "quorum_version": "argus-bundle-quorum-v1",
        "bundle_id": bundle_id,
        "payload_digest": payload_digest,
        "sth": sth.to_dict(),
        "witness_cosignatures": [c.to_dict() for c in cosigs],
    }
    quorum_digest = canonical_digest(body, domain=BUNDLE_QUORUM_DOMAIN)
    return canonical_json({**body, "quorum_digest": quorum_digest})


def compile_signed_bundle(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    compiler_signer: AnySigner,
    *,
    policy: VerificationPolicy | None = None,
    agent_trace: AgentInvestigationTrace | Mapping[str, Any] | None = None,
    include_fincen_xml: bool = True,
    institution: FilingInstitutionConfig | None = None,
    transparency_log: TransparencyLog | None = None,
    witness_cosignatures: Sequence[WitnessCosignature | Mapping[str, Any]] | None = None,
    compiled_at_utc: str | None = None,
    on_salts_sealed: Callable[[str, bytes], None] | None = None,
    salt_seed: bytes | None = None,
    salt_recovery_provider: Callable[[str, Mapping[str, Any]], Mapping[str, str] | None] | None = None,
    deduplicate_scitt_leaf: bool = False,
    supersedes_bundle_id: str | None = None,
) -> CompiledBundle:
    """Verify an untrusted AI/analyst proposal and compile an Ed25519-signed Evidence Bundle.

    Fails closed via `VerificationFailedError` if ANY claim, prose, completeness, or counterfactual check fails.
    """
    eff_policy: VerificationPolicy | None = policy
    if agent_trace is not None:
        eff_policy = (
            replace(policy, agent_trace=agent_trace)
            if policy is not None
            else VerificationPolicy(agent_trace=agent_trace)
        )
    effective_trace = eff_policy.agent_trace if eff_policy is not None else None

    cutoff_utc: str | None = None
    if eff_policy is not None and eff_policy.knowledge_cutoff_utc is not None:
        cutoff_utc = parse_utc_timestamp(eff_policy.knowledge_cutoff_utc).isoformat()
        ledger = ledger.as_of(cutoff_utc)

    ver = verify_investigation(proposal, ledger, policy=eff_policy)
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
        fincen_fx_rates = (
            policy.bank_policy_pack.fx_rates_to_usd
            if (policy is not None and policy.bank_policy_pack is not None)
            else None
        )
        fc = compile_fincen_sar_xml(
            proposal,
            ledger,
            narrative_text,
            ver.computed_totals_by_currency,
            institution=institution,
            fx_rates_to_usd=fincen_fx_rates,
        )
        expected_usd, _, _ = compute_fincen_usd_total(
            ver.computed_totals_by_currency,
            fx_rates_to_usd=fincen_fx_rates,
        )
        fc_val = validate_fincen_sar_xml(
            fc.xml_bytes,
            expected_exact_usd_total=expected_usd,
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
    policy_pack_bytes: bytes | None = None
    policy_pack_sha256: str | None = None
    if policy is not None and policy.bank_policy_pack is not None:
        policy_pack_bytes = canonical_json(policy.bank_policy_pack.model_dump(mode="json"))
        policy_pack_sha256 = sha256_hex(policy_pack_bytes)
        policy_meta = {
            "policy_id": policy.bank_policy_pack.policy_id,
            "policy_version": policy.bank_policy_pack.policy_version,
            "policy_digest": ver.policy_digest,
            "policy_pack_sha256": policy_pack_sha256,
        }

    delegation_meta: dict[str, Any] | None = None
    contributors_set = set(proposal.contributors)
    if proposal.agent_delegation is not None:
        if proposal.agent_delegation.expires_at_utc is not None:
            exp_dt = parse_utc_timestamp(proposal.agent_delegation.expires_at_utc)
            comp_dt = parse_utc_timestamp(compiled_at)
            if comp_dt > exp_dt:
                raise BundleError(
                    f"Expired AgentDelegation for '{proposal.agent_delegation.agent_id}' "
                    f"(expired {proposal.agent_delegation.expires_at_utc}, compiled {compiled_at})"
                )
        contributors_set.add(proposal.agent_delegation.agent_id)
        delegation_meta = proposal.agent_delegation.model_dump()

    contributors = sorted(contributors_set)
    full_ledger_snapshot = ledger.to_dict()
    ledger_manifest_section: dict[str, Any] = {
        "namespace": ledger.namespace,
        "schema_version": ledger.schema_version,
        "ledger_digest": ver.ledger_digest,
        "reconciliation": ledger.reconciliation,
        "snapshot": {
            "entities": full_ledger_snapshot["entities"],
            "accounts": full_ledger_snapshot["accounts"],
            "relationships": full_ledger_snapshot["relationships"],
            "transactions": full_ledger_snapshot["transactions"],
            "source_files": full_ledger_snapshot["source_files"],
        },
    }
    if cutoff_utc is not None:
        ledger_manifest_section["knowledge_cutoff_utc"] = cutoff_utc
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
            "agent_delegation": delegation_meta,
            "proposer_model": proposal.proposer_model,
            "proposer_prompt_digest": proposal.proposer_prompt_digest,
            "declared_window_start_utc": proposal.declared_window_start_utc,
            "declared_window_end_utc": proposal.declared_window_end_utc,
            "excluded_event_explanations": dict(sorted(proposal.excluded_event_explanations.items())),
            "structured_exclusions": [e.model_dump() for e in proposal.structured_exclusions],
            "typed_holes": [h.model_dump() for h in proposal.typed_holes],
            "unresolved_typed_hole_count": len(unresolved_holes),
        },
        "ledger": ledger_manifest_section,
        "policy": policy_meta,
        "verification": {
            "verifier_version": ver.verifier_version,
            "status": ver.status,
            "ingestion_contract": ver.ingestion_contract,
            "claim_ir_digest": ver.claim_ir_digest,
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
    if proposal.claim_ir is not None and proposal.claim_ir_proof is not None:
        manifest["claim_ir"] = proposal.claim_ir.model_dump(mode="json")
        sealed_ir_proof = compute_claim_ir_compilation_proof(
            claim_ir_digest=proposal.claim_ir_proof.claim_ir_digest,
            ledger_digest=ver.ledger_digest,
            sections_digest=proposal.claim_ir_proof.sections_digest,
            claims_digest=proposal.claim_ir_proof.claims_digest,
            span_proofs_digest=proposal.claim_ir_proof.span_proofs_digest,
            compiler_version=proposal.claim_ir_proof.compiler_version,
        )
        manifest["claim_ir_proof"] = sealed_ir_proof.model_dump(mode="json")
    if proposal.span_proofs:
        manifest["span_proofs"] = list(proposal.span_proofs)
    agent_trace_digest_val: str | None = None
    if effective_trace is not None:
        trace_obj = (
            effective_trace
            if isinstance(effective_trace, AgentInvestigationTrace)
            else AgentInvestigationTrace.from_dict(effective_trace)
        )
        manifest["case"]["agent_trace"] = trace_obj.to_dict()
        agent_trace_digest_val = trace_obj.trace_digest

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
    recovered_salts = (
        dict(salt_recovery_provider(bundle_id, sd_claims) or {})
        if salt_recovery_provider is not None
        else None
    )
    claim_tree = SaltedClaimTree.build(
        sd_claims,
        deterministic_salts=recovered_salts or None,
        salt_seed=salt_seed,
    )
    salts_bytes = canonical_json(claim_tree.to_salts_dict())

    compiler_sig = serialize_signature_envelope(compiler_signer, BUNDLE_SIG_DOMAIN, payload_digest)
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
    settlement_meta = ledger.reconciliation.get("settlement_anchor")
    settlement_digest_val = (
        str(settlement_meta["anchor_digest"])
        if isinstance(settlement_meta, Mapping) and settlement_meta.get("anchor_digest")
        else None
    )
    settlement_status_val = (
        str(settlement_meta["status"])
        if isinstance(settlement_meta, Mapping) and settlement_meta.get("status")
        else None
    )
    intake_meta = ledger.reconciliation.get("intake_mapping")
    intake_digest_val = (
        str(intake_meta["certificate_digest"])
        if isinstance(intake_meta, Mapping) and intake_meta.get("certificate_digest")
        else None
    )
    intake_status_val = (
        str(intake_meta["status"])
        if isinstance(intake_meta, Mapping) and intake_meta.get("status")
        else None
    )

    total_committed_fields = len(claim_tree.leaves)
    signatures: dict[str, Any] = {
        "spec_version": BUNDLE_SPEC_VERSION,
        "bundle_id": bundle_id,
        "payload_digest": payload_digest,
        "policy_digest": ver.policy_digest,
        "narrative_sha256": narrative_hash,
        "manifest_sha256": manifest_hash,
        "fincen_xml_sha256": fincen_xml_hash,
        "field_merkle_root": claim_tree.field_merkle_root,
        "total_committed_fields": total_committed_fields,
        "compiler_signature": compiler_sig,
    }
    if policy_pack_sha256 is not None:
        signatures["policy_pack_sha256"] = policy_pack_sha256
    if sql_proof_digest_val is not None:
        signatures["sql_proof_digest"] = sql_proof_digest_val
    if settlement_digest_val is not None:
        signatures["settlement_anchor_digest"] = settlement_digest_val
    if intake_digest_val is not None:
        signatures["intake_mapping_digest"] = intake_digest_val
    if agent_trace_digest_val is not None:
        signatures["agent_trace_digest"] = agent_trace_digest_val
    signatures_bytes = canonical_json(signatures)

    # Tipping-Off Safe Audit Receipt (31 U.S.C. § 5318(g)(2)):
    # Zero PII, zero subject IDs, zero dollar amounts, zero SAR existence confirmation.
    receipt_body: dict[str, Any] = {
        "receipt_version": "argus-audit-receipt-v1.1",
        "bundle_id": bundle_id,
        "compiled_at_utc": compiled_at,
        "revision_number": proposal.revision_number,
        "parent_bundle_digest": proposal.parent_bundle_digest,
        "payload_digest": payload_digest,
        "ledger_digest": ver.ledger_digest,
        "policy_digest": ver.policy_digest,
        "field_merkle_root": claim_tree.field_merkle_root,
        "total_committed_fields": total_committed_fields,
        "claims_checked": ver.claims_checked,
        "narrative_amounts_checked": ver.narrative_amounts_checked,
        "verification_status": ver.status,
        "unresolved_typed_hole_count": len(unresolved_holes),
        "compiler_key_id": compiler_signer.key_id,
        "bsa_tipping_off_redacted": True,
        "notice": (
            "Zero-PII cryptographic audit receipt. Does not confirm or deny the existence "
            "of a Suspicious Activity Report (31 U.S.C. 5318(g)(2))."
        ),
    }
    if supersedes_bundle_id is not None and supersedes_bundle_id.strip():
        receipt_body["supersedes_bundle_id"] = supersedes_bundle_id.strip()
    if sql_proof_digest_val is not None:
        receipt_body["sql_proof_digest"] = sql_proof_digest_val
        receipt_body["sql_proof_status"] = sql_proof_status_val
    if settlement_digest_val is not None:
        receipt_body["settlement_anchor_digest"] = settlement_digest_val
        receipt_body["settlement_anchor_status"] = settlement_status_val
    if intake_digest_val is not None:
        receipt_body["intake_mapping_digest"] = intake_digest_val
        receipt_body["intake_mapping_status"] = intake_status_val
    if agent_trace_digest_val is not None:
        receipt_body["agent_trace_digest"] = agent_trace_digest_val
        receipt_body["agent_trace_status"] = "VERIFIED"
    custody_mode = getattr(compiler_signer, "custody_mode", None)
    if isinstance(custody_mode, str) and custody_mode.strip():
        receipt_body["signer_custody_mode"] = custody_mode.strip()
    receipt_digest = canonical_digest(receipt_body, domain=RECEIPT_DIGEST_DOMAIN)
    audit_receipt = {
        **receipt_body,
        "receipt_digest": receipt_digest,
        "receipt_signature": serialize_signature_envelope(compiler_signer, RECEIPT_SIG_DOMAIN, receipt_digest),
    }
    audit_receipt_bytes = canonical_json(audit_receipt)

    if on_salts_sealed is not None:
        on_salts_sealed(bundle_id, salts_bytes)

    scitt_proof: InclusionProof | None = None
    scitt_cose_bytes: bytes | None = None
    scitt_statement_bytes: bytes | None = None
    scitt_quorum_bytes: bytes | None = None
    if transparency_log is not None:
        _, scitt_proof = transparency_log.append_digest_leaf(
            audit_receipt,
            timestamp_utc=compiled_at,
            deduplicate_identical_leaf=deduplicate_scitt_leaf,
        )
        scitt_cose_bytes = scitt_proof.cose_receipt_bytes
        can_cose_stmt = False
        stmt_issuer = compiler_signer.key_id
        try:
            _, stmt_kid = resolve_cose_signer_alg_and_kid(compiler_signer)
            stmt_issuer = stmt_kid
            can_cose_stmt = True
        except CryptoError:
            can_cose_stmt = False
        if scitt_cose_bytes is not None and can_cose_stmt:
            scitt_statement_bytes = encode_scitt_transparent_statement(
                compiler_signer,
                audit_receipt_bytes,
                issuer=stmt_issuer,
                subject=bundle_id,
                cose_receipts=[scitt_cose_bytes],
                timestamp_utc=compiled_at,
            )
        if witness_cosignatures:
            scitt_quorum_bytes = build_bundle_quorum_bytes(
                bundle_id,
                payload_digest,
                scitt_proof.sth,
                witness_cosignatures,
            )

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
        policy_pack_bytes=policy_pack_bytes,
        scitt_cose_bytes=scitt_cose_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        scitt_quorum_bytes=scitt_quorum_bytes,
        _compiler_spki_components=_pem_spki_components(compiler_signer.public_key_pem()),
    )


def _pem_spki_components(public_key_pem: bytes) -> frozenset[bytes]:
    """Return normalized PEM component blocks (Ed25519 SPKI and optional ML-DSA-65 SPKI)."""
    try:
        ed_pem, ml_pem = parse_public_key_pem_bundle(public_key_pem)
    except Exception:
        return frozenset()
    parts = {ed_pem.strip()}
    if ml_pem is not None:
        parts.add(ml_pem.strip())
    return frozenset(parts)


def _signer_key_ids(signer: AnySigner) -> set[str]:
    ids = {signer.key_id}
    if isinstance(signer, HybridEd25519MLDSA65Signer):
        ids.add(signer.ed25519_key_id)
        ids.add(signer.mldsa65_key_id)
    else:
        for attr in ("ed25519_key_id", "mldsa65_key_id"):
            val = getattr(signer, attr, None)
            if isinstance(val, str) and val:
                ids.add(val)
    return ids


def _sig_dict_key_ids(sig_obj: Mapping[str, Any] | None) -> set[str]:
    if not isinstance(sig_obj, Mapping):
        return set()
    ids: set[str] = set()
    for fld in ("key_id", "ed25519_key_id", "mldsa65_key_id"):
        val = sig_obj.get(fld)
        if isinstance(val, str) and val:
            ids.add(val)
    return ids


def sign_approval_envelope(
    bundle: CompiledBundle,
    reviewer_id: str,
    reviewer_signer: AnySigner,
    *,
    decision: str = "APPROVED",
    review_note: str = "",
    current_ledger_digest: str | None = None,
    require_distinct_signing_key: bool = True,
    reviewed_at_utc: str | None = None,
) -> SignedApproval:
    """Create a cryptographically signed independent reviewer approval envelope over a compiled bundle."""
    if decision not in ("APPROVED", "CHANGES_REQUESTED"):
        raise BundleError("Review decision must be APPROVED or CHANGES_REQUESTED")
    if not reviewer_id or not reviewer_id.strip():
        raise BundleError("reviewer_id is required")
    norm_reviewer_id = reviewer_id.strip()

    raw_contributors = (bundle.manifest.get("case") or {}).get("material_contributors") or []
    contributors = {str(c).strip() for c in raw_contributors if isinstance(c, str) and c.strip()}
    if norm_reviewer_id in contributors:
        raise ReviewerIndependenceError(
            f"Independent review denied: reviewer '{norm_reviewer_id}' is listed in material_contributors"
        )

    compiler_kids = _sig_dict_key_ids(bundle.signatures.get("compiler_signature"))
    rev_spki = _pem_spki_components(reviewer_signer.public_key_pem())
    if require_distinct_signing_key and (
        (compiler_kids & _signer_key_ids(reviewer_signer))
        or (bundle._compiler_spki_components & rev_spki)
    ):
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
        "reviewer_id": norm_reviewer_id,
        "reviewed_at_utc": reviewed_at,
        "material_contributors": sorted(contributors),
        "review_note": review_note,
    }
    envelope_bytes = canonical_json(envelope)
    envelope_digest = domain_sha256(APPROVAL_DIGEST_DOMAIN, envelope_bytes)
    sig = serialize_signature_envelope(reviewer_signer, APPROVAL_SIG_DOMAIN, envelope_digest)
    return SignedApproval(
        envelope=envelope,
        envelope_bytes=envelope_bytes,
        envelope_digest=envelope_digest,
        signature=sig,
    )


def _build_expected_sd_claims(
    bundle_id: str,
    manifest: Mapping[str, Any],
    payload_digest: str,
) -> dict[str, Any]:
    """Reconstruct the canonical 14-field selective-disclosure claim map directly from manifest.json."""
    raw_case = manifest.get("case")
    case_meta: Mapping[str, Any] = raw_case if isinstance(raw_case, Mapping) else {}
    raw_ledger = manifest.get("ledger")
    ledger_meta: Mapping[str, Any] = raw_ledger if isinstance(raw_ledger, Mapping) else {}
    raw_recon = ledger_meta.get("reconciliation")
    recon_meta: Mapping[str, Any] = raw_recon if isinstance(raw_recon, Mapping) else {}
    raw_ver = manifest.get("verification")
    ver_meta: Mapping[str, Any] = raw_ver if isinstance(raw_ver, Mapping) else {}
    raw_pol = manifest.get("policy")
    pol_meta: Mapping[str, Any] = raw_pol if isinstance(raw_pol, Mapping) else {}
    policy_digest = ver_meta.get("policy_digest")
    if policy_digest is None and pol_meta:
        policy_digest = pol_meta.get("policy_digest")
    return {
        "bundle_id": bundle_id,
        "case_id": case_meta.get("case_id"),
        "subject_id": case_meta.get("subject_id"),
        "disposition": manifest.get("disposition"),
        "classification": manifest.get("classification"),
        "typologies": sorted(set(case_meta.get("typologies") or [])),
        "reconciliation_status": str(recon_meta.get("status", "UNVERIFIED")),
        "verification_status": ver_meta.get("status"),
        "claims_checked": ver_meta.get("claims_checked"),
        "computed_totals_by_currency": ver_meta.get("computed_totals_by_currency") or {},
        "ledger_digest": ledger_meta.get("ledger_digest"),
        "policy_digest": policy_digest,
        "payload_digest": payload_digest,
        "proposer_model": case_meta.get("proposer_model"),
    }


def _verify_canonical_zip_framing(raw_bytes: bytes, *, max_entries: int = MAX_BUNDLE_ZIP_ENTRIES) -> None:
    """Enforce exact [0..EOF] PKWARE ZIP byte-partition completeness (CVE-2025-8291 / polyglot / ghost-LFH defense)."""
    file_len = len(raw_bytes)
    if file_len < 22 or raw_bytes[:4] != b"PK\x03\x04":
        raise BundleSecurityError("ZIP archive rejected: missing initial Local File Header or prepended polyglot bytes")

    eocd_pos = file_len - 22
    if raw_bytes[eocd_pos : eocd_pos + 4] != b"PK\x05\x06":
        raise BundleSecurityError("ZIP archive rejected: trailing post-EOCD bytes, comment, or missing EOCD record")
    disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len = struct.unpack_from(
        "<HHHHIIH", raw_bytes, eocd_pos + 4
    )
    if (
        disk_num != 0
        or cd_disk != 0
        or comment_len != 0
        or disk_entries != total_entries
        or total_entries == 0
        or total_entries > max_entries
        or total_entries == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
        or cd_offset + cd_size != eocd_pos
    ):
        raise BundleSecurityError("ZIP archive rejected: invalid EOCD bounds, multi-disk, ZIP64 locator, or trailing data")

    cd_records: list[tuple[int, int, int, int, int, int, bytes]] = []
    cd_cursor = cd_offset
    for _ in range(total_entries):
        if cd_cursor + 46 > eocd_pos or raw_bytes[cd_cursor : cd_cursor + 4] != b"PK\x01\x02":
            raise BundleSecurityError("ZIP archive rejected: malformed Central Directory File Header")
        (
            _vm,
            _vn,
            cd_flags,
            cd_method,
            _mt,
            _md,
            cd_crc,
            cd_comp,
            cd_uncomp,
            cd_fname_len,
            cd_extra_len,
            cd_comment_len,
            cd_disk_start,
            _ia,
            _ea,
            lfh_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", raw_bytes, cd_cursor + 4)
        if (
            cd_disk_start != 0
            or (cd_flags & 0x08) != 0
            or cd_comp == 0xFFFFFFFF
            or cd_uncomp == 0xFFFFFFFF
            or lfh_offset == 0xFFFFFFFF
        ):
            raise BundleSecurityError("ZIP archive rejected: data-descriptor streaming or ZIP64 sentinel forbidden")
        cd_next = cd_cursor + 46 + cd_fname_len + cd_extra_len + cd_comment_len
        if cd_next > eocd_pos:
            raise BundleSecurityError("ZIP archive rejected: Central Directory entry exceeds EOCD boundary")
        cd_fname = raw_bytes[cd_cursor + 46 : cd_cursor + 46 + cd_fname_len]
        cd_records.append((lfh_offset, cd_flags, cd_method, cd_crc, cd_comp, cd_uncomp, cd_fname))
        cd_cursor = cd_next

    if cd_cursor != eocd_pos:
        raise BundleSecurityError("ZIP archive rejected: gap between Central Directory entries and EOCD")

    expected_offset = 0
    for lfh_offset, cd_flags, cd_method, cd_crc, cd_comp, cd_uncomp, cd_fname in sorted(cd_records, key=lambda r: r[0]):
        if lfh_offset != expected_offset:
            raise BundleSecurityError(
                "ZIP archive rejected: overlapping entries, byte gap, or unreferenced ghost Local File Header"
            )
        if lfh_offset + 30 > cd_offset or raw_bytes[lfh_offset : lfh_offset + 4] != b"PK\x03\x04":
            raise BundleSecurityError("ZIP archive rejected: missing or truncated Local File Header")
        (
            _lv,
            lfh_flags,
            lfh_method,
            _lmt,
            _lmd,
            lfh_crc,
            lfh_comp,
            lfh_uncomp,
            lfh_fname_len,
            lfh_extra_len,
        ) = struct.unpack_from("<HHHHHIIIHH", raw_bytes, lfh_offset + 4)
        lfh_end = lfh_offset + 30 + lfh_fname_len + lfh_extra_len + lfh_comp
        if lfh_end > cd_offset:
            raise BundleSecurityError("ZIP archive rejected: Local File Header payload overlaps Central Directory")
        lfh_fname = raw_bytes[lfh_offset + 30 : lfh_offset + 30 + lfh_fname_len]
        if (lfh_flags, lfh_method, lfh_crc, lfh_comp, lfh_uncomp, lfh_fname) != (
            cd_flags,
            cd_method,
            cd_crc,
            cd_comp,
            cd_uncomp,
            cd_fname,
        ):
            raise BundleSecurityError(
                f"ZIP parser differential rejected: LFH metadata diverges from Central Directory for {cd_fname!r}"
            )
        expected_offset = lfh_end

    if expected_offset != cd_offset:
        raise BundleSecurityError(
            "ZIP archive rejected: unreferenced ghost Local File Header or byte gap before Central Directory"
        )


def _write_deterministic_zip_member(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    """Write a bit-deterministic ZIP entry using fixed 1980-01-01 timestamp and 0o644 Unix permissions."""
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3
    zi.external_attr = (0o100644 & 0xFFFF) << 16
    zi.flag_bits = 0
    zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def read_hardened_bundle_zip(
    zip_path: Path | bytes | bytearray | io.BytesIO,
    *,
    max_uncompressed_bytes: int = MAX_BUNDLE_UNCOMPRESSED_BYTES,
    max_compression_ratio: float = MAX_BUNDLE_COMPRESSION_RATIO,
) -> dict[str, bytes]:
    """Read and validate a .zip bundle archive (path or in-memory bytes) against ZipSlip, ZIP bombs & unsigned members."""
    try:
        if isinstance(zip_path, (bytes, bytearray)):
            raw_archive_bytes = bytes(zip_path)
            if len(raw_archive_bytes) > max_uncompressed_bytes:
                raise BundleSecurityError(
                    f"ZIP archive file size ({len(raw_archive_bytes)}) exceeds maximum ({max_uncompressed_bytes} bytes)"
                )
        elif isinstance(zip_path, io.BytesIO):
            raw_archive_bytes = zip_path.getvalue()
            if len(raw_archive_bytes) > max_uncompressed_bytes:
                raise BundleSecurityError(
                    f"ZIP archive file size ({len(raw_archive_bytes)}) exceeds maximum ({max_uncompressed_bytes} bytes)"
                )
        else:
            file_size = zip_path.stat().st_size
            if file_size > max_uncompressed_bytes:
                raise BundleSecurityError(
                    f"ZIP archive file size ({file_size}) exceeds maximum ({max_uncompressed_bytes} bytes)"
                )
            raw_archive_bytes = zip_path.read_bytes()
    except BundleSecurityError:
        raise
    except OSError as exc:
        raise BundleSecurityError(f"Invalid or unreadable ZIP bundle archive: {exc}") from None

    _verify_canonical_zip_framing(raw_archive_bytes, max_entries=MAX_BUNDLE_ZIP_ENTRIES)

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw_archive_bytes), "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise BundleSecurityError(f"Invalid or unreadable ZIP bundle archive: {exc}") from None

    with zf_ctx as zf:
        infos = zf.infolist()
        if not infos:
            raise BundleSecurityError("Empty ZIP bundle archive rejected")
        if len(infos) > MAX_BUNDLE_ZIP_ENTRIES:
            raise BundleSecurityError(
                f"ZIP bundle archive entry count ({len(infos)}) exceeds maximum ({MAX_BUNDLE_ZIP_ENTRIES})"
            )

        seen_names: set[str] = set()
        for zi in infos:
            fname = zi.filename
            if (
                not fname
                or fname.startswith(("/", "\\"))
                or "/" in fname
                or "\\" in fname
                or ".." in fname
                or ":" in fname
                or any(ord(ch) < 32 for ch in fname)
                or fname != fname.strip()
            ):
                raise BundleSecurityError(f"Illegal or path-traversal ZIP member name rejected: {fname!r}")
            if fname in seen_names:
                raise BundleSecurityError(f"Duplicate ZIP central-directory entry rejected: {fname!r}")
            seen_names.add(fname)
            if fname not in ALLOWED_BUNDLE_MEMBERS:
                raise BundleSecurityError(f"Unsigned or non-allowlisted ZIP archive member rejected: {fname!r}")
            if zi.flag_bits & 0x1:
                raise BundleSecurityError(f"Encrypted ZIP member forbidden: {fname!r}")
            if zi.file_size > max_uncompressed_bytes:
                raise BundleSecurityError(
                    f"ZIP bomb rejected: member '{fname}' declared size ({zi.file_size}) exceeds {max_uncompressed_bytes} bytes"
                )

        members: dict[str, bytes] = {}
        total_uncompressed = 0
        total_compressed = 0
        for zi in infos:
            comp_size = max(1, int(zi.compress_size))
            total_compressed += comp_size
            chunks: list[bytes] = []
            member_size = 0
            try:
                with zf.open(zi, "r") as stream:
                    while True:
                        chunk = stream.read(65_536)
                        if not chunk:
                            break
                        member_size += len(chunk)
                        total_uncompressed += len(chunk)
                        if total_uncompressed > max_uncompressed_bytes:
                            raise BundleSecurityError(
                                f"ZIP bomb rejected: uncompressed bytes exceeded {max_uncompressed_bytes}"
                            )
                        if member_size > 1024 and (member_size / comp_size) > max_compression_ratio:
                            raise BundleSecurityError(
                                f"ZIP bomb rejected: member '{zi.filename}' compression ratio "
                                f"{member_size / comp_size:.1f}:1 exceeds {max_compression_ratio:.1f}:1"
                            )
                        chunks.append(chunk)
            except BundleSecurityError:
                raise
            except Exception as exc:
                raise BundleSecurityError(f"Corrupted ZIP member '{zi.filename}': {exc}") from None
            if member_size > 0 and (member_size / comp_size) > max_compression_ratio:
                raise BundleSecurityError(
                    f"ZIP bomb rejected: member '{zi.filename}' compression ratio "
                    f"{member_size / comp_size:.1f}:1 exceeds {max_compression_ratio:.1f}:1"
                )
            members[zi.filename] = b"".join(chunks)

        if total_uncompressed > 0 and (total_uncompressed / max(1, total_compressed)) > max_compression_ratio:
            raise BundleSecurityError(
                f"ZIP bomb rejected: aggregate compression ratio "
                f"{total_uncompressed / max(1, total_compressed):.1f}:1 exceeds {max_compression_ratio:.1f}:1"
            )

    for required_name in ("narrative.txt", "manifest.json", "signatures.json"):
        if required_name not in members:
            raise BundleSecurityError(f"ZIP bundle archive missing required member: {required_name}")
    return members


def write_bundle_zip(
    bundle: CompiledBundle,
    zip_path: Path,
    *,
    approval: SignedApproval | None = None,
    scitt_inclusion_proof: InclusionProof | None = None,
    scitt_cose_bytes: bytes | None = None,
    scitt_statement_bytes: bytes | None = None,
    scitt_quorum_bytes: bytes | None = None,
    witness_cosignatures: Sequence[WitnessCosignature | Mapping[str, Any]] | None = None,
) -> Path:
    """Write an immutable, bit-deterministic .zip Evidence Bundle ready for offline auditor verification."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    effective_scitt = scitt_inclusion_proof or bundle.scitt_inclusion_proof
    effective_cose = (
        scitt_cose_bytes
        or bundle.scitt_cose_bytes
        or (effective_scitt.cose_receipt_bytes if effective_scitt is not None else None)
    )
    effective_statement = scitt_statement_bytes or bundle.scitt_statement_bytes
    effective_quorum = scitt_quorum_bytes or bundle.scitt_quorum_bytes
    if witness_cosignatures is not None:
        if effective_scitt is None:
            raise BundleError("Cannot attach witness_cosignatures without a SCITT inclusion proof / SignedTreeHead")
        effective_quorum = build_bundle_quorum_bytes(
            bundle.bundle_id,
            bundle.payload_digest,
            effective_scitt.sth,
            witness_cosignatures,
        )
    members: dict[str, bytes] = {
        "narrative.txt": bundle.narrative_bytes,
        "manifest.json": bundle.manifest_bytes,
        "signatures.json": bundle.signatures_bytes,
        "audit_receipt.json": bundle.audit_receipt_bytes,
        "salts.json": bundle.salts_bytes,
    }
    if bundle.fincen_xml_bytes is not None:
        members["fincen_sar.xml"] = bundle.fincen_xml_bytes
    if bundle.policy_pack_bytes is not None:
        members["policy_pack.json"] = bundle.policy_pack_bytes
    if approval is not None:
        approval_doc = {
            "envelope": approval.envelope,
            "envelope_digest": approval.envelope_digest,
            "signature": approval.signature,
        }
        members["approval.json"] = canonical_json(approval_doc)
    if effective_scitt is not None:
        members["scitt_receipt.json"] = canonical_json(effective_scitt.to_dict())
    if effective_cose is not None:
        members["scitt_receipt.cose"] = effective_cose
    if effective_statement is not None:
        members["scitt_statement.cose"] = effective_statement
    if effective_quorum is not None:
        members["scitt_quorum.json"] = effective_quorum

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname in sorted(members):
            _write_deterministic_zip_member(zf, arcname, members[arcname])
    atomic_write_bytes(zip_path, buf.getvalue(), mode=0o644, fsync=True)
    return zip_path


def add_approval_to_bundle_zip(
    source_zip: Path,
    dest_zip: Path,
    reviewer_id: str,
    reviewer_signer: AnySigner,
    *,
    decision: str = "APPROVED",
    review_note: str = "",
    current_ledger_digest: str | None = None,
    require_distinct_signing_key: bool = True,
    compiler_public_key_pem: bytes | None = None,
) -> SignedApproval:
    """Read an existing hardened bundle .zip, sign an independent approval envelope, and write approved .zip."""
    members = read_hardened_bundle_zip(source_zip)
    narrative_bytes = members["narrative.txt"]
    manifest_bytes = members["manifest.json"]
    signatures_bytes = members["signatures.json"]
    receipt_bytes = members.get("audit_receipt.json", b"{}")
    salts_bytes = members.get("salts.json", b"{}")
    fincen_xml_bytes = members.get("fincen_sar.xml")
    scitt_bytes = members.get("scitt_receipt.json")
    scitt_cose_bytes = members.get("scitt_receipt.cose")
    scitt_statement_bytes = members.get("scitt_statement.cose")
    scitt_quorum_bytes = members.get("scitt_quorum.json")
    policy_pack_bytes = members.get("policy_pack.json")

    manifest = loads_strict_json(manifest_bytes)
    if canonical_json(manifest) != manifest_bytes:
        raise BundleError("Cannot approve bundle: manifest.json is not canonical RFC-8785")
    if decision == "APPROVED":
        case_hdr = manifest.get("case") if isinstance(manifest.get("case"), Mapping) else {}
        raw_open_cnt = case_hdr.get("unresolved_typed_hole_count")
        open_hole_ids = [
            str(h.get("hole_id") or "UNKNOWN")
            for h in (case_hdr.get("typed_holes") or [])
            if isinstance(h, Mapping) and not h.get("resolved_by")
        ]
        if (
            (isinstance(raw_open_cnt, int) and not isinstance(raw_open_cnt, bool) and raw_open_cnt > 0)
            or open_hole_ids
        ):
            hole_desc = ", ".join(sorted(open_hole_ids)) or f"{raw_open_cnt} open TypedHole(s)"
            raise BundleError(
                f"Cannot attach plain APPROVED signature while unresolved MLRO TypedHole(s) remain ({hole_desc}); "
                "use resolve_typed_holes_and_reseal() or "
                "`argus verify --bundle <in.zip> --approve-out <out.zip> --resolve-hole HOLE_ID=RATIONALE --compiler-key <pem>`"
            )
    signatures = loads_strict_json(signatures_bytes)
    if canonical_json(signatures) != signatures_bytes:
        raise BundleError("Cannot approve bundle: signatures.json is not canonical RFC-8785")
    audit_receipt = loads_strict_json(receipt_bytes)
    scitt_proof = InclusionProof.from_dict(loads_strict_json(scitt_bytes)) if scitt_bytes else None

    narrative_hash = sha256_hex(narrative_bytes)
    manifest_hash = sha256_hex(manifest_bytes)
    fincen_hash = sha256_hex(fincen_xml_bytes) if fincen_xml_bytes is not None else None
    payload_digest = compute_bundle_payload_digest(narrative_hash, manifest_hash, fincen_hash)
    if payload_digest != signatures.get("payload_digest"):
        raise BundleError("Cannot approve tampered bundle: payload_digest mismatch")
    expected_pack_sha = (manifest.get("policy") or {}).get("policy_pack_sha256") if isinstance(manifest.get("policy"), dict) else None
    if expected_pack_sha is not None and (policy_pack_bytes is None or sha256_hex(policy_pack_bytes) != expected_pack_sha):
        raise BundleError("Cannot approve tampered bundle: embedded policy_pack.json missing or digest mismatch")

    expected_field_root = str(signatures.get("field_merkle_root", ""))
    expected_total_fields = (
        int(signatures["total_committed_fields"])
        if isinstance(signatures.get("total_committed_fields"), int)
        and not isinstance(signatures.get("total_committed_fields"), bool)
        else None
    )
    if receipt_bytes != b"{}":
        rcpt_body = {k: v for k, v in audit_receipt.items() if k not in ("receipt_digest", "receipt_signature")}
        if (
            canonical_json(audit_receipt) != receipt_bytes
            or audit_receipt.get("payload_digest") != payload_digest
            or audit_receipt.get("receipt_digest") != canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
            or (expected_field_root and audit_receipt.get("field_merkle_root") != expected_field_root)
            or (expected_total_fields is not None and audit_receipt.get("total_committed_fields") != expected_total_fields)
        ):
            raise BundleError("Cannot approve tampered bundle: audit_receipt.json integrity check failed")

    if salts_bytes != b"{}":
        try:
            claim_tree = SaltedClaimTree.from_salts_dict(loads_strict_json(salts_bytes))
        except Exception as exc:
            raise BundleError(f"Cannot approve tampered bundle: malformed salts.json ({exc})") from None
        ok_salts, salts_errs = verify_salted_claim_tree(
            claim_tree,
            expected_field_root=expected_field_root or None,
            expected_total_fields=expected_total_fields,
        )
        if not ok_salts:
            raise BundleError(f"Cannot approve tampered bundle: salts.json integrity failed ({'; '.join(salts_errs)})")
        expected_sd = _build_expected_sd_claims(str(signatures["bundle_id"]), manifest, payload_digest)
        actual_sd = {lf.field_name: lf.value for lf in claim_tree.leaves}
        if actual_sd != expected_sd:
            raise BundleError("Cannot approve tampered bundle: salts.json claims diverge from manifest.json")
    else:
        claim_tree = SaltedClaimTree(field_merkle_root=expected_field_root, leaves=[])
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
        policy_pack_bytes=policy_pack_bytes,
        scitt_cose_bytes=scitt_cose_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        _compiler_spki_components=(
            _pem_spki_components(compiler_public_key_pem)
            if compiler_public_key_pem is not None
            else frozenset()
        ),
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
    write_bundle_zip(
        reconstructed,
        dest_zip,
        approval=approval,
        scitt_inclusion_proof=scitt_proof,
        scitt_cose_bytes=scitt_cose_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        scitt_quorum_bytes=scitt_quorum_bytes,
    )
    return approval


_UNRESOLVED_HOLE_GATE_PREFIX = "Independent MLRO/BSA reviewer approval envelope is mandatory: bundle carries"


def resolve_typed_holes_and_reseal(
    source_zip: Path,
    dest_zip: Path,
    *,
    hole_resolutions: Mapping[str, str],
    reviewer_id: str,
    reviewer_signer: AnySigner,
    compiler_signer: AnySigner,
    compiler_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    witness_cosignatures: Sequence[WitnessCosignature | Mapping[str, Any]] | None = None,
    review_note: str = "",
    policy_pack: BankPolicyPack | None = None,
    transparency_log: TransparencyLog | None = None,
    institution: FilingInstitutionConfig | None = None,
    include_fincen_xml: bool = True,
    require_distinct_signing_key: bool = True,
    allow_exact_policy_fallback: bool = True,
    compiled_at_utc: str | None = None,
    reviewed_at_utc: str | None = None,
    on_salts_sealed: Callable[[str, bytes], None] | None = None,
    salt_seed: bytes | None = None,
    salt_recovery_provider: Callable[[str, Mapping[str, Any]], Mapping[str, str] | None] | None = None,
    deduplicate_scitt_leaf: bool = False,
    trust_root: InstitutionalTrustRoot | None = None,
    governance_root_public_key_pem: bytes | None = None,
    trust_evaluation_time_utc: str | None = None,
) -> tuple[CompiledBundle, SignedApproval]:
    """Independently resolve open MLRO TypedHoles on an `MLRO_HOLE_OPEN` bundle and re-seal as `rev + 1`.

    Preserves audit-trail immutability: verifies the source archive, enforces EU AI Act Art. 14
    contributor & signing-key independence, preserves embedded `pi_TRACE` monotonic session state,
    binds MLRO resolutions onto the open holes, increments `revision_number + 1`, pins
    `parent_bundle_digest`, re-verifies all claims and prose grounding, releases `fincen_sar.xml`
    (for `SAR_ESCALATION_DRAFT`), and attaches `SignedApproval`.
    """
    if not reviewer_id or not reviewer_id.strip():
        raise BundleError("reviewer_id is required to resolve TypedHoles")
    norm_reviewer_id = reviewer_id.strip()
    if not hole_resolutions:
        raise BundleError("hole_resolutions must supply at least one {hole_id: rationale} entry")

    members = read_hardened_bundle_zip(source_zip)
    eff_comp_pub = compiler_public_key_pem or compiler_signer.public_key_pem()
    prior_audit = verify_bundle_files(
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        approval_bytes=members.get("approval.json"),
        audit_receipt_bytes=members.get("audit_receipt.json"),
        scitt_receipt_bytes=members.get("scitt_receipt.json"),
        scitt_cose_bytes=members.get("scitt_receipt.cose"),
        scitt_statement_bytes=members.get("scitt_statement.cose"),
        scitt_quorum_bytes=members.get("scitt_quorum.json"),
        policy_pack_bytes=members.get("policy_pack.json"),
        salts_bytes=members.get("salts.json"),
        compiler_public_key_pem=eff_comp_pub,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        allow_exact_policy_fallback=allow_exact_policy_fallback,
        trust_root=trust_root,
        governance_root_public_key_pem=governance_root_public_key_pem,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
        policy_pack=policy_pack,
        require_approval=False,
        require_scitt=False,
        require_embedded_policy_file=True,
    )
    blocking_errors = [
        err for err in prior_audit.errors if not err.startswith(_UNRESOLVED_HOLE_GATE_PREFIX)
    ]
    if blocking_errors or prior_audit.compiler_signature_status != "VERIFIED" or prior_audit.claim_verification_status != "VERIFIED":
        raise BundleError(
            f"Refusing to resolve TypedHoles on invalid/tampered source bundle: {blocking_errors or prior_audit.errors}"
        )

    manifest = loads_strict_json(members["manifest.json"])
    signatures = loads_strict_json(members["signatures.json"])
    case_meta = manifest.get("case") or {}
    contributors = {
        str(c).strip()
        for c in (case_meta.get("material_contributors") or [])
        if isinstance(c, str) and c.strip()
    }
    if norm_reviewer_id in contributors:
        raise ReviewerIndependenceError(
            f"Independent MLRO hole resolution denied: reviewer '{norm_reviewer_id}' is listed in material_contributors"
        )
    forbidden_kids = _sig_dict_key_ids(signatures.get("compiler_signature")) | _signer_key_ids(compiler_signer)
    comp_spki = _pem_spki_components(eff_comp_pub) | _pem_spki_components(compiler_signer.public_key_pem())
    rev_spki = _pem_spki_components(reviewer_signer.public_key_pem())
    if require_distinct_signing_key and (
        (forbidden_kids & _signer_key_ids(reviewer_signer)) or (comp_spki & rev_spki)
    ):
        raise ReviewerIndependenceError(
            "Independent MLRO hole resolution denied: reviewer signing key must be distinct from compiler signing key"
        )

    raw_holes = case_meta.get("typed_holes") or []
    existing_holes = [TypedHole.model_validate(h) for h in raw_holes]
    existing_ids = {h.hole_id for h in existing_holes}
    unknown_ids = sorted(set(hole_resolutions) - existing_ids)
    if unknown_ids:
        raise BundleError(f"Unknown TypedHole ID(s) in hole_resolutions: {unknown_ids}")

    updated_holes: list[TypedHole] = []
    for hole in existing_holes:
        if hole.hole_id in hole_resolutions:
            if hole.is_resolved:
                raise BundleError(f"TypedHole '{hole.hole_id}' is already resolved by '{hole.resolved_by}'")
            rationale = str(hole_resolutions[hole.hole_id]).strip()
            updated_holes.append(hole.resolve(approver_id=norm_reviewer_id, rationale=rationale))
        else:
            updated_holes.append(hole)

    remaining_open = [h.hole_id for h in updated_holes if not h.is_resolved]
    if remaining_open:
        raise BundleError(
            f"Cannot re-seal as VERIFIED_MLRO_APPROVED while TypedHole(s) remain unresolved: {remaining_open}"
        )

    ledger_hdr = manifest.get("ledger") or {}
    snap = ledger_hdr.get("snapshot") if isinstance(ledger_hdr, dict) else None
    if not isinstance(snap, dict) or "transactions" not in snap:
        raise BundleError("Source bundle manifest does not contain an embedded full ledger snapshot")
    reconstructed_prov: dict[tuple[str, str], RecordProvenance] = {}
    for rec in manifest.get("cited_records") or []:
        if isinstance(rec, Mapping) and isinstance(rec.get("kind"), str) and isinstance(rec.get("external_id"), str):
            reconstructed_prov[(rec["kind"], rec["external_id"])] = RecordProvenance(
                source_file_id=str(rec.get("source_file_id") or f"inline-{rec['kind']}"),
                row_number=int(rec.get("row_number") or 0),
                record_digest=str(rec.get("digest") or ""),
            )
    source_files_meta = [
        SourceFileMeta(**sf)
        for sf in (snap.get("source_files") or manifest.get("source_files") or [])
    ]
    embedded_ledger = CanonicalLedger.build(
        namespace=str(ledger_hdr.get("namespace", "embedded")),
        entities=snap.get("entities") or [],
        accounts=snap.get("accounts") or [],
        relationships=snap.get("relationships") or [],
        transactions=snap.get("transactions") or [],
        source_files=source_files_meta,
        provenance=reconstructed_prov or None,
        validate_references=False,
    )
    embedded_ledger.reconciliation = ledger_hdr.get("reconciliation") or embedded_ledger.reconciliation
    if embedded_ledger.ledger_digest() != ledger_hdr.get("ledger_digest"):
        raise BundleError("Reconstructed source ledger digest mismatch during TypedHole re-sealing")

    eff_pack = policy_pack
    if eff_pack is None and members.get("policy_pack.json") is not None:
        eff_pack = BankPolicyPack.model_validate(loads_strict_json(members["policy_pack.json"]))
    manifest_pol = manifest.get("policy")
    if isinstance(manifest_pol, Mapping):
        if eff_pack is None:
            raise BundleError(
                "Policy-pack stripping denied: source bundle pins a BankPolicyPack but policy_pack.json is missing"
            )
        pinned_p_digest = manifest_pol.get("policy_digest")
        if pinned_p_digest and eff_pack.policy_digest() != pinned_p_digest:
            raise BundleError(
                f"BankPolicyPack digest mismatch during TypedHole re-sealing "
                f"({eff_pack.policy_digest()} != {pinned_p_digest})"
            )
    raw_agent_trace = case_meta.get("agent_trace")
    embedded_trace: AgentInvestigationTrace | None = None
    if raw_agent_trace is not None:
        if not isinstance(raw_agent_trace, Mapping):
            raise BundleError("Malformed source bundle manifest.case.agent_trace during TypedHole re-sealing")
        embedded_trace = AgentInvestigationTrace.from_dict(raw_agent_trace)

    cutoff_utc = ledger_hdr.get("knowledge_cutoff_utc") if isinstance(ledger_hdr, dict) else None
    ver_policy = (
        VerificationPolicy(
            bank_policy_pack=eff_pack,
            allow_exact_policy_fallback=allow_exact_policy_fallback,
            knowledge_cutoff_utc=str(cutoff_utc) if cutoff_utc is not None else None,
            agent_trace=embedded_trace,
            agent_trace_public_key_pem=agent_trace_public_key_pem,
        )
        if (eff_pack is not None or cutoff_utc is not None or embedded_trace is not None)
        else None
    )

    prior_rev_raw = case_meta.get("revision_number", 1)
    prior_rev = int(prior_rev_raw) if isinstance(prior_rev_raw, int) and not isinstance(prior_rev_raw, bool) else 1
    prior_payload_digest = str(signatures.get("payload_digest") or prior_audit.payload_digest)

    raw_claim_ir = manifest.get("claim_ir")
    if isinstance(raw_claim_ir, Mapping):
        prior_ir = ClaimIR.model_validate(raw_claim_ir)
        updated_ir = prior_ir.model_copy(update={"typed_holes": tuple(updated_holes)})
        effective_ledger_for_ir = (
            embedded_ledger.as_of(str(cutoff_utc)) if cutoff_utc is not None else embedded_ledger
        )
        deleg_obj_rev = (
            AgentDelegation.model_validate(case_meta["agent_delegation"])
            if case_meta.get("agent_delegation") is not None
            else None
        )
        from .proposer import AnalystInterpretation

        interp_objs = [
            AnalystInterpretation.model_validate(it)
            for it in (manifest.get("analyst_interpretations") or [])
        ]
        updated_proposal, _ = compile_claim_ir_to_proposal(
            updated_ir,
            effective_ledger_for_ir,
            disposition=manifest["disposition"],
            classification=manifest["classification"],
            typologies=list(case_meta.get("typologies") or []),
            proposer_model=str(case_meta.get("proposer_model", "unknown")),
            proposer_prompt_digest=case_meta.get("proposer_prompt_digest"),
            contributors=sorted(contributors),
            declared_window_start_utc=case_meta.get("declared_window_start_utc"),
            declared_window_end_utc=case_meta.get("declared_window_end_utc"),
            interpretations=interp_objs,
            agent_delegation=deleg_obj_rev,
            revision_number=prior_rev + 1,
            parent_bundle_digest=prior_payload_digest,
        )
    else:
        updated_proposal = ProposedInvestigation.model_validate({
            "case_id": case_meta["case_id"],
            "subject_id": case_meta["subject_id"],
            "disposition": manifest["disposition"],
            "classification": manifest["classification"],
            "typologies": case_meta.get("typologies") or [],
            "proposer_model": case_meta.get("proposer_model", "unknown"),
            "proposer_prompt_digest": case_meta.get("proposer_prompt_digest"),
            "declared_window_start_utc": case_meta.get("declared_window_start_utc"),
            "declared_window_end_utc": case_meta.get("declared_window_end_utc"),
            "excluded_event_explanations": case_meta.get("excluded_event_explanations") or {},
            "structured_exclusions": case_meta.get("structured_exclusions") or [],
            "typed_holes": [h.model_dump() for h in updated_holes],
            "cited_event_ids": manifest.get("cited_event_ids") or [],
            "cited_entity_ids": manifest.get("cited_entity_ids") or [],
            "cited_account_ids": manifest.get("cited_account_ids") or [],
            "factual_claims": manifest.get("factual_claims") or [],
            "sections": manifest.get("sections"),
            "interpretations": manifest.get("analyst_interpretations") or [],
            "contributors": sorted(contributors),
            "agent_delegation": case_meta.get("agent_delegation"),
            "revision_number": prior_rev + 1,
            "parent_bundle_digest": prior_payload_digest,
        })

    reseal_policy = (
        replace(ver_policy, authenticated_mlro_reviewer_id=reviewer_id)
        if ver_policy is not None
        else VerificationPolicy(authenticated_mlro_reviewer_id=reviewer_id)
    )
    resealed = compile_signed_bundle(
        updated_proposal,
        embedded_ledger,
        compiler_signer,
        policy=reseal_policy,
        agent_trace=embedded_trace,
        include_fincen_xml=include_fincen_xml,
        institution=institution,
        transparency_log=transparency_log,
        witness_cosignatures=witness_cosignatures,
        compiled_at_utc=compiled_at_utc,
        on_salts_sealed=on_salts_sealed,
        salt_seed=salt_seed,
        salt_recovery_provider=salt_recovery_provider,
        deduplicate_scitt_leaf=deduplicate_scitt_leaf,
        supersedes_bundle_id=str(signatures.get("bundle_id") or "") or None,
    )
    eff_note = review_note.strip() or (
        f"Independently resolved {len(hole_resolutions)} MLRO TypedHole(s): "
        + ", ".join(sorted(hole_resolutions))
    )
    approval = sign_approval_envelope(
        resealed,
        reviewer_id,
        reviewer_signer,
        decision="APPROVED",
        review_note=eff_note,
        require_distinct_signing_key=require_distinct_signing_key,
        reviewed_at_utc=reviewed_at_utc,
    )
    write_bundle_zip(resealed, dest_zip, approval=approval)
    return resealed, approval


@dataclass
class _BundleAuditState:
    """Mutable offline verification state accumulated across verify_bundle_files stages."""

    computed_payload_digest: str
    manifest: dict[str, Any]
    signatures: dict[str, Any]
    ledger_digest: str
    manifest_policy_digest: str | None
    field_merkle_root: str
    classification: str
    disposition: str
    errors: list[str] = field(default_factory=list)
    policy_status: str = "NOT_PINNED"
    embedded_policy_pack: BankPolicyPack | None = None
    receipt_doc_parsed: dict[str, Any] | None = None
    manifest_sql_digest: str | None = None
    sql_proof_status: str = "NOT_PINNED"
    embedded_sql_cert_obj: SQLCompletenessCertificate | None = None
    scitt_status: str = "NOT_SUPPLIED"
    verified_scitt_sth: SignedTreeHead | None = None
    verified_cose_meta: tuple[str | None, int, int] | None = None
    verified_cose_root_hash: str | None = None
    trusted_scitt_timestamp_utc: str | None = None
    scitt_timestamp_skew_seconds: int = 0
    resolved_log_public_key_pem: bytes | None = None
    witness_quorum_status: str = "NOT_PINNED"
    witness_cosignature_count: int = 0
    compiler_sig_status: str = "FAILED"
    compiler_principal_id: str | None = None
    resolved_compiler_public_key_pem: bytes | None = None
    reviewer_sig_status: str = "NOT_SUPPLIED"
    verified_reviewer_id: str | None = None
    claim_status: str = "FAILED"
    claims_checked: int = 0
    rechecked_totals: dict[str, str] | None = None
    settlement_anchor_digest: str | None = None
    settlement_anchor_status: str = "NOT_PINNED"
    intake_mapping_digest: str | None = None
    intake_mapping_status: str = "NOT_PINNED"
    verified_ingestion_contract: str = "LEGACY_UNTRUSTED_PROSE_V1"
    verified_claim_ir_digest: str | None = None
    claim_ir_status: str = "NOT_PINNED"
    agent_trace_digest: str | None = None
    agent_trace_status: str = "NOT_PINNED"
    fincen_status: str = "NOT_INCLUDED"
    provenance_status: str = "NOT_CHECKED_ORIGINAL_FILES_NOT_SUPPLIED"
    provenance_checked: int = 0
    supersession_status: str = "NOT_CHECKED"
    superseded_by_bundle_id: str | None = None


def _resolve_manifest_unresolved_hole_count(
    manifest: Mapping[str, Any],
    errors: list[str],
    *,
    record_error: bool = True,
) -> int:
    case_meta_hdr = manifest.get("case") or {}
    raw_hole_cnt = case_meta_hdr.get("unresolved_typed_hole_count")
    if raw_hole_cnt is not None and (isinstance(raw_hole_cnt, bool) or not isinstance(raw_hole_cnt, int) or raw_hole_cnt < 0):
        if record_error:
            errors.append(f"Manifest unresolved_typed_hole_count must be a non-negative integer, got {raw_hole_cnt!r}")
        return 1
    cnt = int(raw_hole_cnt or 0)
    if cnt == 0:
        cnt = sum(
            1 for h in (case_meta_hdr.get("typed_holes") or [])
            if isinstance(h, dict) and not h.get("resolved_by")
        )
    return cnt


def _verify_bundle_receipt_salts_and_policy(
    state: _BundleAuditState,
    *,
    narrative_hash: str,
    fincen_hash: str | None,
    audit_receipt_bytes: bytes | None,
    salts_bytes: bytes | None,
    policy_pack_bytes: bytes | None,
    policy_pack: BankPolicyPack | None,
    expected_policy_digest: str | None,
    require_embedded_policy_file: bool,
) -> None:
    """Stage 1: Core manifest/signatures bindings, audit_receipt structure, salts Merkle tree & policy pack."""
    manifest = state.manifest
    signatures = state.signatures
    errors = state.errors

    if manifest.get("narrative_sha256") != narrative_hash:
        errors.append("Manifest narrative_sha256 does not match narrative.txt bytes")
    if manifest.get("fincen_xml_sha256") != fincen_hash:
        errors.append("Manifest fincen_xml_sha256 does not match fincen_sar.xml presence/bytes")
    if signatures.get("payload_digest") != state.computed_payload_digest:
        errors.append("signatures.json payload_digest does not match recomputed bundle digest")
    if "policy_digest" in signatures and signatures.get("policy_digest") != state.manifest_policy_digest:
        errors.append("signatures.json policy_digest does not match manifest policy_digest")
    if manifest.get("filing_status") != "REVIEW_PACKAGE_NOT_FILED":
        errors.append("Manifest missing explicit REVIEW_PACKAGE_NOT_FILED status")

    state.policy_status = "PINNED_NOT_RECHECKED" if state.manifest_policy_digest else "NOT_PINNED"
    manifest_policy_obj = manifest.get("policy") if isinstance(manifest.get("policy"), dict) else None
    pinned_policy_pack_sha = (
        str(manifest_policy_obj["policy_pack_sha256"])
        if manifest_policy_obj is not None and manifest_policy_obj.get("policy_pack_sha256")
        else None
    )
    if "policy_pack_sha256" in signatures and signatures.get("policy_pack_sha256") != pinned_policy_pack_sha:
        state.policy_status = "FAILED"
        errors.append("signatures.json policy_pack_sha256 does not match manifest policy metadata")

    expected_total_fields = (
        int(signatures["total_committed_fields"])
        if isinstance(signatures.get("total_committed_fields"), int)
        and not isinstance(signatures.get("total_committed_fields"), bool)
        else None
    )
    manifest_hole_cnt = _resolve_manifest_unresolved_hole_count(manifest, errors, record_error=False)
    if audit_receipt_bytes is not None:
        try:
            _rcpt_check = loads_strict_json(audit_receipt_bytes)
            if not isinstance(_rcpt_check, dict):
                raise ValueError("audit_receipt.json must decode to a JSON object")
            state.receipt_doc_parsed = _rcpt_check
            if canonical_json(_rcpt_check) != audit_receipt_bytes:
                errors.append("audit_receipt.json bytes are not canonical RFC-8785")
            if "policy_digest" in _rcpt_check and _rcpt_check.get("policy_digest") != state.manifest_policy_digest:
                state.policy_status = "FAILED"
                errors.append("audit_receipt.json policy_digest does not match manifest policy_digest")
            if _rcpt_check.get("payload_digest") != state.computed_payload_digest:
                errors.append("audit_receipt.json payload_digest does not match bundle payload_digest")
            if _rcpt_check.get("ledger_digest") != state.ledger_digest:
                errors.append("audit_receipt.json ledger_digest does not match manifest ledger_digest")
            if state.field_merkle_root and _rcpt_check.get("field_merkle_root") != state.field_merkle_root:
                errors.append("audit_receipt.json field_merkle_root does not match signatures.json")
            rcpt_total_fields = _rcpt_check.get("total_committed_fields")
            if expected_total_fields is not None:
                if type(rcpt_total_fields) is not int or rcpt_total_fields != expected_total_fields:
                    errors.append("audit_receipt.json total_committed_fields does not match signatures.json")
            elif rcpt_total_fields is not None and (type(rcpt_total_fields) is not int or rcpt_total_fields < 1):
                errors.append("audit_receipt.json total_committed_fields must be a positive integer")
            # Zero-tipping-off hole count binding check (M292 target)
            if "unresolved_typed_hole_count" in _rcpt_check:
                rcpt_holes = _rcpt_check.get("unresolved_typed_hole_count")
                if type(rcpt_holes) is not int or rcpt_holes < 0 or rcpt_holes != manifest_hole_cnt:
                    errors.append(
                        f"audit_receipt.json unresolved_typed_hole_count ({rcpt_holes!r}) does not match "
                        f"manifest unresolved_typed_hole_count ({manifest_hole_cnt})"
                    )
            # Zero-PII revision lineage binding check (M322 target)
            _raw_case_lin = manifest.get("case")
            _case_lin: Mapping[str, Any] = _raw_case_lin if isinstance(_raw_case_lin, Mapping) else {}
            if "revision_number" in _rcpt_check:
                rcpt_rev = _rcpt_check.get("revision_number")
                man_rev = _case_lin.get("revision_number", 1)
                if type(rcpt_rev) is not int or rcpt_rev < 1 or rcpt_rev != man_rev:
                    errors.append(
                        f"audit_receipt.json revision_number ({rcpt_rev!r}) does not match manifest ({man_rev!r})"
                    )
            if "parent_bundle_digest" in _rcpt_check:
                rcpt_parent = _rcpt_check.get("parent_bundle_digest")
                man_parent = _case_lin.get("parent_bundle_digest")
                if rcpt_parent != man_parent:
                    errors.append(
                        f"audit_receipt.json parent_bundle_digest ({rcpt_parent!r}) does not match manifest ({man_parent!r})"
                    )
            rcpt_body = {
                k: v for k, v in _rcpt_check.items() if k not in ("receipt_digest", "receipt_signature")
            }
            recomputed_rcpt_digest = canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
            if _rcpt_check.get("receipt_digest") != recomputed_rcpt_digest:
                errors.append("audit_receipt.json receipt_digest does not match canonical receipt body")
        except Exception as exc:
            errors.append(f"Malformed audit_receipt.json: {exc}")

    if salts_bytes is not None and salts_bytes != b"{}":
        try:
            salts_obj = loads_strict_json(salts_bytes)
            salts_tree = SaltedClaimTree.from_salts_dict(salts_obj)
            ok_salts, salts_errs = verify_salted_claim_tree(
                salts_tree,
                expected_field_root=state.field_merkle_root or None,
                expected_total_fields=expected_total_fields,
            )
            if not ok_salts:
                for se in salts_errs:
                    errors.append(f"Sealed salts.json integrity check failed: {se}")
            else:
                expected_sd = _build_expected_sd_claims(
                    str(signatures.get("bundle_id", "")),
                    manifest,
                    state.computed_payload_digest,
                )
                actual_sd = {lf.field_name: lf.value for lf in salts_tree.leaves}
                if actual_sd != expected_sd:
                    errors.append(
                        "Sealed salts.json committed field values diverge from manifest.json (commitment bait-and-switch rejected)"
                    )
        except Exception as exc:
            errors.append(f"Malformed sealed salts.json: {exc}")

    if policy_pack_bytes is not None:
        if pinned_policy_pack_sha is None:
            state.policy_status = "FAILED"
            errors.append("Unpinned policy_pack.json present in bundle without manifest policy_pack_sha256")
        else:
            try:
                raw_pack_obj = loads_strict_json(policy_pack_bytes)
                if canonical_json(raw_pack_obj) != policy_pack_bytes:
                    state.policy_status = "FAILED"
                    errors.append("Embedded policy_pack.json bytes are not canonical RFC-8785")
                if sha256_hex(policy_pack_bytes) != pinned_policy_pack_sha:
                    state.policy_status = "FAILED"
                    errors.append("Embedded policy_pack.json SHA-256 does not match manifest policy_pack_sha256")
                parsed_emb_pack = BankPolicyPack.model_validate(raw_pack_obj)
                if state.manifest_policy_digest is None or parsed_emb_pack.policy_digest() != state.manifest_policy_digest:
                    state.policy_status = "FAILED"
                    errors.append(
                        f"Embedded policy_pack.json policy_digest ({parsed_emb_pack.policy_digest()}) "
                        f"does not match manifest policy_digest ({state.manifest_policy_digest})"
                    )
                else:
                    state.embedded_policy_pack = parsed_emb_pack
            except Exception as exc:
                state.policy_status = "FAILED"
                errors.append(f"Malformed embedded policy_pack.json: {exc}")
    elif require_embedded_policy_file and pinned_policy_pack_sha is not None and policy_pack is None:
        state.policy_status = "FAILED"
        errors.append("Manifest pins policy_pack_sha256, but policy_pack.json is missing from .zip bundle")

    if expected_policy_digest is not None:
        if state.manifest_policy_digest != expected_policy_digest:
            state.policy_status = "FAILED"
            errors.append(
                f"Bundle policy_digest ({state.manifest_policy_digest}) does not match expected policy_digest ({expected_policy_digest})"
            )
        elif state.policy_status != "FAILED":
            state.policy_status = "VERIFIED"

    if policy_pack is not None:
        supplied_policy_digest = policy_pack.policy_digest()
        if state.manifest_policy_digest is None:
            state.policy_status = "FAILED"
            errors.append("Bundle has no pinned policy_digest, but offline verification required a BankPolicyPack")
        elif state.manifest_policy_digest != supplied_policy_digest:
            state.policy_status = "FAILED"
            errors.append(
                f"Bundle policy_digest ({state.manifest_policy_digest}) does not match supplied BankPolicyPack digest ({supplied_policy_digest})"
            )


def _verify_bundle_scitt_and_quorum(
    state: _BundleAuditState,
    *,
    audit_receipt_bytes: bytes | None,
    scitt_receipt_bytes: bytes | None,
    scitt_cose_bytes: bytes | None,
    scitt_statement_bytes: bytes | None,
    scitt_quorum_bytes: bytes | None,
    log_public_key_pem: bytes | None,
    expected_log_id: str | None,
    witness_quorum_policy: WitnessQuorumPolicy | None,
    require_scitt: bool,
    require_witness_quorum: bool,
    trust_root: InstitutionalTrustRoot | None,
    trust_evaluation_time_utc: str | None,
) -> None:
    """Stage 2: IETF SCITT (RFC 9942 COSE + JSON) & C2SP witness quorum; establishes trusted T_SCITT."""
    errors = state.errors
    eff_cose_bytes = scitt_cose_bytes
    eff_json_scitt_bytes = scitt_receipt_bytes
    if eff_cose_bytes is None and eff_json_scitt_bytes is not None and eff_json_scitt_bytes[:1] == b"\xd2":
        eff_cose_bytes = eff_json_scitt_bytes
        eff_json_scitt_bytes = None

    eff_log_pub = log_public_key_pem
    parsed_json_inc: InclusionProof | None = None
    if eff_json_scitt_bytes is not None:
        try:
            parsed_json_inc = InclusionProof.from_dict(loads_strict_json(eff_json_scitt_bytes))
        except Exception:
            parsed_json_inc = None

    cose_meta_full = (
        extract_cose_scitt_receipt_metadata(eff_cose_bytes)
        if eff_cose_bytes is not None
        else None
    )
    preview_q_sth: SignedTreeHead | None = None
    preview_q_cosigs: list[WitnessCosignature] = []
    if scitt_quorum_bytes is not None:
        try:
            _q_pre = loads_strict_json(scitt_quorum_bytes)
            if isinstance(_q_pre, Mapping) and isinstance(_q_pre.get("sth"), Mapping):
                preview_q_sth = SignedTreeHead.from_dict(_q_pre["sth"])
            if isinstance(_q_pre, Mapping) and isinstance(_q_pre.get("witness_cosignatures"), list):
                preview_q_cosigs = [WitnessCosignature.from_dict(c) for c in _q_pre["witness_cosignatures"]]
        except Exception:
            preview_q_sth = None
            preview_q_cosigs = []

    # Resolve SCITT_LOG key from InstitutionalTrustRoot when needed (supporting multi-key COSE-only rotation
    # and witness-quorum pre-revocation archival survival without breaking non-revoked Year 2-10 audits).
    if eff_log_pub is None and trust_root is not None and (
        eff_cose_bytes is not None or eff_json_scitt_bytes is not None or scitt_statement_bytes is not None or scitt_quorum_bytes is not None
    ):
        hint_log_kid: str | None = None
        if parsed_json_inc is not None:
            hint_log_kid = parsed_json_inc.sth.key_id
        elif cose_meta_full is not None and isinstance(cose_meta_full.get("kid"), str):
            hint_log_kid = str(cose_meta_full["kid"])
        elif preview_q_sth is not None:
            hint_log_kid = preview_q_sth.key_id

        hint_log_ts: str | None = None
        cose_ts_only = False
        if parsed_json_inc is not None:
            hint_log_ts = parsed_json_inc.sth.timestamp_utc
        elif cose_meta_full is not None and isinstance(cose_meta_full.get("timestamp_utc"), str):
            hint_log_ts = str(cose_meta_full["timestamp_utc"])
            cose_ts_only = True
        elif preview_q_sth is not None:
            hint_log_ts = preview_q_sth.timestamp_utc

        trusted_witness_ts: str | None = None
        cand_log_rec = (
            trust_root.record_for_key_id(hint_log_kid)
            if hint_log_kid
            else (
                trust_root.records_for_role("SCITT_LOG")[0]
                if len(trust_root.records_for_role("SCITT_LOG")) == 1
                else None
            )
        )
        if (
            cand_log_rec is not None
            and cand_log_rec.revoked_at_utc is not None
            and preview_q_sth is not None
            and preview_q_cosigs
            and witness_quorum_policy is not None
            and state.receipt_doc_parsed is not None
        ):
            # Require cryptographic Merkle-root inclusion binding audit_receipt.json into preview_q_sth.root_hash
            # BEFORE allowing witness cosignatures on preview_q_sth to rescue a revoked SCITT_LOG key.
            pre_leaf = canonical_json(state.receipt_doc_parsed)
            pre_root_bound = False
            if parsed_json_inc is not None and parsed_json_inc.sth.root_hash == preview_q_sth.root_hash:
                ok_pre_inc, _ = verify_inclusion_proof(
                    pre_leaf, parsed_json_inc, cand_log_rec.public_key_bytes()
                )
                pre_root_bound = ok_pre_inc
            elif eff_cose_bytes is not None:
                cose_pre_root = compute_cose_inclusion_root_hex(pre_leaf, eff_cose_bytes)
                if cose_pre_root is not None and cose_pre_root == preview_q_sth.root_hash:
                    ok_pre_cose, _ = verify_cose_inclusion_receipt(
                        pre_leaf,
                        eff_cose_bytes,
                        cand_log_rec.public_key_bytes(),
                        expected_log_id=expected_log_id,
                    )
                    pre_root_bound = ok_pre_cose
            if pre_root_bound:
                ok_wq_pre, wq_ver_ids, _ = verify_witness_quorum(
                    preview_q_sth,
                    preview_q_cosigs,
                    witness_quorum_policy,
                    log_public_key_pem=cand_log_rec.public_key_bytes(),
                )
                if ok_wq_pre and wq_ver_ids:
                    ver_id_set = set(wq_ver_ids)
                    verified_cosig_objs = [c for c in preview_q_cosigs if c.witness_id in ver_id_set]
                    witness_roles_ok = True
                    for vc in verified_cosig_objs:
                        vc_kid = vc.signature.get("key_id") if isinstance(vc.signature, Mapping) else None
                        w_ts = datetime.fromtimestamp(vc.cosigned_at_unix, tz=UTC).isoformat()
                        if trust_root.records_for_role("WITNESS") or (vc_kid and trust_root.record_for_key_id(str(vc_kid)) is not None):
                            _, w_ver = trust_root.resolve_key_for_role(
                                "WITNESS",
                                key_id=str(vc_kid) if vc_kid else None,
                                trusted_scitt_timestamp_utc=w_ts,
                                evaluation_time_utc=trust_evaluation_time_utc,
                            )
                            if not w_ver.verified:
                                witness_roles_ok = False
                                break
                    if witness_roles_ok and verified_cosig_objs:
                        trusted_witness_ts = datetime.fromtimestamp(
                            max(c.cosigned_at_unix for c in verified_cosig_objs), tz=UTC
                        ).isoformat()

        log_rec, log_ver = trust_root.resolve_key_for_role(
            "SCITT_LOG",
            key_id=hint_log_kid,
            trusted_scitt_timestamp_utc=hint_log_ts,
            trusted_witness_timestamp_utc=trusted_witness_ts,
            evaluation_time_utc=trust_evaluation_time_utc,
            clock_skew_tolerance_seconds=1 if cose_ts_only else 0,
        )
        if log_ver.verified and log_rec is not None:
            eff_log_pub = log_rec.public_key_bytes()
        else:
            errors.append(
                f"InstitutionalTrustRoot rejected SCITT_LOG key [{log_ver.code}]: {log_ver.detail or 'unauthorized'}"
            )
    state.resolved_log_public_key_pem = eff_log_pub

    if eff_cose_bytes is None and eff_json_scitt_bytes is None and scitt_statement_bytes is None:
        if require_scitt:
            state.scitt_status = "MISSING"
            errors.append("SCITT Transparency Log inclusion receipt is required but missing")
    else:
        if audit_receipt_bytes is None or state.receipt_doc_parsed is None:
            state.scitt_status = "FAILED"
            errors.append("SCITT receipt supplied without valid audit_receipt.json leaf bytes")
        elif eff_log_pub is None:
            state.scitt_status = "NOT_VERIFIED_LOG_KEY_NOT_SUPPLIED"
            if require_scitt:
                errors.append("Transparency log public key required to verify SCITT receipt")
        else:
            scitt_ok = True
            if state.receipt_doc_parsed.get("payload_digest") != state.computed_payload_digest:
                scitt_ok = False
                errors.append("audit_receipt.json payload_digest does not match bundle payload_digest")
            if state.field_merkle_root and state.receipt_doc_parsed.get("field_merkle_root") != state.field_merkle_root:
                scitt_ok = False
                errors.append("audit_receipt.json field_merkle_root does not match signatures.json")
            leaf_canonical = canonical_json(state.receipt_doc_parsed)
            cose_meta: tuple[str | None, int, int] | None = None
            if scitt_ok and eff_cose_bytes is not None:
                ok_cose, err_cose = verify_cose_inclusion_receipt(
                    leaf_canonical,
                    eff_cose_bytes,
                    eff_log_pub,
                    expected_log_id=expected_log_id,
                )
                if not ok_cose:
                    scitt_ok = False
                    errors.append(f"SCITT RFC 9942 COSE receipt verification failed: {err_cose}")
                else:
                    cose_meta = inspect_cose_inclusion_metadata(eff_cose_bytes)
                    state.verified_cose_meta = cose_meta
                    state.verified_cose_root_hash = compute_cose_inclusion_root_hex(leaf_canonical, eff_cose_bytes)
                    if (
                        eff_json_scitt_bytes is None
                        and cose_meta_full is not None
                        and isinstance(cose_meta_full.get("timestamp_utc"), str)
                    ):
                        state.trusted_scitt_timestamp_utc = str(cose_meta_full["timestamp_utc"])
                        state.scitt_timestamp_skew_seconds = 1
            if scitt_ok and eff_json_scitt_bytes is not None:
                try:
                    inc = parsed_json_inc or InclusionProof.from_dict(loads_strict_json(eff_json_scitt_bytes))
                    if expected_log_id is not None and inc.log_id != expected_log_id:
                        scitt_ok = False
                        errors.append(
                            f"SCITT JSON receipt log_id ({inc.log_id}) does not match expected ({expected_log_id})"
                        )
                    ok_scitt, err_scitt = verify_inclusion_proof(
                        leaf_canonical, inc, eff_log_pub
                    )
                    if not ok_scitt:
                        scitt_ok = False
                        errors.append(f"SCITT Transparency Log JSON receipt verification failed: {err_scitt}")
                    elif cose_meta is not None and (
                        cose_meta[0] != inc.log_id
                        or cose_meta[1] != inc.tree_size
                        or cose_meta[2] != inc.leaf_index
                    ):
                        scitt_ok = False
                        errors.append(
                            "Dual-receipt split-brain detected: scitt_receipt.cose and scitt_receipt.json disagree on (log_id, tree_size, leaf_index)"
                        )
                    else:
                        state.verified_scitt_sth = inc.sth
                        state.trusted_scitt_timestamp_utc = inc.sth.timestamp_utc
                        state.scitt_timestamp_skew_seconds = 0
                except Exception as exc:
                    scitt_ok = False
                    errors.append(f"Malformed legacy SCITT JSON receipt: {exc}")
            state.scitt_status = "VERIFIED" if scitt_ok else "FAILED"

    # 4b. Federated C2SP k-of-n Witness Quorum Attestation (`scitt_quorum.json`)
    if scitt_quorum_bytes is None:
        if require_witness_quorum or witness_quorum_policy is not None:
            state.witness_quorum_status = "MISSING"
            errors.append("SCITT witness quorum attestation (scitt_quorum.json) is required but missing")
    else:
        try:
            q_doc = loads_strict_json(scitt_quorum_bytes)
            if not isinstance(q_doc, dict):
                raise ValueError("scitt_quorum.json must decode to a JSON object")
            q_local_errs: list[str] = []
            if canonical_json(q_doc) != scitt_quorum_bytes:
                q_local_errs.append("scitt_quorum.json bytes are not canonical RFC-8785")
            q_body = {k: v for k, v in q_doc.items() if k != "quorum_digest"}
            recomputed_q_digest = canonical_digest(q_body, domain=BUNDLE_QUORUM_DOMAIN)
            if q_doc.get("quorum_digest") != recomputed_q_digest:
                q_local_errs.append("scitt_quorum.json quorum_digest mismatch")
            if q_doc.get("bundle_id") != state.signatures.get("bundle_id"):
                q_local_errs.append("scitt_quorum.json bundle_id does not match signatures.json")
            if q_doc.get("payload_digest") != state.computed_payload_digest:
                q_local_errs.append("scitt_quorum.json payload_digest does not match bundle payload_digest")
            raw_q_sth = q_doc.get("sth")
            if not isinstance(raw_q_sth, Mapping):
                raise ValueError("scitt_quorum.json missing sth object")
            q_sth = SignedTreeHead.from_dict(raw_q_sth)
            raw_cosigs = q_doc.get("witness_cosignatures")
            if not isinstance(raw_cosigs, list) or not raw_cosigs:
                raise ValueError("scitt_quorum.json witness_cosignatures must be a non-empty list")
            cosig_objs = [WitnessCosignature.from_dict(c) for c in raw_cosigs]
            state.witness_cosignature_count = len(cosig_objs)
            if expected_log_id is not None and q_sth.log_id != expected_log_id:
                q_local_errs.append(
                    f"scitt_quorum.json log_id ({q_sth.log_id}) does not match expected ({expected_log_id})"
                )
            verified_scitt_sth = state.verified_scitt_sth
            if verified_scitt_sth is not None and (
                q_sth.log_id != verified_scitt_sth.log_id
                or q_sth.tree_size != verified_scitt_sth.tree_size
                or q_sth.root_hash != verified_scitt_sth.root_hash
            ):
                q_local_errs.append(
                    "SCITT quorum split-brain rejected: scitt_quorum.json STH diverges from scitt_receipt.json STH"
                )
            if state.verified_cose_meta is not None and (
                (state.verified_cose_meta[0] is not None and q_sth.log_id != state.verified_cose_meta[0])
                or q_sth.tree_size != state.verified_cose_meta[1]
                or (
                    state.verified_cose_root_hash is not None
                    and q_sth.root_hash != state.verified_cose_root_hash
                )
            ):
                q_local_errs.append(
                    "SCITT quorum split-brain rejected: scitt_quorum.json STH diverges from scitt_receipt.cose"
                )
            if witness_quorum_policy is not None:
                if eff_log_pub is None:
                    q_local_errs.append("Transparency log public key required to verify SCITT witness quorum")
                else:
                    ok_q, q_ver_ids, q_errs = verify_witness_quorum(
                        q_sth,
                        cosig_objs,
                        witness_quorum_policy,
                        log_public_key_pem=eff_log_pub,
                    )
                    if not ok_q:
                        q_local_errs.extend(f"SCITT witness quorum failed: {qe}" for qe in q_errs)
                    elif trust_root is not None:
                        has_governed_witnesses = bool(trust_root.records_for_role("WITNESS"))
                        ver_id_set = set(q_ver_ids)
                        for cosig in cosig_objs:
                            if cosig.witness_id not in ver_id_set:
                                continue
                            c_kid = cosig.signature.get("key_id") if isinstance(cosig.signature, Mapping) else None
                            if has_governed_witnesses or (c_kid and trust_root.record_for_key_id(str(c_kid)) is not None):
                                w_ts = datetime.fromtimestamp(cosig.cosigned_at_unix, tz=UTC).isoformat()
                                _, w_ver = trust_root.resolve_key_for_role(
                                    "WITNESS",
                                    key_id=str(c_kid) if c_kid else None,
                                    trusted_scitt_timestamp_utc=w_ts,
                                    evaluation_time_utc=trust_evaluation_time_utc,
                                )
                                if not w_ver.verified:
                                    q_local_errs.append(
                                        f"InstitutionalTrustRoot rejected WITNESS key [{w_ver.code}]: {w_ver.detail or 'unauthorized'}"
                                    )
                if q_local_errs:
                    state.witness_quorum_status = "FAILED"
                    errors.extend(q_local_errs)
                else:
                    state.witness_quorum_status = "VERIFIED"
                    # Only promote q_sth.timestamp_utc as T_SCITT when audit_receipt.json was actually proven included
                    # in q_sth.root_hash (never allow an unincluded historical scitt_quorum.json to anchor a revoked key).
                    if state.scitt_status == "VERIFIED" and state.trusted_scitt_timestamp_utc is None:
                        state.trusted_scitt_timestamp_utc = q_sth.timestamp_utc
            elif require_witness_quorum:
                state.witness_quorum_status = "FAILED"
                errors.extend(q_local_errs)
                errors.append("witness_quorum_policy is required when require_witness_quorum=True")
            else:
                if q_local_errs:
                    state.witness_quorum_status = "FAILED"
                    errors.extend(q_local_errs)
                else:
                    state.witness_quorum_status = "PINNED_NOT_RECHECKED"
        except Exception as exc:
            state.witness_quorum_status = "FAILED"
            errors.append(f"Malformed scitt_quorum.json: {exc}")


def _verify_bundle_compiler_and_reviewer(
    state: _BundleAuditState,
    *,
    approval_bytes: bytes | None,
    scitt_statement_bytes: bytes | None,
    compiler_public_key_pem: bytes | None,
    reviewer_public_key_pem: bytes | None,
    expected_log_id: str | None,
    require_approval: bool,
    trust_root: InstitutionalTrustRoot | None,
    trust_evaluation_time_utc: str | None,
) -> None:
    """Stage 3: Compiler, audit_receipt, RFC 9943 statement & independent MLRO approval verification."""
    errors = state.errors
    manifest = state.manifest
    signatures = state.signatures
    compiler_sig = signatures.get("compiler_signature") or {}
    compiled_at_self = str(manifest["compiled_at_utc"]) if manifest.get("compiled_at_utc") else None

    # 2. Compiler asymmetric signature (InstitutionalTrustRoot and/or explicit compiler_public_key_pem)
    resolved_comp_pub = compiler_public_key_pem
    if compiler_public_key_pem is None and trust_root is None:
        state.compiler_sig_status = "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"
        errors.append("Compiler public key is required for cryptographic signature verification")
    else:
        comp_ok = True
        if trust_root is not None:
            t_comp = trust_root.verify_role_signature(
                compiler_sig,
                required_role="COMPILER",
                domain=BUNDLE_SIG_DOMAIN,
                signed_digest=state.computed_payload_digest,
                trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                self_asserted_timestamp_utc=compiled_at_self,
                evaluation_time_utc=trust_evaluation_time_utc,
                clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
            )
            if not t_comp.verified:
                comp_ok = False
                errors.append(
                    f"Compiler signature failed trust-root verification [{t_comp.code}]: {t_comp.detail or 'invalid'}"
                )
            else:
                state.compiler_principal_id = t_comp.principal_id
                if resolved_comp_pub is None and t_comp.key_id is not None:
                    c_rec = trust_root.record_for_key_id(t_comp.key_id)
                    if c_rec is not None:
                        resolved_comp_pub = c_rec.public_key_bytes()
        if compiler_public_key_pem is not None:
            ok, sig_err = verify_any_signature_envelope(
                compiler_public_key_pem,
                BUNDLE_SIG_DOMAIN,
                state.computed_payload_digest,
                compiler_sig,
            )
            if not ok or compiler_sig.get("signed_digest") != state.computed_payload_digest:
                comp_ok = False
                errors.append(f"Compiler signature invalid: {sig_err or 'signed_digest mismatch'}")
        state.compiler_sig_status = "VERIFIED" if comp_ok else "FAILED"
    state.resolved_compiler_public_key_pem = resolved_comp_pub

    # Verify audit_receipt.json signature now that resolved compiler key & T_SCITT are known
    if state.receipt_doc_parsed is not None and (resolved_comp_pub is not None or trust_root is not None):
        rcpt_sig = state.receipt_doc_parsed.get("receipt_signature")
        rcpt_body = {
            k: v for k, v in state.receipt_doc_parsed.items() if k not in ("receipt_digest", "receipt_signature")
        }
        recomputed_rcpt_digest = canonical_digest(rcpt_body, domain=RECEIPT_DIGEST_DOMAIN)
        if state.receipt_doc_parsed.get("receipt_digest") == recomputed_rcpt_digest:
            if not isinstance(rcpt_sig, dict):
                errors.append("audit_receipt.json missing required receipt_signature")
            else:
                if trust_root is not None:
                    t_rcpt = trust_root.verify_role_signature(
                        rcpt_sig,
                        required_role="COMPILER",
                        domain=RECEIPT_SIG_DOMAIN,
                        signed_digest=recomputed_rcpt_digest,
                        trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                        self_asserted_timestamp_utc=compiled_at_self,
                        evaluation_time_utc=trust_evaluation_time_utc,
                        clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
                    )
                    if not t_rcpt.verified:
                        errors.append(
                            f"audit_receipt.json failed trust-root verification [{t_rcpt.code}]: {t_rcpt.detail or 'invalid'}"
                        )
                if compiler_public_key_pem is not None:
                    ok_rcpt, rcpt_err = verify_any_signature_envelope(
                        compiler_public_key_pem,
                        RECEIPT_SIG_DOMAIN,
                        recomputed_rcpt_digest,
                        rcpt_sig,
                    )
                    if not ok_rcpt or rcpt_sig.get("signed_digest") != recomputed_rcpt_digest:
                        errors.append(f"audit_receipt.json signature invalid: {rcpt_err or 'signed_digest mismatch'}")

    # Verify RFC 9943 scitt_statement.cose using resolved compiler & log public keys
    if scitt_statement_bytes is not None and state.scitt_status == "VERIFIED" and state.receipt_doc_parsed is not None:
        if resolved_comp_pub is None:
            state.scitt_status = "FAILED"
            errors.append("Compiler public key required to verify RFC 9943 scitt_statement.cose")
        elif state.resolved_log_public_key_pem is not None:
            leaf_canonical = canonical_json(state.receipt_doc_parsed)
            ok_stmt, stmt_payload, err_stmt = verify_scitt_transparent_statement(
                scitt_statement_bytes,
                resolved_comp_pub,
                state.resolved_log_public_key_pem,
                expected_subject=str(signatures.get("bundle_id", "")) or None,
                expected_log_id=expected_log_id,
            )
            if not ok_stmt or stmt_payload != leaf_canonical:
                state.scitt_status = "FAILED"
                errors.append(
                    f"SCITT RFC 9943 Transparent Statement verification failed: {err_stmt or 'statement payload diverges from audit_receipt.json'}"
                )

    # 3. Independent Reviewer signature (mandatory whenever ANY TypedHole — open OR resolved — exists)
    unresolved_hole_count = _resolve_manifest_unresolved_hole_count(manifest, errors, record_error=True)
    manifest_typed_holes = [
        h for h in ((manifest.get("case") or {}).get("typed_holes") or []) if isinstance(h, Mapping)
    ]
    total_typed_hole_count = len(manifest_typed_holes)
    effective_require_approval = (
        require_approval or (unresolved_hole_count > 0) or (total_typed_hole_count > 0)
    )
    if approval_bytes is None:
        if effective_require_approval:
            state.reviewer_sig_status = "MISSING"
            if unresolved_hole_count > 0 and not require_approval:
                errors.append(
                    f"Independent MLRO/BSA reviewer approval envelope is mandatory: "
                    f"bundle carries {unresolved_hole_count} unresolved TypedHole(s)"
                )
            elif total_typed_hole_count > 0 and not require_approval:
                errors.append(
                    f"Independent MLRO/BSA reviewer approval envelope is mandatory: "
                    f"bundle carries {total_typed_hole_count} TypedHole(s) requiring cryptographic reviewer binding"
                )
            else:
                errors.append("Independent reviewer approval envelope is required but missing")
        return

    try:
        approval_doc = loads_strict_json(approval_bytes)
        envelope = approval_doc["envelope"]
        env_sig = approval_doc["signature"]
        approval_failed = False
        recomputed_env_digest = domain_sha256(APPROVAL_DIGEST_DOMAIN, canonical_json(envelope))
        if approval_doc.get("envelope_digest") != recomputed_env_digest:
            approval_failed = True
            errors.append("Approval envelope_digest does not match canonical envelope bytes")
        if envelope.get("payload_digest") != state.computed_payload_digest:
            approval_failed = True
            errors.append("Approval envelope payload_digest does not match bundle payload_digest")
        if envelope.get("decision") != "APPROVED":
            approval_failed = True
            errors.append(f"Approval decision is {envelope.get('decision')!r}, not APPROVED")
        raw_rev_id = envelope.get("reviewer_id")
        norm_rev_id = raw_rev_id.strip() if isinstance(raw_rev_id, str) else ""
        all_contribs = {
            str(c).strip()
            for c in (
                list((manifest.get("case") or {}).get("material_contributors") or [])
                + list(envelope.get("material_contributors") or [])
            )
            if isinstance(c, str) and c.strip()
        }
        if not norm_rev_id or norm_rev_id in all_contribs:
            approval_failed = True
            errors.append("Reviewer independence violated: reviewer is listed as a material contributor")
        for hole_rec in manifest_typed_holes:
            raw_res_by = hole_rec.get("resolved_by")
            if isinstance(raw_res_by, str) and raw_res_by.strip():
                if raw_res_by.strip() != norm_rev_id:
                    approval_failed = True
                    errors.append(
                        f"TYPED_HOLE_REVIEWER_MISMATCH: TypedHole '{hole_rec.get('hole_id')}' claims "
                        f"resolved_by={raw_res_by.strip()!r}, mismatching cryptographically signed "
                        f"approval reviewer_id={norm_rev_id!r}"
                    )
        same_key_reuse = bool(_sig_dict_key_ids(env_sig) & _sig_dict_key_ids(compiler_sig))
        if compiler_public_key_pem is not None and reviewer_public_key_pem is not None:
            if _pem_spki_components(compiler_public_key_pem) & _pem_spki_components(reviewer_public_key_pem):
                same_key_reuse = True
        if same_key_reuse:
            approval_failed = True
            errors.append("Reviewer signing key cannot match compiler signing key")

        if reviewer_public_key_pem is None and trust_root is None:
            state.reviewer_sig_status = "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"
            errors.append("Reviewer public key required to verify approval signature")
        else:
            rev_ok = True
            if trust_root is not None:
                t_rev = trust_root.verify_role_signature(
                    env_sig,
                    required_role="MLRO_REVIEWER",
                    domain=APPROVAL_SIG_DOMAIN,
                    signed_digest=recomputed_env_digest,
                    trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                    self_asserted_timestamp_utc=str(envelope["reviewed_at_utc"]) if envelope.get("reviewed_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                    clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
                )
                if not t_rev.verified:
                    rev_ok = False
                    errors.append(
                        f"Reviewer signature failed trust-root verification [{t_rev.code}]: {t_rev.detail or 'invalid'}"
                    )
                elif state.compiler_principal_id is not None and t_rev.principal_id == state.compiler_principal_id:
                    rev_ok = False
                    errors.append(
                        f"SOD_PRINCIPAL_CONFLICT: reviewer principal '{t_rev.principal_id}' matches compiler principal"
                    )
            if reviewer_public_key_pem is not None:
                ok_r, r_err = verify_any_signature_envelope(
                    reviewer_public_key_pem,
                    APPROVAL_SIG_DOMAIN,
                    recomputed_env_digest,
                    env_sig,
                )
                if not ok_r or env_sig.get("signed_digest") != recomputed_env_digest:
                    rev_ok = False
                    errors.append(f"Reviewer signature invalid: {r_err or 'signed_digest mismatch'}")
            state.reviewer_sig_status = "FAILED" if (approval_failed or not rev_ok) else "VERIFIED"
            if state.reviewer_sig_status == "VERIFIED" and norm_rev_id:
                state.verified_reviewer_id = norm_rev_id
    except Exception as exc:
        state.reviewer_sig_status = "FAILED"
        errors.append(f"Malformed approval.json: {exc}")


def _verify_bundle_sql_proof(
    state: _BundleAuditState,
    *,
    audit_receipt_bytes: bytes | None,
    sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None,
    sql_public_key_pem: bytes | None,
    expected_sql_proof_digest: str | None,
    trust_root: InstitutionalTrustRoot | None,
    trust_evaluation_time_utc: str | None,
) -> None:
    """Stage 4: Layer-2 SQL completeness proof digest, embedded certificate & trust-root SQL_PROVER check."""
    errors = state.errors
    manifest = state.manifest
    signatures = state.signatures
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
    state.manifest_sql_digest = manifest_sql_digest
    state.sql_proof_status = "PINNED_NOT_RECHECKED" if manifest_sql_digest else "NOT_PINNED"
    if manifest_sql_status is not None and manifest_sql_status != "VERIFIED":
        state.sql_proof_status = "FAILED"
        errors.append(f"Pinned sql_proof status in manifest is {manifest_sql_status!r}, not VERIFIED")
    if "sql_proof_digest" in signatures and signatures.get("sql_proof_digest") != manifest_sql_digest:
        state.sql_proof_status = "FAILED"
        errors.append("signatures.json sql_proof_digest does not match manifest ledger.reconciliation.sql_proof")
    if audit_receipt_bytes is not None:
        try:
            _rcpt_sql = loads_strict_json(audit_receipt_bytes)
            if "sql_proof_digest" in _rcpt_sql or manifest_sql_digest is not None:
                if _rcpt_sql.get("sql_proof_digest") != manifest_sql_digest:
                    state.sql_proof_status = "FAILED"
                    errors.append("audit_receipt.json sql_proof_digest does not match manifest sql_proof")
                if (
                    manifest_sql_status is not None
                    and _rcpt_sql.get("sql_proof_status") is not None
                    and _rcpt_sql.get("sql_proof_status") != manifest_sql_status
                ):
                    state.sql_proof_status = "FAILED"
                    errors.append("audit_receipt.json sql_proof_status does not match manifest sql_proof")
        except Exception:
            pass
    if expected_sql_proof_digest is not None:
        if manifest_sql_digest != expected_sql_proof_digest:
            state.sql_proof_status = "FAILED"
            errors.append(
                f"Bundle sql_proof_digest ({manifest_sql_digest}) does not match expected ({expected_sql_proof_digest})"
            )
        elif state.sql_proof_status != "FAILED":
            state.sql_proof_status = "VERIFIED"

    embedded_sql_cert_raw = (
        manifest_sql_proof.get("certificate")
        if manifest_sql_proof is not None and isinstance(manifest_sql_proof.get("certificate"), dict)
        else None
    )
    if embedded_sql_cert_raw is not None:
        try:
            emb_cert_obj = SQLCompletenessCertificate.from_dict(embedded_sql_cert_raw)
            state.embedded_sql_cert_obj = emb_cert_obj
            emb_digest = emb_cert_obj.certificate_digest()
            if emb_digest != manifest_sql_digest or emb_cert_obj.certificate_digest_hex != manifest_sql_digest:
                state.sql_proof_status = "FAILED"
                errors.append(
                    f"Embedded manifest SQLCompletenessCertificate digest ({emb_digest}) does not match pinned ({manifest_sql_digest})"
                )
            elif manifest_sql_status is not None and emb_cert_obj.status != manifest_sql_status:
                state.sql_proof_status = "FAILED"
                errors.append("Embedded manifest SQLCompletenessCertificate status does not match pinned status")
            elif emb_cert_obj.status != "VERIFIED":
                state.sql_proof_status = "FAILED"
                errors.append(f"Embedded SQLCompletenessCertificate status is {emb_cert_obj.status}, not VERIFIED")
            elif sql_certificate is None and sql_public_key_pem is not None:
                ok_emb, emb_errs = verify_sql_certificate_signature(
                    emb_cert_obj,
                    public_key_pem=sql_public_key_pem,
                )
                if not ok_emb:
                    state.sql_proof_status = "FAILED"
                    for ee in emb_errs:
                        errors.append(f"Embedded SQLCompletenessCertificate verification failed: {ee}")
                elif state.sql_proof_status != "FAILED":
                    state.sql_proof_status = "VERIFIED"
            elif sql_certificate is None and trust_root is not None and emb_cert_obj.signature is not None:
                t_sql = trust_root.verify_role_signature(
                    emb_cert_obj.signature,
                    required_role="SQL_PROVER",
                    domain=SQL_PROOF_SIG_DOMAIN,
                    signed_digest=emb_digest,
                    trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                    self_asserted_timestamp_utc=emb_cert_obj.audited_at_utc,
                    evaluation_time_utc=trust_evaluation_time_utc,
                    clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
                )
                if not t_sql.verified:
                    state.sql_proof_status = "FAILED"
                    errors.append(
                        f"Embedded SQLCompletenessCertificate failed trust-root SQL_PROVER check [{t_sql.code}]: {t_sql.detail}"
                    )
                elif state.sql_proof_status != "FAILED":
                    state.sql_proof_status = "VERIFIED"
            elif sql_certificate is None and trust_root is not None and emb_cert_obj.signature is None:
                if trust_root.records_for_role("SQL_PROVER"):
                    state.sql_proof_status = "FAILED"
                    errors.append(
                        "Embedded SQLCompletenessCertificate is unsigned, but InstitutionalTrustRoot governs SQL_PROVER"
                    )
            elif sql_certificate is None and emb_cert_obj.signature is not None:
                ok_emb_struct, emb_struct_errs = verify_sql_certificate_signature(
                    emb_cert_obj,
                    public_key_pem=None,
                    allow_unkeyed_structural_only=True,
                )
                if not ok_emb_struct:
                    state.sql_proof_status = "FAILED"
                    for ee in emb_struct_errs:
                        errors.append(f"Embedded SQLCompletenessCertificate verification failed: {ee}")
        except Exception as exc:
            state.sql_proof_status = "FAILED"
            errors.append(f"Malformed embedded SQLCompletenessCertificate in manifest: {exc}")
    elif sql_certificate is None and sql_public_key_pem is not None:
        state.sql_proof_status = "FAILED"
        errors.append("Bundle has no embedded SQLCompletenessCertificate, but offline verification supplied sql_public_key_pem")

    if sql_certificate is not None:
        ok_sql_cert, sql_cert_errs = verify_sql_certificate_signature(
            sql_certificate,
            public_key_pem=sql_public_key_pem,
        )
        if not ok_sql_cert:
            state.sql_proof_status = "FAILED"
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
                state.sql_proof_status = "FAILED"
                errors.append("Bundle has no pinned sql_proof_digest, but offline verification supplied a SQLCompletenessCertificate")
            elif manifest_sql_digest != cert_digest:
                state.sql_proof_status = "FAILED"
                errors.append(
                    f"Bundle sql_proof_digest ({manifest_sql_digest}) does not match supplied SQLCompletenessCertificate ({cert_digest})"
                )
            elif cert_obj.status != "VERIFIED":
                state.sql_proof_status = "FAILED"
                errors.append(f"Supplied SQLCompletenessCertificate status is {cert_obj.status}, not VERIFIED")
            elif state.sql_proof_status != "FAILED":
                state.sql_proof_status = "VERIFIED"


def _verify_bundle_embedded_subproofs(
    state: _BundleAuditState,
    *,
    embedded_ledger: CanonicalLedger,
    recheck: VerificationResult,
    raw_case_trace: Any,
    agent_trace_public_key_pem: bytes | None,
    settlement_public_key_pem: bytes | None,
    expected_settlement_anchor_digest: str | None,
    intake_public_key_pem: bytes | None,
    expected_intake_mapping_digest: str | None,
    trust_root: InstitutionalTrustRoot | None,
    trust_evaluation_time_utc: str | None,
) -> None:
    """Stage 5b: Verify embedded pi_TRACE, ClaimIR, pi_SETTLE & pi_INTAKE certificates."""
    errors = state.errors
    manifest = state.manifest
    signatures = state.signatures
    receipt_doc_parsed = state.receipt_doc_parsed

    # 5b-1. pi_TRACE embedded trajectory verification (single-owner TRAJECTORY_VIOLATION_CODES)
    sig_at_digest = signatures.get("agent_trace_digest")
    receipt_at_digest = (
        receipt_doc_parsed.get("agent_trace_digest") if receipt_doc_parsed is not None else None
    )
    recheck_trace_failed = any(v.code in TRAJECTORY_VIOLATION_CODES for v in recheck.violations)
    if isinstance(raw_case_trace, Mapping):
        try:
            at_obj = AgentInvestigationTrace.from_dict(raw_case_trace)
            state.agent_trace_digest = at_obj.trace_digest
            ok_at, at_errs = verify_agent_trace_integrity(
                at_obj,
                public_key_pem=agent_trace_public_key_pem,
            )
            at_local_errs: list[str] = []
            if trust_root is not None:
                if at_obj.signature is not None:
                    t_at = trust_root.verify_role_signature(
                        at_obj.signature,
                        required_role="AGENT_TRACE_SIGNER",
                        domain=AGENT_TRACE_SIG_DOMAIN,
                        signed_digest=at_obj.trace_digest,
                        trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                        self_asserted_timestamp_utc=at_obj.created_at_utc,
                        evaluation_time_utc=trust_evaluation_time_utc,
                        clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
                    )
                    if not t_at.verified:
                        at_local_errs.append(
                            f"Trust-root AGENT_TRACE_SIGNER check failed [{t_at.code}]: {t_at.detail}"
                        )
                elif trust_root.records_for_role("AGENT_TRACE_SIGNER"):
                    at_local_errs.append(
                        "Embedded agent_trace is unsigned, but InstitutionalTrustRoot governs AGENT_TRACE_SIGNER"
                    )
            if sig_at_digest is not None and sig_at_digest != at_obj.trace_digest:
                at_local_errs.append(
                    "signatures.json agent_trace_digest does not match manifest case.agent_trace"
                )
            if receipt_doc_parsed is not None and (
                "agent_trace_digest" in receipt_doc_parsed
                or "agent_trace_status" in receipt_doc_parsed
            ):
                if receipt_doc_parsed.get("agent_trace_digest") != at_obj.trace_digest:
                    at_local_errs.append(
                        "audit_receipt.json agent_trace_digest does not match manifest case.agent_trace"
                    )
                if (
                    receipt_doc_parsed.get("agent_trace_status") is not None
                    and receipt_doc_parsed.get("agent_trace_status") != "VERIFIED"
                ):
                    at_local_errs.append("audit_receipt.json agent_trace_status is not VERIFIED")
            if ok_at and not at_local_errs and not recheck_trace_failed:
                state.agent_trace_status = (
                    "VERIFIED"
                    if (
                        agent_trace_public_key_pem is not None
                        or (trust_root is not None and at_obj.signature is not None)
                        or (trust_root is None and at_obj.signature is None)
                    )
                    else "PINNED_NOT_RECHECKED"
                )
            else:
                state.agent_trace_status = "FAILED"
                for ae in at_local_errs:
                    errors.append(f"Agent trajectory verification failed: {ae}")
                if not ok_at and not recheck_trace_failed:
                    for ae in at_errs:
                        errors.append(f"Agent trajectory verification failed: {ae}")
        except Exception as exc:
            state.agent_trace_status = "FAILED"
            if not recheck_trace_failed:
                errors.append(f"Malformed embedded manifest.case.agent_trace: {exc}")
    elif (
        raw_case_trace is not None
        or sig_at_digest is not None
        or receipt_at_digest is not None
        or agent_trace_public_key_pem is not None
    ):
        state.agent_trace_status = "FAILED"
        if raw_case_trace is None and agent_trace_public_key_pem is None:
            errors.append("Expected embedded manifest.case.agent_trace is missing")

    # 5b-2. ClaimIR compilation proof binding
    has_ir_in_manifest = manifest.get("claim_ir") is not None or manifest.get("claim_ir_proof") is not None
    if has_ir_in_manifest:
        claim_ir_failed = any(v.code == "CLAIM_IR_COMPILATION_MISMATCH" for v in recheck.violations)
        raw_ir_proof = manifest.get("claim_ir_proof")
        if isinstance(raw_ir_proof, Mapping) and raw_ir_proof.get("ledger_digest") != state.ledger_digest:
            claim_ir_failed = True
            errors.append(
                "Manifest claim_ir_proof.ledger_digest does not match pinned manifest ledger_digest"
            )
        state.claim_ir_status = "FAILED" if claim_ir_failed else "VERIFIED"
    else:
        state.claim_ir_status = "NOT_PINNED"

    # 5b-3. pi_SETTLE external settlement anchor
    raw_settlement = embedded_ledger.reconciliation.get("settlement_anchor")
    sig_sa_digest = signatures.get("settlement_anchor_digest")
    if isinstance(raw_settlement, Mapping):
        try:
            sa_cert = SettlementAnchorCertificate.from_dict(raw_settlement)
            state.settlement_anchor_digest = sa_cert.anchor_digest
            ok_sa, sa_errs = verify_settlement_anchor_signature(
                sa_cert,
                public_key_pem=settlement_public_key_pem,
            )
            sa_local_errs: list[str] = list(sa_errs)
            if trust_root is not None:
                if sa_cert.signature is not None:
                    t_sa = trust_root.verify_role_signature(
                        sa_cert.signature,
                        required_role="SETTLEMENT_PROVER",
                        domain=SETTLEMENT_ANCHOR_SIG_DOMAIN,
                        signed_digest=sa_cert.anchor_digest,
                        trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                        self_asserted_timestamp_utc=sa_cert.anchored_at_utc,
                        evaluation_time_utc=trust_evaluation_time_utc,
                        clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
                    )
                    if not t_sa.verified:
                        sa_local_errs.append(
                            f"Trust-root SETTLEMENT_PROVER check failed [{t_sa.code}]: {t_sa.detail}"
                        )
                elif trust_root.records_for_role("SETTLEMENT_PROVER"):
                    sa_local_errs.append(
                        "Embedded settlement_anchor is unsigned, but InstitutionalTrustRoot governs SETTLEMENT_PROVER"
                    )
            if sa_cert.status != "VERIFIED":
                sa_local_errs.append(f"Embedded settlement_anchor status is {sa_cert.status}")
            if sa_cert.ledger_digest != embedded_ledger.base_ledger_digest():
                sa_local_errs.append(
                    f"Embedded settlement_anchor ledger_digest ({sa_cert.ledger_digest}) != "
                    f"embedded base_ledger_digest ({embedded_ledger.base_ledger_digest()})"
                )
            if sig_sa_digest is not None and sig_sa_digest != sa_cert.anchor_digest:
                sa_local_errs.append("signatures.json settlement_anchor_digest does not match manifest settlement_anchor")
            if receipt_doc_parsed is not None and (
                "settlement_anchor_digest" in receipt_doc_parsed
                or "settlement_anchor_status" in receipt_doc_parsed
            ):
                if receipt_doc_parsed.get("settlement_anchor_digest") != sa_cert.anchor_digest:
                    sa_local_errs.append("audit_receipt.json settlement_anchor_digest does not match manifest settlement_anchor")
                if (
                    receipt_doc_parsed.get("settlement_anchor_status") is not None
                    and receipt_doc_parsed.get("settlement_anchor_status") != sa_cert.status
                ):
                    sa_local_errs.append("audit_receipt.json settlement_anchor_status does not match manifest settlement_anchor")
            if expected_settlement_anchor_digest is not None and sa_cert.anchor_digest != expected_settlement_anchor_digest:
                sa_local_errs.append("Embedded settlement_anchor_digest does not match expected_settlement_anchor_digest")
            if ok_sa and not sa_local_errs:
                state.settlement_anchor_status = (
                    "VERIFIED"
                    if (
                        settlement_public_key_pem is not None
                        or (trust_root is not None and sa_cert.signature is not None)
                        or expected_settlement_anchor_digest is not None
                    )
                    else "PINNED_NOT_RECHECKED"
                )
            else:
                state.settlement_anchor_status = "FAILED"
                for se in sa_local_errs:
                    errors.append(f"Settlement anchor verification failed: {se}")
        except Exception as exc:
            state.settlement_anchor_status = "FAILED"
            errors.append(f"Malformed embedded settlement_anchor: {exc}")
    elif sig_sa_digest is not None or expected_settlement_anchor_digest is not None:
        state.settlement_anchor_status = "FAILED"
        errors.append("Expected settlement_anchor is missing from embedded ledger reconciliation")

    # 5b-4. pi_INTAKE external TMS mapping provenance certificate
    raw_intake = embedded_ledger.reconciliation.get("intake_mapping")
    sig_im_digest = signatures.get("intake_mapping_digest")
    if isinstance(raw_intake, Mapping):
        try:
            im_cert = IntakeMappingCertificate.from_dict(raw_intake)
            state.intake_mapping_digest = im_cert.certificate_digest
            ok_im, im_errs = verify_intake_mapping_certificate(
                im_cert,
                embedded_ledger,
                public_key_pem=intake_public_key_pem,
            )
            im_local_errs: list[str] = list(im_errs)
            if trust_root is not None:
                if im_cert.signature is not None:
                    t_im = trust_root.verify_role_signature(
                        im_cert.signature,
                        required_role="INTAKE_PROVER",
                        domain=INTAKE_MAPPING_SIG_DOMAIN,
                        signed_digest=im_cert.certificate_digest,
                        trusted_scitt_timestamp_utc=state.trusted_scitt_timestamp_utc,
                        self_asserted_timestamp_utc=None,
                        evaluation_time_utc=trust_evaluation_time_utc,
                        clock_skew_tolerance_seconds=state.scitt_timestamp_skew_seconds,
                    )
                    if not t_im.verified:
                        im_local_errs.append(
                            f"Trust-root INTAKE_PROVER check failed [{t_im.code}]: {t_im.detail}"
                        )
                elif trust_root.records_for_role("INTAKE_PROVER"):
                    im_local_errs.append(
                        "Embedded intake_mapping is unsigned, but InstitutionalTrustRoot governs INTAKE_PROVER"
                    )
            if sig_im_digest is not None and sig_im_digest != im_cert.certificate_digest:
                im_local_errs.append("signatures.json intake_mapping_digest does not match manifest intake_mapping")
            if receipt_doc_parsed is not None and (
                "intake_mapping_digest" in receipt_doc_parsed
                or "intake_mapping_status" in receipt_doc_parsed
            ):
                if receipt_doc_parsed.get("intake_mapping_digest") != im_cert.certificate_digest:
                    im_local_errs.append("audit_receipt.json intake_mapping_digest does not match manifest intake_mapping")
                if (
                    receipt_doc_parsed.get("intake_mapping_status") is not None
                    and receipt_doc_parsed.get("intake_mapping_status") != im_cert.status
                ):
                    im_local_errs.append("audit_receipt.json intake_mapping_status does not match manifest intake_mapping")
            if expected_intake_mapping_digest is not None and im_cert.certificate_digest != expected_intake_mapping_digest:
                im_local_errs.append("Embedded intake_mapping_digest does not match expected_intake_mapping_digest")
            if ok_im and not im_local_errs:
                state.intake_mapping_status = (
                    "VERIFIED"
                    if (
                        intake_public_key_pem is not None
                        or (trust_root is not None and im_cert.signature is not None)
                        or (trust_root is None and im_cert.signature is None)
                        or expected_intake_mapping_digest is not None
                    )
                    else "PINNED_NOT_RECHECKED"
                )
            else:
                state.intake_mapping_status = "FAILED"
                for ie in im_local_errs:
                    errors.append(f"Intake mapping provenance verification failed: {ie}")
        except Exception as exc:
            state.intake_mapping_status = "FAILED"
            errors.append(f"Malformed embedded intake_mapping certificate: {exc}")
    elif sig_im_digest is not None or expected_intake_mapping_digest is not None or intake_public_key_pem is not None:
        state.intake_mapping_status = "FAILED"
        errors.append("Expected intake_mapping certificate is missing from embedded ledger reconciliation")


def _reverify_bundle_ledger_and_claims(
    state: _BundleAuditState,
    *,
    policy_pack: BankPolicyPack | None,
    smt_config: SMTConfig | None,
    allow_exact_policy_fallback: bool,
    settlement_public_key_pem: bytes | None,
    expected_settlement_anchor_digest: str | None,
    intake_public_key_pem: bytes | None,
    expected_intake_mapping_digest: str | None,
    agent_trace_public_key_pem: bytes | None,
    expected_knowledge_cutoff_utc: str | None,
    trust_root: InstitutionalTrustRoot | None,
    trust_evaluation_time_utc: str | None,
) -> None:
    """Stage 5: Reconstruct embedded full ledger snapshot, enforce bi-temporal cutoff & re-verify claims."""
    errors = state.errors
    manifest = state.manifest
    try:
        ledger_hdr = manifest.get("ledger") or {}
        snap = ledger_hdr.get("snapshot") if isinstance(ledger_hdr, dict) else None
        if isinstance(snap, dict) and "transactions" in snap:
            embedded_ledger = CanonicalLedger.build(
                namespace=str(ledger_hdr.get("namespace", "embedded")),
                entities=snap.get("entities") or [],
                accounts=snap.get("accounts") or [],
                relationships=snap.get("relationships") or [],
                transactions=snap.get("transactions") or [],
                source_files=[SourceFileMeta(**sf) for sf in (snap.get("source_files") or [])],
                validate_references=False,
            )
            embedded_ledger.reconciliation = ledger_hdr.get("reconciliation") or embedded_ledger.reconciliation
            recomputed_ledger_digest = embedded_ledger.ledger_digest()
            if recomputed_ledger_digest != state.ledger_digest:
                errors.append(
                    f"Embedded full ledger snapshot digest ({recomputed_ledger_digest}) "
                    f"does not match pinned ledger_digest ({state.ledger_digest})"
                )
            if state.embedded_sql_cert_obj is not None:
                try:
                    verify_sql_certificate_ledger_parity(
                        state.embedded_sql_cert_obj,
                        list(embedded_ledger.transactions.values()),
                    )
                except LedgerIntegrityError as exc:
                    state.sql_proof_status = "FAILED"
                    errors.append(f"Embedded SQL-to-Ledger parity verification failed: {exc}")
        else:
            cited = manifest.get("cited_records") or []
            ents = [r["payload"] for r in cited if r["kind"] == "entities"]
            accts = [r["payload"] for r in cited if r["kind"] == "accounts"]
            rels = [r["payload"] for r in cited if r["kind"] == "relationships"]
            txs = [r["payload"] for r in cited if r["kind"] == "transactions"]
            embedded_ledger = CanonicalLedger.build(
                namespace=str(ledger_hdr.get("namespace", "embedded")),
                entities=ents,
                accounts=accts,
                relationships=rels,
                transactions=txs,
                validate_references=False,
            )
            embedded_ledger.reconciliation = ledger_hdr.get("reconciliation") or embedded_ledger.reconciliation

        case_meta = manifest.get("case") or {}
        delegation_raw = case_meta.get("agent_delegation")
        if delegation_raw is not None:
            deleg_obj = AgentDelegation.model_validate(delegation_raw)
            if deleg_obj.agent_id not in set(case_meta.get("material_contributors") or []):
                errors.append("Manifest agent_delegation agent_id is missing from material_contributors")
            if deleg_obj.expires_at_utc is not None and manifest.get("compiled_at_utc"):
                if parse_utc_timestamp(str(manifest["compiled_at_utc"])) > parse_utc_timestamp(deleg_obj.expires_at_utc):
                    errors.append("Manifest compiled_at_utc exceeds agent_delegation expires_at_utc")

        proposal = ProposedInvestigation.model_validate({
            "case_id": case_meta["case_id"],
            "subject_id": case_meta["subject_id"],
            "disposition": state.disposition,
            "classification": state.classification,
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
            "agent_delegation": delegation_raw,
            "revision_number": case_meta.get("revision_number", 1),
            "parent_bundle_digest": case_meta.get("parent_bundle_digest"),
            "claim_ir": manifest.get("claim_ir"),
            "claim_ir_proof": manifest.get("claim_ir_proof"),
            "span_proofs": manifest.get("span_proofs") or [],
        })

        manifest_cutoff_raw = ledger_hdr.get("knowledge_cutoff_utc") if isinstance(ledger_hdr, dict) else None
        manifest_cutoff_utc: str | None = None
        if manifest_cutoff_raw is not None:
            cutoff_dt = parse_utc_timestamp(str(manifest_cutoff_raw))
            manifest_cutoff_utc = cutoff_dt.isoformat()
            leaked_txs = sorted(
                tx.id
                for tx in embedded_ledger.transactions.values()
                if parse_utc_timestamp(tx.posted_at) > cutoff_dt
                or parse_utc_timestamp(tx.event_at) > cutoff_dt
            )
            if leaked_txs:
                errors.append(
                    f"Bi-temporal knowledge_cutoff_utc ({manifest_cutoff_utc}) violated: "
                    f"embedded snapshot leaks post-cutoff transaction(s) {leaked_txs[:5]}"
                )
            leaked_rels = sorted(
                rel.id
                for rel in embedded_ledger.relationships
                if parse_utc_timestamp(rel.valid_from) > cutoff_dt
                or (rel.valid_to is not None and parse_utc_timestamp(rel.valid_to) > cutoff_dt)
            )
            if leaked_rels:
                errors.append(
                    f"Bi-temporal knowledge_cutoff_utc ({manifest_cutoff_utc}) violated: "
                    f"embedded snapshot leaks post-cutoff relationship(s) {leaked_rels[:5]}"
                )
            emb_sql_proof = embedded_ledger.reconciliation.get("sql_proof")
            if isinstance(emb_sql_proof, Mapping):
                sp_latest = emb_sql_proof.get("latest_event_at_utc")
                if isinstance(sp_latest, str) and parse_utc_timestamp(sp_latest) > cutoff_dt:
                    errors.append(
                        f"Bi-temporal knowledge_cutoff_utc ({manifest_cutoff_utc}) violated: "
                        f"embedded sql_proof latest_event_at_utc ({sp_latest}) exceeds cutoff"
                    )
                sp_rows = emb_sql_proof.get("returned_row_count")
                max_visible_rows = len(embedded_ledger.transactions) + len(embedded_ledger.raw_leg_aliases)
                if isinstance(sp_rows, int) and not isinstance(sp_rows, bool) and sp_rows > max_visible_rows:
                    errors.append(
                        f"Bi-temporal knowledge_cutoff_utc ({manifest_cutoff_utc}) violated: "
                        f"embedded sql_proof returned_row_count ({sp_rows}) exceeds snapshot row count ({max_visible_rows})"
                    )
        if expected_knowledge_cutoff_utc is not None:
            exp_cutoff_iso = parse_utc_timestamp(expected_knowledge_cutoff_utc).isoformat()
            if manifest_cutoff_utc != exp_cutoff_iso:
                errors.append(
                    f"Manifest knowledge_cutoff_utc ({manifest_cutoff_utc!r}) does not match "
                    f"expected_knowledge_cutoff_utc ({exp_cutoff_iso!r})"
                )

        effective_policy_pack = policy_pack or state.embedded_policy_pack
        use_smt_recheck = effective_policy_pack is not None and (policy_pack is not None or is_smt_available())
        raw_case_trace = (manifest.get("case") or {}).get("agent_trace")
        if agent_trace_public_key_pem is not None and raw_case_trace is None:
            errors.append("Expected embedded manifest.case.agent_trace is missing")
        recheck_policy = (
            VerificationPolicy(
                bank_policy_pack=effective_policy_pack if use_smt_recheck else None,
                smt_config=smt_config if use_smt_recheck else None,
                allow_exact_policy_fallback=allow_exact_policy_fallback,
                knowledge_cutoff_utc=manifest_cutoff_utc,
                agent_trace=raw_case_trace if isinstance(raw_case_trace, Mapping) else None,
                agent_trace_public_key_pem=agent_trace_public_key_pem,
                authenticated_mlro_reviewer_id=state.verified_reviewer_id,
            )
            if (
                use_smt_recheck
                or manifest_cutoff_utc is not None
                or raw_case_trace is not None
                or state.verified_reviewer_id is not None
            )
            else None
        )
        if raw_case_trace is not None and not isinstance(raw_case_trace, Mapping):
            errors.append("Malformed manifest.case.agent_trace: expected JSON object")
        recheck = verify_investigation(proposal, embedded_ledger, policy=recheck_policy)
        state.claims_checked = recheck.claims_checked
        state.rechecked_totals = dict(recheck.computed_totals_by_currency) if recheck.passed else None
        state.verified_ingestion_contract = recheck.ingestion_contract
        state.verified_claim_ir_digest = recheck.claim_ir_digest

        _verify_bundle_embedded_subproofs(
            state,
            embedded_ledger=embedded_ledger,
            recheck=recheck,
            raw_case_trace=raw_case_trace,
            agent_trace_public_key_pem=agent_trace_public_key_pem,
            settlement_public_key_pem=settlement_public_key_pem,
            expected_settlement_anchor_digest=expected_settlement_anchor_digest,
            intake_public_key_pem=intake_public_key_pem,
            expected_intake_mapping_digest=expected_intake_mapping_digest,
            trust_root=trust_root,
            trust_evaluation_time_utc=trust_evaluation_time_utc,
        )

        if recheck.passed:
            if effective_policy_pack is not None and not use_smt_recheck:
                snaps = extract_subject_policy_metrics(
                    proposal,
                    embedded_ledger,
                    effective_policy_pack,
                )
                exact_eval = evaluate_policy_pack_exact(effective_policy_pack, snaps)
                has_qualitative_hole = any(
                    h.qualifies_for_qualitative_sar_override for h in proposal.typed_holes
                )
                if proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and exact_eval.escalation_required:
                    state.policy_status = "FAILED"
                    errors.append("Embedded BankPolicyPack exact offline evaluation refuted AUTO_DISPOSITION_NO_SAR")
                elif proposal.disposition == "SAR_ESCALATION_DRAFT" and not exact_eval.escalation_required and not has_qualitative_hole:
                    state.policy_status = "FAILED"
                    errors.append("Embedded BankPolicyPack exact offline evaluation rejected UNGROUNDED_DEFENSIVE_SAR")
                elif state.policy_status != "FAILED":
                    state.policy_status = "VERIFIED"
            elif effective_policy_pack is not None and state.policy_status != "FAILED":
                state.policy_status = "VERIFIED"
            state.claim_status = "VERIFIED" if not any("Embedded full ledger snapshot" in e for e in errors) else "FAILED"
        else:
            state.claim_status = "FAILED"
            if effective_policy_pack is not None:
                state.policy_status = "FAILED"
            for viol in recheck.violations:
                errors.append(f"Claim/narrative re-verification failed [{viol.code}]: {viol.message}")
    except Exception as exc:
        if type(exc).__name__ == "SMTUnavailableError":
            raise
        errors.append(f"Embedded claim re-verification crashed: {type(exc).__name__}: {exc}")


def _verify_bundle_fincen_xml_and_provenance(
    state: _BundleAuditState,
    *,
    fincen_xml_bytes: bytes | None,
    policy_pack: BankPolicyPack | None,
    source_files_by_id: dict[str, bytes] | None,
) -> None:
    """Stages 6 & 7: FinCEN SAR XML 2.0 validation & optional original raw source CSV provenance."""
    errors = state.errors
    manifest = state.manifest
    if fincen_xml_bytes is not None:
        totals = (manifest.get("verification") or {}).get("computed_totals_by_currency") or {}
        if state.rechecked_totals is not None and totals != state.rechecked_totals:
            errors.append(
                f"Manifest verification.computed_totals_by_currency ({totals}) "
                f"diverges from live recomputed totals ({state.rechecked_totals})"
            )
        fincen_pack = policy_pack if policy_pack is not None else state.embedded_policy_pack
        eff_pack_fx = fincen_pack.fx_rates_to_usd if fincen_pack is not None else None
        expected_usd, _, _ = compute_fincen_usd_total(
            state.rechecked_totals if state.rechecked_totals is not None else totals,
            fx_rates_to_usd=eff_pack_fx,
        )
        fc_val = validate_fincen_sar_xml(fincen_xml_bytes, expected_exact_usd_total=expected_usd)
        if fc_val.valid:
            state.fincen_status = "VERIFIED"
        else:
            state.fincen_status = "FAILED"
            for e in fc_val.errors:
                errors.append(f"FinCEN SAR XML 2.0 validation failed: {e}")

    if source_files_by_id is None:
        state.provenance_status = "NOT_CHECKED_ORIGINAL_FILES_NOT_SUPPLIED"
        return

    state.provenance_status = "VERIFIED"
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
            state.provenance_status = "FAILED"
            continue
        if sha256_hex(raw) != sf_meta["sha256"] or len(raw) != sf_meta["size"]:
            errors.append(f"Original source file hash/size mismatch for {sf_id}")
            state.provenance_status = "FAILED"
            continue
        state.provenance_checked += 1
        kind = sf_meta["kind"]
        if kind not in model_by_kind or b"\x00" in raw:
            errors.append(f"Unsupported or binary source CSV for {sf_id} ({kind})")
            state.provenance_status = "FAILED"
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
                state.provenance_status = "FAILED"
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
            state.provenance_status = "FAILED"
            continue

    for rec in (manifest.get("cited_records") or []):
        sf_id = rec["source_file_id"]
        if sf_id not in row_cache:
            continue
        raw_row = row_cache[sf_id].get(rec["row_number"])
        if raw_row is None:
            errors.append(f"Cited row {rec['row_number']} missing in source file {sf_id}")
            state.provenance_status = "FAILED"
            continue
        if canonical_digest(raw_row) != rec["digest"]:
            errors.append(f"Cited record {rec['kind']}/{rec['external_id']} digest mismatch against source row {rec['row_number']}")
            state.provenance_status = "FAILED"


def _verify_bundle_supersession_freshness(
    state: _BundleAuditState,
    *,
    supersession_index: VerifiableSupersessionIndex | Mapping[str, Any] | None,
    log_public_key_pem: bytes | None,
    expected_log_id: str | None,
    trust_root: InstitutionalTrustRoot | None,
    trust_evaluation_time_utc: str | None,
) -> None:
    """Stage 7: Offline SCITT supersession freshness check blocking stale superseded revision presentation."""
    if supersession_index is None:
        return
    eff_log_pub = log_public_key_pem or state.resolved_log_public_key_pem
    try:
        idx_obj = (
            supersession_index
            if isinstance(supersession_index, VerifiableSupersessionIndex)
            else VerifiableSupersessionIndex.from_dict(supersession_index)
        )
    except Exception as exc:
        state.supersession_status = "INDEX_INVALID"
        state.errors.append(f"Malformed VerifiableSupersessionIndex: {exc}")
        return
    ok_idx, idx_errs = verify_verifiable_supersession_index(
        idx_obj,
        log_public_key_pem=eff_log_pub,
        trust_root=trust_root,
        expected_log_id=expected_log_id,
        evaluation_time_utc=trust_evaluation_time_utc,
    )
    if not ok_idx:
        state.supersession_status = "INDEX_INVALID"
        for ie in idx_errs:
            state.errors.append(f"VerifiableSupersessionIndex verification failed: {ie}")
        return
    bundle_id_str = str(state.signatures.get("bundle_id") or "") or None
    succ = idx_obj.find_successor(
        bundle_id=bundle_id_str,
        payload_digest=state.computed_payload_digest,
    )
    # Fail-closed stale revision rejection (M323 target)
    if succ is not None:
        state.supersession_status = "SUPERSEDED"
        state.superseded_by_bundle_id = succ.successor_bundle_id
        state.errors.append(
            f"BUNDLE_SUPERSEDED_BY_NEWER_REVISION: bundle '{bundle_id_str or state.computed_payload_digest[:16]}' "
            f"was superseded by '{succ.successor_bundle_id}' (rev {succ.successor_revision_number}, "
            f"SCITT leaf[{succ.successor_leaf_index}])"
        )
        return
    state.supersession_status = "CURRENT_HEAD"


def verify_bundle_files(
    *,
    narrative_bytes: bytes,
    manifest_bytes: bytes,
    signatures_bytes: bytes,
    fincen_xml_bytes: bytes | None = None,
    approval_bytes: bytes | None = None,
    audit_receipt_bytes: bytes | None = None,
    scitt_receipt_bytes: bytes | None = None,
    scitt_cose_bytes: bytes | None = None,
    scitt_statement_bytes: bytes | None = None,
    scitt_quorum_bytes: bytes | None = None,
    policy_pack_bytes: bytes | None = None,
    salts_bytes: bytes | None = None,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    expected_log_id: str | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    source_files_by_id: dict[str, bytes] | None = None,
    policy_pack: BankPolicyPack | None = None,
    expected_policy_digest: str | None = None,
    smt_config: SMTConfig | None = None,
    allow_exact_policy_fallback: bool = False,
    sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,
    sql_public_key_pem: bytes | None = None,
    expected_sql_proof_digest: str | None = None,
    settlement_public_key_pem: bytes | None = None,
    expected_settlement_anchor_digest: str | None = None,
    intake_public_key_pem: bytes | None = None,
    expected_intake_mapping_digest: str | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
    require_embedded_policy_file: bool = False,
    expected_knowledge_cutoff_utc: str | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    governance_root_public_key_pem: bytes | None = None,
    trust_evaluation_time_utc: str | None = None,
    supersession_index: VerifiableSupersessionIndex | Mapping[str, Any] | None = None,
) -> OfflineAuditReport:
    """Offline auditor verifier: checks signatures, trust root, SCITT, RFC-8785, claims, FinCEN XML & CSVs."""
    narrative_hash = sha256_hex(narrative_bytes)
    manifest_hash = sha256_hex(manifest_bytes)
    fincen_hash = sha256_hex(fincen_xml_bytes) if fincen_xml_bytes is not None else None
    computed_payload_digest = compute_bundle_payload_digest(narrative_hash, manifest_hash, fincen_hash)

    init_errors: list[str] = []
    if trust_root is not None:
        ok_tr, tr_errs = verify_institutional_trust_root(
            trust_root,
            governance_root_public_key_pem=governance_root_public_key_pem,
            require_root_key_if_signed=governance_root_public_key_pem is not None,
        )
        if not ok_tr:
            init_errors.extend(f"InstitutionalTrustRoot integrity check failed: {e}" for e in tr_errs)
    try:
        manifest = loads_strict_json(manifest_bytes)
        if canonical_json(manifest) != manifest_bytes:
            init_errors.append("Manifest bytes are not canonical RFC-8785")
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
        signatures = loads_strict_json(signatures_bytes)
    except Exception as exc:
        signatures = {}
        init_errors.append(f"Invalid signatures.json: {exc}")

    ledger_digest = str((manifest.get("ledger") or {}).get("ledger_digest", ""))
    manifest_policy_digest = (manifest.get("verification") or {}).get("policy_digest")
    if manifest_policy_digest is None and isinstance(manifest.get("policy"), dict):
        manifest_policy_digest = manifest["policy"].get("policy_digest")

    state = _BundleAuditState(
        computed_payload_digest=computed_payload_digest,
        manifest=manifest,
        signatures=signatures,
        ledger_digest=ledger_digest,
        manifest_policy_digest=manifest_policy_digest,
        field_merkle_root=str(signatures.get("field_merkle_root", "")),
        classification=str(manifest.get("classification", "UNKNOWN")),
        disposition=str(manifest.get("disposition", "SAR_ESCALATION_DRAFT")),
        errors=init_errors,
    )

    _verify_bundle_receipt_salts_and_policy(
        state,
        narrative_hash=narrative_hash,
        fincen_hash=fincen_hash,
        audit_receipt_bytes=audit_receipt_bytes,
        salts_bytes=salts_bytes,
        policy_pack_bytes=policy_pack_bytes,
        policy_pack=policy_pack,
        expected_policy_digest=expected_policy_digest,
        require_embedded_policy_file=require_embedded_policy_file,
    )
    _verify_bundle_scitt_and_quorum(
        state,
        audit_receipt_bytes=audit_receipt_bytes,
        scitt_receipt_bytes=scitt_receipt_bytes,
        scitt_cose_bytes=scitt_cose_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        scitt_quorum_bytes=scitt_quorum_bytes,
        log_public_key_pem=log_public_key_pem,
        expected_log_id=expected_log_id,
        witness_quorum_policy=witness_quorum_policy,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    _verify_bundle_compiler_and_reviewer(
        state,
        approval_bytes=approval_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        expected_log_id=expected_log_id,
        require_approval=require_approval,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    _verify_bundle_sql_proof(
        state,
        audit_receipt_bytes=audit_receipt_bytes,
        sql_certificate=sql_certificate,
        sql_public_key_pem=sql_public_key_pem,
        expected_sql_proof_digest=expected_sql_proof_digest,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    _reverify_bundle_ledger_and_claims(
        state,
        policy_pack=policy_pack,
        smt_config=smt_config,
        allow_exact_policy_fallback=allow_exact_policy_fallback,
        settlement_public_key_pem=settlement_public_key_pem,
        expected_settlement_anchor_digest=expected_settlement_anchor_digest,
        intake_public_key_pem=intake_public_key_pem,
        expected_intake_mapping_digest=expected_intake_mapping_digest,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        expected_knowledge_cutoff_utc=expected_knowledge_cutoff_utc,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    _verify_bundle_fincen_xml_and_provenance(
        state,
        fincen_xml_bytes=fincen_xml_bytes,
        policy_pack=policy_pack,
        source_files_by_id=source_files_by_id,
    )
    _verify_bundle_supersession_freshness(
        state,
        supersession_index=supersession_index,
        log_public_key_pem=log_public_key_pem,
        expected_log_id=expected_log_id,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )

    return OfflineAuditReport(
        verified=len(state.errors) == 0,
        payload_digest=state.computed_payload_digest,
        ledger_digest=state.ledger_digest,
        field_merkle_root=state.field_merkle_root,
        compiler_signature_status=state.compiler_sig_status,
        reviewer_signature_status=state.reviewer_sig_status,
        scitt_log_status=state.scitt_status,
        claim_verification_status=state.claim_status,
        fincen_xml_status=state.fincen_status,
        provenance_status=state.provenance_status,
        provenance_files_checked=state.provenance_checked,
        claims_checked=state.claims_checked,
        classification=state.classification,
        disposition=state.disposition,
        errors=state.errors,
        verification_limits=(
            "Ed25519 signatures and SCITT Merkle inclusion proofs verify key-holder attestation, "
            "append-only log presence, and exact arithmetic proofs over embedded records. Independent "
            "key custody, original source verification (--source-dir), and human judgment over off-ledger "
            "facts remain operational requirements."
        ),
        policy_digest=state.manifest_policy_digest,
        policy_status=state.policy_status,
        sql_proof_digest=state.manifest_sql_digest,
        sql_proof_status=state.sql_proof_status,
        settlement_anchor_digest=state.settlement_anchor_digest,
        settlement_anchor_status=state.settlement_anchor_status,
        intake_mapping_digest=state.intake_mapping_digest,
        intake_mapping_status=state.intake_mapping_status,
        ingestion_contract=state.verified_ingestion_contract,
        claim_ir_digest=state.verified_claim_ir_digest,
        claim_ir_status=state.claim_ir_status,
        agent_trace_digest=state.agent_trace_digest,
        agent_trace_status=state.agent_trace_status,
        witness_quorum_status=state.witness_quorum_status,
        witness_cosignature_count=state.witness_cosignature_count,
        supersession_status=state.supersession_status,
        superseded_by_bundle_id=state.superseded_by_bundle_id,
    )


def verify_bundle_zip(
    zip_path: Path | bytes | bytearray | io.BytesIO,
    *,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    expected_log_id: str | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    source_dir: Path | None = None,
    policy_pack: BankPolicyPack | None = None,
    expected_policy_digest: str | None = None,
    smt_config: SMTConfig | None = None,
    allow_exact_policy_fallback: bool = False,
    sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,
    sql_public_key_pem: bytes | None = None,
    expected_sql_proof_digest: str | None = None,
    settlement_public_key_pem: bytes | None = None,
    expected_settlement_anchor_digest: str | None = None,
    intake_public_key_pem: bytes | None = None,
    expected_intake_mapping_digest: str | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
    strict_raise: bool = False,
    expected_knowledge_cutoff_utc: str | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    governance_root_public_key_pem: bytes | None = None,
    trust_evaluation_time_utc: str | None = None,
    supersession_index: VerifiableSupersessionIndex | Mapping[str, Any] | None = None,
) -> OfflineAuditReport:
    """Verify an exported .zip Evidence Bundle offline with ZIP-bomb, allowlist, & embedded policy hardening."""
    try:
        members = read_hardened_bundle_zip(zip_path)
    except BundleSecurityError as exc:
        if strict_raise:
            raise
        return OfflineAuditReport(
            verified=False,
            payload_digest="",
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
            errors=[f"ZIP archive security violation: {exc}"],
            verification_limits="Archive rejected by hardened ZIP intake perimeter before parsing.",
        )

    narrative_bytes = members["narrative.txt"]
    manifest_bytes = members["manifest.json"]
    signatures_bytes = members["signatures.json"]
    fincen_xml_bytes = members.get("fincen_sar.xml")
    approval_bytes = members.get("approval.json")
    audit_receipt_bytes = members.get("audit_receipt.json")
    scitt_receipt_bytes = members.get("scitt_receipt.json")
    scitt_cose_bytes = members.get("scitt_receipt.cose")
    scitt_statement_bytes = members.get("scitt_statement.cose")
    scitt_quorum_bytes = members.get("scitt_quorum.json")
    policy_pack_bytes = members.get("policy_pack.json")
    salts_bytes = members.get("salts.json")

    source_map: dict[str, bytes] | None = None
    if source_dir is not None:
        source_map = {}
        manifest = loads_strict_json(manifest_bytes)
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
        scitt_cose_bytes=scitt_cose_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        scitt_quorum_bytes=scitt_quorum_bytes,
        policy_pack_bytes=policy_pack_bytes,
        salts_bytes=salts_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        expected_log_id=expected_log_id,
        witness_quorum_policy=witness_quorum_policy,
        source_files_by_id=source_map,
        policy_pack=policy_pack,
        expected_policy_digest=expected_policy_digest,
        smt_config=smt_config,
        allow_exact_policy_fallback=allow_exact_policy_fallback,
        sql_certificate=sql_certificate,
        sql_public_key_pem=sql_public_key_pem,
        expected_sql_proof_digest=expected_sql_proof_digest,
        settlement_public_key_pem=settlement_public_key_pem,
        expected_settlement_anchor_digest=expected_settlement_anchor_digest,
        intake_public_key_pem=intake_public_key_pem,
        expected_intake_mapping_digest=expected_intake_mapping_digest,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        require_embedded_policy_file=True,
        expected_knowledge_cutoff_utc=expected_knowledge_cutoff_utc,
        trust_root=trust_root,
        governance_root_public_key_pem=governance_root_public_key_pem,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
        supersession_index=supersession_index,
    )


def export_salt_redacted_bundle_zip(
    source_zip: Path,
    dest_zip: Path,
    *,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    policy_pack: BankPolicyPack | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
    trust_root: InstitutionalTrustRoot | None = None,
    trust_evaluation_time_utc: str | None = None,
) -> dict[str, Any]:
    """Verify a `.zip` bundle fail-closed and export a `31 U.S.C. § 5318(g)(2)` salt-redacted archive.

    Strips privileged `salts.json` while preserving bit-deterministic ZIP framing and every signed
    artifact so external auditors and examiners can re-verify the exported archive offline without
    holding raw 256-bit selective-disclosure salts.
    """
    source_bytes = source_zip.read_bytes()
    audit = verify_bundle_zip(
        source_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        policy_pack=policy_pack,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    if not audit.verified:
        raise BundleError(
            f"Refusing to export salt-redacted copy of unverified bundle: {audit.errors[:3]}"
        )

    members = read_hardened_bundle_zip(source_bytes)
    had_salts = "salts.json" in members
    redacted_members = {k: v for k, v in members.items() if k != "salts.json"}

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname in sorted(redacted_members):
            _write_deterministic_zip_member(zf, arcname, redacted_members[arcname])
    redacted_zip_bytes = out_buf.getvalue()
    atomic_write_bytes(dest_zip, redacted_zip_bytes, mode=0o644, fsync=True)

    recheck_members = read_hardened_bundle_zip(redacted_zip_bytes)
    if "salts.json" in recheck_members:
        raise BundleSecurityError(
            "31 U.S.C. 5318(g)(2) redaction invariant violated: salts.json present in exported archive"
        )
    recheck_audit = verify_bundle_zip(
        redacted_zip_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        policy_pack=policy_pack,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    if not recheck_audit.verified:
        raise BundleError(f"Redacted archive failed post-export offline verification: {recheck_audit.errors[:3]}")
    sigs_obj = loads_strict_json(recheck_members["signatures.json"])
    return {
        "status": "EXPORTED_SALT_REDACTED_BUNDLE",
        "bundle_id": str(sigs_obj.get("bundle_id") or ""),
        "source_zip": str(source_zip),
        "out_zip": str(dest_zip),
        "out_zip_sha256": sha256_hex(redacted_zip_bytes),
        "salts_stripped": True,
        "source_had_salts": had_salts,
        "members": sorted(recheck_members.keys()),
        "verified": True,
    }


def extract_verified_fincen_xml(
    source_zip: Path,
    *,
    out_xml_path: Path | None = None,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    policy_pack: BankPolicyPack | None = None,
    require_approval: bool = True,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
    require_submission_ready_tin: bool = True,
    trust_root: InstitutionalTrustRoot | None = None,
    trust_evaluation_time_utc: str | None = None,
) -> dict[str, Any]:
    """Fail-closed extraction of `fincen_sar.xml` gated on signatures, MLRO approval & non-placeholder TINs."""
    source_bytes = source_zip.read_bytes()
    audit = verify_bundle_zip(
        source_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        policy_pack=policy_pack,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    if not audit.verified:
        raise BundleError(
            f"Refusing to extract FinCEN SAR XML from unverified or unapproved bundle: {audit.errors[:3]}"
        )
    if require_approval and audit.reviewer_signature_status != "VERIFIED":
        raise BundleError(
            "Independent MLRO approval signature (approval.json + --reviewer-pub) is required before extracting "
            f"FinCEN SAR XML (got reviewer_signature_status={audit.reviewer_signature_status!r})"
        )

    members = read_hardened_bundle_zip(source_bytes)
    xml_bytes = members.get("fincen_sar.xml")
    if xml_bytes is None:
        raise BundleError(
            f"Bundle does not contain fincen_sar.xml (disposition={audit.disposition}, fincen_xml_status={audit.fincen_xml_status})"
        )
    xml_res = validate_fincen_sar_xml(xml_bytes)
    if not xml_res.valid:
        raise BundleError(f"Embedded fincen_sar.xml failed FinCEN SAR XML 2.0 validation: {xml_res.errors[:3]}")
    if require_submission_ready_tin and xml_res.filing_readiness != "EFILING_SUBMISSION_READY":
        raise BundleError(
            "FinCEN SAR XML carries draft placeholder institution identifiers and is NOT E-Filing submission-ready: "
            f"{'; '.join(xml_res.placeholder_warnings[:3])}. "
            "Re-seal with --filing-config <institution.json> (or pass --allow-draft-tin for non-filing review)."
        )

    if out_xml_path is not None:
        atomic_write_bytes(out_xml_path, xml_bytes, mode=0o600, fsync=True)

    sigs_obj = loads_strict_json(members["signatures.json"])
    return {
        "status": "EXTRACTED_VERIFIED_FINCEN_XML",
        "verified": True,
        "bundle_id": str(sigs_obj.get("bundle_id") or ""),
        "disposition": audit.disposition,
        "reviewer_signature_status": audit.reviewer_signature_status,
        "filing_readiness": xml_res.filing_readiness,
        "placeholder_warnings": list(xml_res.placeholder_warnings),
        "total_suspicious_amount": xml_res.total_suspicious_amount,
        "xml_sha256": sha256_hex(xml_bytes),
        "xml_bytes_len": len(xml_bytes),
        "out_xml_path": str(out_xml_path) if out_xml_path is not None else None,
    }


def extract_verified_goaml_xml(
    source_zip: Path,
    *,
    goaml_config: Any | None = None,
    out_xml_path: Path | None = None,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    policy_pack: BankPolicyPack | None = None,
    require_approval: bool = True,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
    require_submission_ready: bool = True,
    trust_root: InstitutionalTrustRoot | None = None,
    trust_evaluation_time_utc: str | None = None,
) -> dict[str, Any]:
    """Fail-closed on-demand UNODC goAML 5.0 / EU AMLR Art. 69 STR XML compiler & extractor.

    Preserves the wire-locked 12-member `.zip` bundle schema (`ALLOWED_BUNDLE_MEMBERS == 12`):
    verifies signatures, MLRO approval, and embedded ledger integrity offline before compiling
    and validating a canonical goAML 5.0 STR XML payload gated on `GOAML_SUBMISSION_READY`.
    """
    from .goaml_xml import (
        compile_goaml_str_xml,
        load_goaml_reporting_entity_config,
        validate_goaml_str_xml,
    )

    source_bytes = source_zip.read_bytes()
    audit = verify_bundle_zip(
        source_bytes,
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        policy_pack=policy_pack,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        trust_root=trust_root,
        trust_evaluation_time_utc=trust_evaluation_time_utc,
    )
    if not audit.verified:
        raise BundleError(
            f"Refusing to compile/extract goAML 5.0 STR XML from unverified or unapproved bundle: {audit.errors[:3]}"
        )
    if require_approval and audit.reviewer_signature_status != "VERIFIED":
        raise BundleError(
            "Independent MLRO approval signature (approval.json + --reviewer-pub) is required before extracting "
            f"goAML 5.0 STR XML (got reviewer_signature_status={audit.reviewer_signature_status!r})"
        )
    if audit.disposition != "SAR_ESCALATION_DRAFT":
        raise BundleError(
            f"Refusing to emit goAML 5.0 STR XML for non-SAR disposition {audit.disposition!r}"
        )

    members = read_hardened_bundle_zip(source_bytes)
    manifest = loads_strict_json(members["manifest.json"])
    narrative_text = members["narrative.txt"].decode("utf-8")
    case_meta = manifest.get("case") or {}
    if int(case_meta.get("unresolved_typed_hole_count") or 0) > 0:
        raise BundleError("Cannot extract goAML 5.0 STR XML while unresolved MLRO TypedHoles remain")

    ledger_hdr = manifest.get("ledger") or {}
    snap = ledger_hdr.get("snapshot") if isinstance(ledger_hdr, dict) else None
    if isinstance(snap, dict) and "transactions" in snap:
        reconstructed_ledger = CanonicalLedger.build(
            namespace=str(ledger_hdr.get("namespace", "embedded")),
            entities=snap.get("entities") or [],
            accounts=snap.get("accounts") or [],
            relationships=snap.get("relationships") or [],
            transactions=snap.get("transactions") or [],
            source_files=[SourceFileMeta(**sf) for sf in (snap.get("source_files") or [])],
            validate_references=False,
        )
    else:
        cited = manifest.get("cited_records") or []
        reconstructed_ledger = CanonicalLedger.build(
            namespace=str(ledger_hdr.get("namespace", "embedded")),
            entities=[r["payload"] for r in cited if r["kind"] == "entities"],
            accounts=[r["payload"] for r in cited if r["kind"] == "accounts"],
            relationships=[r["payload"] for r in cited if r["kind"] == "relationships"],
            transactions=[r["payload"] for r in cited if r["kind"] == "transactions"],
            validate_references=False,
        )
    reconstructed_ledger.reconciliation = ledger_hdr.get("reconciliation") or reconstructed_ledger.reconciliation

    proposal = ProposedInvestigation.model_validate({
        "case_id": case_meta["case_id"],
        "subject_id": case_meta["subject_id"],
        "disposition": audit.disposition,
        "classification": audit.classification,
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
        "agent_delegation": case_meta.get("agent_delegation"),
    })

    cfg = load_goaml_reporting_entity_config(goaml_config) if goaml_config is not None else None
    compiled = compile_goaml_str_xml(
        proposal,
        reconstructed_ledger,
        config=cfg,
        narrative_text=narrative_text,
    )
    xml_res = validate_goaml_str_xml(
        compiled.xml_bytes,
        expected_exact_total=compiled.total_suspicious_amount,
        expected_currency=compiled.currency_code_local,
    )
    if not xml_res.valid:
        raise BundleError(f"Compiled goAML 5.0 STR XML failed validation: {xml_res.errors[:3]}")
    if require_submission_ready and xml_res.filing_readiness != "GOAML_SUBMISSION_READY":
        raise BundleError(
            "goAML 5.0 STR XML carries draft placeholder reporting-entity identifiers and is NOT FIU submission-ready: "
            f"{'; '.join(xml_res.placeholder_warnings[:3])}. "
            "Supply --goaml-config <goaml_entity.json> (or pass --allow-draft-goaml for non-filing review)."
        )

    if out_xml_path is not None:
        atomic_write_bytes(out_xml_path, compiled.xml_bytes, mode=0o600, fsync=True)

    sigs_obj = loads_strict_json(members["signatures.json"])
    return {
        "status": "EXTRACTED_VERIFIED_GOAML_XML",
        "verified": True,
        "bundle_id": str(sigs_obj.get("bundle_id") or ""),
        "disposition": audit.disposition,
        "reviewer_signature_status": audit.reviewer_signature_status,
        "filing_readiness": xml_res.filing_readiness,
        "placeholder_warnings": list(xml_res.placeholder_warnings),
        "currency_code_local": compiled.currency_code_local,
        "total_suspicious_amount": compiled.total_suspicious_amount,
        "transaction_count": compiled.transaction_count,
        "report_digest": compiled.report_digest,
        "xml_sha256": compiled.xml_sha256,
        "xml_bytes_len": len(compiled.xml_bytes),
        "out_xml_path": str(out_xml_path) if out_xml_path is not None else None,
    }
