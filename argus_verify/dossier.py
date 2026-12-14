"""Self-Contained, Audience-Safe `SR 11-7` / `SR 26-2` MRM Examination Dossier (`argus_verify/dossier.py`).

Unifies an institution's complete 7-morphism compliance governance posture into one deterministic,
air-gapped examination archive verifiable offline in a single command (`argus verify <dossier_dir>`):
  1. Active `BankPolicyPack` (`policy_digest` + `STATUTORY_FLOOR` rules);
  2. `0..N` verified `.zip` case bundles — automatically stripping `salts.json`, `fincen_sar.xml`,
     `narrative.txt`, and SAR existence markers (`31 U.S.C. § 5318(g)(2)`) when compiled for
     restricted audiences (`PUBLIC_SCITT_VERIFIER` or `SECTION_314B_PARTNER`);
  3. Optional signed `BelowTheLineGovernanceReport` (enforcing `candidate_policy_digest == policy_digest`);
  4. Optional signed `OperationalDriftReport`, `FederatedDriftConsensusReport`, and `FORECASTS.md` audit;
  5. Optional `CanaryEvaluationReport` (`FP == 0 & FN == 0`), `LongitudinalContinuityCertificate`,
     and DST-aware `CTRAggregationCertificate`;
  6. Archival Swiss-Ledger `index.html` (zero-CDN `inspector.css` + W3C `sha384` SRI + CSP3) and
     128-bit CSPRNG `CaMeL`-spotlighted `index.md` executive index.
"""
from __future__ import annotations

import json
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from .bundle import read_hardened_bundle_zip, verify_bundle_zip
from .canary import CanaryEvaluationReport
from .canonical import (
    atomic_write_bytes,
    canonical_digest,
    loads_strict_json,
    parse_utc_timestamp,
    safe_existing_dir,
    safe_existing_file,
    sha256_hex,
    uuid7_from_digest,
)
from .confidentiality import (
    FORBIDDEN_PRIVATE_KEY_BYTE_MARKERS,
    find_restricted_audience_token_violations,
)
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .drift import (
    FederatedDriftConsensusReport,
    OperationalDriftReport,
    audit_forecast_registry,
    verify_federated_drift_consensus_report,
    verify_operational_drift_report,
)
from .federation import WitnessQuorumPolicy
from .longitudinal import (
    CTRAggregationCertificate,
    LongitudinalContinuityCertificate,
    verify_ctr_aggregation_certificate,
    verify_longitudinal_continuity_certificate,
)
from .policy import BankPolicyPack
from .queue_completeness import (
    QueueCompletenessCertificate,
    verify_queue_completeness_certificate,
)
from .reconciliation import OCCFormPS01Attestation, verify_occ_ps01_attestation
from .replay import BelowTheLineGovernanceReport, verify_btl_governance_report
from .selective_disclosure import AUDIENCE_ALLOWED_FIELDS
from .trust_root import InstitutionalTrustRoot, KeyRole, verify_institutional_trust_root
from .ui.security import (
    HTML_META_CSP,
    compute_sri_sha384,
    escape_html_text,
    generate_spotlighting_nonce,
    spotlight_untrusted_text,
    validate_inspector_id,
)

MRM_DOSSIER_VERSION = "argus-mrm-dossier-v1"
MRM_DOSSIER_DOMAIN = b"argus.mrm.dossier.v1"
MRM_DOSSIER_SIG_DOMAIN = b"argus.mrm.dossier.sig.v1"

DossierAudience = Literal[
    "SOVEREIGN_EXAMINER",
    "INTERNAL_MRM_VALIDATOR",
    "SECTION_314B_PARTNER",
    "PUBLIC_SCITT_VERIFIER",
]
RESTRICTED_TIPPING_OFF_AUDIENCES: frozenset[str] = frozenset({
    "SECTION_314B_PARTNER",
    "PUBLIC_SCITT_VERIFIER",
})


class DossierError(ValueError):
    """Raised fail-closed on invalid MRM examination dossier inputs, policy mismatches, or confidentiality leaks."""


@dataclass(frozen=True)
class DossierArtifactRecord:
    """Deterministic SHA-256 inventory entry for one file sealed inside an MRM examination dossier."""

    artifact_id: str
    kind: str
    relative_path: str
    sha256: str
    size_bytes: int
    digest_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "artifact_id": self.artifact_id,
            "kind": self.kind,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }
        if self.digest_ref is not None:
            out["digest_ref"] = self.digest_ref
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DossierArtifactRecord:
        return cls(
            artifact_id=str(data["artifact_id"]),
            kind=str(data["kind"]),
            relative_path=str(data["relative_path"]),
            sha256=str(data["sha256"]),
            size_bytes=int(data["size_bytes"]),
            digest_ref=str(data["digest_ref"]) if data.get("digest_ref") is not None else None,
        )


@dataclass(frozen=True)
class MRMExaminationDossier:
    """Cryptographically bound SR 11-7 / SR 26-2 MRM examination dossier."""

    dossier_version: str
    dossier_id: str
    compiled_at_utc: str
    institution_id: str
    examination_title: str
    audience: DossierAudience
    policy_id: str
    policy_version: str
    policy_digest: str
    statutory_floor_rule_count: int
    case_count: int
    cases_verified_count: int
    btl_gate_passed: bool | None
    drift_status: str | None
    federated_consensus_regime: str | None
    canary_gate_passed: bool | None
    canary_total_cases: int | None
    longitudinal_status: str | None
    ctr_status: str | None
    forecasts_valid: bool | None
    forecasts_due_ids: tuple[str, ...]
    artifacts: tuple[DossierArtifactRecord, ...]
    dossier_digest: str
    signature: dict[str, str] | None = None
    queue_completeness_status: str | None = None
    ps01_status: str | None = None
    _artifact_payloads: dict[str, bytes] = field(default_factory=dict, repr=False, compare=False)

    def body_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "dossier_version": self.dossier_version,
            "compiled_at_utc": self.compiled_at_utc,
            "institution_id": self.institution_id,
            "examination_title": self.examination_title,
            "audience": self.audience,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "statutory_floor_rule_count": self.statutory_floor_rule_count,
            "case_count": self.case_count,
            "cases_verified_count": self.cases_verified_count,
            "btl_gate_passed": self.btl_gate_passed,
            "drift_status": self.drift_status,
            "federated_consensus_regime": self.federated_consensus_regime,
            "canary_gate_passed": self.canary_gate_passed,
            "canary_total_cases": self.canary_total_cases,
            "longitudinal_status": self.longitudinal_status,
            "ctr_status": self.ctr_status,
            "forecasts_valid": self.forecasts_valid,
            "forecasts_due_ids": list(self.forecasts_due_ids),
            "artifacts": [a.to_dict() for a in self.artifacts],
        }
        if self.queue_completeness_status is not None:
            out["queue_completeness_status"] = self.queue_completeness_status
        if self.ps01_status is not None:
            out["ps01_status"] = self.ps01_status
        return out

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["dossier_id"] = self.dossier_id
        out["dossier_digest"] = self.dossier_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out


def _json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _safe_rel_artifact_path(rel_path: str) -> str:
    clean = rel_path.replace("\\", "/").strip()
    if (
        not clean
        or clean.startswith("/")
        or ".." in clean.split("/")
        or not clean.startswith("artifacts/")
    ):
        raise DossierError(f"Unsafe dossier artifact relative_path rejected: {rel_path!r}")
    return clean


def _normalize_audience(audience: str) -> DossierAudience:
    clean = audience.strip().upper()
    if clean == "SOVEREIGN_EXAMINER":
        return "SOVEREIGN_EXAMINER"
    if clean == "INTERNAL_MRM_VALIDATOR":
        return "INTERNAL_MRM_VALIDATOR"
    if clean == "SECTION_314B_PARTNER":
        return "SECTION_314B_PARTNER"
    if clean == "PUBLIC_SCITT_VERIFIER":
        return "PUBLIC_SCITT_VERIFIER"
    raise DossierError(f"Unsupported MRM examination dossier audience: {audience!r}")


def compile_mrm_examination_dossier(
    *,
    institution_id: str,
    policy_pack: BankPolicyPack,
    audience: DossierAudience = "SOVEREIGN_EXAMINER",
    bundle_zip_paths: Sequence[Path | str] = (),
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    btl_report: BelowTheLineGovernanceReport | None = None,
    drift_report: OperationalDriftReport | None = None,
    federated_consensus: FederatedDriftConsensusReport | None = None,
    canary_report: CanaryEvaluationReport | None = None,
    longitudinal_cert: LongitudinalContinuityCertificate | None = None,
    ctr_cert: CTRAggregationCertificate | None = None,
    queue_completeness_cert: QueueCompletenessCertificate | None = None,
    ps01_attestation: OCCFormPS01Attestation | None = None,
    log_public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    governance_root_public_key_pem: bytes | None = None,
    trust_evaluation_time_utc: str | None = None,
    forecasts_source: Path | str | None = None,
    examination_title: str = "SR 11-7 / SR 26-2 BSA-AML Examination Dossier",
    signer: AnySigner | None = None,
    compiled_at_utc: str | None = None,
) -> MRMExaminationDossier:
    """Compile and cryptographically cross-bind an air-gapped, audience-safe MRM examination dossier."""
    inst = institution_id.strip()
    if not inst:
        raise DossierError("compile_mrm_examination_dossier requires non-empty institution_id")
    eff_audience = _normalize_audience(audience)
    ts_dt = parse_utc_timestamp(compiled_at_utc) if compiled_at_utc else datetime.now(UTC)
    ts_iso = ts_dt.isoformat().replace("+00:00", "Z")

    policy_digest = policy_pack.policy_digest()
    floor_count = sum(1 for r in policy_pack.rules if r.enabled and r.effect == "STATUTORY_FLOOR") + sum(
        1 for u in policy_pack.ubo_subset_rules if u.enabled and u.effect == "STATUTORY_FLOOR"
    )

    artifacts: list[DossierArtifactRecord] = []
    payloads: dict[str, bytes] = {}

    def _add_artifact(aid: str, kind: str, rel_path: str, raw: bytes, digest_ref: str | None = None) -> None:
        safe_rel = _safe_rel_artifact_path(rel_path)
        for marker in FORBIDDEN_PRIVATE_KEY_BYTE_MARKERS:
            if marker in raw:
                raise DossierError(f"Private key material forbidden in dossier artifact '{safe_rel}'")
        payloads[safe_rel] = raw
        artifacts.append(
            DossierArtifactRecord(
                artifact_id=aid,
                kind=kind,
                relative_path=safe_rel,
                sha256=sha256_hex(raw),
                size_bytes=len(raw),
                digest_ref=digest_ref,
            )
        )

    # 1. Policy Pack (mandatory anchor)
    _add_artifact(
        "policy-pack",
        "BANK_POLICY_PACK",
        "artifacts/policy_pack.json",
        _json_bytes(policy_pack.model_dump(mode="json")),
        digest_ref=policy_digest,
    )

    # 1b. Optional InstitutionalTrustRoot (0 SAR bits, public keys only -> safe for all audiences)
    if trust_root is not None:
        ok_tr, tr_errs = verify_institutional_trust_root(
            trust_root,
            governance_root_public_key_pem=governance_root_public_key_pem,
        )
        if not ok_tr:
            raise DossierError(f"Invalid InstitutionalTrustRoot: {'; '.join(tr_errs)}")
        _add_artifact(
            "institutional-trust-root",
            "INSTITUTIONAL_TRUST_ROOT",
            "artifacts/trust_root.json",
            _json_bytes(trust_root.to_dict()),
            digest_ref=trust_root.trust_root_digest,
        )

    # 2. Sealed .zip case bundles (audience-redacted for restricted tipping-off audiences!)
    cases_verified = 0
    for idx, raw_zip_path in enumerate(bundle_zip_paths, 1):
        zp = Path(raw_zip_path)
        zip_bytes = zp.read_bytes()
        audit = verify_bundle_zip(
            zip_bytes,
            compiler_public_key_pem=compiler_public_key_pem,
            reviewer_public_key_pem=reviewer_public_key_pem,
            log_public_key_pem=log_public_key_pem,
            sql_public_key_pem=sql_public_key_pem,
            settlement_public_key_pem=settlement_public_key_pem,
            intake_public_key_pem=intake_public_key_pem,
            agent_trace_public_key_pem=agent_trace_public_key_pem,
            witness_quorum_policy=witness_quorum_policy,
            trust_root=trust_root,
            trust_evaluation_time_utc=trust_evaluation_time_utc,
        )
        if not audit.verified:
            raise DossierError(f"Cannot embed unverified bundle '{zp}': {'; '.join(audit.errors)}")
        cases_verified += 1
        safe_case_slug = validate_inspector_id(f"case-{idx:03d}")

        if eff_audience in RESTRICTED_TIPPING_OFF_AUDIENCES:
            # 31 U.S.C. § 5318(g)(2) redaction: NEVER embed salts.json, fincen_sar.xml, narrative.txt, or SAR disposition
            members = read_hardened_bundle_zip(zip_bytes)
            receipt_raw = members.get("audit_receipt.json")
            if receipt_raw is None:
                raise DossierError(f"Verified bundle '{zp}' is missing audit_receipt.json required for restricted dossier")
            receipt_obj = loads_strict_json(receipt_raw)
            allowed_keys = AUDIENCE_ALLOWED_FIELDS[eff_audience]
            redacted_view: dict[str, Any] = {
                "audience": eff_audience,
                "receipt_digest": receipt_obj.get("receipt_digest"),
                "field_merkle_root": receipt_obj.get("field_merkle_root"),
                "verified_offline": True,
                "allowed_summary": {
                    k: v
                    for k, v in (
                        ("bundle_id", receipt_obj.get("bundle_id")),
                        ("payload_digest", audit.payload_digest),
                        ("ledger_digest", audit.ledger_digest),
                        ("policy_digest", audit.policy_digest),
                        ("claims_checked", audit.claims_checked),
                        ("verification_status", audit.claim_verification_status),
                    )
                    if k in allowed_keys
                },
            }
            redacted_bytes = _json_bytes(redacted_view)
            _add_artifact(
                safe_case_slug,
                "REDACTED_AUDIT_RECEIPT",
                f"artifacts/cases/{safe_case_slug}_receipt.json",
                redacted_bytes,
                digest_ref=audit.payload_digest,
            )
        else:
            _add_artifact(
                safe_case_slug,
                "VERIFIED_BUNDLE_ZIP",
                f"artifacts/cases/{safe_case_slug}.zip",
                zip_bytes,
                digest_ref=audit.payload_digest,
            )

    # 3. Optional Below-the-Line Governance Report (SR 26-2)
    sub_pub_pem: bytes | None = compiler_public_key_pem or (signer.public_key_pem() if signer is not None else None)
    btl_passed: bool | None = None
    if btl_report is not None:
        btl_pub, btl_tr_err = _resolve_dossier_sub_pub_checked(
            btl_report.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("MRM_DOSSIER_SIGNER", "GOVERNANCE_ROOT"),
            self_asserted_timestamp_utc=btl_report.generated_at_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if btl_tr_err:
            raise DossierError(f"Invalid BelowTheLineGovernanceReport: {btl_tr_err}")
        ok_btl, btl_errs = verify_btl_governance_report(
            btl_report,
            public_key_pem=btl_pub,
        )
        if not ok_btl:
            raise DossierError(f"Invalid BelowTheLineGovernanceReport: {'; '.join(btl_errs)}")
        if btl_report.candidate_policy_digest != policy_digest:
            raise DossierError(
                f"BTL candidate_policy_digest ({btl_report.candidate_policy_digest}) does not match "
                f"dossier policy_pack digest ({policy_digest})"
            )
        if not btl_report.btl_gate_passed:
            raise DossierError("Cannot seal MRM examination dossier with failed Below-the-Line governance gate")
        btl_passed = btl_report.btl_gate_passed
        _add_artifact(
            "btl-governance",
            "BTL_GOVERNANCE_REPORT",
            "artifacts/btl_report.json",
            _json_bytes(btl_report.to_dict()),
            digest_ref=btl_report.report_digest,
        )

    # 4. Optional Operational Drift Report
    drift_status: str | None = None
    if drift_report is not None:
        dr_pub, dr_tr_err = _resolve_dossier_sub_pub_checked(
            drift_report.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("MRM_DOSSIER_SIGNER", "GOVERNANCE_ROOT"),
            self_asserted_timestamp_utc=drift_report.evaluated_at_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if dr_tr_err:
            raise DossierError(f"Invalid OperationalDriftReport: {dr_tr_err}")
        ok_dr, dr_errs = verify_operational_drift_report(
            drift_report,
            public_key_pem=dr_pub,
        )
        if not ok_dr:
            raise DossierError(f"Invalid OperationalDriftReport: {'; '.join(dr_errs)}")
        if drift_report.policy_digest is not None and drift_report.policy_digest != policy_digest:
            raise DossierError(
                f"OperationalDriftReport policy_digest ({drift_report.policy_digest}) mismatches dossier policy_digest ({policy_digest})"
            )
        drift_status = drift_report.status
        _add_artifact(
            "drift-telemetry",
            "OPERATIONAL_DRIFT_REPORT",
            "artifacts/drift_report.json",
            _json_bytes(drift_report.to_dict()),
            digest_ref=drift_report.report_digest,
        )

    # 5. Optional Federated Drift Consensus Report
    fed_regime: str | None = None
    if federated_consensus is not None:
        fc_pub, fc_tr_err = _resolve_dossier_sub_pub_checked(
            federated_consensus.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("MRM_DOSSIER_SIGNER", "GOVERNANCE_ROOT"),
            self_asserted_timestamp_utc=federated_consensus.evaluated_at_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if fc_tr_err:
            raise DossierError(f"Invalid FederatedDriftConsensusReport: {fc_tr_err}")
        ok_fc, fc_errs = verify_federated_drift_consensus_report(
            federated_consensus,
            public_key_pem=fc_pub,
        )
        if not ok_fc:
            raise DossierError(f"Invalid FederatedDriftConsensusReport: {'; '.join(fc_errs)}")
        if drift_report is not None and federated_consensus.local_report_digest != drift_report.report_digest:
            raise DossierError("FederatedDriftConsensusReport local_report_digest does not match OperationalDriftReport")
        fed_regime = federated_consensus.regime
        _add_artifact(
            "federated-drift-consensus",
            "FEDERATED_DRIFT_CONSENSUS",
            "artifacts/federated_drift_consensus.json",
            _json_bytes(federated_consensus.to_dict()),
            digest_ref=federated_consensus.report_digest,
        )

    # 6. Optional Operational Canary Report
    canary_passed: bool | None = None
    canary_total: int | None = None
    if canary_report is not None:
        if not canary_report.gate_passed or canary_report.false_rejections != 0 or canary_report.false_acceptances != 0:
            raise DossierError("Cannot seal MRM examination dossier with failing CanaryEvaluationReport (FP!=0 or FN!=0)")
        canary_passed = canary_report.gate_passed
        canary_total = canary_report.total_cases
        _add_artifact(
            "canary-telemetry",
            "CANARY_EVALUATION_REPORT",
            "artifacts/canary_report.json",
            _json_bytes(canary_report.to_dict()),
            digest_ref=canary_report.report_digest,
        )

    # 7. Optional Longitudinal Continuity Certificate
    long_status: str | None = None
    if longitudinal_cert is not None:
        if eff_audience in RESTRICTED_TIPPING_OFF_AUDIENCES:
            raise DossierError(
                "LongitudinalContinuityCertificate contains SAR disposition metadata and cannot be embedded "
                f"in restricted audience {eff_audience!r} dossier"
            )
        lc_pub, lc_tr_err = _resolve_dossier_sub_pub_checked(
            longitudinal_cert.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("MRM_DOSSIER_SIGNER", "COMPILER", "QUEUE_AUDITOR"),
            self_asserted_timestamp_utc=longitudinal_cert.evaluated_at_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if lc_tr_err:
            raise DossierError(f"Invalid or failed LongitudinalContinuityCertificate: {lc_tr_err}")
        ok_lc, lc_errs = verify_longitudinal_continuity_certificate(
            longitudinal_cert,
            public_key_pem=lc_pub,
        )
        if not ok_lc or longitudinal_cert.status != "VERIFIED":
            raise DossierError(f"Invalid or failed LongitudinalContinuityCertificate: {'; '.join(lc_errs)}")
        long_status = longitudinal_cert.status
        _add_artifact(
            "longitudinal-continuity",
            "LONGITUDINAL_CONTINUITY_CERT",
            "artifacts/longitudinal_cert.json",
            _json_bytes(longitudinal_cert.to_dict()),
            digest_ref=longitudinal_cert.certificate_digest,
        )

    # 8. Optional Statutory CTR Cash Aggregation Certificate
    ctr_status: str | None = None
    if ctr_cert is not None:
        ctr_pub, ctr_tr_err = _resolve_dossier_sub_pub_checked(
            ctr_cert.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("MRM_DOSSIER_SIGNER", "COMPILER", "QUEUE_AUDITOR"),
            self_asserted_timestamp_utc=ctr_cert.evaluated_at_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if ctr_tr_err:
            raise DossierError(f"Invalid CTRAggregationCertificate: {ctr_tr_err}")
        ok_ctr, ctr_errs = verify_ctr_aggregation_certificate(
            ctr_cert,
            public_key_pem=ctr_pub,
        )
        if not ok_ctr:
            raise DossierError(f"Invalid CTRAggregationCertificate: {'; '.join(ctr_errs)}")
        ctr_status = ctr_cert.status
        _add_artifact(
            "ctr-aggregation",
            "CTR_AGGREGATION_CERT",
            "artifacts/ctr_cert.json",
            _json_bytes(ctr_cert.to_dict()),
            digest_ref=ctr_cert.certificate_digest,
        )

    # 8b. Optional 7th-Morphism pi_QUEUE Population Alert Queue Completeness Certificate (0 SAR bits -> safe for all audiences)
    queue_status: str | None = None
    if queue_completeness_cert is not None:
        qc_pub, qc_tr_err = _resolve_dossier_sub_pub_checked(
            queue_completeness_cert.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("QUEUE_AUDITOR",),
            self_asserted_timestamp_utc=queue_completeness_cert.audited_at_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if qc_tr_err:
            raise DossierError(f"Invalid or failed QueueCompletenessCertificate: {qc_tr_err}")
        ok_qc, qc_errs = verify_queue_completeness_certificate(
            queue_completeness_cert,
            public_key_pem=qc_pub,
        )
        if not ok_qc or queue_completeness_cert.status != "VERIFIED":
            raise DossierError(
                f"Invalid or failed QueueCompletenessCertificate: {'; '.join(qc_errs) or queue_completeness_cert.status}"
            )
        if (
            queue_completeness_cert.authorized_policy_digests
            and policy_digest not in queue_completeness_cert.authorized_policy_digests
        ):
            raise DossierError(
                f"QueueCompletenessCertificate authorized_policy_digests does not cover dossier policy_digest ({policy_digest})"
            )
        queue_status = queue_completeness_cert.status
        _add_artifact(
            "queue-completeness",
            "QUEUE_COMPLETENESS_CERT",
            "artifacts/queue_completeness_cert.json",
            _json_bytes(queue_completeness_cert.to_dict()),
            digest_ref=queue_completeness_cert.certificate_digest,
        )

    # 8c. Optional OCC Final Rule 12 CFR Part 15 Weekly Form PS-01 Attestation (0 SAR bits -> safe for all audiences)
    ps01_status: str | None = None
    if ps01_attestation is not None:
        ps_pub, ps_tr_err = _resolve_dossier_sub_pub_checked(
            ps01_attestation.signature,
            sub_pub_pem,
            trust_root,
            allowed_roles=("MRM_DOSSIER_SIGNER", "COMPILER", "QUEUE_AUDITOR"),
            self_asserted_timestamp_utc=ps01_attestation.reporting_period_end_utc,
            evaluation_time_utc=trust_evaluation_time_utc,
        )
        if ps_tr_err:
            raise DossierError(f"Invalid or non-compliant OCC Form PS-01 attestation: {ps_tr_err}")
        ok_ps, ps_errs = verify_occ_ps01_attestation(
            ps01_attestation,
            public_key_pem=ps_pub,
            log_public_key_pem=log_public_key_pem,
        )
        if not ok_ps or ps01_attestation.status != "COMPLIANT":
            raise DossierError(
                f"Invalid or non-compliant OCC Form PS-01 attestation: {'; '.join(ps_errs) or ps01_attestation.status}"
            )
        ps01_status = ps01_attestation.status
        _add_artifact(
            "occ-form-ps01",
            "OCC_FORM_PS01_ATTESTATION",
            "artifacts/occ_ps01_attestation.json",
            _json_bytes(ps01_attestation.to_dict()),
            digest_ref=ps01_attestation.attestation_digest,
        )

    # 9. Optional FORECASTS.md Horizon Audit
    forecasts_valid: bool | None = None
    forecasts_due: tuple[str, ...] = ()
    if forecasts_source is not None:
        f_audit = audit_forecast_registry(forecasts_source, as_of_utc=ts_iso)
        if not f_audit.valid:
            raise DossierError(f"Invalid FORECASTS.md registry: {'; '.join(f_audit.errors)}")
        forecasts_valid = f_audit.valid
        forecasts_due = f_audit.due_forecast_ids
        _add_artifact(
            "forecasts-audit",
            "FORECAST_REGISTRY_AUDIT",
            "artifacts/forecasts_audit.json",
            _json_bytes(f_audit.to_dict()),
        )

    provisional = MRMExaminationDossier(
        dossier_version=MRM_DOSSIER_VERSION,
        dossier_id="",
        compiled_at_utc=ts_iso,
        institution_id=inst,
        examination_title=examination_title.strip() or "MRM Examination Dossier",
        audience=eff_audience,
        policy_id=policy_pack.policy_id,
        policy_version=policy_pack.policy_version,
        policy_digest=policy_digest,
        statutory_floor_rule_count=floor_count,
        case_count=len(bundle_zip_paths),
        cases_verified_count=cases_verified,
        btl_gate_passed=btl_passed,
        drift_status=drift_status,
        federated_consensus_regime=fed_regime,
        canary_gate_passed=canary_passed,
        canary_total_cases=canary_total,
        longitudinal_status=long_status,
        ctr_status=ctr_status,
        forecasts_valid=forecasts_valid,
        forecasts_due_ids=forecasts_due,
        artifacts=tuple(artifacts),
        dossier_digest="",
        queue_completeness_status=queue_status,
        ps01_status=ps01_status,
    )
    dossier_digest = canonical_digest(provisional.body_dict(), domain=MRM_DOSSIER_DOMAIN)
    dossier_id = uuid7_from_digest(ts_iso, dossier_digest)
    sig_env: dict[str, str] | None = (
        serialize_signature_envelope(signer, MRM_DOSSIER_SIG_DOMAIN, dossier_digest)
        if signer is not None
        else None
    )
    return MRMExaminationDossier(
        dossier_version=provisional.dossier_version,
        dossier_id=dossier_id,
        compiled_at_utc=provisional.compiled_at_utc,
        institution_id=provisional.institution_id,
        examination_title=provisional.examination_title,
        audience=provisional.audience,
        policy_id=provisional.policy_id,
        policy_version=provisional.policy_version,
        policy_digest=provisional.policy_digest,
        statutory_floor_rule_count=provisional.statutory_floor_rule_count,
        case_count=provisional.case_count,
        cases_verified_count=provisional.cases_verified_count,
        btl_gate_passed=provisional.btl_gate_passed,
        drift_status=provisional.drift_status,
        federated_consensus_regime=provisional.federated_consensus_regime,
        canary_gate_passed=provisional.canary_gate_passed,
        canary_total_cases=provisional.canary_total_cases,
        longitudinal_status=provisional.longitudinal_status,
        ctr_status=provisional.ctr_status,
        forecasts_valid=provisional.forecasts_valid,
        forecasts_due_ids=provisional.forecasts_due_ids,
        artifacts=provisional.artifacts,
        dossier_digest=dossier_digest,
        signature=sig_env,
        queue_completeness_status=provisional.queue_completeness_status,
        ps01_status=provisional.ps01_status,
        _artifact_payloads=payloads,
    )


def render_dossier_index_html(
    dossier: MRMExaminationDossier,
    *,
    css_href: str = "assets/inspector.css",
    css_sri: str | None = None,
) -> str:
    """Render an Archival Swiss-Ledger zero-CDN HTML examination dossier index."""
    esc = escape_html_text
    sri_attr = f' integrity="{esc(css_sri)}" crossorigin="anonymous"' if css_sri else ""
    rows = "\n".join(
        f"        <tr><td><code>{esc(a.artifact_id)}</code></td><td>{esc(a.kind)}</td>"
        f"<td><code>{esc(a.relative_path)}</code></td><td><code>{esc(a.sha256[:16])}...</code></td>"
        f"<td>{a.size_bytes}</td></tr>"
        for a in dossier.artifacts
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        f"  <title>argus-verify MRM Examination Dossier | {esc(dossier.institution_id)}</title>\n"
        f'  <link rel="stylesheet" href="{esc(css_href)}"{sri_attr}>\n'
        "</head>\n"
        "<body>\n"
        '  <main class="bento-grid">\n'
        '    <section class="panel">\n'
        "      <h1>ARGUS-VERIFY MRM EXAMINATION DOSSIER</h1>\n"
        f"      <p><strong>{esc(dossier.examination_title)}</strong> — Institution: <code>{esc(dossier.institution_id)}</code> · "
        f"Audience: <code>{esc(dossier.audience)}</code> · Policy: <code>{esc(dossier.policy_id)}</code> "
        f"(<code>{esc(dossier.policy_digest[:16])}...</code>)</p>\n"
        f"      <p>Dossier Digest: <code>{esc(dossier.dossier_digest)}</code> · Cases Verified: "
        f"<code>{dossier.cases_verified_count}/{dossier.case_count}</code> · "
        f"BTL Gate: <code>{esc(str(dossier.btl_gate_passed))}</code> · "
        f"Drift: <code>{esc(str(dossier.drift_status))}</code> · "
        f"Consensus: <code>{esc(str(dossier.federated_consensus_regime))}</code> · "
        f"Canary: <code>{esc(str(dossier.canary_gate_passed))}</code></p>\n"
        "    </section>\n"
        '    <section class="panel">\n'
        "      <h2>Sealed Artifact SHA-256 Inventory</h2>\n"
        "      <table>\n"
        "        <thead><tr><th>Artifact</th><th>Kind</th><th>Relative Path</th><th>SHA-256</th><th>Bytes</th></tr></thead>\n"
        "        <tbody>\n"
        f"{rows}\n"
        "        </tbody>\n"
        "      </table>\n"
        "    </section>\n"
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )


def render_dossier_index_markdown(dossier: MRMExaminationDossier) -> str:
    """Render an OWASP LLM01 CaMeL + 128-bit CSPRNG Spotlighting Markdown examination summary."""
    nonce = generate_spotlighting_nonce()
    title_spot = spotlight_untrusted_text(dossier.examination_title, nonce=nonce)
    lines = [
        "# ARGUS-VERIFY MRM EXAMINATION DOSSIER (AGENT MARKDOWN SURFACE)",
        "",
        f"- **Dossier ID:** `{dossier.dossier_id}`",
        f"- **Institution:** `{dossier.institution_id}`",
        f"- **Audience:** `{dossier.audience}`",
        f"- **Compiled UTC:** `{dossier.compiled_at_utc}`",
        f"- **Policy Pack:** `{dossier.policy_id}` (`{dossier.policy_version}`, digest `{dossier.policy_digest}`)",
        f"- **STATUTORY_FLOOR Rules:** `{dossier.statutory_floor_rule_count}`",
        f"- **Verified Case Bundles:** `{dossier.cases_verified_count}/{dossier.case_count}`",
        f"- **BTL Gate Passed:** `{dossier.btl_gate_passed}`",
        f"- **Drift Status:** `{dossier.drift_status}`",
        f"- **Federated Drift Consensus:** `{dossier.federated_consensus_regime}`",
        f"- **Canary Gate Passed:** `{dossier.canary_gate_passed}` (`{dossier.canary_total_cases}` cases)",
        f"- **Longitudinal Status:** `{dossier.longitudinal_status}`",
        f"- **CTR Cash Status:** `{dossier.ctr_status}`",
        f"- **Alert Queue Completeness (`pi_QUEUE`):** `{dossier.queue_completeness_status}`",
        f"- **Forecasts Registry Valid:** `{dossier.forecasts_valid}` (due: `{list(dossier.forecasts_due_ids)}`)",
        f"- **Dossier Digest (`argus.mrm.dossier.v1`):** `{dossier.dossier_digest}`",
        "",
        "## Examination Title (Spotlit Untrusted Metadata)",
        title_spot,
        "",
        "## Sealed Artifact Inventory",
        "| Artifact | Kind | Path | SHA-256 | Bytes |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]
    for a in dossier.artifacts:
        lines.append(f"| `{a.artifact_id}` | `{a.kind}` | `{a.relative_path}` | `{a.sha256}` | {a.size_bytes} |")
    return "\n".join(lines) + "\n"


def export_mrm_examination_dossier(
    dossier: MRMExaminationDossier,
    output_dir: Path | str,
) -> dict[str, Any]:
    """Export an air-gapped self-verifying MRM Examination Dossier directory (strict LF)."""
    from .ui.html_renderer import load_inspector_asset_text

    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    (out_root / "assets").mkdir(parents=True, exist_ok=True)

    css_text = load_inspector_asset_text("inspector.css").replace("\r\n", "\n")
    css_bytes = css_text.encode("utf-8")
    atomic_write_bytes(out_root / "assets" / "inspector.css", css_bytes, mode=0o644, fsync=True)
    css_sri = compute_sri_sha384(css_text)

    # Validate & persist all artifact files atomically FIRST before publishing manifest/indexes.
    for art in dossier.artifacts:
        safe_rel = _safe_rel_artifact_path(art.relative_path)
        raw = dossier._artifact_payloads.get(safe_rel)
        if raw is None:
            raise DossierError(f"Missing in-memory bytes for dossier artifact '{safe_rel}'")
        atomic_write_bytes(out_root / safe_rel, raw, mode=0o644, fsync=True)

    html_doc = render_dossier_index_html(dossier, css_href="assets/inspector.css", css_sri=css_sri)
    md_doc = render_dossier_index_markdown(dossier)
    atomic_write_bytes(out_root / "index.html", html_doc.replace("\r\n", "\n").encode("utf-8"), mode=0o644, fsync=True)
    atomic_write_bytes(out_root / "index.md", md_doc.replace("\r\n", "\n").encode("utf-8"), mode=0o644, fsync=True)

    # Commit dossier_manifest.json LAST so a mid-export crash never exposes a manifest referencing missing files.
    manifest_bytes = _json_bytes(dossier.to_dict())
    atomic_write_bytes(out_root / "dossier_manifest.json", manifest_bytes, mode=0o644, fsync=True)

    return {
        "output_dir": str(out_root),
        "manifest_path": str(out_root / "dossier_manifest.json"),
        "index_html": str(out_root / "index.html"),
        "index_md": str(out_root / "index.md"),
        "dossier_id": dossier.dossier_id,
        "dossier_digest": dossier.dossier_digest,
        "audience": dossier.audience,
        "artifact_count": len(dossier.artifacts),
    }


def _verify_restricted_bytes_clean(raw: bytes, label: str) -> list[str]:
    return find_restricted_audience_token_violations(raw, label=label)


def _resolve_dossier_sub_pub_checked(
    sig_obj: Any,
    fallback_pub_pem: bytes | None,
    trust_root: InstitutionalTrustRoot | None,
    *,
    allowed_roles: tuple[KeyRole, ...],
    self_asserted_timestamp_utc: str | None = None,
    evaluation_time_utc: str | None = None,
) -> tuple[bytes | None, str | None]:
    """Resolve and strictly authorize a dossier sub-artifact signing key via InstitutionalTrustRoot."""
    if not isinstance(sig_obj, Mapping):
        if trust_root is not None and any(trust_root.records_for_role(r) for r in allowed_roles):
            return (
                None,
                f"Sub-artifact is unsigned, but InstitutionalTrustRoot governs role(s) {list(allowed_roles)}",
            )
        return None, None
    if trust_root is not None:
        raw_kid = sig_obj.get("key_id")
        kid = raw_kid.strip() if isinstance(raw_kid, str) and raw_kid.strip() else None
        if kid is None:
            return None, "Sub-artifact signature missing required key_id for InstitutionalTrustRoot verification"
        last_code = "TRUST_KEY_ROLE_UNAUTHORIZED"
        last_detail = "unauthorized"
        for role in allowed_roles:
            rec, verdict = trust_root.resolve_key_for_role(
                role,
                key_id=kid,
                self_asserted_timestamp_utc=self_asserted_timestamp_utc,
                evaluation_time_utc=evaluation_time_utc,
            )
            if verdict.verified and rec is not None:
                return rec.public_key_bytes(), None
            last_code = verdict.code
            last_detail = verdict.detail or "unauthorized"
        return (
            None,
            f"InstitutionalTrustRoot rejected sub-artifact signer '{kid}' for role(s) {list(allowed_roles)} "
            f"[{last_code}]: {last_detail}",
        )
    return fallback_pub_pem, None


def verify_mrm_examination_dossier(
    source: Path | str | MRMExaminationDossier | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    expected_audience: DossierAudience | None = None,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    governance_root_public_key_pem: bytes | None = None,
    trust_evaluation_time_utc: str | None = None,
    artifact_payloads: Mapping[str, bytes] | None = None,
    require_artifact_payloads: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Independently verify an exported or in-memory MRM Examination Dossier 100% offline."""
    errors: list[str] = []
    dossier_root: Path | None = None
    manifest: dict[str, Any]

    if trust_root is not None:
        ok_top_tr, top_tr_errs = verify_institutional_trust_root(
            trust_root,
            governance_root_public_key_pem=governance_root_public_key_pem,
            require_root_key_if_signed=governance_root_public_key_pem is not None,
        )
        if not ok_top_tr:
            errors.extend(f"InstitutionalTrustRoot integrity check failed: {e}" for e in top_tr_errs)

    if isinstance(source, MRMExaminationDossier):
        manifest = source.to_dict()
        in_memory_payloads: Mapping[str, bytes] | None = source._artifact_payloads
    elif isinstance(source, Mapping):
        manifest = dict(source)
        in_memory_payloads = dict(artifact_payloads) if artifact_payloads is not None else None
        if in_memory_payloads is None and require_artifact_payloads:
            errors.append(
                "Bare dossier manifest dict cannot verify embedded artifact payloads when require_artifact_payloads=True"
            )
    else:
        existing_dir = safe_existing_dir(source)
        if existing_dir is not None:
            dossier_root = existing_dir.resolve()
            mf_path: Path | None = dossier_root / "dossier_manifest.json"
        else:
            existing_file = safe_existing_file(source)
            mf_path = existing_file.resolve() if existing_file is not None else None
            dossier_root = mf_path.parent if mf_path is not None else None
        if mf_path is None or not mf_path.is_file():
            return False, [f"dossier_manifest.json not found at {source}"], {}
        try:
            manifest = loads_strict_json(mf_path.read_bytes())
        except Exception as exc:
            return False, [f"Malformed dossier_manifest.json: {exc}"], {}
        in_memory_payloads = None

    if manifest.get("dossier_version") != MRM_DOSSIER_VERSION:
        errors.append(
            f"Unsupported dossier_version {manifest.get('dossier_version')!r} (expected {MRM_DOSSIER_VERSION!r})"
        )

    audience_str = str(manifest.get("audience") or "").strip().upper()
    if audience_str not in ("SOVEREIGN_EXAMINER", "INTERNAL_MRM_VALIDATOR", "SECTION_314B_PARTNER", "PUBLIC_SCITT_VERIFIER"):
        errors.append(f"Unsupported dossier audience: {audience_str!r}")
    if expected_audience is not None and audience_str != expected_audience:
        errors.append(f"Dossier audience mismatch: expected {expected_audience!r}, observed {audience_str!r}")

    body = {k: v for k, v in manifest.items() if k not in ("dossier_id", "dossier_digest", "signature")}
    recomputed_digest = canonical_digest(body, domain=MRM_DOSSIER_DOMAIN)
    claimed_digest = str(manifest.get("dossier_digest") or "")
    if recomputed_digest != claimed_digest:
        errors.append(
            f"Dossier digest mismatch: claimed {claimed_digest!r}, computed {recomputed_digest!r}"
        )

    raw_sig = manifest.get("signature")
    if isinstance(raw_sig, Mapping):
        if public_key_pem is None and trust_root is None:
            errors.append("public_key_pem required to verify signed MRMExaminationDossier")
        else:
            sig_dict = {str(k): str(v) for k, v in raw_sig.items()}
            if trust_root is not None:
                t_dos = trust_root.verify_role_signature(
                    sig_dict,
                    required_role="MRM_DOSSIER_SIGNER",
                    domain=MRM_DOSSIER_SIG_DOMAIN,
                    signed_digest=recomputed_digest,
                    self_asserted_timestamp_utc=str(manifest["compiled_at_utc"]) if manifest.get("compiled_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if not t_dos.verified:
                    errors.append(
                        f"MRMExaminationDossier trust-root MRM_DOSSIER_SIGNER check failed [{t_dos.code}]: {t_dos.detail}"
                    )
            if public_key_pem is not None:
                ok_s, err_s = verify_any_signature_envelope(
                    public_key_pem,
                    MRM_DOSSIER_SIG_DOMAIN,
                    recomputed_digest,
                    sig_dict,
                )
                if not ok_s or raw_sig.get("signed_digest") != recomputed_digest:
                    errors.append(f"MRMExaminationDossier signature invalid: {err_s or 'signed_digest mismatch'}")
    elif public_key_pem is not None or (
        trust_root is not None and bool(trust_root.records_for_role("MRM_DOSSIER_SIGNER"))
    ):
        errors.append(
            "MRMExaminationDossier is unsigned, but verification requires MRM_DOSSIER_SIGNER signature"
        )

    pinned_policy_digest = str(manifest.get("policy_digest") or "")
    raw_artifacts = manifest.get("artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        errors.append("MRMExaminationDossier missing non-empty artifacts list")
        return False, errors, {"dossier_digest": recomputed_digest, "audience": audience_str}

    is_restricted = audience_str in RESTRICTED_TIPPING_OFF_AUDIENCES
    saw_policy = False
    artifacts_verified_count = 0

    for raw_art in raw_artifacts:
        if not isinstance(raw_art, Mapping):
            errors.append("Malformed artifact record in dossier manifest")
            continue
        art = DossierArtifactRecord.from_dict(raw_art)
        try:
            safe_rel = _safe_rel_artifact_path(art.relative_path)
        except DossierError as exc:
            errors.append(str(exc))
            continue

        # Confidentiality guard on restricted audiences (M263 target)
        if is_restricted and art.kind in ("VERIFIED_BUNDLE_ZIP", "LONGITUDINAL_CONTINUITY_CERT"):
            errors.append(
                f"31 U.S.C. 5318(g)(2) tipping-off violation: restricted audience '{audience_str}' "
                f"forbids artifact kind '{art.kind}' ({safe_rel})"
            )

        raw_bytes: bytes | None = None
        if in_memory_payloads is not None:
            raw_bytes = in_memory_payloads.get(safe_rel)
        elif dossier_root is not None:
            cand = dossier_root / safe_rel
            try:
                st = cand.lstat()
            except OSError:
                errors.append(f"Missing dossier artifact file: {safe_rel}")
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                errors.append(f"Unsafe non-regular or symlink dossier artifact rejected: {safe_rel}")
                continue
            resolved = cand.resolve()
            if not resolved.is_relative_to(dossier_root):
                errors.append(f"Path escape rejected for dossier artifact: {safe_rel}")
                continue
            raw_bytes = resolved.read_bytes()

        if art.kind == "BANK_POLICY_PACK":
            saw_policy = True

        if raw_bytes is None:
            if in_memory_payloads is not None:
                errors.append(f"Missing in-memory dossier artifact payload: {safe_rel}")
            continue
        artifacts_verified_count += 1

        if len(raw_bytes) != art.size_bytes or sha256_hex(raw_bytes) != art.sha256:
            errors.append(f"Artifact integrity mismatch for '{safe_rel}': SHA-256 or size differs from manifest")
            continue

        for pmarker in FORBIDDEN_PRIVATE_KEY_BYTE_MARKERS:
            if pmarker in raw_bytes:
                errors.append(f"Private key material detected in dossier artifact '{safe_rel}'")

        if is_restricted:
            errors.extend(_verify_restricted_bytes_clean(raw_bytes, safe_rel))

        # Deep semantic cross-binding verification of constituent artifacts
        if art.kind == "BANK_POLICY_PACK":
            try:
                pol = BankPolicyPack.model_validate(loads_strict_json(raw_bytes))
                if pol.policy_digest() != pinned_policy_digest:
                    errors.append(
                        f"Policy pack digest mismatch: file digest {pol.policy_digest()} != manifest {pinned_policy_digest}"
                    )
            except Exception as exc:
                errors.append(f"Invalid embedded policy_pack.json: {exc}")
        elif art.kind == "BTL_GOVERNANCE_REPORT":
            try:
                btl_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    btl_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("MRM_DOSSIER_SIGNER", "GOVERNANCE_ROOT"),
                    self_asserted_timestamp_utc=str(btl_data["generated_at_utc"]) if btl_data.get("generated_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"BTL artifact: {tr_err}")
                ok_b, b_errs = verify_btl_governance_report(btl_data, public_key_pem=sub_pub)
                if not ok_b:
                    errors.extend(f"BTL artifact: {e}" for e in b_errs)
                # Enforce exact policy_digest cross-binding between BTL candidate and dossier policy_pack (M264 target)
                if btl_data.get("candidate_policy_digest") != pinned_policy_digest:
                    errors.append(
                        f"BTL candidate_policy_digest ({btl_data.get('candidate_policy_digest')}) "
                        f"does not match dossier policy_digest ({pinned_policy_digest})"
                    )
                if btl_data.get("btl_gate_passed") is not True:
                    errors.append("Embedded BTL governance report has btl_gate_passed != True")
            except Exception as exc:
                errors.append(f"Invalid embedded btl_report.json: {exc}")
        elif art.kind == "OPERATIONAL_DRIFT_REPORT":
            try:
                dr_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    dr_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("MRM_DOSSIER_SIGNER", "GOVERNANCE_ROOT"),
                    self_asserted_timestamp_utc=str(dr_data["evaluated_at_utc"]) if dr_data.get("evaluated_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"Drift artifact: {tr_err}")
                ok_d, d_errs = verify_operational_drift_report(dr_data, public_key_pem=sub_pub)
                if not ok_d:
                    errors.extend(f"Drift artifact: {e}" for e in d_errs)
                if dr_data.get("policy_digest") not in (None, pinned_policy_digest):
                    errors.append("Embedded drift_report.json policy_digest mismatches dossier policy_digest")
            except Exception as exc:
                errors.append(f"Invalid embedded drift_report.json: {exc}")
        elif art.kind == "FEDERATED_DRIFT_CONSENSUS":
            try:
                fc_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    fc_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("MRM_DOSSIER_SIGNER", "GOVERNANCE_ROOT"),
                    self_asserted_timestamp_utc=str(fc_data["evaluated_at_utc"]) if fc_data.get("evaluated_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"Federated drift consensus artifact: {tr_err}")
                ok_fc, fc_errs = verify_federated_drift_consensus_report(fc_data, public_key_pem=sub_pub)
                if not ok_fc:
                    errors.extend(f"Federated drift consensus artifact: {e}" for e in fc_errs)
            except Exception as exc:
                errors.append(f"Invalid embedded federated_drift_consensus.json: {exc}")
        elif art.kind == "CANARY_EVALUATION_REPORT":
            try:
                can_data = loads_strict_json(raw_bytes, allow_floats=True)
                if can_data.get("gate_passed") is not True or can_data.get("false_rejections") != 0 or can_data.get("false_acceptances") != 0:
                    errors.append("Embedded canary_report.json fails FP==0 & FN==0 gate")
            except Exception as exc:
                errors.append(f"Invalid embedded canary_report.json: {exc}")
        elif art.kind == "LONGITUDINAL_CONTINUITY_CERT":
            try:
                lc_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    lc_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("MRM_DOSSIER_SIGNER", "COMPILER", "QUEUE_AUDITOR"),
                    self_asserted_timestamp_utc=str(lc_data["evaluated_at_utc"]) if lc_data.get("evaluated_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"Longitudinal cert artifact: {tr_err}")
                ok_lc, lc_errs = verify_longitudinal_continuity_certificate(lc_data, public_key_pem=sub_pub)
                if not ok_lc or lc_data.get("status") != "VERIFIED":
                    errors.extend(f"Longitudinal cert artifact: {e}" for e in lc_errs)
                    if lc_data.get("status") != "VERIFIED":
                        errors.append("Embedded longitudinal_cert.json status != VERIFIED")
            except Exception as exc:
                errors.append(f"Invalid embedded longitudinal_cert.json: {exc}")
        elif art.kind == "CTR_AGGREGATION_CERT":
            try:
                ctr_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    ctr_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("MRM_DOSSIER_SIGNER", "COMPILER", "QUEUE_AUDITOR"),
                    self_asserted_timestamp_utc=str(ctr_data["evaluated_at_utc"]) if ctr_data.get("evaluated_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"CTR cert artifact: {tr_err}")
                ok_c, c_errs = verify_ctr_aggregation_certificate(ctr_data, public_key_pem=sub_pub)
                if not ok_c:
                    errors.extend(f"CTR cert artifact: {e}" for e in c_errs)
            except Exception as exc:
                errors.append(f"Invalid embedded ctr_cert.json: {exc}")
        elif art.kind == "QUEUE_COMPLETENESS_CERT":
            try:
                qc_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    qc_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("QUEUE_AUDITOR",),
                    self_asserted_timestamp_utc=str(qc_data["audited_at_utc"]) if qc_data.get("audited_at_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"Queue completeness artifact: {tr_err}")
                ok_q, q_errs = verify_queue_completeness_certificate(qc_data, public_key_pem=sub_pub)
                if not ok_q:
                    errors.extend(f"Queue completeness artifact: {e}" for e in q_errs)
                if qc_data.get("status") != "VERIFIED":
                    errors.append("Embedded queue_completeness_cert.json status != VERIFIED")
                auth_pols = qc_data.get("authorized_policy_digests")
                if isinstance(auth_pols, list) and auth_pols and pinned_policy_digest not in auth_pols:
                    errors.append(
                        f"Embedded queue_completeness_cert.json authorized_policy_digests excludes dossier policy_digest ({pinned_policy_digest})"
                    )
            except Exception as exc:
                errors.append(f"Invalid embedded queue_completeness_cert.json: {exc}")
        elif art.kind == "OCC_FORM_PS01_ATTESTATION":
            try:
                ps_data = loads_strict_json(raw_bytes)
                sub_pub, tr_err = _resolve_dossier_sub_pub_checked(
                    ps_data.get("signature"),
                    public_key_pem,
                    trust_root,
                    allowed_roles=("MRM_DOSSIER_SIGNER", "COMPILER", "QUEUE_AUDITOR"),
                    self_asserted_timestamp_utc=str(ps_data["reporting_period_end_utc"]) if ps_data.get("reporting_period_end_utc") else None,
                    evaluation_time_utc=trust_evaluation_time_utc,
                )
                if tr_err:
                    errors.append(f"OCC Form PS-01 artifact: {tr_err}")
                ok_ps, ps_errs = verify_occ_ps01_attestation(
                    ps_data,
                    public_key_pem=sub_pub,
                    log_public_key_pem=log_public_key_pem,
                )
                if not ok_ps:
                    errors.extend(f"OCC Form PS-01 artifact: {e}" for e in ps_errs)
                if ps_data.get("status") != "COMPLIANT":
                    errors.append("Embedded occ_ps01_attestation.json status != COMPLIANT")
            except Exception as exc:
                errors.append(f"Invalid embedded occ_ps01_attestation.json: {exc}")
        elif art.kind == "INSTITUTIONAL_TRUST_ROOT":
            try:
                tr_data = loads_strict_json(raw_bytes)
                ok_tr, tr_errs = verify_institutional_trust_root(
                    tr_data,
                    governance_root_public_key_pem=governance_root_public_key_pem,
                )
                if not ok_tr:
                    errors.extend(f"InstitutionalTrustRoot artifact: {e}" for e in tr_errs)
                if trust_root is not None and tr_data.get("trust_root_digest") != trust_root.trust_root_digest:
                    errors.append(
                        f"Embedded trust_root.json digest ({tr_data.get('trust_root_digest')}) "
                        f"mismatches supplied trust_root ({trust_root.trust_root_digest})"
                    )
            except Exception as exc:
                errors.append(f"Invalid embedded trust_root.json: {exc}")
        elif art.kind == "VERIFIED_BUNDLE_ZIP":
            # Verify embedded case bundles BOTH on-disk AND in-memory via raw_bytes (M291 target)
            bundle_source: Path | bytes = (dossier_root / safe_rel) if dossier_root is not None else raw_bytes
            b_rep = verify_bundle_zip(
                bundle_source,
                compiler_public_key_pem=compiler_public_key_pem,
                reviewer_public_key_pem=reviewer_public_key_pem,
                log_public_key_pem=log_public_key_pem,
                sql_public_key_pem=sql_public_key_pem,
                settlement_public_key_pem=settlement_public_key_pem,
                intake_public_key_pem=intake_public_key_pem,
                agent_trace_public_key_pem=agent_trace_public_key_pem,
                witness_quorum_policy=witness_quorum_policy,
                trust_root=trust_root,
                governance_root_public_key_pem=governance_root_public_key_pem,
                trust_evaluation_time_utc=trust_evaluation_time_utc,
            )
            if not b_rep.verified:
                errors.append(f"Embedded case bundle '{safe_rel}' failed offline verification: {'; '.join(b_rep.errors)}")

    if not saw_policy:
        errors.append("MRMExaminationDossier missing mandatory BANK_POLICY_PACK artifact")

    summary: dict[str, Any] = {
        "verified": len(errors) == 0,
        "dossier_id": manifest.get("dossier_id"),
        "dossier_digest": recomputed_digest,
        "institution_id": manifest.get("institution_id"),
        "audience": audience_str,
        "policy_digest": pinned_policy_digest,
        "artifact_count": len(raw_artifacts),
        "artifacts_verified_count": artifacts_verified_count,
        "verification_scope": (
            "FULL_ARTIFACTS"
            if (in_memory_payloads is not None or dossier_root is not None)
            else "MANIFEST_ONLY_UNVERIFIED_ARTIFACTS"
        ),
        "errors": errors,
    }
    return len(errors) == 0, errors, summary
