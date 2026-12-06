"""Stratum-S0 Signed Proof Envelopes & Detached Certificate Verifiers (`argus_verify/proof_envelopes.py`).

Decouples lightweight RFC-8785 + Ed25519 / Hybrid PQC certificate data models and
signature verifiers (`SQLCompletenessCertificate`, `SettlementAnchorCertificate`,
`IntakeMappingCertificate`) from heavy parser/prover engines (`sql_proof.py`,
`settlement_anchor.py`, `adapters/tms_intake.py`), modeled after the in-toto
Statement/DSSE separation so `ledger.py` and `bundle.py` verify certificates strictly
downward with zero runtime cycles and zero parser-module load overhead.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Literal, Protocol

from .canonical import (
    CanonicalError,
    ResultSetMode,
    canonical_digest,
    canonical_json,
    decimal_string,
    exact_sum,
    parse_positive_money,
)
from .crypto import (
    validate_signature_envelope_structure,
    verify_any_signature_envelope,
)

# ── SQL Completeness Certificate Envelope (`pi_SQL`) ─────────────────────────

SQL_PROOF_VERSION = "argus-sql-proof-v1"
SQL_PROOF_DIGEST_DOMAIN = b"argus.sql.proof.v1"
SQL_PROOF_SIG_DOMAIN = b"argus.sql.proof.sig.v1"

CertificateStatus = Literal["VERIFIED", "FAILED", "INCOMPLETE_FAIL_CLOSED"]


@dataclass(frozen=True)
class SQLProofViolation:
    """Deterministic completeness, safety, float-drift, or epistemic violation."""

    code: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    message: str
    omitted_rows: int = 0
    amount_delta_by_currency: dict[str, str] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "omitted_rows": self.omitted_rows,
            "amount_delta_by_currency": dict(sorted(self.amount_delta_by_currency.items())),
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SQLProofViolation:
        sev = str(data.get("severity", "HIGH"))
        sev_lit: Literal["CRITICAL", "HIGH", "MEDIUM"] = (
            "CRITICAL" if sev == "CRITICAL" else ("MEDIUM" if sev == "MEDIUM" else "HIGH")
        )
        return cls(
            code=str(data["code"]),
            severity=sev_lit,
            message=str(data["message"]),
            omitted_rows=int(data.get("omitted_rows", 0)),
            amount_delta_by_currency={
                str(k): str(v) for k, v in (data.get("amount_delta_by_currency") or {}).items()
            },
            details=dict(data.get("details") or {}),
        )


@dataclass(frozen=True)
class SQLCompletenessCertificate:
    """Cryptographically signed RFC-8785 SQL-to-Ledger completeness certificate."""

    certificate_version: str
    certificate_id: str
    status: CertificateStatus
    audited_at_utc: str
    dialect: str
    query_sha256: str
    warehouse_schema_digest: str
    base_table: str
    pk_column: str
    returned_row_count: int
    untruncated_row_count: int
    omitted_row_count: int
    base_table_row_count: int
    distinct_base_pk_count: int
    dropped_pk_count: int
    fanout_extra_rows: int
    null_dropped_row_count: int
    temporal_omitted_row_count: int
    dedup_or_having_omitted_row_count: int
    returned_amount_by_currency: dict[str, str]
    untruncated_amount_by_currency: dict[str, str]
    omitted_amount_by_currency: dict[str, str]
    dropped_amount_by_currency: dict[str, str]
    inflated_amount_delta_by_currency: dict[str, str]
    float_drift_by_currency: dict[str, str]
    null_dropped_amount_by_currency: dict[str, str]
    temporal_omitted_amount_by_currency: dict[str, str]
    dedup_or_having_omitted_amount_by_currency: dict[str, str]
    result_set_mode: ResultSetMode
    result_set_digest: str
    limit_clause_detected: bool
    float_storage_or_cast_detected: bool
    latest_event_at_utc: str | None
    feed_lag_seconds: str | None
    violations: list[SQLProofViolation]
    certificate_digest_hex: str
    signature: dict[str, str] | None = None

    @property
    def passed(self) -> bool:
        return self.status == "VERIFIED" and len(self.violations) == 0

    def body_dict(self) -> dict[str, Any]:
        return {
            "certificate_version": self.certificate_version,
            "status": self.status,
            "audited_at_utc": self.audited_at_utc,
            "dialect": self.dialect,
            "query_sha256": self.query_sha256,
            "warehouse_schema_digest": self.warehouse_schema_digest,
            "base_table": self.base_table,
            "pk_column": self.pk_column,
            "returned_row_count": self.returned_row_count,
            "untruncated_row_count": self.untruncated_row_count,
            "omitted_row_count": self.omitted_row_count,
            "base_table_row_count": self.base_table_row_count,
            "distinct_base_pk_count": self.distinct_base_pk_count,
            "dropped_pk_count": self.dropped_pk_count,
            "fanout_extra_rows": self.fanout_extra_rows,
            "null_dropped_row_count": self.null_dropped_row_count,
            "temporal_omitted_row_count": self.temporal_omitted_row_count,
            "dedup_or_having_omitted_row_count": self.dedup_or_having_omitted_row_count,
            "returned_amount_by_currency": dict(sorted(self.returned_amount_by_currency.items())),
            "untruncated_amount_by_currency": dict(sorted(self.untruncated_amount_by_currency.items())),
            "omitted_amount_by_currency": dict(sorted(self.omitted_amount_by_currency.items())),
            "dropped_amount_by_currency": dict(sorted(self.dropped_amount_by_currency.items())),
            "inflated_amount_delta_by_currency": dict(sorted(self.inflated_amount_delta_by_currency.items())),
            "float_drift_by_currency": dict(sorted(self.float_drift_by_currency.items())),
            "null_dropped_amount_by_currency": dict(sorted(self.null_dropped_amount_by_currency.items())),
            "temporal_omitted_amount_by_currency": dict(sorted(self.temporal_omitted_amount_by_currency.items())),
            "dedup_or_having_omitted_amount_by_currency": dict(
                sorted(self.dedup_or_having_omitted_amount_by_currency.items())
            ),
            "result_set_mode": self.result_set_mode,
            "result_set_digest": self.result_set_digest,
            "limit_clause_detected": self.limit_clause_detected,
            "float_storage_or_cast_detected": self.float_storage_or_cast_detected,
            "latest_event_at_utc": self.latest_event_at_utc,
            "feed_lag_seconds": self.feed_lag_seconds,
            "violations": [v.to_dict() for v in self.violations],
        }

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.body_dict())

    def certificate_digest(self) -> str:
        return canonical_digest(self.body_dict(), domain=SQL_PROOF_DIGEST_DOMAIN)

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.body_dict(),
            "certificate_id": self.certificate_id,
            "certificate_digest": self.certificate_digest_hex,
            "signature": dict(self.signature) if self.signature is not None else None,
        }

    def ledger_summary(self) -> dict[str, Any]:
        """Compact, zero-PII digest summary + self-contained certificate embedded into `reconciliation['sql_proof']`."""
        return {
            "certificate_version": self.certificate_version,
            "certificate_id": self.certificate_id,
            "certificate_digest": self.certificate_digest_hex,
            "status": self.status,
            "audited_at_utc": self.audited_at_utc,
            "dialect": self.dialect,
            "query_sha256": self.query_sha256,
            "warehouse_schema_digest": self.warehouse_schema_digest,
            "base_table": self.base_table,
            "returned_row_count": self.returned_row_count,
            "untruncated_row_count": self.untruncated_row_count,
            "omitted_row_count": self.omitted_row_count,
            "dropped_pk_count": self.dropped_pk_count,
            "fanout_extra_rows": self.fanout_extra_rows,
            "null_dropped_row_count": self.null_dropped_row_count,
            "temporal_omitted_row_count": self.temporal_omitted_row_count,
            "dedup_or_having_omitted_row_count": self.dedup_or_having_omitted_row_count,
            "result_set_mode": self.result_set_mode,
            "result_set_digest": self.result_set_digest,
            "violation_codes": [v.code for v in self.violations],
            "signer_key_id": self.signature.get("key_id") if self.signature else None,
            "certificate": self.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SQLCompletenessCertificate:
        raw_status = str(data["status"])
        status_lit: CertificateStatus = (
            "VERIFIED"
            if raw_status == "VERIFIED"
            else ("INCOMPLETE_FAIL_CLOSED" if raw_status == "INCOMPLETE_FAIL_CLOSED" else "FAILED")
        )
        raw_mode = str(data.get("result_set_mode", "EMPTY_ERROR_V1"))
        mode_lit: ResultSetMode = (
            "ROW_MULTISET_V1"
            if raw_mode == "ROW_MULTISET_V1"
            else ("AGGREGATE_SUMMARY_V1" if raw_mode == "AGGREGATE_SUMMARY_V1" else "EMPTY_ERROR_V1")
        )
        sig_raw = data.get("signature")
        sig_dict = {str(k): str(v) for k, v in sig_raw.items()} if isinstance(sig_raw, Mapping) else None
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            status=status_lit,
            audited_at_utc=str(data["audited_at_utc"]),
            dialect=str(data["dialect"]),
            query_sha256=str(data["query_sha256"]),
            warehouse_schema_digest=str(data["warehouse_schema_digest"]),
            base_table=str(data["base_table"]),
            pk_column=str(data["pk_column"]),
            returned_row_count=int(data["returned_row_count"]),
            untruncated_row_count=int(data["untruncated_row_count"]),
            omitted_row_count=int(data["omitted_row_count"]),
            base_table_row_count=int(data["base_table_row_count"]),
            distinct_base_pk_count=int(data["distinct_base_pk_count"]),
            dropped_pk_count=int(data["dropped_pk_count"]),
            fanout_extra_rows=int(data["fanout_extra_rows"]),
            null_dropped_row_count=int(data["null_dropped_row_count"]),
            temporal_omitted_row_count=int(data["temporal_omitted_row_count"]),
            dedup_or_having_omitted_row_count=int(data.get("dedup_or_having_omitted_row_count", 0)),
            returned_amount_by_currency={
                str(k): str(v) for k, v in (data.get("returned_amount_by_currency") or {}).items()
            },
            untruncated_amount_by_currency={
                str(k): str(v) for k, v in (data.get("untruncated_amount_by_currency") or {}).items()
            },
            omitted_amount_by_currency={
                str(k): str(v) for k, v in (data.get("omitted_amount_by_currency") or {}).items()
            },
            dropped_amount_by_currency={
                str(k): str(v) for k, v in (data.get("dropped_amount_by_currency") or {}).items()
            },
            inflated_amount_delta_by_currency={
                str(k): str(v) for k, v in (data.get("inflated_amount_delta_by_currency") or {}).items()
            },
            float_drift_by_currency={
                str(k): str(v) for k, v in (data.get("float_drift_by_currency") or {}).items()
            },
            null_dropped_amount_by_currency={
                str(k): str(v) for k, v in (data.get("null_dropped_amount_by_currency") or {}).items()
            },
            temporal_omitted_amount_by_currency={
                str(k): str(v) for k, v in (data.get("temporal_omitted_amount_by_currency") or {}).items()
            },
            dedup_or_having_omitted_amount_by_currency={
                str(k): str(v)
                for k, v in (data.get("dedup_or_having_omitted_amount_by_currency") or {}).items()
            },
            result_set_mode=mode_lit,
            result_set_digest=str(data.get("result_set_digest", "")),
            limit_clause_detected=bool(data["limit_clause_detected"]),
            float_storage_or_cast_detected=bool(data["float_storage_or_cast_detected"]),
            latest_event_at_utc=str(data["latest_event_at_utc"]) if data.get("latest_event_at_utc") is not None else None,
            feed_lag_seconds=str(data["feed_lag_seconds"]) if data.get("feed_lag_seconds") is not None else None,
            violations=[SQLProofViolation.from_dict(v) for v in (data.get("violations") or [])],
            certificate_digest_hex=str(data["certificate_digest"]),
            signature=sig_dict,
        )


def verify_sql_certificate_signature(
    certificate: SQLCompletenessCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    allow_unkeyed_structural_only: bool = False,
) -> tuple[bool, list[str]]:
    """Independently verify a `SQLCompletenessCertificate`'s digest, internal status consistency, and Ed25519 signature."""
    errors: list[str] = []
    try:
        cert = (
            certificate
            if isinstance(certificate, SQLCompletenessCertificate)
            else SQLCompletenessCertificate.from_dict(certificate)
        )
    except Exception as exc:
        return False, [f"Malformed SQLCompletenessCertificate: {type(exc).__name__}: {exc}"]

    if cert.certificate_version != SQL_PROOF_VERSION:
        errors.append(
            f"Unsupported certificate_version {cert.certificate_version!r} (expected {SQL_PROOF_VERSION!r})"
        )

    try:
        recomputed = cert.certificate_digest()
    except CanonicalError as exc:
        return False, [f"Certificate body failed RFC-8785 canonicalization: {exc}"]

    if cert.certificate_digest_hex != recomputed:
        errors.append(
            f"SQL certificate_digest mismatch: declared {cert.certificate_digest_hex}, recomputed {recomputed}"
        )

    if cert.status == "VERIFIED" and cert.violations:
        errors.append(
            f"Certificate status is VERIFIED but carries {len(cert.violations)} violation(s)"
        )
    if cert.status != "VERIFIED" and not cert.violations:
        errors.append(f"Certificate status is {cert.status} but carries 0 violations")

    if cert.signature is not None:
        if public_key_pem is None:
            if allow_unkeyed_structural_only:
                ok_struct, struct_err = validate_signature_envelope_structure(
                    SQL_PROOF_SIG_DOMAIN,
                    recomputed,
                    cert.signature,
                )
                if not ok_struct:
                    errors.append(
                        f"SQL certificate signature envelope structurally invalid: {struct_err}"
                    )
            else:
                errors.append("public_key_pem is required to verify a signed SQLCompletenessCertificate")
        else:
            ok, sig_err = verify_any_signature_envelope(
                public_key_pem,
                SQL_PROOF_SIG_DOMAIN,
                recomputed,
                cert.signature,
            )
            if not ok or cert.signature.get("signed_digest") != recomputed:
                alg_label = str(cert.signature.get("algorithm") or "Ed25519")
                errors.append(
                    f"SQL certificate {alg_label} signature invalid: {sig_err or 'signed_digest mismatch'}"
                )
    elif public_key_pem is not None:
        errors.append("public_key_pem was supplied but SQLCompletenessCertificate is unsigned")

    return len(errors) == 0, errors


# ── Settlement Anchor Certificate Envelope (`pi_SETTLE`) ─────────────────────

SETTLEMENT_ANCHOR_VERSION = "argus-settlement-anchor-v1"
SETTLEMENT_ANCHOR_DIGEST_DOMAIN = b"argus.settlement.anchor.v1"
SETTLEMENT_ANCHOR_SIG_DOMAIN = b"argus.settlement.anchor.sig.v1"

SettlementStatus = Literal["VERIFIED", "FAILED"]


@dataclass(frozen=True)
class SettlementViolation:
    """Deterministic upstream settlement or ETL completeness break."""

    code: str
    rail: str
    reference_id: str
    message: str
    expected: str | None = None
    observed: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "rail": self.rail,
            "reference_id": self.reference_id,
            "message": self.message,
        }
        if self.expected is not None:
            out["expected"] = self.expected
        if self.observed is not None:
            out["observed"] = self.observed
        return out


@dataclass(frozen=True)
class SettlementAnchorCertificate:
    """Ed25519-signed external multi-rail settlement & upstream ETL completeness certificate."""

    certificate_version: str
    certificate_id: str
    anchored_at_utc: str
    status: SettlementStatus
    ledger_namespace: str
    ledger_digest: str
    rails_verified: tuple[str, ...]
    anchored_event_count: int
    warehouse_checked: bool
    camt053_conservation: tuple[dict[str, Any], ...]
    fedwire_continuity: dict[str, Any] | None
    evm_verified_receipts: tuple[dict[str, Any], ...]
    violations: tuple[SettlementViolation, ...]
    anchor_digest: str
    signature: dict[str, str] | None = None
    instant_rail_recalls: tuple[dict[str, Any], ...] = ()

    def body_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "certificate_version": self.certificate_version,
            "certificate_id": self.certificate_id,
            "anchored_at_utc": self.anchored_at_utc,
            "status": self.status,
            "ledger_namespace": self.ledger_namespace,
            "ledger_digest": self.ledger_digest,
            "rails_verified": list(self.rails_verified),
            "anchored_event_count": self.anchored_event_count,
            "warehouse_checked": self.warehouse_checked,
            "camt053_conservation": [dict(c) for c in self.camt053_conservation],
            "fedwire_continuity": dict(self.fedwire_continuity) if self.fedwire_continuity else None,
            "evm_verified_receipts": [dict(r) for r in self.evm_verified_receipts],
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.instant_rail_recalls:
            out["instant_rail_recalls"] = [dict(x) for x in self.instant_rail_recalls]
        return out

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["anchor_digest"] = self.anchor_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    def ledger_summary(self) -> dict[str, Any]:
        """Compact summary embedded in `CanonicalLedger.reconciliation['settlement_anchor']`."""
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SettlementAnchorCertificate:
        raw_status = str(data["status"])
        status_lit: SettlementStatus = "VERIFIED" if raw_status == "VERIFIED" else "FAILED"
        viols = tuple(
            SettlementViolation(
                code=str(v["code"]),
                rail=str(v["rail"]),
                reference_id=str(v["reference_id"]),
                message=str(v["message"]),
                expected=str(v["expected"]) if v.get("expected") is not None else None,
                observed=str(v["observed"]) if v.get("observed") is not None else None,
            )
            for v in (data.get("violations") or ())
        )
        raw_fed = data.get("fedwire_continuity")
        raw_sig = data.get("signature")
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            anchored_at_utc=str(data["anchored_at_utc"]),
            status=status_lit,
            ledger_namespace=str(data["ledger_namespace"]),
            ledger_digest=str(data["ledger_digest"]),
            rails_verified=tuple(str(r) for r in (data.get("rails_verified") or ())),
            anchored_event_count=int(data["anchored_event_count"]),
            warehouse_checked=bool(data.get("warehouse_checked", False)),
            camt053_conservation=tuple(dict(c) for c in (data.get("camt053_conservation") or ())),
            fedwire_continuity=dict(raw_fed) if isinstance(raw_fed, Mapping) else None,
            evm_verified_receipts=tuple(dict(r) for r in (data.get("evm_verified_receipts") or ())),
            violations=viols,
            anchor_digest=str(data["anchor_digest"]),
            signature={str(k): str(v) for k, v in raw_sig.items()} if isinstance(raw_sig, Mapping) else None,
            instant_rail_recalls=tuple(dict(x) for x in (data.get("instant_rail_recalls") or ())),
        )


def verify_settlement_anchor_signature(
    certificate: SettlementAnchorCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Recompute RFC-8785 `anchor_digest` and optionally verify Ed25519 / Hybrid PQC signature."""
    cert = (
        certificate
        if isinstance(certificate, SettlementAnchorCertificate)
        else SettlementAnchorCertificate.from_dict(certificate)
    )
    errors: list[str] = []
    expected_digest = canonical_digest(cert.body_dict(), domain=SETTLEMENT_ANCHOR_DIGEST_DOMAIN)
    if cert.anchor_digest != expected_digest:
        errors.append(
            f"SettlementAnchorCertificate digest mismatch: observed={cert.anchor_digest}, expected={expected_digest}"
        )
    if cert.status == "VERIFIED" and cert.violations:
        errors.append("SettlementAnchorCertificate claims VERIFIED despite non-empty violations")
    if public_key_pem is not None:
        if not cert.signature:
            errors.append("SettlementAnchorCertificate missing signature while public_key_pem was supplied")
        else:
            ok_sig, sig_err = verify_any_signature_envelope(
                public_key_pem,
                SETTLEMENT_ANCHOR_SIG_DOMAIN,
                expected_digest,
                cert.signature,
            )
            if not ok_sig:
                errors.append(f"SettlementAnchorCertificate signature failed: {sig_err}")
    elif cert.signature is not None:
        ok_struct, struct_err = validate_signature_envelope_structure(
            SETTLEMENT_ANCHOR_SIG_DOMAIN,
            expected_digest,
            cert.signature,
        )
        if not ok_struct:
            errors.append(f"SettlementAnchorCertificate signature envelope structurally invalid: {struct_err}")
    return len(errors) == 0, errors


# ── Vendor TMS Intake Mapping Certificate Envelope (`pi_INTAKE`) ─────────────

INTAKE_MAPPING_VERSION = "argus-intake-mapping-v1"
INTAKE_MAPPING_DIGEST_DOMAIN = b"argus.intake.mapping.v1"
INTAKE_MAPPING_SIG_DOMAIN = b"argus.intake.mapping.sig.v1"

TMSFormat = Literal["CSV", "JSONL", "JSON"]


class LedgerError(ValueError):
    """Raised when ledger records violate accounting or referential invariants."""


class TMSIntakeError(LedgerError):
    """Raised fail-closed on invalid TMS mapping specs, schema mismatches, floats, or conservation breaks."""


class _TxLike(Protocol):
    @property
    def id(self) -> str: ...
    @property
    def currency(self) -> str: ...
    @property
    def amount(self) -> str: ...


class _SourceFileLike(Protocol):
    @property
    def sha256(self) -> str: ...


class _LedgerIntakeView(Protocol):
    @property
    def transactions(self) -> Mapping[str, _TxLike]: ...
    @property
    def source_files(self) -> list[Any]: ...


@dataclass(frozen=True)
class IntakeMappingCertificate:
    """Cryptographically hashed provenance certificate binding a flat TMS export to a CanonicalLedger."""

    certificate_version: str
    preset_or_spec_id: str
    vendor: str
    spec_digest: str
    source_format: TMSFormat
    source_filename: str
    source_sha256: str
    input_row_count: int
    emitted_transaction_count: int
    extracted_entity_count: int
    extracted_account_count: int
    extracted_relationship_count: int
    extracted_cohort_case_count: int
    total_volume_by_currency: dict[str, str]
    status: Literal["VERIFIED"]
    certificate_digest: str
    collapsed_posting_leg_count: int = 0
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "certificate_version": self.certificate_version,
            "preset_or_spec_id": self.preset_or_spec_id,
            "vendor": self.vendor,
            "spec_digest": self.spec_digest,
            "source_format": self.source_format,
            "source_filename": self.source_filename,
            "source_sha256": self.source_sha256,
            "input_row_count": self.input_row_count,
            "emitted_transaction_count": self.emitted_transaction_count,
            "extracted_entity_count": self.extracted_entity_count,
            "extracted_account_count": self.extracted_account_count,
            "extracted_relationship_count": self.extracted_relationship_count,
            "extracted_cohort_case_count": self.extracted_cohort_case_count,
            "total_volume_by_currency": {
                k: str(v) for k, v in sorted(self.total_volume_by_currency.items())
            },
            "status": self.status,
        }
        if self.collapsed_posting_leg_count > 0:
            out["collapsed_posting_leg_count"] = self.collapsed_posting_leg_count
        return out

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["certificate_digest"] = self.certificate_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> IntakeMappingCertificate:
        if not isinstance(data, Mapping):
            raise TMSIntakeError("IntakeMappingCertificate payload must be a JSON object")
        req_fields = (
            "certificate_version",
            "preset_or_spec_id",
            "vendor",
            "spec_digest",
            "source_format",
            "source_filename",
            "source_sha256",
            "input_row_count",
            "emitted_transaction_count",
            "extracted_entity_count",
            "extracted_account_count",
            "extracted_relationship_count",
            "extracted_cohort_case_count",
            "total_volume_by_currency",
            "status",
            "certificate_digest",
        )
        missing = [f for f in req_fields if f not in data]
        if missing:
            raise TMSIntakeError(f"IntakeMappingCertificate missing required field(s): {missing}")

        fmt_raw = str(data["source_format"])
        if fmt_raw not in ("CSV", "JSONL", "JSON"):
            raise TMSIntakeError(f"Invalid IntakeMappingCertificate source_format: {fmt_raw!r}")
        fmt_lit: TMSFormat = "CSV" if fmt_raw == "CSV" else ("JSONL" if fmt_raw == "JSONL" else "JSON")

        status_raw = str(data["status"])
        if status_raw != "VERIFIED":
            raise TMSIntakeError(f"IntakeMappingCertificate status must be 'VERIFIED', got {status_raw!r}")

        raw_vols = data["total_volume_by_currency"]
        if not isinstance(raw_vols, Mapping):
            raise TMSIntakeError("IntakeMappingCertificate total_volume_by_currency must be a mapping")
        norm_vols: dict[str, str] = {}
        for k, v in sorted(raw_vols.items()):
            if isinstance(v, float):
                raise TMSIntakeError(f"Binary float forbidden in total_volume_by_currency[{k!r}]")
            norm_vols[str(k)] = decimal_string(parse_positive_money(str(v)))

        def _non_neg_int(name: str) -> int:
            raw = data[name]
            if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
                raise TMSIntakeError(f"IntakeMappingCertificate.{name} must be a non-negative integer")
            return int(raw)

        collapsed_raw = data.get("collapsed_posting_leg_count", 0)
        if isinstance(collapsed_raw, bool) or not isinstance(collapsed_raw, int) or collapsed_raw < 0:
            raise TMSIntakeError("IntakeMappingCertificate.collapsed_posting_leg_count must be a non-negative integer")
        raw_sig = data.get("signature")
        sig_out: dict[str, str] | None = None
        if raw_sig is not None:
            if not isinstance(raw_sig, Mapping):
                raise TMSIntakeError("IntakeMappingCertificate.signature must be a JSON object")
            sig_out = {str(k): str(v) for k, v in raw_sig.items()}

        return cls(
            certificate_version=str(data["certificate_version"]),
            preset_or_spec_id=str(data["preset_or_spec_id"]),
            vendor=str(data["vendor"]),
            spec_digest=str(data["spec_digest"]),
            source_format=fmt_lit,
            source_filename=str(data["source_filename"]),
            source_sha256=str(data["source_sha256"]),
            input_row_count=_non_neg_int("input_row_count"),
            emitted_transaction_count=_non_neg_int("emitted_transaction_count"),
            extracted_entity_count=_non_neg_int("extracted_entity_count"),
            extracted_account_count=_non_neg_int("extracted_account_count"),
            extracted_relationship_count=_non_neg_int("extracted_relationship_count"),
            extracted_cohort_case_count=_non_neg_int("extracted_cohort_case_count"),
            total_volume_by_currency=norm_vols,
            status="VERIFIED",
            certificate_digest=str(data["certificate_digest"]),
            collapsed_posting_leg_count=int(collapsed_raw),
            signature=sig_out,
        )


def verify_intake_mapping_certificate(
    cert: IntakeMappingCertificate | Mapping[str, Any],
    ledger: _LedgerIntakeView,
    *,
    public_key_pem: bytes | None = None,
    allow_unkeyed_structural_only: bool = True,
) -> tuple[bool, list[str]]:
    """Verify IntakeMappingCertificate digest, optional asymmetric signature, and row/amount/source parity."""
    errors: list[str] = []
    try:
        cert_obj = (
            cert
            if isinstance(cert, IntakeMappingCertificate)
            else IntakeMappingCertificate.from_dict(cert)
        )
    except TMSIntakeError as exc:
        return False, [str(exc)]

    if cert_obj.certificate_version != INTAKE_MAPPING_VERSION:
        errors.append(
            f"Unsupported IntakeMappingCertificate version {cert_obj.certificate_version!r} "
            f"(expected {INTAKE_MAPPING_VERSION!r})"
        )
    expected_digest = canonical_digest(cert_obj.body_dict(), domain=INTAKE_MAPPING_DIGEST_DOMAIN)
    if cert_obj.certificate_digest != expected_digest:
        errors.append(
            f"IntakeMappingCertificate digest mismatch: claimed {cert_obj.certificate_digest}, "
            f"computed {expected_digest}"
        )

    actual_tx_count = len(ledger.transactions)
    expected_post_collapse = cert_obj.emitted_transaction_count - cert_obj.collapsed_posting_leg_count
    if actual_tx_count != expected_post_collapse:
        errors.append(
            f"Intake row conservation violation: certificate post-collapse count="
            f"{expected_post_collapse} (emitted={cert_obj.emitted_transaction_count}, "
            f"collapsed={cert_obj.collapsed_posting_leg_count}) != ledger transactions={actual_tx_count}"
        )

    by_ccy: dict[str, list[Decimal]] = {}
    for tx in ledger.transactions.values():
        try:
            by_ccy.setdefault(tx.currency, []).append(Decimal(tx.amount))
        except InvalidOperation:
            errors.append(f"Invalid ledger transaction amount on {tx.id}")
    actual_vols = {ccy: decimal_string(exact_sum(vals)) for ccy, vals in sorted(by_ccy.items())}
    if actual_vols != cert_obj.total_volume_by_currency:
        errors.append(
            f"Intake volume conservation violation: certificate total_volume_by_currency="
            f"{cert_obj.total_volume_by_currency} != ledger={actual_vols}"
        )

    if ledger.source_files:
        if not any(sf.sha256 == cert_obj.source_sha256 for sf in ledger.source_files):
            errors.append(
                f"Intake source_sha256 {cert_obj.source_sha256} not pinned in ledger.source_files"
            )

    if public_key_pem is not None:
        if cert_obj.signature is None:
            errors.append("public_key_pem supplied, but IntakeMappingCertificate is unsigned")
        else:
            ok_sig, sig_err = verify_any_signature_envelope(
                public_key_pem,
                INTAKE_MAPPING_SIG_DOMAIN,
                expected_digest,
                cert_obj.signature,
            )
            if not ok_sig or cert_obj.signature.get("signed_digest") != expected_digest:
                errors.append(
                    f"IntakeMappingCertificate signature invalid: {sig_err or 'signed_digest mismatch'}"
                )
    elif cert_obj.signature is not None:
        ok_struct, struct_err = validate_signature_envelope_structure(
            INTAKE_MAPPING_SIG_DOMAIN,
            expected_digest,
            cert_obj.signature,
        )
        if not ok_struct:
            errors.append(f"IntakeMappingCertificate signature structure invalid: {struct_err}")
        elif not allow_unkeyed_structural_only:
            errors.append("public_key_pem required to verify signed IntakeMappingCertificate")

    return len(errors) == 0, errors
