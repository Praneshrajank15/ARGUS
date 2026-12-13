"""Sovereign Offline Temporal Key-Authority & Role-Capability Trust Root (Stratum S0).

Solves the 10-year statutory offline verification paradox (`31 CFR 1010.430`, `EU AMLR` Art. 76,
`EU AI Act` Art. 12, `SR 11-7` / `SR 26-2`) without X.509 ASN.1 bloat or online OCSP/CRL calls:
  1. Role-Capability Separation: binds each `key_id` -> `(principal_id, allowed_roles)`, blocking
     lateral privilege escalation (e.g., `SQL_PROVER` key impersonating `MLRO_REVIEWER`).
  2. Structural 1st/2nd-Line Separation of Duties (`SoD`): forbids any single `principal_id` or
     `key_id` from holding incompatible dual roles (`COMPILER` + `MLRO_REVIEWER`, or `COMPILER` +
     `MRM_DOSSIER_SIGNER`).
  3. Anti-Backdating Temporal Soundness (Sigstore `TrustedRoot` + SCITT `integratedTime`):
     a rotated or revoked key verifies historical bundles ONLY when anchored by an independent
     SCITT log / witness timestamp `T_SCITT` strictly within `[valid_from_utc, min(valid_until, revoked_at))`.
     Self-asserted signer timestamps NEVER rescue a revoked or expired key.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, cast

from .canonical import canonical_digest, loads_strict_json, parse_utc_timestamp, uuid7_from_digest
from .confidentiality import FORBIDDEN_PRIVATE_KEY_BYTE_MARKERS
from .crypto import (
    AnySigner,
    CryptoError,
    compute_any_public_key_id,
    compute_key_id,
    compute_mldsa65_key_id,
    extract_cose_public_keys,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)

TRUST_ROOT_VERSION = "argus-trust-root-v1.0"
TRUST_ROOT_DIGEST_DOMAIN = b"argus.trust.root.v1"
TRUST_ROOT_SIG_DOMAIN = b"argus.trust.root.sig.v1"

KeyRole = Literal[
    "COMPILER",
    "MLRO_REVIEWER",
    "SQL_PROVER",
    "SETTLEMENT_PROVER",
    "INTAKE_PROVER",
    "AGENT_TRACE_SIGNER",
    "QUEUE_AUDITOR",
    "MRM_DOSSIER_SIGNER",
    "SCITT_LOG",
    "WITNESS",
    "GOVERNANCE_ROOT",
]

ALL_KEY_ROLES: frozenset[str] = frozenset(
    {
        "COMPILER",
        "MLRO_REVIEWER",
        "SQL_PROVER",
        "SETTLEMENT_PROVER",
        "INTAKE_PROVER",
        "AGENT_TRACE_SIGNER",
        "QUEUE_AUDITOR",
        "MRM_DOSSIER_SIGNER",
        "SCITT_LOG",
        "WITNESS",
        "GOVERNANCE_ROOT",
    }
)

INCOMPATIBLE_SOD_ROLE_PAIRS: tuple[tuple[KeyRole, KeyRole], ...] = (
    ("COMPILER", "MLRO_REVIEWER"),
    ("COMPILER", "MRM_DOSSIER_SIGNER"),
    ("COMPILER", "SCITT_LOG"),
    ("SCITT_LOG", "WITNESS"),
    ("COMPILER", "QUEUE_AUDITOR"),
)


class TrustRootError(ValueError):
    """Raised on malformed, private-key-leaking, or SoD-violating InstitutionalTrustRoot objects."""


def _normalize_utc(ts: str, label: str) -> str:
    try:
        return parse_utc_timestamp(ts).isoformat()
    except Exception as exc:
        raise TrustRootError(f"Invalid UTC timestamp for {label}: {exc}") from exc


def _validate_public_pem_text(pem_text: str) -> bytes:
    if not isinstance(pem_text, str) or not pem_text.strip():
        raise TrustRootError("KeyGovernanceRecord public_key_pem must be a non-empty PEM string")
    raw = pem_text.encode("utf-8")
    for marker in FORBIDDEN_PRIVATE_KEY_BYTE_MARKERS:
        if marker in raw:
            raise TrustRootError(
                "Private key PEM material is forbidden inside InstitutionalTrustRoot"
            )
    return raw


@dataclass(frozen=True)
class KeyGovernanceRecord:
    """Single immutable public-key authorization record inside an InstitutionalTrustRoot."""

    key_id: str
    principal_id: str
    allowed_roles: tuple[KeyRole, ...]
    public_key_pem: str
    valid_from_utc: str
    valid_until_utc: str | None = None
    revoked_at_utc: str | None = None
    revocation_reason: str | None = None
    custody_mode: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.principal_id, str) or not self.principal_id.strip():
            raise TrustRootError("KeyGovernanceRecord principal_id must be a non-empty string")
        if not self.allowed_roles:
            raise TrustRootError(f"KeyGovernanceRecord '{self.key_id}' must grant at least one KeyRole")
        for role in self.allowed_roles:
            if role not in ALL_KEY_ROLES:
                raise TrustRootError(f"Unsupported KeyRole {role!r} in KeyGovernanceRecord")
        raw_pem = _validate_public_pem_text(self.public_key_pem)
        try:
            derived_kid = compute_any_public_key_id(raw_pem)
        except CryptoError as exc:
            raise TrustRootError(f"Invalid public_key_pem in KeyGovernanceRecord: {exc}") from exc
        if self.key_id != derived_kid:
            raise TrustRootError(
                f"KeyGovernanceRecord key_id ({self.key_id!r}) does not match public_key_pem ({derived_kid!r})"
            )
        vf = parse_utc_timestamp(self.valid_from_utc)
        if self.valid_until_utc is not None:
            vu = parse_utc_timestamp(self.valid_until_utc)
            if vu < vf:
                raise TrustRootError(
                    f"KeyGovernanceRecord '{self.key_id}' valid_until_utc precedes valid_from_utc"
                )
        if self.revoked_at_utc is not None:
            parse_utc_timestamp(self.revoked_at_utc)

    @classmethod
    def create(
        cls,
        *,
        principal_id: str,
        allowed_roles: Sequence[KeyRole],
        public_key_pem: bytes | str,
        valid_from_utc: str,
        valid_until_utc: str | None = None,
        revoked_at_utc: str | None = None,
        revocation_reason: str | None = None,
        custody_mode: str | None = None,
    ) -> KeyGovernanceRecord:
        """Construct a normalized KeyGovernanceRecord deriving canonical `key_id` from SPKI PEM."""
        pem_str = (
            public_key_pem.decode("utf-8")
            if isinstance(public_key_pem, (bytes, bytearray))
            else str(public_key_pem)
        )
        raw_pem = _validate_public_pem_text(pem_str)
        kid = compute_any_public_key_id(raw_pem)
        dedup_roles = tuple(sorted({cast(KeyRole, str(r).strip()) for r in allowed_roles}))
        vf_iso = _normalize_utc(valid_from_utc, "valid_from_utc")
        vu_iso = _normalize_utc(valid_until_utc, "valid_until_utc") if valid_until_utc else None
        rev_iso = _normalize_utc(revoked_at_utc, "revoked_at_utc") if revoked_at_utc else None
        return cls(
            key_id=kid,
            principal_id=principal_id.strip(),
            allowed_roles=dedup_roles,
            public_key_pem=pem_str.strip() + "\n",
            valid_from_utc=vf_iso,
            valid_until_utc=vu_iso,
            revoked_at_utc=rev_iso,
            revocation_reason=revocation_reason.strip() if isinstance(revocation_reason, str) and revocation_reason.strip() else None,
            custody_mode=custody_mode.strip() if isinstance(custody_mode, str) and custody_mode.strip() else None,
        )

    def public_key_bytes(self) -> bytes:
        return self.public_key_pem.encode("utf-8")

    def matchable_key_ids(self) -> frozenset[str]:
        """Return primary key_id plus constituent Ed25519 / ML-DSA-65 sub-key IDs (for COSE/SCITT logs)."""
        kids = {self.key_id}
        ed_pem, ml_pem = extract_cose_public_keys(self.public_key_bytes())
        if ed_pem is not None:
            kids.add(compute_key_id(ed_pem))
        if ml_pem is not None:
            kids.add(compute_mldsa65_key_id(ml_pem))
        return frozenset(kids)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key_id": self.key_id,
            "principal_id": self.principal_id,
            "allowed_roles": list(self.allowed_roles),
            "public_key_pem": self.public_key_pem,
            "valid_from_utc": self.valid_from_utc,
            "valid_until_utc": self.valid_until_utc,
            "revoked_at_utc": self.revoked_at_utc,
            "revocation_reason": self.revocation_reason,
            "custody_mode": self.custody_mode,
        }
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeyGovernanceRecord:
        raw_roles = data.get("allowed_roles")
        if not isinstance(raw_roles, list) or not raw_roles:
            raise TrustRootError("KeyGovernanceRecord missing non-empty allowed_roles list")
        roles = tuple(cast(KeyRole, str(r)) for r in raw_roles)
        return cls(
            key_id=str(data["key_id"]),
            principal_id=str(data["principal_id"]),
            allowed_roles=roles,
            public_key_pem=str(data["public_key_pem"]),
            valid_from_utc=str(data["valid_from_utc"]),
            valid_until_utc=str(data["valid_until_utc"]) if data.get("valid_until_utc") is not None else None,
            revoked_at_utc=str(data["revoked_at_utc"]) if data.get("revoked_at_utc") is not None else None,
            revocation_reason=str(data["revocation_reason"]) if data.get("revocation_reason") is not None else None,
            custody_mode=str(data["custody_mode"]) if data.get("custody_mode") is not None else None,
        )


@dataclass(frozen=True)
class TrustVerificationVerdict:
    """Deterministic outcome of verifying a role-scoped signature against an InstitutionalTrustRoot."""

    verified: bool
    code: str
    required_role: KeyRole
    key_id: str | None
    principal_id: str | None
    anchor_timestamp_utc: str | None
    anchored_by_scitt: bool
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "code": self.code,
            "required_role": self.required_role,
            "key_id": self.key_id,
            "principal_id": self.principal_id,
            "anchor_timestamp_utc": self.anchor_timestamp_utc,
            "anchored_by_scitt": self.anchored_by_scitt,
            "detail": self.detail,
        }


def check_records_separation_of_duties(records: Sequence[KeyGovernanceRecord]) -> list[str]:
    """Enforce SR 11-7 / SR 26-2 1st/2nd-line Separation of Duties across principals and SPKI sub-keys."""
    errors: list[str] = []
    roles_by_principal: dict[str, set[str]] = {}
    roles_by_spki_kid: dict[str, set[str]] = {}
    for rec in records:
        p_norm = rec.principal_id.strip()
        p_roles = roles_by_principal.setdefault(p_norm, set())
        p_roles.update(rec.allowed_roles)
        for mkid in rec.matchable_key_ids():
            roles_by_spki_kid.setdefault(mkid, set()).update(rec.allowed_roles)
        rec_role_set = set(rec.allowed_roles)
        for role_a, role_b in INCOMPATIBLE_SOD_ROLE_PAIRS:
            if role_a in rec_role_set and role_b in rec_role_set:
                errors.append(
                    f"SOD_PRINCIPAL_CONFLICT: key '{rec.key_id}' (principal '{p_norm}') "
                    f"cannot simultaneously hold incompatible roles '{role_a}' and '{role_b}'"
                )
    for principal_id, rset in sorted(roles_by_principal.items()):
        for role_a, role_b in INCOMPATIBLE_SOD_ROLE_PAIRS:
            if role_a in rset and role_b in rset:
                msg = (
                    f"SOD_PRINCIPAL_CONFLICT: principal '{principal_id}' holds incompatible "
                    f"1st/2nd-line roles '{role_a}' and '{role_b}'"
                )
                if not any(principal_id in e and role_a in e and role_b in e for e in errors):
                    errors.append(msg)
    for spki_kid, kset in sorted(roles_by_spki_kid.items()):
        for role_a, role_b in INCOMPATIBLE_SOD_ROLE_PAIRS:
            if role_a in kset and role_b in kset:
                msg = (
                    f"SOD_PRINCIPAL_CONFLICT: SPKI key material '{spki_kid}' holds incompatible "
                    f"roles '{role_a}' and '{role_b}' across trust records"
                )
                if not any(spki_kid in e and role_a in e and role_b in e for e in errors):
                    errors.append(msg)
    return errors


def _evaluate_record_temporal_validity(
    rec: KeyGovernanceRecord,
    *,
    required_role: KeyRole,
    trusted_scitt_timestamp_utc: str | None,
    self_asserted_timestamp_utc: str | None,
    evaluation_time_utc: str | None,
    trust_root_issued_at_utc: str | None = None,
    trusted_witness_timestamp_utc: str | None = None,
    clock_skew_tolerance_seconds: int = 0,
) -> TrustVerificationVerdict:
    """Enforce Sigstore/SCITT Anti-Backdating Temporal Law over a matched KeyGovernanceRecord."""
    skew = timedelta(seconds=max(0, int(clock_skew_tolerance_seconds)))
    valid_from = parse_utc_timestamp(rec.valid_from_utc)
    valid_until = parse_utc_timestamp(rec.valid_until_utc) if rec.valid_until_utc is not None else None
    revoked_at = parse_utc_timestamp(rec.revoked_at_utc) if rec.revoked_at_utc is not None else None
    scitt_dt = (
        parse_utc_timestamp(trusted_scitt_timestamp_utc)
        if trusted_scitt_timestamp_utc is not None
        else None
    )
    witness_dt = (
        parse_utc_timestamp(trusted_witness_timestamp_utc)
        if trusted_witness_timestamp_utc is not None
        else None
    )
    eval_dt = (
        parse_utc_timestamp(evaluation_time_utc)
        if evaluation_time_utc is not None
        else None
    )
    issued_dt = (
        parse_utc_timestamp(trust_root_issued_at_utc)
        if trust_root_issued_at_utc is not None
        else None
    )
    self_dt = (
        parse_utc_timestamp(self_asserted_timestamp_utc)
        if self_asserted_timestamp_utc is not None
        else None
    )

    # Anti-Backdating Law (M287 target): revoked keys NEVER pass on self-asserted timestamps alone.
    # For a revoked SCITT_LOG key itself, only an independent (unrevoked) WITNESS quorum timestamp strictly
    # prior to revocation can establish pre-compromise validity (never the log's own STH clock).
    # A revoked WITNESS key itself has no higher external timestamping authority and MUST always fail closed.
    if revoked_at is not None:
        anchor_dt = (
            None
            if required_role == "WITNESS"
            else (witness_dt if required_role == "SCITT_LOG" else scitt_dt)
        )
        if anchor_dt is None:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_REVOKED_OR_UNANCHORED",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=None,
                anchored_by_scitt=False,
                detail=(
                    f"Key '{rec.key_id}' was revoked at {rec.revoked_at_utc}; "
                    + (
                        "revoked WITNESS keys cannot self-anchor pre-revocation cosignatures"
                        if required_role == "WITNESS"
                        else (
                            "historical validity for a revoked SCITT_LOG key requires an independent WITNESS quorum timestamp strictly prior to revocation"
                            if required_role == "SCITT_LOG"
                            else "historical validity requires an independent SCITT log timestamp strictly prior to revocation"
                        )
                    )
                ),
            )
        if anchor_dt >= revoked_at or (required_role == "SCITT_LOG" and scitt_dt is not None and scitt_dt >= revoked_at):
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_REVOKED_BEFORE_SCITT",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=anchor_dt.isoformat(),
                anchored_by_scitt=True,
                detail=(
                    f"Anchor timestamp ({anchor_dt.isoformat()}) is at or after key revocation "
                    f"({rec.revoked_at_utc})"
                ),
            )
        if anchor_dt + skew < valid_from:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_NOT_YET_VALID",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=anchor_dt.isoformat(),
                anchored_by_scitt=True,
                detail=f"Anchor timestamp ({anchor_dt.isoformat()}) precedes key valid_from_utc ({rec.valid_from_utc})",
            )
        if valid_until is not None and anchor_dt - skew > valid_until:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_EXPIRED_AT_SCITT",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=anchor_dt.isoformat(),
                anchored_by_scitt=True,
                detail=f"Anchor timestamp ({anchor_dt.isoformat()}) exceeds key valid_until_utc ({rec.valid_until_utc})",
            )
        return TrustVerificationVerdict(
            verified=True,
            code="OK",
            required_role=required_role,
            key_id=rec.key_id,
            principal_id=rec.principal_id,
            anchor_timestamp_utc=anchor_dt.isoformat(),
            anchored_by_scitt=True,
            detail=None,
        )

    # Non-revoked key anchored in SCITT (or non-revoked rotated SCITT_LOG evaluated at STH/COSE timestamp):
    if scitt_dt is not None:
        if scitt_dt + skew < valid_from:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_NOT_YET_VALID",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=scitt_dt.isoformat(),
                anchored_by_scitt=True,
                detail=f"SCITT timestamp ({scitt_dt.isoformat()}) precedes key valid_from_utc ({rec.valid_from_utc})",
            )
        if valid_until is not None and scitt_dt - skew > valid_until:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_EXPIRED_AT_SCITT",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=scitt_dt.isoformat(),
                anchored_by_scitt=True,
                detail=f"SCITT timestamp ({scitt_dt.isoformat()}) exceeds key valid_until_utc ({rec.valid_until_utc})",
            )
        return TrustVerificationVerdict(
            verified=True,
            code="OK",
            required_role=required_role,
            key_id=rec.key_id,
            principal_id=rec.principal_id,
            anchor_timestamp_utc=scitt_dt.isoformat(),
            anchored_by_scitt=True,
            detail=None,
        )

    # Unanchored (no SCITT timestamp): raw eval_dt governs valid_from, while causal lower bound
    # max(eval_dt, trust_root.issued_at_utc) governs upper-bound expiry so expired keys cannot
    # pass unanchored via omitted evaluation_time_utc or backdated self-asserted timestamps.
    if eval_dt is not None and eval_dt + skew < valid_from:
        return TrustVerificationVerdict(
            verified=False,
            code="TRUST_KEY_NOT_YET_VALID",
            required_role=required_role,
            key_id=rec.key_id,
            principal_id=rec.principal_id,
            anchor_timestamp_utc=eval_dt.isoformat(),
            anchored_by_scitt=False,
            detail=f"Evaluation time ({eval_dt.isoformat()}) precedes key valid_from_utc ({rec.valid_from_utc})",
        )
    eff_expiry_dt: datetime | None = eval_dt
    if issued_dt is not None:
        eff_expiry_dt = issued_dt if eff_expiry_dt is None else max(eff_expiry_dt, issued_dt)
    if eff_expiry_dt is not None and valid_until is not None and eff_expiry_dt - skew > valid_until:
        return TrustVerificationVerdict(
            verified=False,
            code="TRUST_KEY_EXPIRED_UNANCHORED",
            required_role=required_role,
            key_id=rec.key_id,
            principal_id=rec.principal_id,
            anchor_timestamp_utc=eff_expiry_dt.isoformat(),
            anchored_by_scitt=False,
            detail=(
                f"Key '{rec.key_id}' expired at {rec.valid_until_utc} (causal evaluation bound "
                f"{eff_expiry_dt.isoformat()}) and has no pre-expiry SCITT anchor"
            ),
        )
    if self_dt is not None:
        if self_dt + skew < valid_from:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_NOT_YET_VALID",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=self_dt.isoformat(),
                anchored_by_scitt=False,
                detail=f"Claimed timestamp ({self_dt.isoformat()}) precedes key valid_from_utc ({rec.valid_from_utc})",
            )
        if valid_until is not None and self_dt - skew > valid_until:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_EXPIRED_UNANCHORED",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=self_dt.isoformat(),
                anchored_by_scitt=False,
                detail=f"Claimed timestamp ({self_dt.isoformat()}) exceeds key valid_until_utc ({rec.valid_until_utc})",
            )
    eff_anchor = eval_dt if eval_dt is not None else self_dt
    anchor_iso = eff_anchor.isoformat() if eff_anchor is not None else None
    return TrustVerificationVerdict(
        verified=True,
        code="OK",
        required_role=required_role,
        key_id=rec.key_id,
        principal_id=rec.principal_id,
        anchor_timestamp_utc=anchor_iso,
        anchored_by_scitt=False,
        detail=None,
    )


@dataclass(frozen=True)
class InstitutionalTrustRoot:
    """Signed offline institutional public-key governance root (`argus.trust.root.v1`)."""

    trust_root_version: str
    trust_root_id: str
    institution_id: str
    issued_at_utc: str
    enforce_separation_of_duties: bool
    records: tuple[KeyGovernanceRecord, ...]
    trust_root_digest: str
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "trust_root_version": self.trust_root_version,
            "institution_id": self.institution_id,
            "issued_at_utc": self.issued_at_utc,
            "enforce_separation_of_duties": self.enforce_separation_of_duties,
            "records": [r.to_dict() for r in self.records],
        }

    def to_dict(self) -> dict[str, Any]:
        out = {
            **self.body_dict(),
            "trust_root_id": self.trust_root_id,
            "trust_root_digest": self.trust_root_digest,
        }
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    @classmethod
    def build(
        cls,
        institution_id: str,
        records: Sequence[KeyGovernanceRecord],
        *,
        issued_at_utc: str | None = None,
        enforce_separation_of_duties: bool = True,
        root_signer: AnySigner | None = None,
    ) -> InstitutionalTrustRoot:
        """Build and optionally sign a canonical InstitutionalTrustRoot."""
        inst = institution_id.strip()
        if not inst:
            raise TrustRootError("institution_id must be a non-empty string")
        if not records:
            raise TrustRootError("InstitutionalTrustRoot requires at least one KeyGovernanceRecord")
        seen_kids: set[str] = set()
        for rec in records:
            for mkid in rec.matchable_key_ids():
                if mkid in seen_kids:
                    raise TrustRootError(f"Duplicate key_id '{mkid}' in InstitutionalTrustRoot")
                seen_kids.add(mkid)
        if enforce_separation_of_duties:
            sod_errs = check_records_separation_of_duties(records)
            if sod_errs:
                raise TrustRootError("; ".join(sod_errs))
        sorted_records = tuple(sorted(records, key=lambda r: (r.key_id, r.principal_id)))
        ts_iso = (
            _normalize_utc(issued_at_utc, "issued_at_utc")
            if issued_at_utc is not None
            else datetime.now(UTC).replace(microsecond=0).isoformat()
        )
        provisional = cls(
            trust_root_version=TRUST_ROOT_VERSION,
            trust_root_id="",
            institution_id=inst,
            issued_at_utc=ts_iso,
            enforce_separation_of_duties=bool(enforce_separation_of_duties),
            records=sorted_records,
            trust_root_digest="",
        )
        digest = canonical_digest(provisional.body_dict(), domain=TRUST_ROOT_DIGEST_DOMAIN)
        tr_id = uuid7_from_digest(ts_iso, digest)
        sig_env = (
            serialize_signature_envelope(root_signer, TRUST_ROOT_SIG_DOMAIN, digest)
            if root_signer is not None
            else None
        )
        return cls(
            trust_root_version=provisional.trust_root_version,
            trust_root_id=tr_id,
            institution_id=provisional.institution_id,
            issued_at_utc=provisional.issued_at_utc,
            enforce_separation_of_duties=provisional.enforce_separation_of_duties,
            records=provisional.records,
            trust_root_digest=digest,
            signature=sig_env,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InstitutionalTrustRoot:
        raw_recs = data.get("records")
        if not isinstance(raw_recs, list) or not raw_recs:
            raise TrustRootError("InstitutionalTrustRoot missing non-empty records list")
        recs = tuple(KeyGovernanceRecord.from_dict(r) for r in raw_recs)
        raw_sig = data.get("signature")
        sig = {str(k): str(v) for k, v in raw_sig.items()} if isinstance(raw_sig, Mapping) else None
        raw_issued = str(data["issued_at_utc"])
        try:
            parse_utc_timestamp(raw_issued)
        except Exception as exc:
            raise TrustRootError(f"Invalid InstitutionalTrustRoot issued_at_utc {raw_issued!r}: {exc}") from exc
        return cls(
            trust_root_version=str(data["trust_root_version"]),
            trust_root_id=str(data.get("trust_root_id") or ""),
            institution_id=str(data["institution_id"]),
            issued_at_utc=raw_issued,
            enforce_separation_of_duties=bool(data.get("enforce_separation_of_duties", True)),
            records=recs,
            trust_root_digest=str(data.get("trust_root_digest") or ""),
            signature=sig,
        )

    def check_separation_of_duties(self) -> list[str]:
        if not self.enforce_separation_of_duties:
            return []
        return check_records_separation_of_duties(self.records)

    def record_for_key_id(self, key_id: str) -> KeyGovernanceRecord | None:
        target = key_id.strip()
        if not target:
            return None
        for rec in self.records:
            if rec.key_id == target or target in rec.matchable_key_ids():
                return rec
        return None

    def records_for_role(self, role: KeyRole) -> tuple[KeyGovernanceRecord, ...]:
        return tuple(rec for rec in self.records if role in rec.allowed_roles)

    def resolve_key_for_role(
        self,
        required_role: KeyRole,
        *,
        key_id: str | None = None,
        trusted_scitt_timestamp_utc: str | None = None,
        self_asserted_timestamp_utc: str | None = None,
        evaluation_time_utc: str | None = None,
        trusted_witness_timestamp_utc: str | None = None,
        clock_skew_tolerance_seconds: int = 0,
    ) -> tuple[KeyGovernanceRecord | None, TrustVerificationVerdict]:
        """Resolve and temporally validate a role-authorized key (e.g. SCITT_LOG or WITNESS)."""
        if self.enforce_separation_of_duties:
            sod_errs = self.check_separation_of_duties()
            if sod_errs:
                return None, TrustVerificationVerdict(
                    verified=False,
                    code="SOD_PRINCIPAL_CONFLICT",
                    required_role=required_role,
                    key_id=key_id,
                    principal_id=None,
                    anchor_timestamp_utc=trusted_scitt_timestamp_utc,
                    anchored_by_scitt=trusted_scitt_timestamp_utc is not None,
                    detail="; ".join(sod_errs),
                )
        rec: KeyGovernanceRecord | None = None
        if key_id is not None and key_id.strip():
            rec = self.record_for_key_id(key_id)
            if rec is None:
                return None, TrustVerificationVerdict(
                    verified=False,
                    code="TRUST_KEY_UNKNOWN",
                    required_role=required_role,
                    key_id=key_id,
                    principal_id=None,
                    anchor_timestamp_utc=trusted_scitt_timestamp_utc,
                    anchored_by_scitt=trusted_scitt_timestamp_utc is not None,
                    detail=f"Key ID '{key_id}' is not registered in InstitutionalTrustRoot '{self.institution_id}'",
                )
        else:
            candidates = self.records_for_role(required_role)
            if len(candidates) == 1:
                rec = candidates[0]
            else:
                return None, TrustVerificationVerdict(
                    verified=False,
                    code="TRUST_KEY_UNKNOWN",
                    required_role=required_role,
                    key_id=None,
                    principal_id=None,
                    anchor_timestamp_utc=trusted_scitt_timestamp_utc,
                    anchored_by_scitt=trusted_scitt_timestamp_utc is not None,
                    detail=(
                        f"Cannot disambiguate key for role '{required_role}' without key_id "
                        f"({len(candidates)} candidate record(s))"
                    ),
                )
        # Role-capability authorization guard (M286 target)
        if required_role not in rec.allowed_roles:
            return None, TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_ROLE_UNAUTHORIZED",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=trusted_scitt_timestamp_utc,
                anchored_by_scitt=trusted_scitt_timestamp_utc is not None,
                detail=(
                    f"Key '{rec.key_id}' (principal '{rec.principal_id}') is authorized for "
                    f"{list(rec.allowed_roles)}, NOT '{required_role}'"
                ),
            )
        verdict = _evaluate_record_temporal_validity(
            rec,
            required_role=required_role,
            trusted_scitt_timestamp_utc=trusted_scitt_timestamp_utc,
            self_asserted_timestamp_utc=self_asserted_timestamp_utc,
            evaluation_time_utc=evaluation_time_utc,
            trust_root_issued_at_utc=self.issued_at_utc,
            trusted_witness_timestamp_utc=trusted_witness_timestamp_utc,
            clock_skew_tolerance_seconds=clock_skew_tolerance_seconds,
        )
        return (rec if verdict.verified else None), verdict

    def verify_role_signature(
        self,
        signature_obj: Mapping[str, Any] | None,
        *,
        required_role: KeyRole,
        domain: bytes,
        signed_digest: str,
        trusted_scitt_timestamp_utc: str | None = None,
        self_asserted_timestamp_utc: str | None = None,
        evaluation_time_utc: str | None = None,
        clock_skew_tolerance_seconds: int = 0,
    ) -> TrustVerificationVerdict:
        """Verify cryptographic signature, role capability, SoD, and SCITT temporal bounds."""
        if not isinstance(signature_obj, Mapping):
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_SIGNATURE_INVALID",
                required_role=required_role,
                key_id=None,
                principal_id=None,
                anchor_timestamp_utc=trusted_scitt_timestamp_utc,
                anchored_by_scitt=trusted_scitt_timestamp_utc is not None,
                detail="Signature envelope missing or not a JSON object",
            )
        raw_kid = signature_obj.get("key_id")
        kid = raw_kid.strip() if isinstance(raw_kid, str) and raw_kid.strip() else None
        if kid is None:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_UNKNOWN",
                required_role=required_role,
                key_id=None,
                principal_id=None,
                anchor_timestamp_utc=trusted_scitt_timestamp_utc,
                anchored_by_scitt=trusted_scitt_timestamp_utc is not None,
                detail="Signature envelope missing required key_id",
            )
        rec, temporal_verdict = self.resolve_key_for_role(
            required_role,
            key_id=kid,
            trusted_scitt_timestamp_utc=trusted_scitt_timestamp_utc,
            self_asserted_timestamp_utc=self_asserted_timestamp_utc,
            evaluation_time_utc=evaluation_time_utc,
            clock_skew_tolerance_seconds=clock_skew_tolerance_seconds,
        )
        if not temporal_verdict.verified or rec is None:
            return temporal_verdict
        ok_sig, sig_err = verify_any_signature_envelope(
            rec.public_key_bytes(),
            domain,
            signed_digest,
            signature_obj,
        )
        if not ok_sig or signature_obj.get("signed_digest") != signed_digest:
            return TrustVerificationVerdict(
                verified=False,
                code="TRUST_KEY_SIGNATURE_INVALID",
                required_role=required_role,
                key_id=rec.key_id,
                principal_id=rec.principal_id,
                anchor_timestamp_utc=temporal_verdict.anchor_timestamp_utc,
                anchored_by_scitt=temporal_verdict.anchored_by_scitt,
                detail=sig_err or "signed_digest mismatch",
            )
        return temporal_verdict


def verify_institutional_trust_root(
    trust_root: InstitutionalTrustRoot | Mapping[str, Any],
    *,
    governance_root_public_key_pem: bytes | None = None,
    require_root_key_if_signed: bool = True,
) -> tuple[bool, list[str]]:
    """Independently verify digest, Separation of Duties, key IDs, and optional root signature."""
    errors: list[str] = []
    try:
        tr = (
            trust_root
            if isinstance(trust_root, InstitutionalTrustRoot)
            else InstitutionalTrustRoot.from_dict(trust_root)
        )
    except Exception as exc:
        return False, [f"Malformed InstitutionalTrustRoot: {exc}"]

    if tr.trust_root_version != TRUST_ROOT_VERSION:
        errors.append(
            f"Unsupported trust_root_version {tr.trust_root_version!r} (expected {TRUST_ROOT_VERSION!r})"
        )
    try:
        parse_utc_timestamp(tr.issued_at_utc)
    except Exception as exc:
        errors.append(f"Invalid InstitutionalTrustRoot issued_at_utc {tr.issued_at_utc!r}: {exc}")
    recomputed = canonical_digest(tr.body_dict(), domain=TRUST_ROOT_DIGEST_DOMAIN)
    if tr.trust_root_digest != recomputed:
        errors.append(
            f"InstitutionalTrustRoot digest mismatch: claimed {tr.trust_root_digest!r}, computed {recomputed!r}"
        )
    # Enforce 1st/2nd-line Separation of Duties (M288 target)
    if tr.enforce_separation_of_duties:
        errors.extend(tr.check_separation_of_duties())

    seen_kids: set[str] = set()
    for rec in tr.records:
        for mkid in rec.matchable_key_ids():
            if mkid in seen_kids:
                errors.append(f"Duplicate key_id '{mkid}' in InstitutionalTrustRoot")
            seen_kids.add(mkid)

    if tr.signature is not None:
        if governance_root_public_key_pem is None:
            if require_root_key_if_signed:
                errors.append("governance_root_public_key_pem required to verify signed InstitutionalTrustRoot")
        else:
            ok_s, err_s = verify_any_signature_envelope(
                governance_root_public_key_pem,
                TRUST_ROOT_SIG_DOMAIN,
                recomputed,
                tr.signature,
            )
            if not ok_s or tr.signature.get("signed_digest") != recomputed:
                errors.append(
                    f"InstitutionalTrustRoot signature invalid: {err_s or 'signed_digest mismatch'}"
                )
    elif governance_root_public_key_pem is not None:
        errors.append("governance_root_public_key_pem supplied, but InstitutionalTrustRoot is unsigned")

    return len(errors) == 0, errors


def load_institutional_trust_root(
    source: InstitutionalTrustRoot | Mapping[str, Any] | Path | str,
) -> InstitutionalTrustRoot:
    """Load an InstitutionalTrustRoot from an in-memory object, mapping, JSON string, or file path."""
    if isinstance(source, InstitutionalTrustRoot):
        return source
    if isinstance(source, Mapping):
        return InstitutionalTrustRoot.from_dict(source)
    if isinstance(source, Path):
        return InstitutionalTrustRoot.from_dict(loads_strict_json(source.read_text(encoding="utf-8")))
    s = str(source).strip()
    if s.startswith("{"):
        return InstitutionalTrustRoot.from_dict(loads_strict_json(s))
    return InstitutionalTrustRoot.from_dict(loads_strict_json(Path(s).read_text(encoding="utf-8")))
